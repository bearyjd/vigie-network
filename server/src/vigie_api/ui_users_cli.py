"""`python -m vigie_api ui-users --file PATH ...`: the accounts for web UI sign-in.

This command prints secrets (the one-time code secret and its otpauth address). Run it
on a terminal, in a container with logging off (`--log-driver=none`). It reads and
writes the accounts file only and opens no database.

Exit codes: 0 done; 1 refused, mismatch, cancelled or conflict; 2 bad usage, no
terminal or unusable file.
"""

from __future__ import annotations

import argparse
import contextlib
import getpass
import os
import stat
import sys
import time
import warnings
from collections.abc import Callable
from dataclasses import dataclass, replace
from pathlib import Path
from typing import NoReturn

from vigie_api import totp
from vigie_api.ui_accounts import (
    DEFAULT_PARAMS,
    MAX_ACCOUNTS,
    USERNAME_RE,
    Account,
    AccountsError,
    ConflictError,
    ScryptParams,
    UnsyncedError,
    parse_accounts,
    read_accounts_bytes,
    write_accounts,
)
from vigie_api.ui_credentials import new_account, password_problem

CODE_TRIES = 3
_REFUSED, _UNUSABLE = 1, 2
_NEEDS_TERMINAL = ("add", "set-password", "new-code")
_SHOWS_NEW_CODE = ("add", "new-code")
# what to do with the authenticator app when the new code did not reach the file
_NOT_SAVED_ADVICE = {
    "add": "; delete the new authenticator entry",
    "new-code": "; keep using the old authenticator entry",
}
# the same when an interrupt leaves it unknown whether the new code reached the file
_UNSURE_ADVICE = {
    "add": "; keep the new authenticator entry until `list` shows whether the account was added",
    "new-code": "; keep both authenticator entries until a sign-in shows which one works",
}
_DESCRIPTION = (
    "Manage the web UI sign-in accounts. This command prints secrets: run it with "
    "container logging off (--log-driver=none)."
)
_COMMANDS = {
    "add": "add an account (creates the file if absent)",
    "set-password": "change a password; the code secret stays",
    "new-code": "replace the code secret; the password stays",
    "remove": "remove an account (never the last one)",
    "list": "print the usernames",
}

Accounts = tuple[Account, ...]


@dataclass(frozen=True)
class Terminal:
    interactive: Callable[[], bool]
    ask_secret: Callable[[str], str]
    ask: Callable[[str], str]
    say: Callable[[str], None]
    clock: Callable[[], float]


class _Stop(Exception):
    """The command ends here. The message is always safe to print."""

    def __init__(self, reason: str, code: int = _REFUSED) -> None:
        super().__init__(reason)
        self.code = code


class _Parser(argparse.ArgumentParser):
    def error(self, message: str) -> NoReturn:
        # argparse's message quotes the arguments, and a stray one may be a password
        self.print_usage(sys.stderr)
        self.exit(_UNUSABLE, "vigie-api: bad arguments; see --help\n")


def _ask_secret(prompt: str) -> str:
    with warnings.catch_warnings():
        # getpass warns just before it falls back to reading with echo
        warnings.simplefilter("error", getpass.GetPassWarning)
        return getpass.getpass(prompt)


def _say(text: str) -> None:
    try:
        print(text, flush=True)  # a failure must come up here, not when the interpreter exits
    except OSError:
        # the line stays buffered: give the exit flush somewhere to put it (else status 120)
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        raise


def real_terminal() -> Terminal:
    return Terminal(
        interactive=lambda: sys.stdin.isatty() and sys.stdout.isatty(),
        ask_secret=_ask_secret,
        ask=input,
        say=_say,
        clock=time.time,
    )


def _parser() -> argparse.ArgumentParser:
    parser = _Parser(prog="vigie-api ui-users", description=_DESCRIPTION)
    parser.add_argument("--file", type=Path, required=True, help="the accounts file")
    sub = parser.add_subparsers(dest="command", required=True)  # subparsers are _Parser too
    for command, text in _COMMANDS.items():
        child = sub.add_parser(command, help=text, description=text)
        if command != "list":
            child.add_argument("name", help="username: 1-32 of a-z 0-9 _ -")
    return parser


def _mode(path: Path) -> int | None:
    """The mode of what is at `path`, a link not followed; None only if nothing is there."""
    try:
        return os.lstat(path).st_mode
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise AccountsError(f"cannot read {path}: {exc.strerror}") from None


def _read(path: Path, command: str) -> tuple[bytes | None, Accounts]:
    """The file's bytes and accounts; (None, ()) if `add` is to create it."""
    if command != "list":
        mode = _mode(path)
        if mode is not None and stat.S_ISLNK(mode):  # the write would refuse it after the prompts
            raise AccountsError(f"{path} is a symbolic link; refusing to replace it")
        if command == "add" and mode is None:
            if not path.parent.is_dir():
                raise AccountsError(f"cannot write {path}: its directory does not exist")
            return None, ()
    data = read_accounts_bytes(path)
    try:
        return data, parse_accounts(data)
    except AccountsError as exc:
        raise AccountsError(f"{path}: {exc}") from None


def _find(accounts: Accounts, name: str) -> Account:
    for account in accounts:
        if account.username == name:
            return account
    # the name is not quoted: it may be a password typed in the wrong place
    raise _Stop("no such account")


def _changed(accounts: Accounts, new: Account) -> Accounts:
    return tuple(new if old.username == new.username else old for old in accounts)


def _new_password(term: Terminal) -> str:
    first = term.ask_secret("Password: ")
    if term.ask_secret("Password again: ") != first:
        raise _Stop("passwords do not match; nothing written")
    problem = password_problem(first)
    if problem:
        raise _Stop(f"{problem}; nothing written")
    return first


def _confirmed_secret(term: Terminal, name: str, command: str) -> bytes:
    """A new code secret, shown once and proven to be in an authenticator app."""
    secret = totp.new_secret()
    term.say("Add this account to an authenticator app. It is shown only once.")
    term.say(f"Secret: {totp.encode_secret(secret)}")
    term.say(totp.otpauth_uri(name, secret))
    for _ in range(CODE_TRIES):
        code = term.ask("Code from the app: ")
        if totp.match_step(secret, code, term.clock()) is not None:
            return secret
        term.say("That code does not match.")
    advice = _NOT_SAVED_ADVICE[command]
    raise _Stop(f"no matching code in {CODE_TRIES} tries; nothing written{advice}")


def _add(accounts: Accounts, name: str, term: Terminal, params: ScryptParams) -> Accounts:
    if any(account.username == name for account in accounts):
        raise _Stop("that account already exists")
    if len(accounts) >= MAX_ACCOUNTS:
        raise _Stop(f"the file already has {MAX_ACCOUNTS} accounts")
    if accounts:
        params = accounts[0].params  # one file, one set of parameters
    password = _new_password(term)
    secret = _confirmed_secret(term, name, "add")
    return (*accounts, new_account(name, password, secret, params))


def _set_password(accounts: Accounts, name: str, term: Terminal) -> Accounts:
    old = _find(accounts, name)
    new = new_account(name, _new_password(term), old.totp_secret, old.params)
    return _changed(accounts, new)


def _new_code(accounts: Accounts, name: str, term: Terminal) -> Accounts:
    old = _find(accounts, name)
    secret = _confirmed_secret(term, name, "new-code")
    return _changed(accounts, replace(old, totp_secret=secret))


def _remove(accounts: Accounts, name: str) -> Accounts:
    old = _find(accounts, name)
    if len(accounts) == 1:
        raise _Stop("cannot remove the last account")
    return tuple(account for account in accounts if account is not old)


def _updated(
    command: str, accounts: Accounts, name: str, term: Terminal, params: ScryptParams
) -> Accounts:
    if command == "add":
        return _add(accounts, name, term, params)
    if command == "set-password":
        return _set_password(accounts, name, term)
    if command == "new-code":
        return _new_code(accounts, name, term)
    return _remove(accounts, name)


def _save(path: Path, accounts: Accounts, expected: bytes | None, command: str) -> None:
    shows_code = command in _SHOWS_NEW_CODE
    try:
        write_accounts(path, accounts, expected=expected)
    except UnsyncedError as exc:
        keep = "; keep the new authenticator entry" if shows_code else ""
        raise _Stop(f"{exc}; the change is in place{keep}") from None
    except AccountsError as exc:  # nothing was replaced
        code = _REFUSED if isinstance(exc, ConflictError) else _UNUSABLE
        raise _Stop(f"{exc}{_NOT_SAVED_ADVICE.get(command, '')}", code) from None
    except KeyboardInterrupt:
        raise _Stop(
            "interrupted while writing; the change may or may not be in place, "
            f"check {path}{_UNSURE_ADVICE.get(command, '')}"
        ) from None


def _run(args: argparse.Namespace, term: Terminal, params: ScryptParams) -> None:
    command, path = args.command, args.file
    name = getattr(args, "name", "")
    if command != "list" and not USERNAME_RE.fullmatch(name):
        raise _Stop("username must be 1-32 characters of a-z 0-9 _ -", _UNUSABLE)
    if command in _NEEDS_TERMINAL and not term.interactive():
        raise _Stop(f"{command} needs a terminal for input and output", _UNUSABLE)
    expected, accounts = _read(path, command)
    if command == "list":
        for account in accounts:
            term.say(account.username)
        return
    # found now, before a code is shown; the write also opens the directory for reading
    if not os.access(path.parent, os.R_OK | os.W_OK | os.X_OK):
        raise AccountsError(f"cannot write {path}: its directory is not writable")
    _save(path, _updated(command, accounts, name, term, params), expected, command)
    # the change is saved: trouble saying so must not be reported as a failure
    with contextlib.suppress(KeyboardInterrupt, OSError, UnicodeError):
        term.say(f"saved {path}; restart the API to apply")


def _fail(reason: str, code: int) -> int:
    print(f"vigie-api: {reason}", file=sys.stderr)
    return code


def main(
    argv: list[str], terminal: Terminal | None = None, params: ScryptParams = DEFAULT_PARAMS
) -> int:
    args = _parser().parse_args(argv)
    try:
        _run(args, terminal or real_terminal(), params)
    except _Stop as exc:
        return _fail(str(exc), exc.code)
    except AccountsError as exc:
        return _fail(str(exc), _UNUSABLE)
    except getpass.GetPassWarning:
        return _fail("cannot read a password without showing it; nothing written", _UNUSABLE)
    # the two below come from the prompts: _save deals with an interrupted write
    except (KeyboardInterrupt, EOFError):
        return _fail("cancelled; nothing written", _REFUSED)
    except UnicodeError:  # its message would quote the input
        return _fail("input is not valid text; nothing written", _REFUSED)
    return 0

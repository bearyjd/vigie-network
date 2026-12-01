"""The web UI accounts file: strict format, bounded loader and atomic writer.

ASCII, LF only, final newline required:

    vigie-ui-users v1
    <username>:<n>:<r>:<p>:<salt, 32 hex>:<password hash, 64 hex>:<code secret, 32 base32>

One account has exactly one spelling, so a rewrite keeps the other lines byte for byte.
Errors never contain file contents.
"""

from __future__ import annotations

import contextlib
import fcntl
import os
import re
import secrets
import stat
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path

from vigie_api import totp

HEADER = b"vigie-ui-users v1\n"
MAX_ACCOUNTS = 10
MAX_FILE_BYTES = 8192
USERNAME_RE = re.compile(r"[a-z0-9_-]{1,32}")
_ALLOWED_N = (16384, 32768, 65536)
_ALLOWED_R = 8
_ALLOWED_P = range(1, 6)
_NUMBER = rb"(0|[1-9][0-9]{0,9})"  # canonical decimal, always short enough for int()
_LINE_RE = re.compile(
    rb":".join(
        (
            b"(" + USERNAME_RE.pattern.encode("ascii") + b")",
            _NUMBER,  # n
            _NUMBER,  # r
            _NUMBER,  # p
            rb"([0-9a-f]{32})",  # salt
            rb"([0-9a-f]{64})",  # password hash
            rb"([A-Z2-7]{32})",  # code secret
        )
    )
)
# NONBLOCK: a FIFO must not hang open; NOCTTY: a tty must not become our controlling tty
_READ_FLAGS = os.O_RDONLY | os.O_NONBLOCK | os.O_NOCTTY | os.O_CLOEXEC
_TEMP_FLAGS = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC


class AccountsError(Exception):
    """The accounts file cannot be used. The message is always safe to print."""


class ConflictError(AccountsError):
    """The file is no longer what the caller read, so nothing was written."""


class UnsyncedError(AccountsError):
    """The new file is in place, but it may not survive a power cut."""


@dataclass(frozen=True)
class ScryptParams:
    n: int
    r: int
    p: int


DEFAULT_PARAMS = ScryptParams(32768, 8, 3)


@dataclass(frozen=True)
class Account:
    username: str
    params: ScryptParams
    salt: bytes = field(repr=False)
    password_hash: bytes = field(repr=False)
    totp_secret: bytes = field(repr=False)


def _account_lines(data: bytes) -> list[bytes]:
    """The account lines of a file whose overall shape is right."""
    if len(data) > MAX_FILE_BYTES:
        raise AccountsError(f"accounts file is larger than {MAX_FILE_BYTES} bytes")
    if b"\r" in data:
        raise AccountsError("accounts file has a carriage return; use LF line endings")
    if not data.startswith(HEADER):
        raise AccountsError("accounts file has a missing or unknown header line")
    if not data.endswith(b"\n"):
        raise AccountsError("accounts file has no final newline")
    lines = data[len(HEADER) :].split(b"\n")[:-1]
    if not lines:
        raise AccountsError("accounts file has no accounts")
    if len(lines) > MAX_ACCOUNTS:
        raise AccountsError(f"accounts file has too many accounts (max {MAX_ACCOUNTS})")
    return lines


def _parse_line(number: int, line: bytes) -> Account:
    match = _LINE_RE.fullmatch(line)
    if match is None:
        raise AccountsError(f"line {number}: malformed")
    name, n, r, p, salt, password_hash, secret = (part.decode("ascii") for part in match.groups())
    params = ScryptParams(int(n), int(r), int(p))
    if params.n not in _ALLOWED_N or params.r != _ALLOWED_R or params.p not in _ALLOWED_P:
        raise AccountsError(f"line {number}: hashing parameters not allowed")
    return Account(
        username=name,
        params=params,
        salt=bytes.fromhex(salt),
        password_hash=bytes.fromhex(password_hash),
        totp_secret=totp.decode_secret(secret),
    )


def parse_accounts(data: bytes) -> tuple[Account, ...]:
    accounts: list[Account] = []
    for number, line in enumerate(_account_lines(data), start=2):
        account = _parse_line(number, line)
        if any(other.username == account.username for other in accounts):
            raise AccountsError(f"line {number}: duplicate username")
        if accounts and account.params != accounts[0].params:
            raise AccountsError(f"line {number}: hashing parameters differ from line 2")
        accounts.append(account)
    return tuple(accounts)


def _render_line(account: Account) -> str:
    params = account.params
    return (
        f"{account.username}:{params.n}:{params.r}:{params.p}:{account.salt.hex()}:"
        f"{account.password_hash.hex()}:{totp.encode_secret(account.totp_secret)}\n"
    )


def render_accounts(accounts: Sequence[Account]) -> bytes:
    """The file for these accounts. Refuses anything that would not read back as given."""
    text = "".join(_render_line(account) for account in accounts)
    data = HEADER + text.encode("ascii", "replace")  # a replaced character never parses
    # comparing also catches a username that smuggles in a line of its own
    if parse_accounts(data) != tuple(accounts):
        raise AccountsError("accounts would not read back as given")
    return data


def _reason(exc: OSError) -> str:
    return exc.strerror or str(exc)


def _read_regular(
    target: str | Path, shown: Path, flags: int = 0, dir_fd: int | None = None
) -> bytes:
    """Up to MAX_FILE_BYTES + 1 bytes of a regular file; one byte over means too large."""
    fd = os.open(target, _READ_FLAGS | flags, dir_fd=dir_fd)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise AccountsError(f"{shown} is not a regular file")
        data = b""
        while chunk := os.read(fd, MAX_FILE_BYTES + 1 - len(data)):
            data += chunk
        return data
    finally:
        os.close(fd)


def read_accounts_bytes(path: Path) -> bytes:
    """The file's bytes, unparsed. Links are followed: a mounted secret may be one."""
    try:
        return _read_regular(path, path)
    except OSError as exc:
        raise AccountsError(f"cannot read {path}: {_reason(exc)}") from None


def load_accounts(path: Path) -> tuple[Account, ...]:
    return parse_accounts(read_accounts_bytes(path))


def _current_bytes(dir_fd: int, path: Path) -> bytes | None:
    """What a write would replace, or None if there is no file. Links are refused."""
    try:
        mode = os.stat(path.name, dir_fd=dir_fd, follow_symlinks=False).st_mode
    except FileNotFoundError:
        return None
    if stat.S_ISLNK(mode):
        raise AccountsError(f"{path} is a symbolic link; refusing to replace it")
    return _read_regular(path.name, path, os.O_NOFOLLOW, dir_fd)


def _replace_file(dir_fd: int, path: Path, data: bytes, expected: bytes | None) -> None:
    """Put `data` at `path` through a synced temporary file in the same directory.

    `path` is compared with `expected` after the sync, just before the replace.
    """
    temp = f".{path.name}.tmp-{secrets.token_hex(8)}"
    fd = os.open(temp, _TEMP_FLAGS, 0o600, dir_fd=dir_fd)
    try:
        with os.fdopen(fd, "wb") as handle:
            os.fchmod(handle.fileno(), 0o600)  # whatever the umask took away
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        # last, so a writer that skips the lock has the least time to slip in
        if _current_bytes(dir_fd, path) != expected:
            raise ConflictError(f"{path} changed since it was read; nothing written")
        os.replace(temp, path.name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
    except BaseException:  # an interrupt must not leave the secrets in a stray file
        with contextlib.suppress(OSError):
            os.unlink(temp, dir_fd=dir_fd)
        raise


def write_accounts(path: Path, accounts: Sequence[Account], *, expected: bytes | None) -> None:
    """Replace the whole file atomically, mode 0600.

    `expected` is the file's bytes as read earlier, None if it must not exist. Writers
    hold a lock on the directory while they compare and replace. UnsyncedError means
    the file was replaced; any other error means it was not.
    """
    data = render_accounts(accounts)
    replaced = False
    try:
        dir_fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        try:
            fcntl.flock(dir_fd, fcntl.LOCK_EX)  # released by the close
            _replace_file(dir_fd, path, data, expected)
            replaced = True
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
    except OSError as exc:
        if replaced:
            raise UnsyncedError(
                f"replaced {path} but could not confirm it reached disk: {_reason(exc)}"
            ) from None
        raise AccountsError(f"cannot write {path}: {_reason(exc)}") from None

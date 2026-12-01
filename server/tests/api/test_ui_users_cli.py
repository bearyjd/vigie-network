from __future__ import annotations

import getpass
import os
import re
import sqlite3
import stat
import subprocess
import sys
import warnings
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace

import pytest

from vigie_api import cli, totp, ui_accounts, ui_users_cli
from vigie_api.ui_accounts import DEFAULT_PARAMS, ScryptParams, load_accounts
from vigie_api.ui_credentials import CredentialChecker

NOW = 1_792_000_000.0
FAST = ScryptParams(16384, 8, 1)
PW, PW2 = "correct horse battery", "a second long password"


class Fake:
    """Scripted terminal. "ok" and "wrong" are computed from the secret last shown."""

    def __init__(self, passwords=(), codes=("ok",), tty=True, during_code=None):
        self.passwords, self.codes = list(passwords), list(codes)
        self.tty, self.during_code, self.out = tty, during_code, []

    def ask(self, _prompt: str) -> str:
        if self.during_code:
            self.during_code()
        code = self.codes.pop(0)
        if code not in ("ok", "wrong"):
            return code
        shown = re.findall(r"secret=([A-Z2-7]{32})", "\n".join(self.out))[-1]
        secret, step = totp.decode_secret(shown), totp.time_step(NOW)
        if code == "ok":
            return totp.hotp(secret, step)
        window = {totp.hotp(secret, step + offset) for offset in (-1, 0, 1)}
        return next(c for c in ("000000", "111111", "222222", "333333") if c not in window)

    def terminal(self) -> ui_users_cli.Terminal:
        return ui_users_cli.Terminal(
            interactive=lambda: self.tty,
            ask_secret=lambda _p: self.passwords.pop(0),
            ask=self.ask,
            say=self.out.append,
            clock=lambda: NOW,
        )


def run(path: Path, *argv: str, fake: Fake | None = None, params: ScryptParams = FAST) -> int:
    terminal = (fake or Fake()).terminal()
    return ui_users_cli.main(["--file", str(path), *argv], terminal, params)


def add(path: Path, name: str, password: str = PW) -> None:
    assert run(path, "add", name, fake=Fake([password, password])) == 0


def lines(path: Path) -> dict[str, bytes]:
    return {ln.split(b":")[0].decode(): ln for ln in path.read_bytes().splitlines(True)[1:]}


def signs_in(path: Path, name: str, password: str, secret: bytes) -> bool:
    checker = CredentialChecker(load_accounts(path))
    return checker.check(name, password, totp.hotp(secret, totp.time_step(NOW)), NOW) is not None


def nothing_happened(fake: Fake) -> bool:
    """No password asked, no code asked, nothing shown."""
    return fake.passwords == [PW, PW] and fake.codes == ["ok"] and fake.out == []


def test_add_then_sign_in(tmp_path: Path) -> None:
    path = tmp_path / "users"
    fake = Fake([PW, PW])
    assert run(path, "add", "alice", fake=fake) == 0
    account = load_accounts(path)[0]
    assert signs_in(path, "alice", PW, account.totp_secret)
    assert any(o.startswith("otpauth://totp/Vigie:alice?") for ln in fake.out for o in ln.split())
    assert PW not in "\n".join(fake.out)
    assert account.params == FAST and stat.S_IMODE(path.stat().st_mode) == 0o600


def test_changes_keep_other_lines_byte_for_byte(tmp_path: Path) -> None:
    path = tmp_path / "users"
    add(path, "alice")
    add(path, "bob")
    before = lines(path)
    old = {a.username: a for a in load_accounts(path)}

    assert run(path, "set-password", "bob", fake=Fake([PW2, PW2])) == 0
    assert lines(path)["alice"] == before["alice"]
    assert signs_in(path, "bob", PW2, old["bob"].totp_secret)
    assert not signs_in(path, "bob", PW, old["bob"].totp_secret)

    bob = load_accounts(path)[1]
    assert bob.salt != old["bob"].salt
    assert run(path, "new-code", "bob") == 0
    after = load_accounts(path)[1]
    assert lines(path)["alice"] == before["alice"]
    assert after.password_hash == bob.password_hash and after.totp_secret != bob.totp_secret

    assert run(path, "remove", "bob") == 0
    assert lines(path) == {"alice": before["alice"]}


def test_changing_the_first_account_keeps_the_order(tmp_path: Path) -> None:
    path = tmp_path / "users"
    add(path, "alice")
    add(path, "bob")
    assert run(path, "set-password", "alice", fake=Fake([PW2, PW2])) == 0
    assert run(path, "new-code", "alice") == 0
    assert list(lines(path)) == ["alice", "bob"]


def test_the_parameters_in_the_file_win(tmp_path: Path) -> None:
    path, other = tmp_path / "users", ScryptParams(16384, 8, 2)
    add(path, "alice")
    assert run(path, "add", "bob", fake=Fake([PW, PW]), params=other) == 0
    assert run(path, "set-password", "bob", fake=Fake([PW2, PW2]), params=other) == 0
    assert [a.params for a in load_accounts(path)] == [FAST, FAST]


def test_default_parameters_for_a_new_file(tmp_path: Path) -> None:
    path = tmp_path / "users"
    terminal = Fake([PW, PW]).terminal()
    assert ui_users_cli.main(["--file", str(path), "add", "alice"], terminal) == 0
    assert load_accounts(path)[0].params == DEFAULT_PARAMS


def test_list_prints_usernames_only(tmp_path: Path) -> None:
    path = tmp_path / "users"
    add(path, "alice")
    add(path, "bob")
    fake = Fake(tty=False)
    assert run(path, "list", fake=fake) == 0 and fake.out == ["alice", "bob"]


@pytest.mark.parametrize("argv", [["add", "bob"], ["set-password", "alice"], ["new-code", "alice"]])
def test_without_a_terminal_nothing_is_asked_shown_or_written(tmp_path: Path, argv, capsys) -> None:
    path = tmp_path / "users"
    add(path, "alice")
    before, fake = path.read_bytes(), Fake([PW, PW], tty=False)
    assert run(path, *argv, fake=fake) == 2
    assert nothing_happened(fake) and path.read_bytes() == before
    assert capsys.readouterr().err.startswith("vigie-api: ")


@pytest.mark.parametrize(
    ("stdin", "stdout", "expected"),
    [(True, False, False), (False, True, False), (False, False, False), (True, True, True)],
)
def test_real_terminal_needs_both_ends(monkeypatch, stdin, stdout, expected) -> None:
    monkeypatch.setattr(sys, "stdin", SimpleNamespace(isatty=lambda: stdin))
    monkeypatch.setattr(sys, "stdout", SimpleNamespace(isatty=lambda: stdout))
    assert ui_users_cli.real_terminal().interactive() is expected


def _echoing(_prompt):
    warnings.warn("echo", getpass.GetPassWarning, stacklevel=1)
    return PW


def test_password_prompt_never_falls_back_to_echo(monkeypatch) -> None:
    monkeypatch.setattr(ui_users_cli.getpass, "getpass", _echoing)
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")  # the command's own filter must win
        with pytest.raises(getpass.GetPassWarning):
            ui_users_cli.real_terminal().ask_secret("Password: ")


def test_echo_fallback_is_reported_and_writes_nothing(tmp_path: Path, monkeypatch, capsys) -> None:
    monkeypatch.setattr(ui_users_cli.getpass, "getpass", _echoing)
    monkeypatch.setattr(sys, "stdin", SimpleNamespace(isatty=lambda: True))
    monkeypatch.setattr(sys.stdout, "isatty", lambda: True)
    path = tmp_path / "users"
    assert ui_users_cli.main(["--file", str(path), "add", "alice"], params=FAST) == 2
    err = capsys.readouterr().err
    assert err.startswith("vigie-api: ") and "nothing written" in err and PW not in err
    assert not path.exists()


@pytest.mark.parametrize(
    "passwords",
    [[PW, PW2], ["short", "short"], ["x" * 257] * 2, ["lone \udcff surrogate"] * 2],
)
def test_bad_password_writes_nothing(tmp_path: Path, passwords, capsys) -> None:
    path, fake = tmp_path / "users", Fake(passwords)
    assert run(path, "add", "alice", fake=fake) == 1
    assert not path.exists() and fake.out == []
    err = capsys.readouterr().err
    assert "nothing written" in err and not any(p in err for p in passwords)


@pytest.mark.parametrize("passwords", [[PW2, PW], ["short", "short"], ["x" * 257] * 2])
def test_set_password_refuses_a_bad_password(tmp_path: Path, passwords) -> None:
    path = tmp_path / "users"
    add(path, "alice")
    before = path.read_bytes()
    assert run(path, "set-password", "alice", fake=Fake(passwords)) == 1
    assert path.read_bytes() == before


def test_three_wrong_codes_write_nothing(tmp_path: Path, capsys) -> None:
    path, fake = tmp_path / "users", Fake([PW, PW], codes=["wrong", "abc", "", "ok"])
    assert run(path, "add", "alice", fake=fake) == 1
    assert not path.exists() and fake.codes == ["ok"]
    err = capsys.readouterr().err
    shown = re.findall(r"secret=([A-Z2-7]{32})", "\n".join(fake.out))[-1]
    assert "nothing written" in err and shown not in err
    assert err.endswith(f"nothing written{DELETE_NEW}\n")


def test_wrong_codes_leave_the_old_secret(tmp_path: Path, capsys) -> None:
    path = tmp_path / "users"
    add(path, "alice")
    before = path.read_bytes()
    capsys.readouterr()
    assert run(path, "new-code", "alice", fake=Fake(codes=["wrong"] * 3)) == 1
    assert path.read_bytes() == before
    assert capsys.readouterr().err == (
        f"vigie-api: no matching code in 3 tries; nothing written{KEEP_OLD}\n"
    )


def test_third_code_may_be_the_right_one(tmp_path: Path) -> None:
    fake = Fake([PW, PW], codes=["wrong", "wrong", "ok"])
    assert run(tmp_path / "users", "add", "alice", fake=fake) == 0


def _raiser(error: type[BaseException]):
    def raise_it(*_a, **_k):
        raise error

    return raise_it


@pytest.mark.parametrize("stop", [KeyboardInterrupt, EOFError])
def test_cancel_writes_nothing(tmp_path: Path, stop, capsys) -> None:
    path = tmp_path / "users"
    assert run(path, "add", "alice", fake=Fake([PW, PW], during_code=_raiser(stop))) == 1
    assert not path.exists() and "nothing written" in capsys.readouterr().err


@pytest.mark.parametrize("stop", [KeyboardInterrupt, EOFError])
def test_cancel_at_the_password_prompt(tmp_path: Path, stop, capsys) -> None:
    path = tmp_path / "users"
    terminal = ui_users_cli.Terminal(
        interactive=lambda: True,
        ask_secret=_raiser(stop),
        ask=_raiser(AssertionError),
        say=_raiser(AssertionError),
        clock=lambda: NOW,
    )
    assert ui_users_cli.main(["--file", str(path), "add", "alice"], terminal, FAST) == 1
    err = capsys.readouterr().err
    assert err.startswith("vigie-api: cancelled") and "nothing written" in err
    assert not path.exists()


def test_input_that_is_not_text_is_not_echoed(tmp_path: Path, capsys) -> None:
    def garbled():
        b"hunter2\xff".decode()

    path = tmp_path / "users"
    assert run(path, "add", "alice", fake=Fake([PW, PW], during_code=garbled)) == 1
    err = capsys.readouterr().err
    assert "nothing written" in err and "hunter2" not in err and "0xff" not in err
    assert not path.exists()


@pytest.mark.parametrize("argv", [["add", "bob"], ["remove", "bob"]])
def test_interrupt_during_the_write_does_not_claim_nothing_written(
    tmp_path: Path, argv, monkeypatch, capsys
) -> None:
    path = tmp_path / "users"
    add(path, "alice")
    if argv[0] == "remove":
        add(path, "bob")
    capsys.readouterr()
    real = os.replace

    def replace_then_interrupt(*args, **kwargs):
        real(*args, **kwargs)
        raise KeyboardInterrupt

    monkeypatch.setattr(ui_accounts.os, "replace", replace_then_interrupt)
    assert run(path, *argv, fake=Fake([PW, PW])) == 1
    err = capsys.readouterr().err
    assert err.startswith("vigie-api: ") and "may or may not be in place" in err
    assert str(path) in err and "nothing written" not in err and "Traceback" not in err


def _fail_directory_sync(monkeypatch) -> None:
    real = os.fsync

    def fsync(fd: int) -> None:
        if stat.S_ISDIR(os.fstat(fd).st_mode):
            raise OSError(5, "Input/output error")
        real(fd)

    monkeypatch.setattr(ui_accounts.os, "fsync", fsync)


@pytest.mark.parametrize(
    ("argv", "new_entry"),
    [
        (["add", "carol"], True),
        (["new-code", "bob"], True),
        (["set-password", "bob"], False),
        (["remove", "bob"], False),
    ],
)
def test_unconfirmed_write_is_reported_as_in_place(
    tmp_path: Path, argv, new_entry, monkeypatch, capsys
) -> None:
    path = tmp_path / "users"
    add(path, "alice")
    add(path, "bob")
    before = path.read_bytes()
    capsys.readouterr()
    _fail_directory_sync(monkeypatch)
    assert run(path, *argv, fake=Fake([PW2, PW2])) == 1
    assert path.read_bytes() != before
    err = capsys.readouterr().err
    assert err.startswith(f"vigie-api: replaced {path} but could not confirm it reached disk")
    assert "the change is in place" in err and "nothing written" not in err
    assert ("keep the new authenticator entry" in err) is new_entry


def test_failed_write_is_a_file_error(tmp_path: Path, monkeypatch, capsys) -> None:
    path = tmp_path / "users"
    add(path, "alice")
    before = path.read_bytes()

    def full(*_a, **_k):
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(ui_accounts.os, "replace", full)
    assert run(path, "add", "bob", fake=Fake([PW, PW])) == 2
    assert path.read_bytes() == before and os.listdir(tmp_path) == ["users"]
    assert f"cannot write {path}" in capsys.readouterr().err


def test_concurrent_change_is_not_overwritten(tmp_path: Path, capsys) -> None:
    path = tmp_path / "users"
    add(path, "alice")
    fake = Fake([PW, PW], during_code=lambda: add(path, "carol"))
    assert run(path, "add", "bob", fake=fake) == 1
    assert list(lines(path)) == ["alice", "carol"] and os.listdir(tmp_path) == ["users"]
    assert "changed" in capsys.readouterr().err


def test_a_file_created_meanwhile_is_not_overwritten(tmp_path: Path) -> None:
    path = tmp_path / "users"
    fake = Fake([PW, PW], during_code=lambda: add(path, "carol"))
    assert run(path, "add", "bob", fake=fake) == 1
    assert list(lines(path)) == ["carol"] and os.listdir(tmp_path) == ["users"]


@pytest.mark.parametrize(
    "argv",
    [
        ["add", "alice"],  # exists
        ["set-password", "nobody"],
        ["new-code", "nobody"],
        ["remove", "nobody"],
        ["remove", "alice"],  # the last account
    ],
)
def test_refusals_leave_the_file_alone(tmp_path: Path, argv, capsys) -> None:
    path = tmp_path / "users"
    add(path, "alice")
    before, fake = path.read_bytes(), Fake([PW, PW])
    assert run(path, *argv, fake=fake) == 1
    assert path.read_bytes() == before and nothing_happened(fake)
    assert capsys.readouterr().err.startswith("vigie-api: ")


def test_the_last_account_is_named_as_the_reason(tmp_path: Path, capsys) -> None:
    path = tmp_path / "users"
    add(path, "alice")
    assert run(path, "remove", "alice") == 1
    assert "last account" in capsys.readouterr().err


def test_eleventh_account_is_refused(tmp_path: Path, capsys) -> None:
    path = tmp_path / "users"
    for i in range(10):
        add(path, f"u{i}")
    fake = Fake([PW, PW])
    assert run(path, "add", "u10", fake=fake) == 1
    assert len(load_accounts(path)) == 10 and nothing_happened(fake)
    assert "10 accounts" in capsys.readouterr().err


@pytest.mark.parametrize("name", ["Alice", "a.b", "a" * 33, "", "a:b", "a\n"])
def test_bad_username_is_usage_error(tmp_path: Path, name: str) -> None:
    fake = Fake([PW, PW])
    assert run(tmp_path / "users", "add", name, fake=fake) == 2
    assert not (tmp_path / "users").exists() and nothing_happened(fake)


@pytest.mark.parametrize("command", ["set-password", "new-code", "remove"])
def test_bad_username_is_not_echoed(tmp_path: Path, command: str, capsys) -> None:
    path = tmp_path / "users"
    add(path, "alice")
    capsys.readouterr()
    assert run(path, command, "Hunter2 Hunter2") == 2
    assert "Hunter2" not in capsys.readouterr().err


@pytest.mark.parametrize("command", ["add", "set-password"])
def test_a_name_that_is_not_there_to_print_is_not_echoed(
    tmp_path: Path, command: str, capsys
) -> None:
    path = tmp_path / "users"
    add(path, "alice")
    capsys.readouterr()
    name = "alice" if command == "add" else "hunter2-hunter2"
    assert run(path, command, name) == 1
    assert name not in capsys.readouterr().err.replace(str(path), "")


@pytest.mark.parametrize(
    "argv", [["list"], ["remove", "alice"], ["set-password", "alice"], ["new-code", "alice"]]
)
def test_missing_file_creates_nothing(tmp_path: Path, argv, capsys) -> None:
    fake = Fake([PW, PW])
    assert run(tmp_path / "users", *argv, fake=fake) == 2
    assert not (tmp_path / "users").exists() and nothing_happened(fake)
    assert str(tmp_path / "users") in capsys.readouterr().err


def _make_unusable(path: Path, kind: str) -> None:
    if kind == "directory":
        path.mkdir()
    elif kind == "dangling link":
        path.symlink_to(path.parent / "nowhere")
    elif kind == "link":
        add(path.parent / "real", "alice")
        path.symlink_to(path.parent / "real")
    else:
        add(path, "alice")
        path.chmod(0)


UNUSABLE = [
    "directory",
    "dangling link",
    "link",
    pytest.param(
        "unreadable",
        marks=pytest.mark.skipif(os.geteuid() == 0, reason="root reads any file"),
    ),
]


@pytest.mark.parametrize("kind", UNUSABLE)
@pytest.mark.parametrize(
    "argv", [["add", "bob"], ["set-password", "alice"], ["new-code", "alice"], ["remove", "alice"]]
)
def test_unusable_file_is_refused_before_any_prompt(
    tmp_path: Path, kind: str, argv, capsys
) -> None:
    path = tmp_path / "users"
    _make_unusable(path, kind)
    before, names = path.lstat(), sorted(os.listdir(tmp_path))
    capsys.readouterr()
    fake = Fake([PW, PW])
    assert run(path, *argv, fake=fake) == 2
    assert nothing_happened(fake)
    after = path.lstat()
    assert (after.st_ino, after.st_mode, after.st_mtime_ns) == (
        before.st_ino,
        before.st_mode,
        before.st_mtime_ns,
    )
    assert sorted(os.listdir(tmp_path)) == names
    assert str(path) in capsys.readouterr().err


def test_list_follows_a_link(tmp_path: Path) -> None:  # reading a mounted secret is fine
    _make_unusable(tmp_path / "users", "link")
    fake = Fake(tty=False)
    assert run(tmp_path / "users", "list", fake=fake) == 0 and fake.out == ["alice"]


@pytest.mark.parametrize("parent", ["missing", "a file"])
def test_no_directory_for_the_file_is_refused_before_any_prompt(
    tmp_path: Path, parent: str, capsys
) -> None:
    if parent == "a file":
        (tmp_path / "dir").write_bytes(b"")
    path, fake = tmp_path / "dir" / "users", Fake([PW, PW])
    assert run(path, "add", "alice", fake=fake) == 2
    assert nothing_happened(fake) and str(path) in capsys.readouterr().err


@pytest.mark.parametrize("argv", [["add", "alice"], ["list"]])
def test_bad_file_is_left_alone(tmp_path: Path, argv, capsys) -> None:
    path = tmp_path / "users"
    path.write_bytes(b"not ours\n")
    fake = Fake([PW, PW])
    assert run(path, *argv, fake=fake) == 2
    assert path.read_bytes() == b"not ours\n" and nothing_happened(fake)
    err = capsys.readouterr().err
    assert err.startswith(f"vigie-api: {path}: ") and "header" in err and "not ours" not in err


@pytest.mark.parametrize(
    "argv",
    [
        ["add", "alice", "hunter2-hunter2"],
        ["add", "alice", "--password=hunter2-hunter2"],
        ["hunter2-hunter2"],
    ],
)
def test_stray_argument_is_not_echoed(tmp_path: Path, argv, capsys) -> None:
    with pytest.raises(SystemExit) as caught:
        run(tmp_path / "users", *argv)
    err = capsys.readouterr().err
    assert caught.value.code == 2 and "hunter2" not in err
    assert "usage:" in err and "vigie-api: " in err


def test_file_is_required() -> None:
    with pytest.raises(SystemExit) as caught:
        ui_users_cli.main(["list"], Fake().terminal(), FAST)
    assert caught.value.code == 2


def test_help_warns_about_container_logs(capsys) -> None:
    with pytest.raises(SystemExit) as caught:
        ui_users_cli.main(["--help"], Fake().terminal(), FAST)
    shown = capsys.readouterr().out
    assert caught.value.code == 0 and "--log-driver=none" in shown and "secrets" in shown
    assert "--log-driver=none" in ui_users_cli.__doc__


def test_dispatch_opens_no_database(tmp_path: Path, monkeypatch, capsys) -> None:
    path = tmp_path / "users"
    add(path, "alice")
    capsys.readouterr()
    monkeypatch.setattr(sqlite3, "connect", lambda *a, **k: pytest.fail("opened a database"))
    assert cli.main(["ui-users", "--file", str(path), "list"]) == 0
    assert capsys.readouterr().out == "alice\n"


@pytest.mark.parametrize("argv", [["add", "alice"], ["remove", "alice"], ["list"]])
def test_a_path_that_cannot_be_examined_is_a_file_error(tmp_path: Path, argv, capsys) -> None:
    path, fake = tmp_path / ("x" * 300), Fake([PW, PW])
    assert run(path, *argv, fake=fake) == 2
    assert nothing_happened(fake)
    assert capsys.readouterr().err.startswith(f"vigie-api: cannot read {path}: ")


WRITING = [["add", "bob"], ["set-password", "alice"], ["new-code", "alice"], ["remove", "alice"]]


@pytest.mark.skipif(os.geteuid() == 0, reason="root writes into any directory")
@pytest.mark.parametrize("mode", [0o500, 0o300])  # not writable; not readable
@pytest.mark.parametrize(
    ("existing", "argv"), [(True, argv) for argv in WRITING] + [(False, ["add", "bob"])]
)
def test_unwritable_directory_is_refused_before_any_prompt(
    tmp_path: Path, existing, argv, mode: int, capsys
) -> None:
    path = tmp_path / "locked" / "users"
    path.parent.mkdir()
    if existing:
        add(path, "alice")
    before = path.read_bytes() if existing else None
    names, fake = os.listdir(path.parent), Fake([PW, PW])
    capsys.readouterr()
    path.parent.chmod(mode)
    try:
        assert run(path, *argv, fake=fake) == 2
        assert nothing_happened(fake)
    finally:
        path.parent.chmod(0o700)
    assert os.listdir(path.parent) == names
    assert (path.read_bytes() if existing else None) == before
    err = capsys.readouterr().err
    assert err == f"vigie-api: cannot write {path}: its directory is not writable\n"


@pytest.mark.parametrize("argv", WRITING)
def test_writing_needs_full_access_to_the_directory(tmp_path: Path, argv, monkeypatch) -> None:
    path = tmp_path / "users"
    add(path, "alice")
    asked: list[tuple] = []

    def refuse(target, mode) -> bool:
        asked.append((target, mode))
        return False

    monkeypatch.setattr(ui_users_cli.os, "access", refuse)
    fake = Fake([PW, PW])
    assert run(path, *argv, fake=fake) == 2
    assert nothing_happened(fake) and asked == [(tmp_path, os.R_OK | os.W_OK | os.X_OK)]


def test_list_needs_no_writable_directory(tmp_path: Path, monkeypatch) -> None:
    path = tmp_path / "users"
    add(path, "alice")
    monkeypatch.setattr(ui_users_cli.os, "access", lambda *_a: False)
    fake = Fake(tty=False)
    assert run(path, "list", fake=fake) == 0 and fake.out == ["alice"]


DELETE_NEW = "; delete the new authenticator entry"
KEEP_OLD = "; keep using the old authenticator entry"
KEEP_BOTH = "; keep both authenticator entries until a sign-in shows which one works"
KEEP_NEW = "; keep the new authenticator entry until `list` shows whether the account was added"
INTERRUPTED = "interrupted while writing; the change may or may not be in place, check {path}"
CONFLICT = (ui_accounts.ConflictError("it changed; nothing written"), 1)
WRITE_ERROR = (ui_accounts.AccountsError("cannot write it: disk full"), 2)


@pytest.mark.parametrize(
    ("argv", "failed", "interrupted"),
    [
        (["add", "carol"], DELETE_NEW, KEEP_NEW),
        (["new-code", "bob"], KEEP_OLD, KEEP_BOTH),
        (["set-password", "bob"], "", ""),
        (["remove", "bob"], "", ""),
    ],
)
@pytest.mark.parametrize("failure", ["conflict", "write error", "interrupt"])
def test_a_failed_write_says_which_entry_to_keep(
    tmp_path: Path, argv, failed, interrupted, failure, monkeypatch, capsys
) -> None:
    path = tmp_path / "users"
    add(path, "alice")
    add(path, "bob")
    capsys.readouterr()
    error, code = {
        "conflict": CONFLICT,
        "write error": WRITE_ERROR,
        "interrupt": (KeyboardInterrupt(), 1),
    }[failure]

    def fail(*_a, **_k):
        raise error

    monkeypatch.setattr(ui_users_cli, "write_accounts", fail)
    assert run(path, *argv, fake=Fake([PW2, PW2])) == code
    if failure == "interrupt":
        reason = INTERRUPTED.format(path=path) + interrupted
    else:
        reason = str(error) + failed
    err = capsys.readouterr().err
    assert err == f"vigie-api: {reason}\n"
    assert ("authenticator" in err) is (argv[0] in ("add", "new-code"))


@pytest.mark.parametrize("argv", WRITING)
def test_a_saved_change_says_to_restart_the_api(tmp_path: Path, argv) -> None:
    path = tmp_path / "users"
    add(path, "alice")
    if argv[0] == "remove":
        add(path, "bob")
    fake = Fake([PW2, PW2])
    assert run(path, *argv, fake=fake) == 0
    assert fake.out[-1] == f"saved {path}; restart the API to apply"
    assert sum(line.startswith("saved ") for line in fake.out) == 1


@pytest.mark.parametrize("error", [CONFLICT[0], WRITE_ERROR[0], KeyboardInterrupt()])
def test_a_failed_write_does_not_say_saved(tmp_path: Path, error, monkeypatch) -> None:
    def fail(*_a, **_k):
        raise error

    monkeypatch.setattr(ui_users_cli, "write_accounts", fail)
    fake = Fake([PW, PW])
    assert run(tmp_path / "users", "add", "alice", fake=fake) != 0
    assert not any(line.startswith("saved ") for line in fake.out)


@pytest.mark.parametrize(
    "error",
    [
        KeyboardInterrupt(),
        OSError(5, "Input/output error"),
        UnicodeEncodeError("utf-8", "\udcff", 0, 1, "surrogates not allowed"),
    ],
    ids=["interrupt", "terminal error", "unprintable path"],
)
def test_trouble_saying_saved_still_reports_success(tmp_path: Path, error, capsys) -> None:
    path, tried = tmp_path / "users", []
    add(path, "alice")
    add(path, "bob")
    capsys.readouterr()

    def say(text: str) -> None:
        tried.append(text)
        raise error

    terminal = replace(Fake().terminal(), say=say)
    assert ui_users_cli.main(["--file", str(path), "remove", "bob"], terminal, FAST) == 0
    assert list(lines(path)) == ["alice"]
    assert len(tried) == 1 and tried[0].startswith("saved ")
    assert capsys.readouterr() == ("", "")


def test_a_real_stdout_that_cannot_be_written_still_reports_success(tmp_path: Path) -> None:
    path = tmp_path / "users"
    add(path, "alice")
    add(path, "bob")
    env = {key: value for key, value in os.environ.items() if key != "PYTHONUNBUFFERED"}
    argv = [sys.executable, "-m", "vigie_api", "ui-users", "--file", str(path), "remove", "bob"]
    reader, writer = os.pipe()
    os.close(reader)  # a buffered print only finds this out when it is flushed
    try:
        done = subprocess.run(  # noqa: S603 - our own interpreter and arguments
            argv, stdout=writer, stderr=subprocess.PIPE, env=env, timeout=15, check=False
        )
    finally:
        os.close(writer)
    assert (done.returncode, done.stderr) == (0, b"")
    assert list(lines(path)) == ["alice"]

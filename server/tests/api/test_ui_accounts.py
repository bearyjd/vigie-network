from __future__ import annotations

import fcntl
import os
import stat
import threading
from dataclasses import FrozenInstanceError, replace
from pathlib import Path

import pytest

from vigie_api import ui_accounts

MARK = "ZZMARKERZZ"


def line(name: str = "alice", n: int = 16384, r: int = 8, p: int = 1) -> str:
    return f"{name}:{n}:{r}:{p}:{'ab' * 16}:{'cd' * 32}:{'A' * 32}\n"


def doc(*lines: str) -> bytes:
    return ui_accounts.HEADER + "".join(lines).encode()


def test_parse_render_round_trip_is_byte_identical() -> None:
    data = doc(line("alice"), line("bob-2_x"))
    accounts = ui_accounts.parse_accounts(data)
    assert [a.username for a in accounts] == ["alice", "bob-2_x"]
    assert ui_accounts.render_accounts(accounts) == data


def test_fields_are_decoded_and_frozen() -> None:
    account = ui_accounts.parse_accounts(doc(line()))[0]
    assert account.params == ui_accounts.ScryptParams(16384, 8, 1)
    assert account.salt == b"\xab" * 16 and account.password_hash == b"\xcd" * 32
    assert account.totp_secret == bytes(20)
    with pytest.raises(FrozenInstanceError):
        account.username = "eve"
    with pytest.raises(FrozenInstanceError):
        account.params.n = 1


def test_published_constants() -> None:
    assert ui_accounts.HEADER == b"vigie-ui-users v1\n"
    assert ui_accounts.MAX_ACCOUNTS == 10 and ui_accounts.MAX_FILE_BYTES == 8192
    assert ui_accounts.DEFAULT_PARAMS == ui_accounts.ScryptParams(32768, 8, 3)
    assert ui_accounts.USERNAME_RE.fullmatch("a" * 32)
    for bad in ("", "a" * 33, "Alice", "a b", "a\n", "a:b", "\xe9"):
        assert not ui_accounts.USERNAME_RE.fullmatch(bad)


@pytest.mark.parametrize("n", [16384, 32768, 65536])
@pytest.mark.parametrize("p", [1, 5])
def test_every_bound_of_the_parameters_is_allowed(n: int, p: int) -> None:
    assert ui_accounts.parse_accounts(doc(line(n=n, p=p)))[0].params.n == n


def test_repr_hides_secrets() -> None:
    text = repr(ui_accounts.parse_accounts(doc(line()))[0])
    assert "alice" in text and "salt" not in text and "hash" not in text and "totp" not in text


@pytest.mark.parametrize(
    ("data", "reason"),
    [
        (b"", "header"),
        (b"\xef\xbb\xbf" + doc(line()), "header"),
        (b"vigie-ui-users v2\n" + line().encode(), "header"),
        (ui_accounts.HEADER, "no accounts"),
        (doc(line()).rstrip(b"\n"), "final newline"),
        (doc(line()).replace(b"\n", b"\r\n"), "carriage return"),
        (doc(line(), "\n"), "line 3: malformed"),
        (doc("# note\n", line()), "line 2: malformed"),
        (doc(line(), f"{MARK}:broken\n"), "line 3: malformed"),
        (doc(line("Alice")), "malformed"),
        (doc(line("a" * 33)), "malformed"),
        (doc(line(n=2**30)), "parameters"),
        (doc(line(n=8192)), "parameters"),
        (doc(line(n=20000)), "parameters"),
        (doc(line(r=16)), "parameters"),
        (doc(line(p=6)), "parameters"),
        (doc(line().replace(":16384:", ":016384:")), "malformed"),
        (doc(line("a"), line("a")), "line 3: duplicate username"),
        (doc(line("a"), line("b", p=2)), "line 3: hashing parameters differ"),
        (doc(*(line(f"u{i}") for i in range(11))), "too many accounts"),
        (doc(line()) + b"x" * 8192, "larger than 8192"),
        (doc(line()) + b"\xff\n", "line 3: malformed"),
        (doc(line(p=0)), "parameters"),
        (doc(line(r=0)), "parameters"),
        (doc(line().replace(":16384:", f":{'1' * 5000}:")), "malformed"),
        (doc(line().replace(":16384:", ":+16384:")), "malformed"),
        (doc(line().replace(":8:", ":08:")), "malformed"),
        (doc(line().replace(":8:1:", ":8:01:")), "malformed"),
        (doc(line().replace("ab" * 16, "AB" * 16)), "malformed"),
        (doc(line().replace("ab" * 16, "a" * 31)), "malformed"),
        (doc(line().replace("ab" * 16, "a" * 33)), "malformed"),
        (doc(line().replace("cd" * 32, "c" * 63)), "malformed"),
        (doc(line().replace("cd" * 32, "c" * 65)), "malformed"),
        (doc(line().replace("A" * 32, "a" * 32)), "malformed"),
        (doc(line().replace("A" * 32, "A" * 31)), "malformed"),
        (doc(line().replace("A" * 32, "A" * 33)), "malformed"),
        (doc(line().replace("A" * 32, "A" * 31 + "1")), "malformed"),
        (doc(line().replace("\n", ":x\n")), "malformed"),
        (doc(" " + line()), "malformed"),
        (doc(line(""), line()), "line 2: malformed"),
        (doc(line(), line("b")).replace(b"b:16384", b"b\r:16384"), "carriage return"),
        (b"x" * 8192, "header"),
        (b"x" * 8193, "larger than 8192"),
    ],
)
def test_bad_files_are_refused_without_echoing_them(data: bytes, reason: str) -> None:
    with pytest.raises(ui_accounts.AccountsError) as caught:
        ui_accounts.parse_accounts(data)
    message = str(caught.value)
    assert reason in message
    assert MARK not in message and "cdcd" not in message and "AAAA" not in message


def test_duplicate_message_does_not_name_the_account() -> None:
    with pytest.raises(ui_accounts.AccountsError) as caught:
        ui_accounts.parse_accounts(doc(line(MARK.lower()), line(MARK.lower())))
    assert MARK.lower() not in str(caught.value)


def test_ten_accounts_are_allowed() -> None:
    assert len(ui_accounts.parse_accounts(doc(*(line(f"u{i}") for i in range(10))))) == 10


def _one() -> ui_accounts.Account:
    return ui_accounts.parse_accounts(doc(line()))[0]


@pytest.mark.parametrize(
    "accounts",
    [
        [],
        [_one()] * 2,
        [replace(_one(), username=f"u{i}") for i in range(11)],
        [replace(_one(), username="Alice")],
        [replace(_one(), username="\xe9\udcff")],
        [replace(_one(), username=line("eve") + "bob")],  # would render as two good lines
        [replace(_one(), salt=b"short")],
        [replace(_one(), password_hash=b"short")],
        [replace(_one(), totp_secret=b"0123456789")],
        [replace(_one(), params=ui_accounts.ScryptParams(8192, 8, 1))],
    ],
)
def test_render_refuses_what_would_not_read_back(accounts) -> None:
    with pytest.raises(ui_accounts.AccountsError):
        ui_accounts.render_accounts(accounts)


@pytest.mark.parametrize("kind", ["missing", "directory", "fifo"])
def test_load_refuses_what_is_not_a_readable_file(tmp_path: Path, kind: str) -> None:
    path = tmp_path / "users"
    if kind == "directory":
        path.mkdir()
    if kind == "fifo":
        os.mkfifo(path)  # must not block
    with pytest.raises(ui_accounts.AccountsError):
        ui_accounts.load_accounts(path)


@pytest.mark.parametrize("kind", ["directory", "fifo", "device"])
def test_read_names_what_is_not_a_regular_file(tmp_path: Path, kind: str) -> None:
    path = tmp_path / "users"
    if kind == "directory":
        path.mkdir()
    if kind == "fifo":
        os.mkfifo(path)
    if kind == "device":
        path = Path(os.devnull)
    with pytest.raises(ui_accounts.AccountsError, match="not a regular file"):
        ui_accounts.read_accounts_bytes(path)


def test_read_error_names_the_path_and_reason_only(tmp_path: Path) -> None:
    with pytest.raises(ui_accounts.AccountsError) as caught:
        ui_accounts.read_accounts_bytes(tmp_path / "users")
    assert str(caught.value) == f"cannot read {tmp_path / 'users'}: No such file or directory"
    assert caught.value.__suppress_context__


def test_read_is_capped_one_byte_past_the_limit(tmp_path: Path) -> None:
    (tmp_path / "users").write_bytes(b"x" * 20000)
    assert ui_accounts.read_accounts_bytes(tmp_path / "users") == b"x" * 8193


def test_read_collects_short_reads(tmp_path: Path, monkeypatch) -> None:
    (tmp_path / "users").write_bytes(doc(line()))
    real = os.read
    monkeypatch.setattr(ui_accounts.os, "read", lambda fd, size: real(fd, min(size, 7)))
    assert ui_accounts.read_accounts_bytes(tmp_path / "users") == doc(line())


def test_load_follows_a_link(tmp_path: Path) -> None:  # mounted secrets may be links
    (tmp_path / "real").write_bytes(doc(line()))
    (tmp_path / "users").symlink_to(tmp_path / "real")
    assert ui_accounts.load_accounts(tmp_path / "users")[0].username == "alice"


@pytest.mark.parametrize("mask", [0, 0o277])
def test_write_creates_private_file_whatever_the_umask(tmp_path: Path, mask: int) -> None:
    path, accounts = tmp_path / "users", ui_accounts.parse_accounts(doc(line()))
    previous = os.umask(mask)
    try:
        ui_accounts.write_accounts(path, accounts, expected=None)
    finally:
        os.umask(previous)
    assert path.read_bytes() == doc(line()) and stat.S_IMODE(path.stat().st_mode) == 0o600
    assert os.listdir(tmp_path) == ["users"]


def test_write_replaces_the_whole_file_and_keeps_other_lines(tmp_path: Path) -> None:
    path, old = tmp_path / "users", doc(line("alice"), line("bob"), line("carol"))
    path.write_bytes(old)
    path.chmod(0o644)
    inode = path.stat().st_ino
    alice, _bob, carol = ui_accounts.parse_accounts(old)
    ui_accounts.write_accounts(path, [alice, carol], expected=old)
    assert path.read_bytes() == doc(line("alice"), line("carol"))
    assert stat.S_IMODE(path.stat().st_mode) == 0o600 and path.stat().st_ino != inode
    assert os.listdir(tmp_path) == ["users"]


def test_write_renders_before_touching_anything(tmp_path: Path) -> None:
    with pytest.raises(ui_accounts.AccountsError):
        ui_accounts.write_accounts(tmp_path / "users", [], expected=None)
    assert os.listdir(tmp_path) == []


@pytest.mark.parametrize("expected", [None, b"something else"])
def test_write_refuses_when_the_file_is_not_what_was_read(tmp_path: Path, expected) -> None:
    path = tmp_path / "users"
    path.write_bytes(doc(line("bob")))
    with pytest.raises(ui_accounts.ConflictError, match="changed"):
        ui_accounts.write_accounts(path, ui_accounts.parse_accounts(doc(line())), expected=expected)
    assert path.read_bytes() == doc(line("bob"))


def test_write_refuses_a_vanished_file(tmp_path: Path) -> None:
    with pytest.raises(ui_accounts.ConflictError):
        ui_accounts.write_accounts(
            tmp_path / "users", ui_accounts.parse_accounts(doc(line())), expected=doc(line())
        )
    assert os.listdir(tmp_path) == []


@pytest.mark.parametrize("target", ["real", "nowhere"])
def test_write_refuses_a_link(tmp_path: Path, target: str) -> None:
    (tmp_path / "real").write_bytes(doc(line()))
    (tmp_path / "users").symlink_to(tmp_path / target)
    with pytest.raises(ui_accounts.AccountsError, match="is a symbolic link"):
        ui_accounts.write_accounts(
            tmp_path / "users", ui_accounts.parse_accounts(doc(line())), expected=doc(line())
        )
    assert (tmp_path / "users").is_symlink() and (tmp_path / "real").read_bytes() == doc(line())
    assert sorted(os.listdir(tmp_path)) == ["real", "users"]


@pytest.mark.parametrize("kind", ["directory", "fifo"])
def test_write_refuses_what_is_not_a_regular_file(tmp_path: Path, kind: str) -> None:
    path = tmp_path / "users"
    if kind == "directory":
        path.mkdir()
    else:
        os.mkfifo(path)
    with pytest.raises(ui_accounts.AccountsError, match="not a regular file"):
        ui_accounts.write_accounts(path, [_one()], expected=b"")
    assert os.listdir(tmp_path) == ["users"] and not path.is_file()


def test_current_file_is_not_read_through_a_link_swapped_in(tmp_path: Path, monkeypatch) -> None:
    (tmp_path / "real").write_bytes(doc(line("bob")))
    path = tmp_path / "users"
    path.symlink_to(tmp_path / "real")
    regular = os.stat(tmp_path / "real")  # what the link check saw before the swap
    monkeypatch.setattr(ui_accounts.os, "stat", lambda *_a, **_k: regular)
    with pytest.raises(ui_accounts.AccountsError):
        ui_accounts.write_accounts(path, [_one()], expected=doc(line("bob")))
    assert os.path.islink(path)  # os.stat is still replaced here; this uses lstat


def test_write_waits_for_the_lock_then_compares(tmp_path: Path) -> None:
    path = tmp_path / "users"
    path.write_bytes(doc(line("bob")))
    caught: list[Exception] = []

    def attempt() -> None:
        try:
            ui_accounts.write_accounts(path, [_one()], expected=doc(line("bob")))
        except ui_accounts.AccountsError as exc:
            caught.append(exc)

    holder = os.open(tmp_path, os.O_RDONLY | os.O_DIRECTORY)
    worker = threading.Thread(target=attempt, daemon=True)
    try:
        fcntl.flock(holder, fcntl.LOCK_EX)
        worker.start()
        worker.join(0.3)
        assert worker.is_alive()
        path.write_bytes(doc(line("carol")))  # the other writer, while it holds the lock
    finally:
        os.close(holder)
    worker.join(5)
    assert not worker.is_alive()
    assert [type(e) for e in caught] == [ui_accounts.ConflictError]
    assert path.read_bytes() == doc(line("carol"))


def _lock_is_free(directory: Path) -> bool:
    fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
    try:
        fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
    except BlockingIOError:
        return False
    finally:
        os.close(fd)
    return True


def test_lock_and_sync_order_around_the_replace(tmp_path: Path, monkeypatch) -> None:
    events: list[str] = []
    real_fsync, real_replace = os.fsync, os.replace

    def fsync(fd: int) -> None:
        info = os.fstat(fd)
        if stat.S_ISDIR(info.st_mode):
            events.append("sync dir")
        else:
            assert info.st_size == len(doc(line()))  # flushed before it is synced
            events.append("sync file")
        real_fsync(fd)

    def spy_replace(src, dst, **kwargs) -> None:
        assert not _lock_is_free(tmp_path)
        assert src.startswith(".users.tmp-") and (tmp_path / src).read_bytes() == doc(line())
        events.append("replace")
        real_replace(src, dst, **kwargs)

    monkeypatch.setattr(ui_accounts.os, "fsync", fsync)
    monkeypatch.setattr(ui_accounts.os, "replace", spy_replace)
    ui_accounts.write_accounts(tmp_path / "users", [_one()], expected=None)
    assert events == ["sync file", "replace", "sync dir"]
    assert _lock_is_free(tmp_path)


def test_write_accepts_a_bare_file_name(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.chdir(tmp_path)
    ui_accounts.write_accounts(Path("users"), [_one()], expected=None)
    assert (tmp_path / "users").read_bytes() == doc(line())


def test_write_into_a_missing_directory_is_an_accounts_error(tmp_path: Path) -> None:
    with pytest.raises(ui_accounts.AccountsError, match="cannot write .*No such file"):
        ui_accounts.write_accounts(tmp_path / "no" / "users", [_one()], expected=None)


def test_failed_replace_leaves_old_file_and_no_temp(tmp_path: Path, monkeypatch) -> None:
    path = tmp_path / "users"
    path.write_bytes(doc(line("bob")))

    def boom(*_a, **_k):
        raise OSError("disk full")

    monkeypatch.setattr(ui_accounts.os, "replace", boom)
    with pytest.raises(ui_accounts.AccountsError) as caught:
        ui_accounts.write_accounts(
            path, ui_accounts.parse_accounts(doc(line())), expected=doc(line("bob"))
        )
    assert path.read_bytes() == doc(line("bob")) and os.listdir(tmp_path) == ["users"]
    assert str(caught.value) == f"cannot write {path}: disk full"
    assert type(caught.value) is ui_accounts.AccountsError
    assert caught.value.__suppress_context__


@pytest.mark.parametrize("step", ["fchmod", "fsync", "replace"])
def test_interrupt_leaves_no_temp(tmp_path: Path, monkeypatch, step: str) -> None:
    def interrupt(*_a, **_k):
        raise KeyboardInterrupt

    monkeypatch.setattr(ui_accounts.os, step, interrupt)
    with pytest.raises(KeyboardInterrupt):
        ui_accounts.write_accounts(tmp_path / "users", [_one()], expected=None)
    assert os.listdir(tmp_path) == []


def test_an_existing_temp_name_is_neither_reused_nor_removed(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(ui_accounts.secrets, "token_hex", lambda _n: "fixed")
    (tmp_path / ".users.tmp-fixed").write_bytes(b"someone else's")
    with pytest.raises(ui_accounts.AccountsError, match="File exists"):
        ui_accounts.write_accounts(tmp_path / "users", [_one()], expected=None)
    assert (tmp_path / ".users.tmp-fixed").read_bytes() == b"someone else's"
    assert os.listdir(tmp_path) == [".users.tmp-fixed"]


def test_write_does_not_wait_on_a_parent_that_is_a_fifo(tmp_path: Path) -> None:
    os.mkfifo(tmp_path / "pipe")
    with pytest.raises(ui_accounts.AccountsError, match="Not a directory"):
        ui_accounts.write_accounts(tmp_path / "pipe" / "users", [_one()], expected=None)


def test_temp_file_is_private_from_the_moment_it_exists(tmp_path: Path, monkeypatch) -> None:
    seen: list[int] = []
    real = os.fchmod

    def spy(fd: int, mode: int) -> None:
        seen.append(stat.S_IMODE(os.fstat(fd).st_mode))
        real(fd, mode)

    monkeypatch.setattr(ui_accounts.os, "fchmod", spy)
    previous = os.umask(0)
    try:
        ui_accounts.write_accounts(tmp_path / "users", [_one()], expected=None)
    finally:
        os.umask(previous)
    assert seen == [0o600]


def test_failing_cleanup_does_not_hide_the_first_error(tmp_path: Path, monkeypatch) -> None:
    def fail(reason: str):
        def raiser(*_a, **_k):
            raise OSError(reason)

        return raiser

    monkeypatch.setattr(ui_accounts.os, "replace", fail("disk full"))
    monkeypatch.setattr(ui_accounts.os, "unlink", fail("busy"))
    with pytest.raises(ui_accounts.AccountsError, match="disk full"):
        ui_accounts.write_accounts(tmp_path / "users", [_one()], expected=None)


@pytest.mark.parametrize("step", ["sync", "close"])
def test_failure_after_the_replace_says_the_file_was_replaced(
    tmp_path: Path, monkeypatch, step: str
) -> None:
    path = tmp_path / "users"
    path.write_bytes(doc(line("bob")))
    real_fsync, real_close = os.fsync, os.close

    def fail_on_directory(real):
        def call(fd: int) -> None:
            is_dir = stat.S_ISDIR(os.fstat(fd).st_mode)
            if step == "close":
                real(fd)
            if is_dir:
                raise OSError(5, "Input/output error")
            if step == "sync":
                real(fd)

        return call

    with monkeypatch.context() as patch:
        if step == "sync":
            patch.setattr(ui_accounts.os, "fsync", fail_on_directory(real_fsync))
        else:
            patch.setattr(ui_accounts.os, "close", fail_on_directory(real_close))
        with pytest.raises(ui_accounts.UnsyncedError) as caught:
            ui_accounts.write_accounts(path, [_one()], expected=doc(line("bob")))
    assert str(caught.value) == (
        f"replaced {path} but could not confirm it reached disk: Input/output error"
    )
    assert isinstance(caught.value, ui_accounts.AccountsError)
    assert caught.value.__suppress_context__
    assert path.read_bytes() == doc(line()) and os.listdir(tmp_path) == ["users"]


def test_a_temp_file_that_fails_to_close_is_not_installed(tmp_path: Path, monkeypatch) -> None:
    path = tmp_path / "users"
    path.write_bytes(doc(line("bob")))
    real = os.fdopen

    class FailingClose:
        def __init__(self, handle) -> None:
            self.handle = handle

        def __enter__(self):
            return self.handle

        def __exit__(self, *_exc) -> None:
            self.handle.close()
            raise OSError(5, "Input/output error")

    monkeypatch.setattr(ui_accounts.os, "fdopen", lambda *a: FailingClose(real(*a)))
    with pytest.raises(ui_accounts.AccountsError, match="cannot write") as caught:
        ui_accounts.write_accounts(path, [_one()], expected=doc(line("bob")))
    assert type(caught.value) is ui_accounts.AccountsError
    assert path.read_bytes() == doc(line("bob")) and os.listdir(tmp_path) == ["users"]


@pytest.mark.parametrize(
    ("existing", "change"),
    [(False, "write"), (True, "write"), (False, "link"), (True, "link")],
)
def test_a_change_made_while_the_temp_file_is_synced_is_not_overwritten(
    tmp_path: Path, monkeypatch, existing: bool, change: str
) -> None:
    path, theirs = tmp_path / "users", doc(line("carol"))
    expected = doc(line("bob")) if existing else None
    if expected:
        path.write_bytes(expected)
    real, pending = os.fsync, [change]

    def fsync(fd: int) -> None:
        if pending and stat.S_ISREG(os.fstat(fd).st_mode):
            if pending.pop() == "write":  # a writer that does not take the lock
                path.write_bytes(theirs)
            else:
                path.unlink(missing_ok=True)
                path.symlink_to("nowhere")
        real(fd)

    monkeypatch.setattr(ui_accounts.os, "fsync", fsync)
    error = ui_accounts.ConflictError if change == "write" else ui_accounts.AccountsError
    reason = "changed since it was read" if change == "write" else "symbolic link"
    with pytest.raises(error, match=reason):
        ui_accounts.write_accounts(path, [_one()], expected=expected)
    assert not pending and os.listdir(tmp_path) == ["users"]
    if change == "write":
        assert path.read_bytes() == theirs
    else:
        assert os.readlink(path) == "nowhere"

# Web UI sign-in, PR 1 (accounts file, code checking, command) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** The owner can create and manage web UI accounts (password plus authenticator code) in one file, with a command, and the server code that will check them exists and is tested.

**Architecture:** Four small modules in `server/src/vigie_api/`: one-time codes, the accounts file, the credential check and the command. Nothing in the API service imports them yet; PR 2 loads the file at startup and calls the checker. No database, no new dependency.

**Tech Stack:** Python 3.12 standard library (`hashlib.scrypt`, `hmac`, `base64`, `fcntl`, `getpass`, `argparse`), pytest, ruff (with `S` rules).

**Spec:** `docs/prp/005-web-ui-password-signin.md` (sections "Accounts file and command", "Second factor", "Guessing", "Delivery"). PR 2 (server sign-in) and PR 3 (page and deployment docs) get their own plans.

## Global Constraints

- No new runtime dependency. No database schema change. The command opens no database.
- At most 10 accounts. Username: 1 to 32 of `a-z 0-9 _ -`. Password: at least 12 characters, at most 256.
- Codes: RFC 6238, SHA-1, 6 digits, 30 s, one step either side. Secret: random 160 bits.
- One set of `scrypt` parameters per file, bounded on read. Default `n=32768, r=8, p=3` (32 MiB; measured 0.14 s on the target host under its one-CPU limit, 0.18 s on the build machine).
- Every sign-in check, including an unknown username, does one `scrypt` call and one code check.
- A password, secret or code never appears in an argument, environment variable, log or error message. Error messages never contain file contents.
- The command writes the whole file atomically with mode 0600 and keeps every other account's line byte for byte.
- PR 1 does not read `VIGIE_UI_LOGIN_FILE` anywhere under `server/src` (the deploy gate would require it in `deploy/.env.example`; that is PR 2).
- The repository is public: no real hosts, addresses or device ids in code, tests or docs.
- Ruff line length 100. Pytest timeout stays 20 s. Test-first for every task.
- Do not push, open a PR, merge or deploy without the owner's go-ahead.

## Review Focus

1. Two terminals edit the same file while one waits for a code: the second writer aborts and loses nothing (Task 4).
2. Input or output is not a terminal (pipe, redirect, missing `-t`): refuse before asking or showing anything (Task 4).
3. A hand-edited file (CRLF, BOM, no final newline, blank or comment line): refused with the line number and reason, no contents (Task 2).
4. A code typed the way apps show it, `123 456`: spaces are ignored, in the command and the server alike (Task 1).
5. A password with accents composed differently by the terminal and the browser (NFC against NFD): both match (Task 3).

## Setup (once, before Task 1)

Work in a clean worktree of `feat/ui-password-login`.

**Target host timing (done 2026-11-30):** one check with `DEFAULT_PARAMS` took 0.143 to 0.147 s inside the API container (one CPU, 512 MiB), within the spec's 0.1 to 0.5 s.

```bash
cd server   # from the worktree root
uv sync --frozen --offline
uv run --frozen python -c 'import vigie_api; print(vigie_api.__file__)'   # must be inside this worktree
export TMPDIR=/run/user/$(id -u)/vigie-ui && mkdir -p "$TMPDIR" && export PYTHONDONTWRITEBYTECODE=1
```

`T=<test file>` below means: `uv run --frozen pytest --no-cov --basetemp="$TMPDIR/bt" tests/api/<test file>`.

For each new guard, break it once (mutate, run, restore) and confirm a test fails.

---

### Task 1: One-time codes

**Files:**
- Create: `server/src/vigie_api/totp.py`
- Test: `server/tests/api/test_ui_totp.py`
- Commit with it: `docs/prp/005-web-ui-password-signin.md`, this plan

**Interfaces:**
- Produces: constants `STEP_S = 30`, `DIGITS = 6`, `SECRET_BYTES = 20`, `WINDOW_STEPS = 1`, `ISSUER = "Vigie"`; and
  - `hotp(secret: bytes, counter: int, digits: int = DIGITS) -> str`
  - `time_step(now: float) -> int`
  - `normalize_code(text: str) -> str | None`
  - `match_step(secret: bytes, code: str, now: float) -> int | None` (the step that matched; the highest if two do)
  - `new_secret() -> bytes`, `encode_secret(secret: bytes) -> str`, `decode_secret(text: str) -> bytes`
  - `otpauth_uri(username: str, secret: bytes) -> str`

- [ ] **Step 1: Write the failing tests**

```python
RFC_SECRET = b"12345678901234567890"


@pytest.mark.parametrize(
    ("at", "code"),
    [(59, "94287082"), (1111111109, "07081804"), (1111111111, "14050471"),
     (1234567890, "89005924"), (2000000000, "69279037"), (20000000000, "65353130")],
)
def test_rfc6238_sha1_vectors(at: int, code: str) -> None:
    assert totp.hotp(RFC_SECRET, totp.time_step(at), digits=8) == code


@pytest.mark.parametrize("offset", [-1, 0, 1])
def test_accepts_one_step_either_side(offset: int) -> None:
    step = totp.time_step(NOW) + offset
    assert totp.match_step(RFC_SECRET, totp.hotp(RFC_SECRET, step), NOW) == step


@pytest.mark.parametrize("offset", [-2, 2])
def test_rejects_two_steps_away(offset: int) -> None:
    code = totp.hotp(RFC_SECRET, totp.time_step(NOW) + offset)
    assert totp.match_step(RFC_SECRET, code, NOW) is None


def test_spaces_in_a_code_are_ignored() -> None:
    code = totp.hotp(RFC_SECRET, totp.time_step(NOW))
    assert totp.match_step(RFC_SECRET, f" {code[:3]} {code[3:]} ", NOW) is not None


@pytest.mark.parametrize("bad", ["", "12345", "1234567", "12345a", "123-456", "١٢٣٤٥٦", "123\t456"])
def test_malformed_codes_never_match(bad: str) -> None:
    assert totp.normalize_code(bad) is None
    assert totp.match_step(RFC_SECRET, bad, NOW) is None


def test_secret_and_uri() -> None:
    secret = totp.new_secret()
    text = totp.encode_secret(secret)
    assert len(secret) == 20 and re.fullmatch(r"[A-Z2-7]{32}", text)
    assert totp.decode_secret(text) == secret and totp.new_secret() != secret
    assert totp.otpauth_uri("alice", secret) == (
        f"otpauth://totp/Vigie:alice?secret={text}&issuer=Vigie&algorithm=SHA1&digits=6&period=30"
    )


@pytest.mark.parametrize("bad", ["", "A" * 31, "A" * 33, "a" * 32, "A" * 31 + "1", "A" * 31 + "="])
def test_decode_secret_refuses_anything_but_the_canonical_form(bad: str) -> None:
    with pytest.raises(ValueError):
        totp.decode_secret(bad)
```

`NOW = 1_792_000_000.0`.

- [ ] **Step 2: Run** `T=test_ui_totp.py`. Expected: FAIL, `vigie_api.totp` does not exist.
- [ ] **Step 3: Implement.** `match_step` computes all three steps and compares each with `hmac.compare_digest`, with no early return, also for a malformed code (compare against a value that cannot match). Digits are `[0-9]` only, never `\d`. If ruff flags SHA-1, add `noqa` with the reason "RFC 6238".
- [ ] **Step 4: Run** `T=test_ui_totp.py`. Expected: all pass. `uv run --frozen ruff check . && uv run --frozen ruff format --check .` pass.
- [ ] **Step 5: Commit** `feat: add time-based one-time codes for web UI sign-in`

---

### Task 2: Accounts file

**Files:**
- Create: `server/src/vigie_api/ui_accounts.py`
- Test: `server/tests/api/test_ui_accounts.py`

**Format** (ASCII, LF only, final newline required):

```
vigie-ui-users v1
<username>:<n>:<r>:<p>:<salt, 32 lower hex>:<hash, 64 lower hex>:<secret, 32 base32>
```

Numbers are canonical decimal (no sign, no leading zero). Allowed on read: `n` in {16384, 32768, 65536}, `r` = 8, `p` 1 to 5. File at most 8192 bytes.

**Interfaces:**
- Consumes: `totp.encode_secret`, `totp.decode_secret`.
- Produces:
  - `HEADER = b"vigie-ui-users v1\n"`, `MAX_ACCOUNTS = 10`, `MAX_FILE_BYTES = 8192`, `USERNAME_RE`
  - `class AccountsError(Exception)` (message always safe to print), `class ConflictError(AccountsError)`
  - frozen `ScryptParams(n: int, r: int, p: int)`; `DEFAULT_PARAMS = ScryptParams(32768, 8, 3)`
  - frozen `Account(username: str, params: ScryptParams, salt: bytes, password_hash: bytes, totp_secret: bytes)`; the last three are `field(repr=False)`
  - `parse_accounts(data: bytes) -> tuple[Account, ...]`
  - `render_accounts(accounts: Sequence[Account]) -> bytes` (raises `AccountsError` if the result would not parse)
  - `read_accounts_bytes(path: Path) -> bytes`
  - `load_accounts(path: Path) -> tuple[Account, ...]` (PR 2 calls this at startup)
  - `write_accounts(path: Path, accounts: Sequence[Account], *, expected: bytes | None) -> None`; `expected` is the file's bytes as read earlier, `None` means it must not exist

- [ ] **Step 1: Write the failing tests**

```python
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
    ],
)
def test_bad_files_are_refused_without_echoing_them(data: bytes, reason: str) -> None:
    with pytest.raises(ui_accounts.AccountsError) as caught:
        ui_accounts.parse_accounts(data)
    message = str(caught.value)
    assert reason in message
    assert MARK not in message and "cdcd" not in message and "AAAA" not in message


def test_ten_accounts_are_allowed() -> None:
    assert len(ui_accounts.parse_accounts(doc(*(line(f"u{i}") for i in range(10))))) == 10


@pytest.mark.parametrize("kind", ["missing", "directory", "fifo"])
def test_load_refuses_what_is_not_a_readable_file(tmp_path: Path, kind: str) -> None:
    path = tmp_path / "users"
    if kind == "directory":
        path.mkdir()
    if kind == "fifo":
        os.mkfifo(path)  # must not block
    with pytest.raises(ui_accounts.AccountsError):
        ui_accounts.load_accounts(path)


def test_load_follows_a_link(tmp_path: Path) -> None:  # mounted secrets may be links
    (tmp_path / "real").write_bytes(doc(line()))
    (tmp_path / "users").symlink_to(tmp_path / "real")
    assert ui_accounts.load_accounts(tmp_path / "users")[0].username == "alice"


def test_write_creates_private_file_even_with_open_umask(tmp_path: Path) -> None:
    path, accounts = tmp_path / "users", ui_accounts.parse_accounts(doc(line()))
    previous = os.umask(0)
    try:
        ui_accounts.write_accounts(path, accounts, expected=None)
    finally:
        os.umask(previous)
    assert path.read_bytes() == doc(line()) and stat.S_IMODE(path.stat().st_mode) == 0o600
    assert os.listdir(tmp_path) == ["users"]


@pytest.mark.parametrize("expected", [None, b"something else"])
def test_write_refuses_when_the_file_is_not_what_was_read(tmp_path: Path, expected) -> None:
    path = tmp_path / "users"
    path.write_bytes(doc(line("bob")))
    with pytest.raises(ui_accounts.ConflictError):
        ui_accounts.write_accounts(
            path, ui_accounts.parse_accounts(doc(line())), expected=expected
        )
    assert path.read_bytes() == doc(line("bob"))


def test_write_refuses_a_vanished_file(tmp_path: Path) -> None:
    with pytest.raises(ui_accounts.ConflictError):
        ui_accounts.write_accounts(
            tmp_path / "users", ui_accounts.parse_accounts(doc(line())), expected=doc(line())
        )
    assert os.listdir(tmp_path) == []


def test_write_refuses_a_link(tmp_path: Path) -> None:
    (tmp_path / "real").write_bytes(doc(line()))
    (tmp_path / "users").symlink_to(tmp_path / "real")
    with pytest.raises(ui_accounts.AccountsError, match="symbolic link"):
        ui_accounts.write_accounts(
            tmp_path / "users", ui_accounts.parse_accounts(doc(line())), expected=doc(line())
        )


def test_failed_replace_leaves_old_file_and_no_temp(tmp_path: Path, monkeypatch) -> None:
    path = tmp_path / "users"
    path.write_bytes(doc(line("bob")))

    def boom(*_a, **_k):
        raise OSError("disk full")

    monkeypatch.setattr(ui_accounts.os, "replace", boom)
    with pytest.raises(ui_accounts.AccountsError):
        ui_accounts.write_accounts(
            path, ui_accounts.parse_accounts(doc(line())), expected=doc(line("bob"))
        )
    assert path.read_bytes() == doc(line("bob")) and os.listdir(tmp_path) == ["users"]
```

- [ ] **Step 2: Run** `T=test_ui_accounts.py`. Expected: FAIL, module missing.
- [ ] **Step 3: Implement.**
  - Read: `os.open` with `O_RDONLY | O_NONBLOCK`, require a regular file by `fstat`, read at most `MAX_FILE_BYTES + 1`.
  - Check size first, then carriage returns, header, final newline, then each line with one full-match regex on bytes.
  - Write: open the parent directory (`O_DIRECTORY`), `fcntl.flock(LOCK_EX)` on it, refuse a symlink target, compare current bytes with `expected`, create `.<name>.tmp-<random>` in the same directory with `O_CREAT | O_EXCL | O_NOFOLLOW`, `fchmod 0o600`, write all, `fsync`, `os.replace`, `fsync` the directory. Remove the temp file on any failure. `OSError` becomes `AccountsError` naming the path and `strerror` only. The temp file must stay in the target's directory: the container root is read-only.
- [ ] **Step 4: Run** `T=test_ui_accounts.py` and ruff. Expected: pass.
- [ ] **Step 5: Commit** `feat: add the web UI accounts file`

---

### Task 3: Credential check

**Files:**
- Create: `server/src/vigie_api/ui_credentials.py`
- Test: `server/tests/api/test_ui_credentials.py`

**Interfaces:**
- Consumes: `totp.match_step`, `Account`, `ScryptParams`.
- Produces:
  - `MIN_PASSWORD_CHARS = 12`, `MAX_PASSWORD_CHARS = 256`, `SCRYPT_MAXMEM = 96 * 1024 * 1024`
  - `password_problem(password: str) -> str | None` (a printable reason, never the password)
  - `hash_password(password: str, salt: bytes, params: ScryptParams) -> bytes` (32 bytes)
  - `new_account(username: str, password: str, totp_secret: bytes, params: ScryptParams) -> Account` (fresh 16-byte salt)
  - frozen `SignIn(username: str, step: int)`
  - `CredentialChecker(accounts: Sequence[Account])` with `.check(username: str, password: str, code: str, now: float) -> SignIn | None`. PR 2 builds one at startup and keeps the used steps per account itself.

- [ ] **Step 1: Write the failing tests**

```python
FAST = ScryptParams(16384, 8, 1)
PW = "correct horse battery"
SECRET = b"12345678901234567890"
NOW = 1_792_000_000.0
CODE = totp.hotp(SECRET, totp.time_step(NOW))
WRONG = CODE[:-1] + str((int(CODE[-1]) + 1) % 10)


@pytest.fixture
def checker() -> CredentialChecker:
    return CredentialChecker([new_account("alice", PW, SECRET, FAST)])


def test_all_three_right_signs_in(checker) -> None:
    assert checker.check("alice", PW, CODE, NOW) == SignIn("alice", totp.time_step(NOW))


@pytest.mark.parametrize(
    ("name", "password", "code"),
    [("mallory", PW, CODE), ("alice", PW + "x", CODE), ("alice", PW, WRONG),
     ("alice", "", ""), ("Alice", PW, CODE), ("alice", "\ud800" * 12, CODE),
     ("alice", "x" * 100_000, CODE)],
)
def test_every_failure_is_none_and_does_the_same_work(
    checker, monkeypatch, name: str, password: str, code: str
) -> None:
    calls = {"scrypt": [], "code": 0}
    real_scrypt, real_match = hashlib.scrypt, totp.match_step

    def scrypt(secret, **kwargs):
        calls["scrypt"].append((kwargs["n"], kwargs["r"], kwargs["p"]))
        return real_scrypt(secret, **kwargs)

    def match(*args):
        calls["code"] += 1
        return real_match(*args)

    monkeypatch.setattr(ui_credentials.hashlib, "scrypt", scrypt)
    monkeypatch.setattr(ui_credentials.totp, "match_step", match)
    assert checker.check(name, password, code, NOW) is None
    assert calls == {"scrypt": [(16384, 8, 1)], "code": 1}


def test_too_long_password_does_not_match_its_own_prefix() -> None:
    longest = "p" * 256
    checker = CredentialChecker([new_account("a", longest, SECRET, FAST)])
    assert checker.check("a", longest, CODE, NOW) is not None
    assert checker.check("a", longest + "q", CODE, NOW) is None


def test_composed_and_decomposed_accents_match() -> None:
    composed, decomposed = "café au lait chaud", "café au lait chaud"
    checker = CredentialChecker([new_account("a", composed, SECRET, FAST)])
    assert checker.check("a", decomposed, CODE, NOW) is not None


@pytest.mark.parametrize(
    ("password", "ok"),
    [("a" * 11, False), ("a" * 12, True), ("a" * 256, True), ("a" * 257, False),
     ("\ud800" * 12, False), ("é" * 6, False)],  # 6 characters once composed
)
def test_password_rules(password: str, ok: bool) -> None:
    assert (password_problem(password) is None) is ok


def test_two_accounts_with_one_password_get_different_salts() -> None:
    a, b = (new_account(n, PW, SECRET, FAST) for n in ("a", "b"))
    assert a.salt != b.salt and a.password_hash != b.password_hash


def test_default_parameters_fit_the_memory_cap() -> None:
    assert len(hash_password(PW, b"s" * 16, DEFAULT_PARAMS)) == 32
    assert len(hash_password(PW, b"s" * 16, ScryptParams(65536, 8, 1))) == 32


def test_no_accounts_is_an_error() -> None:
    with pytest.raises(ValueError):
        CredentialChecker([])
```

- [ ] **Step 2: Run** `T=test_ui_credentials.py`. Expected: FAIL, module missing.
- [ ] **Step 3: Implement.** NFC-normalise before measuring length and before hashing; encode with `errors="surrogatepass"` so hostile input hashes instead of raising (`password_problem` rejects surrogates at set time). `check` hashes at most `MAX_PASSWORD_CHARS + 1` characters' worth of input and fails a longer one. An unknown username uses a decoy account with random salt, hash and secret and the file's parameters. Compare hashes with `hmac.compare_digest`; evaluate password and code before combining the results.
- [ ] **Step 4: Run** `T=test_ui_credentials.py` and ruff. Expected: pass.
- [ ] **Step 5: Commit** `feat: add the web UI credential check`

---

### Task 4: `vigie-api ui-users`

**Files:**
- Create: `server/src/vigie_api/ui_users_cli.py`
- Modify: `server/src/vigie_api/cli.py` (docstring, import, one dispatch branch in `main`)
- Test: `server/tests/api/test_ui_users_cli.py`

**Usage:** `python -m vigie_api ui-users --file PATH {add NAME | set-password NAME | new-code NAME | remove NAME | list}`

**Behaviour:**

| Command | Needs terminal | Does |
|---|---|---|
| `add` | stdin and stdout | creates the file if absent; asks password twice; shows secret and URI; asks for a code (3 tries); writes |
| `set-password` | stdin and stdout | asks password twice; new salt; keeps the code secret |
| `new-code` | stdin and stdout | new secret, same confirmation; keeps the password |
| `remove` | no | removes the account; refuses the last one |
| `list` | no | usernames, one per line, nothing else |

Exit codes: 0 done; 1 refused, mismatch, cancelled or conflict; 2 bad usage, no terminal or unusable file. Errors go to stderr as `vigie-api: <reason>`. A new account uses the parameters already in the file; `DEFAULT_PARAMS` only for a new file. Check username, terminal, file and account existence before asking anything.

**Interfaces:**
- Consumes: Tasks 1 to 3.
- Produces: frozen `Terminal(interactive: Callable[[], bool], ask_secret: Callable[[str], str], ask: Callable[[str], str], say: Callable[[str], None], clock: Callable[[], float])`; `main(argv: list[str], terminal: Terminal | None = None, params: ScryptParams = DEFAULT_PARAMS) -> int`

- [ ] **Step 1: Write the failing tests**

```python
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


def run(path: Path, *argv: str, fake: Fake | None = None) -> int:
    terminal = (fake or Fake()).terminal()
    return ui_users_cli.main(["--file", str(path), *argv], terminal, FAST)


def add(path: Path, name: str, password: str = PW) -> None:
    assert run(path, "add", name, fake=Fake([password, password])) == 0


def lines(path: Path) -> dict[str, bytes]:
    return {ln.split(b":")[0].decode(): ln for ln in path.read_bytes().splitlines(True)[1:]}


def signs_in(path: Path, name: str, password: str, secret: bytes) -> bool:
    checker = CredentialChecker(load_accounts(path))
    return checker.check(name, password, totp.hotp(secret, totp.time_step(NOW)), NOW) is not None


def test_add_then_sign_in(tmp_path: Path) -> None:
    path = tmp_path / "users"
    fake = Fake([PW, PW])
    assert run(path, "add", "alice", fake=fake) == 0
    account = load_accounts(path)[0]
    assert signs_in(path, "alice", PW, account.totp_secret)
    assert any(o.startswith("otpauth://totp/Vigie:alice?") for ln in fake.out for o in ln.split())
    assert PW not in "\n".join(fake.out)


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
    assert run(path, "new-code", "bob") == 0
    after = load_accounts(path)[1]
    assert lines(path)["alice"] == before["alice"]
    assert after.password_hash == bob.password_hash and after.totp_secret != bob.totp_secret

    assert run(path, "remove", "bob") == 0
    assert lines(path) == {"alice": before["alice"]}


def test_list_prints_usernames_only(tmp_path: Path) -> None:
    path = tmp_path / "users"
    add(path, "alice")
    add(path, "bob")
    fake = Fake(tty=False)
    assert run(path, "list", fake=fake) == 0 and fake.out == ["alice", "bob"]


@pytest.mark.parametrize("argv", [["add", "bob"], ["set-password", "alice"], ["new-code", "alice"]])
def test_without_a_terminal_nothing_is_asked_shown_or_written(tmp_path: Path, argv) -> None:
    path = tmp_path / "users"
    add(path, "alice")
    before, fake = path.read_bytes(), Fake([PW, PW], tty=False)
    assert run(path, *argv, fake=fake) == 2
    assert fake.out == [] and fake.passwords == [PW, PW] and path.read_bytes() == before


def test_real_terminal_needs_both_ends(monkeypatch) -> None:
    for stdin, stdout in ((True, False), (False, True)):
        monkeypatch.setattr(sys, "stdin", SimpleNamespace(isatty=lambda v=stdin: v))
        monkeypatch.setattr(sys, "stdout", SimpleNamespace(isatty=lambda v=stdout: v))
        assert ui_users_cli.real_terminal().interactive() is False


def test_password_prompt_never_falls_back_to_echo(monkeypatch) -> None:
    def echoing(_prompt):
        warnings.warn("echo", getpass.GetPassWarning, stacklevel=1)
        return PW

    monkeypatch.setattr(ui_users_cli.getpass, "getpass", echoing)
    with pytest.raises(getpass.GetPassWarning):
        ui_users_cli.real_terminal().ask_secret("Password: ")


@pytest.mark.parametrize("passwords", [[PW, PW2], ["short", "short"]])
def test_bad_password_writes_nothing(tmp_path: Path, passwords, capsys) -> None:
    path = tmp_path / "users"
    assert run(path, "add", "alice", fake=Fake(passwords)) == 1
    assert not path.exists()
    assert not any(p in capsys.readouterr().err for p in passwords)


def test_three_wrong_codes_write_nothing(tmp_path: Path) -> None:
    path, fake = tmp_path / "users", Fake([PW, PW], codes=["wrong", "abc", ""])
    assert run(path, "add", "alice", fake=fake) == 1
    assert not path.exists() and fake.codes == []


def test_third_code_may_be_the_right_one(tmp_path: Path) -> None:
    fake = Fake([PW, PW], codes=["wrong", "wrong", "ok"])
    assert run(tmp_path / "users", "add", "alice", fake=fake) == 0


@pytest.mark.parametrize("stop", [KeyboardInterrupt, EOFError])
def test_cancel_writes_nothing(tmp_path: Path, stop, capsys) -> None:
    def cancel():
        raise stop

    path = tmp_path / "users"
    assert run(path, "add", "alice", fake=Fake([PW, PW], during_code=cancel)) == 1
    assert not path.exists() and "nothing written" in capsys.readouterr().err


def test_concurrent_change_is_not_overwritten(tmp_path: Path, capsys) -> None:
    path = tmp_path / "users"
    add(path, "alice")
    fake = Fake([PW, PW], during_code=lambda: add(path, "carol"))
    assert run(path, "add", "bob", fake=fake) == 1
    assert list(lines(path)) == ["alice", "carol"]
    assert "changed" in capsys.readouterr().err


@pytest.mark.parametrize(
    "argv", [["add", "alice"], ["set-password", "nobody"], ["new-code", "nobody"],
             ["remove", "nobody"], ["remove", "alice"]]  # exists; unknown ×3; last account
)
def test_refusals_leave_the_file_alone(tmp_path: Path, argv) -> None:
    path = tmp_path / "users"
    add(path, "alice")
    before, fake = path.read_bytes(), Fake([PW, PW])
    assert run(path, *argv, fake=fake) == 1
    assert path.read_bytes() == before and fake.passwords == [PW, PW]


def test_eleventh_account_is_refused(tmp_path: Path) -> None:
    path = tmp_path / "users"
    for i in range(10):
        add(path, f"u{i}")
    assert run(path, "add", "u10", fake=Fake([PW, PW])) == 1
    assert len(load_accounts(path)) == 10


@pytest.mark.parametrize("name", ["Alice", "a.b", "a" * 33, "", "a:b", "a\n"])
def test_bad_username_is_usage_error(tmp_path: Path, name: str) -> None:
    assert run(tmp_path / "users", "add", name, fake=Fake([PW, PW])) == 2
    assert not (tmp_path / "users").exists()


@pytest.mark.parametrize("argv", [["list"], ["remove", "alice"], ["set-password", "alice"]])
def test_missing_file_creates_nothing(tmp_path: Path, argv) -> None:
    assert run(tmp_path / "users", *argv) == 2
    assert not (tmp_path / "users").exists()


def test_bad_file_is_left_alone(tmp_path: Path) -> None:
    path = tmp_path / "users"
    path.write_bytes(b"not ours\n")
    assert run(path, "add", "alice", fake=Fake([PW, PW])) == 2
    assert path.read_bytes() == b"not ours\n"


def test_stray_argument_is_not_echoed(tmp_path: Path, capsys) -> None:
    with pytest.raises(SystemExit) as caught:
        run(tmp_path / "users", "add", "alice", "hunter2-hunter2")
    assert caught.value.code == 2 and "hunter2" not in capsys.readouterr().err


def test_dispatch_opens_no_database(tmp_path: Path, monkeypatch) -> None:
    path = tmp_path / "users"
    add(path, "alice")
    monkeypatch.setattr(sqlite3, "connect", lambda *a, **k: pytest.fail("opened a database"))
    assert cli.main(["ui-users", "--file", str(path), "list"]) == 0
```

- [ ] **Step 2: Run** `T=test_ui_users_cli.py`. Expected: FAIL, module missing.
- [ ] **Step 3: Implement.** One function per subcommand, each returning the new account tuple, with one shared read and write path. `real_terminal().ask_secret` turns `GetPassWarning` into an error, which `main` reports with exit 2. Override `ArgumentParser.error` to print usage and a fixed message (argparse would echo a stray argument). Module docstring and `--help` description say the command prints secrets and must run with container logging off (`--log-driver=none`).
- [ ] **Step 4: Run** `T=test_ui_users_cli.py`, then `T=test_api_cli_openapi.py`, and ruff. Expected: pass.
- [ ] **Step 5: Commit** `feat: add the vigie-api ui-users command`

---

### Task 5: Gate, real-image check, review

**Files:** none new, except fixes found here (each test-first).

- [ ] **Step 1: Full gates** from the repository root.
  `TMPDIR=/run/user/$(id -u)/vigie-ui scripts/ci.sh server`, then `deploy` with `TMPDIR` set to a directory under the home directory (its meter test rejects the default). Expected: both pass, coverage of the four new modules at least 80%. Delete only these scratch directories afterwards and check `df -h /run/user/$(id -u)`.
- [ ] **Step 2: Production image on this machine** (not the pilot). Build `deploy/Containerfile`; in a real terminal (tmux), with `--read-only --log-driver=none --userns=keep-id --user "$(id -u):$(id -g)"` and an empty scratch directory mounted at `/accounts:Z`, run `add`, `list`, `set-password`, `new-code`, a second `add`, `remove`. Expected: each exits 0, the file is mode 0600, no temp file remains, the same command without `-t` exits 2. The cost on the target host is already measured (see Setup); this machine's timing does not stand in for it.
- [ ] **Step 3: Bitwarden** (owner, optional here, required before PR 3 merges): add the shown `otpauth://` address to an entry and confirm its code is accepted.
- [ ] **Step 4: Independent reviews** on a clean `git archive` export of the head: `security-reviewer` (Opus), then Codex with a narrow "correctness and robustness" brief. Fix test-first, re-review the new code, repeat until no HIGH. A third round with findings escalates to a Fable reviewer.
- [ ] **Step 5: `trail check`,** then ask the owner before pushing and opening the PR; merge needs hosted CI green on the exact head and the owner's go-ahead.

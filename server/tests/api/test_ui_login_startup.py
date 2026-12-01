"""Turning web UI sign-in on: the setting, the loading at startup and the serve command."""

from __future__ import annotations

import asyncio
import os
import traceback
from pathlib import Path

import pytest
import uvicorn

from vigie_api import cli, totp, ui_accounts, ui_login
from vigie_api.app import create_app
from vigie_api.config import Settings
from vigie_api.ui_accounts import Account, AccountsError, ScryptParams
from vigie_api.ui_credentials import SignIn, new_account
from vigie_api.ui_sessions import SessionStore
from vigie_api.ui_signin import SignInService

NOW = 1_792_000_000.0
FAST = ScryptParams(16384, 8, 1)
PW = "correct horse battery"
BAD_FILES = ("missing", "directory", "mode_0000", "header_only", "empty", "garbage", "duplicate")


@pytest.fixture(scope="module")
def alice() -> Account:
    return new_account("alice", PW, totp.new_secret(), FAST)


@pytest.fixture
def uvicorn_calls(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> list[dict]:
    calls: list[dict] = []
    monkeypatch.setattr(uvicorn, "run", lambda app, **kw: calls.append(kw))
    monkeypatch.setenv("VIGIE_DATA_DIR", str(tmp_path))
    for name in ("VIGIE_TLS_CERT", "VIGIE_TLS_KEY", "VIGIE_OVERRIDES_PATH"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.delenv("VIGIE_UI_LOGIN_FILE", raising=False)
    return calls


def settings_for(tmp_path: Path, login_file: Path | None) -> Settings:
    return Settings(data_dir=tmp_path, ui_login_file=login_file)


def good_file(tmp_path: Path, account: Account) -> Path:
    path = tmp_path / "users"
    path.write_bytes(ui_accounts.render_accounts([account]))
    return path


def bad_file(case: str, tmp_path: Path, account: Account) -> Path:
    """A file that cannot be used; where it has content, that content holds real secrets."""
    path = tmp_path / "users"
    data = ui_accounts.render_accounts([account])
    if case == "missing":
        return path
    if case == "directory":
        path.mkdir()
        return path
    contents = {
        "mode_0000": data,
        "header_only": ui_accounts.HEADER,
        "empty": b"",
        "garbage": data[:-1] + b":x\n",
        "duplicate": data + data[len(ui_accounts.HEADER) :],
    }
    path.write_bytes(contents[case])
    if case == "mode_0000":
        path.chmod(0)
    return path


def assert_no_secrets(text: str, account: Account) -> None:
    for secret in (
        account.salt.hex(),
        account.password_hash.hex(),
        totp.encode_secret(account.totp_secret),
    ):
        assert secret not in text


def test_unset_and_empty_variable_mean_off() -> None:
    assert Settings.from_env({}).ui_login_file is None
    assert Settings.from_env({"VIGIE_UI_LOGIN_FILE": ""}).ui_login_file is None


def test_variable_names_the_file() -> None:
    settings = Settings.from_env({"VIGIE_UI_LOGIN_FILE": "/run/secrets/ui-users"})
    assert settings.ui_login_file == Path("/run/secrets/ui-users")


def test_app_without_the_file_has_no_login(tmp_path: Path) -> None:
    assert create_app(settings_for(tmp_path, None)).state.ui_login is None


def test_app_with_a_good_file_has_login(tmp_path: Path, alice: Account) -> None:
    settings = settings_for(tmp_path, good_file(tmp_path, alice))
    login = create_app(settings, clock=lambda: NOW).state.ui_login
    assert isinstance(login.signin, SignInService) and isinstance(login.sessions, SessionStore)
    # the code is only right at NOW, so this also shows the app's clock is the one used
    code = totp.hotp(alice.totp_secret, totp.time_step(NOW))
    accepted = login.signin.attempt("192.0.2.1", "alice", PW, code)
    assert accepted == SignIn("alice", totp.time_step(NOW))


@pytest.mark.parametrize("case", BAD_FILES)
def test_bad_file_refuses_to_start(case: str, tmp_path: Path, alice: Account) -> None:
    if case == "mode_0000" and os.geteuid() == 0:
        pytest.skip("root reads any file")
    settings = settings_for(tmp_path, bad_file(case, tmp_path, alice))
    with pytest.raises(AccountsError) as caught:
        create_app(settings)
    assert str(caught.value)
    assert_no_secrets("".join(traceback.format_exception(caught.value)), alice)
    assert_no_secrets(repr(caught.value.__context__), alice)
    assert not settings.overrides_path.exists()


def test_accounts_the_checker_rejects_are_an_accounts_error(
    tmp_path: Path, alice: Account, monkeypatch: pytest.MonkeyPatch
) -> None:
    # the parser rejects such a file first, so the loader is replaced to reach the checker
    monkeypatch.setattr(ui_login, "load_accounts", lambda _path: (alice, alice))
    with pytest.raises(AccountsError, match="unique") as caught:
        ui_login.load_login(tmp_path / "users", lambda: NOW)
    assert_no_secrets("".join(traceback.format_exception(caught.value)), alice)


def test_serve_refuses_with_a_reason(
    uvicorn_calls: list[dict],
    tmp_path: Path,
    alice: Account,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setenv("VIGIE_UI_LOGIN_FILE", str(bad_file("duplicate", tmp_path, alice)))
    assert cli.main(["--insecure-dev"]) == 2
    err = capsys.readouterr().err
    assert "refusing to start: sign-in accounts file:" in err and "duplicate username" in err
    assert "Traceback" not in err
    assert_no_secrets(err, alice)
    assert not uvicorn_calls


def test_serve_disables_proxy_headers_only_when_on(
    uvicorn_calls: list[dict],
    tmp_path: Path,
    alice: Account,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    assert cli.main(["--insecure-dev"]) == 0
    monkeypatch.setenv("VIGIE_UI_LOGIN_FILE", "")
    assert cli.main(["--insecure-dev"]) == 0
    monkeypatch.setenv("VIGIE_UI_LOGIN_FILE", str(good_file(tmp_path, alice)))
    assert cli.main(["--insecure-dev"]) == 0
    assert [call["proxy_headers"] for call in uvicorn_calls] == [True, True, False]


@pytest.mark.parametrize(
    ("proxy_headers", "source"), [(False, "127.0.0.1"), (True, "198.51.100.7")]
)
def test_forwarded_header_cannot_change_the_source(
    proxy_headers: bool, source: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The True case shows that the header would otherwise be believed."""
    monkeypatch.delenv("FORWARDED_ALLOW_IPS", raising=False)
    seen: list[tuple] = []

    async def probe(scope, receive, send) -> None:
        seen.append(tuple(scope["client"]))

    config = uvicorn.Config(probe, proxy_headers=proxy_headers, log_config=None)
    config.load()
    scope = {
        "type": "http",
        "scheme": "http",
        "client": ("127.0.0.1", 1),
        "headers": [(b"x-forwarded-for", b"198.51.100.7")],
    }
    asyncio.run(config.loaded_app(scope, None, None))
    assert seen[0][0] == source
    if not proxy_headers:
        assert seen == [("127.0.0.1", 1)]

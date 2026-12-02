"""A running API with web UI sign-in on, two accounts and one open incident."""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import Any

import pytest
from api_helpers import NOW, SUGGESTIONS_DDL, Env
from fastapi.testclient import TestClient
from incident_helpers import incident, seed_collector

from vigie_api import tokens, totp
from vigie_api.app import create_app
from vigie_api.config import Settings
from vigie_api.schema import open_overrides
from vigie_api.ui_accounts import ScryptParams, render_accounts
from vigie_api.ui_credentials import new_account
from vigie_api.ui_sessions import Session
from vigie_pipeline.schema import open_pipeline_inventory

ORIGIN = "https://testserver"  # a Secure cookie is not sent over http
SOURCE = ("192.0.2.10", 50000)
COOKIE_NAME = "__Host-vigie_session"
FAST = ScryptParams(16384, 8, 1)
PASSWORD = "correct horse battery"
SECRETS = {name: totp.new_secret() for name in ("alice", "bob")}


@lru_cache(maxsize=1)
def _accounts_file() -> bytes:
    return render_accounts(
        [new_account(name, PASSWORD, secret, FAST) for name, secret in SECRETS.items()]
    )


@dataclass
class UiEnv(Env):
    now: list[float] = field(default_factory=lambda: [NOW])  # the app's clock; tests move it


@contextmanager
def running(root: Path, *, login: bool = True, **settings: Any) -> Iterator[UiEnv]:
    inv = open_pipeline_inventory(root / "inventory.db", migrate=True)
    inv.execute(SUGGESTIONS_DDL)
    ov = open_overrides(root / "overrides.db")
    _, token = tokens.create_token(ov, "test")
    login_file = root / "ui-users"
    login_file.write_bytes(_accounts_file())
    config = Settings(data_dir=root, ui_login_file=login_file if login else None, **settings)
    now = [NOW]
    app = create_app(config, clock=lambda: now[0])
    with TestClient(app, base_url=ORIGIN, client=SOURCE) as client:
        env = UiEnv(root, config, inv, ov, token, client, now=now)
        seed_collector(env)
        incident(env, "inc1")
        yield env
    inv.close()
    ov.close()


@pytest.fixture
def env(tmp_path: Path) -> Iterator[UiEnv]:
    with running(tmp_path) as running_env:
        yield running_env


def cookie(session_id: str) -> dict[str, str]:
    return {"Cookie": f"{COOKIE_NAME}={session_id}"}


def sign_in_directly(env: UiEnv, username: str) -> tuple[dict[str, str], Session]:
    """Headers for a valid write by a new session of `username`, and that session.

    The cookie travels as an explicit header, so two users can share one client.
    """
    session_id, session = env.client.app.state.ui_login.sessions.create(username)
    headers = {
        **cookie(session_id),
        "Origin": ORIGIN,
        "X-Vigie-UI": "1",
        "X-Vigie-Session": session.key,
    }
    return headers, session


def reading(headers: dict[str, str]) -> dict[str, str]:
    """Only the cookie, which is all a read needs."""
    return {"Cookie": headers["Cookie"]}

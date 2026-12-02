"""What web UI sign-in needs while the API runs, built once at startup."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from vigie_api.ui_accounts import AccountsError, load_accounts
from vigie_api.ui_credentials import CredentialChecker
from vigie_api.ui_sessions import SessionStore
from vigie_api.ui_signin import SignInService


@dataclass(frozen=True)
class UiLogin:
    signin: SignInService
    sessions: SessionStore


def load_login(path: Path, clock: Callable[[], float]) -> UiLogin:
    """Sign-in for the accounts in `path`. AccountsError, safe to print, for every bad file."""
    accounts = load_accounts(path)
    try:
        checker = CredentialChecker(accounts)
    except ValueError as exc:
        raise AccountsError(str(exc)) from None
    return UiLogin(SignInService(checker, clock), SessionStore(clock))

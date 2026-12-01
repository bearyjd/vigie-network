"""The password and one-time code check for web UI sign-in.

Every check does one scrypt call and one code check, also for an unknown username, and
every refusal looks the same. Nothing here puts a password, secret or code in a message.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
import unicodedata
from collections.abc import Sequence
from dataclasses import dataclass

from vigie_api import totp
from vigie_api.ui_accounts import Account, ScryptParams

MIN_PASSWORD_CHARS = 12
MAX_PASSWORD_CHARS = 256
SCRYPT_MAXMEM = 96 * 1024 * 1024
_SALT_BYTES = 16
_HASH_BYTES = 32
# One composed character is at most 4 code points as typed, so input cut here is still
# too long after NFC. Normalising unbounded hostile input is slow.
_MAX_INPUT_CHARS = 4 * MAX_PASSWORD_CHARS + 1


def _nfc(password: str) -> str:
    return unicodedata.normalize("NFC", password)


def password_problem(password: str) -> str | None:
    """Why this password cannot be set, or None. The reason never quotes the password."""
    too_long = f"password must be at most {MAX_PASSWORD_CHARS} characters"
    if len(password) > _MAX_INPUT_CHARS:  # before the costly work
        return too_long
    text = _nfc(password)
    if any(unicodedata.category(char) == "Cs" for char in text):
        return "password contains characters that are not valid text"
    if len(text) < MIN_PASSWORD_CHARS:
        return f"password must be at least {MIN_PASSWORD_CHARS} characters"
    if len(text) > MAX_PASSWORD_CHARS:
        return too_long
    return None


def hash_password(password: str, salt: bytes, params: ScryptParams) -> bytes:
    # surrogatepass: a hostile string must hash and fail like any other, not raise
    return hashlib.scrypt(
        _nfc(password).encode("utf-8", "surrogatepass"),
        salt=salt,
        n=params.n,
        r=params.r,
        p=params.p,
        maxmem=SCRYPT_MAXMEM,
        dklen=_HASH_BYTES,
    )


def new_account(username: str, password: str, totp_secret: bytes, params: ScryptParams) -> Account:
    """An account with a fresh salt. The caller applies password_problem first."""
    salt = secrets.token_bytes(_SALT_BYTES)
    return Account(username, params, salt, hash_password(password, salt, params), totp_secret)


@dataclass(frozen=True)
class SignIn:
    username: str
    step: int  # the time step of the accepted code


class CredentialChecker:
    def __init__(self, accounts: Sequence[Account]) -> None:
        if not accounts:
            raise ValueError("at least one account is needed")
        self._accounts = {account.username: account for account in accounts}
        if len(self._accounts) != len(accounts):
            raise ValueError("account usernames must be unique")
        if any(account.params != accounts[0].params for account in accounts):
            # the decoy can only cost the same as every account if they all cost the same
            raise ValueError("accounts must share one set of scrypt parameters")
        # stands in for an unknown username, so that it costs the same work
        self._decoy = Account(
            username="",
            params=accounts[0].params,
            salt=secrets.token_bytes(_SALT_BYTES),
            password_hash=secrets.token_bytes(_HASH_BYTES),
            totp_secret=totp.new_secret(),
        )

    def check(self, username: str, password: str, code: str, now: float) -> SignIn | None:
        """The sign-in if all three are right, else None. Takes untrusted strings."""
        account = self._accounts.get(username, self._decoy)
        text = _nfc(password[:_MAX_INPUT_CHARS])
        digest = hash_password(text[: MAX_PASSWORD_CHARS + 1], account.salt, account.params)
        password_ok = hmac.compare_digest(digest, account.password_hash)
        step = totp.match_step(account.totp_secret, code, now)
        # combined only here, after both checks have run
        if account is self._decoy or len(text) > MAX_PASSWORD_CHARS:
            return None
        if not password_ok or step is None:
            return None
        return SignIn(account.username, step)

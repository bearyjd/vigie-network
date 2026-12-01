"""One-time codes for web UI sign-in (RFC 6238: HMAC-SHA-1, 6 digits, 30 s steps)."""

from __future__ import annotations

import base64
import hashlib
import hmac
import re
import secrets

STEP_S = 30
DIGITS = 6
SECRET_BYTES = 20
WINDOW_STEPS = 1
ISSUER = "Vigie"
_MAX_CODE_CHARS = 64  # as presented, spaces included
_CODE_RE = re.compile(rf"[0-9]{{{DIGITS}}}")
_SECRET_RE = re.compile(r"[A-Z2-7]{32}")  # SECRET_BYTES in base32, no padding
_NO_CODE = "-" * DIGITS  # compared in place of a malformed code; never equals a real one


def hotp(secret: bytes, counter: int, digits: int = DIGITS) -> str:
    """RFC 4226 code for one counter value, zero-padded to `digits`."""
    mac = hmac.new(secret, counter.to_bytes(8, "big"), hashlib.sha1).digest()
    offset = mac[-1] & 0x0F
    value = int.from_bytes(mac[offset : offset + 4], "big") & 0x7FFFFFFF
    return str(value % 10**digits).zfill(digits)


def time_step(now: float) -> int:
    return int(now // STEP_S)


def normalize_code(text: str) -> str | None:
    """The code without its spaces, or None unless exactly DIGITS ASCII digits remain.

    Text longer than _MAX_CODE_CHARS is None without being searched for spaces.
    """
    if len(text) > _MAX_CODE_CHARS:
        return None
    code = text.replace(" ", "")
    return code if _CODE_RE.fullmatch(code) else None


def match_step(secret: bytes, code: str, now: float) -> int | None:
    """The accepted time step whose code this is (the highest if several are), else None.

    Every step in the window is computed and compared, also for a malformed code.
    """
    presented = normalize_code(code) or _NO_CODE
    current = time_step(now)
    matched = None
    for step in range(current - WINDOW_STEPS, current + WINDOW_STEPS + 1):
        if hmac.compare_digest(hotp(secret, step), presented):
            matched = step
    return matched


def new_secret() -> bytes:
    return secrets.token_bytes(SECRET_BYTES)


def encode_secret(secret: bytes) -> str:
    return base64.b32encode(secret).decode("ascii").rstrip("=")


def decode_secret(text: str) -> bytes:
    """Inverse of encode_secret for a SECRET_BYTES secret. The error never echoes the input."""
    if not _SECRET_RE.fullmatch(text):
        raise ValueError("secret must be 32 characters of A-Z and 2-7")
    return base64.b32decode(text)


def otpauth_uri(username: str, secret: bytes) -> str:
    """Address an authenticator app accepts for manual entry. It contains the secret.

    `username` goes in unescaped: account names are limited to a-z, 0-9, `_` and `-`.
    """
    return (
        f"otpauth://totp/{ISSUER}:{username}?secret={encode_secret(secret)}"
        f"&issuer={ISSUER}&algorithm=SHA1&digits={DIGITS}&period={STEP_S}"
    )

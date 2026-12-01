from __future__ import annotations

import re

import pytest

from vigie_api import totp

RFC_SECRET = b"12345678901234567890"
NOW = 1_792_000_000.0


@pytest.mark.parametrize(
    ("at", "code"),
    [
        (59, "94287082"),
        (1111111109, "07081804"),
        (1111111111, "14050471"),
        (1234567890, "89005924"),
        (2000000000, "69279037"),
        (20000000000, "65353130"),
    ],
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


@pytest.mark.parametrize(
    "bad",
    ["", "A" * 31, "A" * 33, "a" * 32, "A" * 31 + "1", "A" * 31 + "=", "A" * 24, "A" * 40],
)
def test_decode_secret_refuses_anything_but_the_canonical_form(bad: str) -> None:
    with pytest.raises(ValueError):
        totp.decode_secret(bad)


def test_the_highest_step_wins_when_several_match(monkeypatch) -> None:
    monkeypatch.setattr(totp, "hotp", lambda *_a, **_k: "000000")
    assert totp.match_step(RFC_SECRET, "000000", NOW) == totp.time_step(NOW) + 1


def _count_hotp(monkeypatch) -> list[int]:
    steps: list[int] = []
    real = totp.hotp

    def spy(secret: bytes, counter: int, *args) -> str:
        steps.append(counter)
        return real(secret, counter, *args)

    monkeypatch.setattr(totp, "hotp", spy)
    return steps


@pytest.mark.parametrize("kind", ["first step", "wrong", "malformed", "too long"])
def test_every_code_costs_three_computations(monkeypatch, kind: str) -> None:
    step = totp.time_step(NOW)
    window = {totp.hotp(RFC_SECRET, step + offset) for offset in (-1, 0, 1)}
    code = {
        "first step": totp.hotp(RFC_SECRET, step - 1),
        "wrong": next(c for c in ("000000", "111111", "222222", "333333") if c not in window),
        "malformed": "12345a",
        "too long": " " * 100_000,
    }[kind]
    steps = _count_hotp(monkeypatch)
    totp.match_step(RFC_SECRET, code, NOW)
    assert steps == [step - 1, step, step + 1]


def test_a_code_longer_than_64_characters_is_refused(monkeypatch) -> None:
    step = totp.time_step(NOW)
    code = totp.hotp(RFC_SECRET, step)
    longest, over = code.ljust(64), code.ljust(65)
    assert totp.normalize_code(longest) == code
    assert totp.match_step(RFC_SECRET, longest, NOW) == step
    assert totp.normalize_code(over) is None
    steps = _count_hotp(monkeypatch)
    assert totp.match_step(RFC_SECRET, over, NOW) is None
    assert len(steps) == 3

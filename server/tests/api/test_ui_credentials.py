from __future__ import annotations

import hashlib
import hmac
import unicodedata

import pytest

from vigie_api import totp, ui_credentials
from vigie_api.ui_accounts import DEFAULT_PARAMS, Account, ScryptParams
from vigie_api.ui_credentials import (
    CredentialChecker,
    SignIn,
    hash_password,
    new_account,
    password_problem,
)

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
    [
        ("mallory", PW, CODE),
        ("alice", PW + "x", CODE),
        ("alice", PW, WRONG),
        ("alice", "", ""),
        ("Alice", PW, CODE),
        ("alice", "\ud800" * 12, CODE),
        ("alice", "x" * 100_000, CODE),
    ],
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


def test_unknown_user_is_refused_even_if_the_decoy_would_match(checker, monkeypatch) -> None:
    monkeypatch.setattr(ui_credentials.hmac, "compare_digest", lambda a, b: True)
    monkeypatch.setattr(ui_credentials.totp, "match_step", lambda *args: totp.time_step(NOW))
    assert checker.check("mallory", PW, CODE, NOW) is None


def test_too_long_password_does_not_match_its_own_prefix() -> None:
    longest = "p" * 256
    checker = CredentialChecker([new_account("a", longest, SECRET, FAST)])
    assert checker.check("a", longest, CODE, NOW) is not None
    assert checker.check("a", longest + "q", CODE, NOW) is None


@pytest.mark.parametrize("presented", ["p" * 257, "p" * 5000])
def test_too_long_password_fails_even_when_its_hash_matches(presented: str) -> None:
    salt = b"s" * 16
    stored = hash_password("p" * 257, salt, FAST)  # a length that can never be set
    checker = CredentialChecker([Account("a", FAST, salt, stored, SECRET)])
    assert checker.check("a", presented, CODE, NOW) is None


@pytest.mark.parametrize("char", ["x", "\u0301"])
def test_a_huge_password_is_cut_before_the_costly_work(checker, monkeypatch, char: str) -> None:
    seen = {"normalised": [], "hashed": []}
    real_normalize, real_scrypt = unicodedata.normalize, hashlib.scrypt

    def normalize(form, text):
        seen["normalised"].append(len(text))
        return real_normalize(form, text)

    def scrypt(secret, **kwargs):
        seen["hashed"].append(len(secret.decode("utf-8")))
        return real_scrypt(secret, **kwargs)

    monkeypatch.setattr(ui_credentials.unicodedata, "normalize", normalize)
    monkeypatch.setattr(ui_credentials.hashlib, "scrypt", scrypt)
    assert checker.check("alice", char * 100_000, CODE, NOW) is None
    assert max(seen["normalised"]) <= 4 * 256 + 1
    assert seen["hashed"] == [257]


def test_longest_password_signs_in_in_its_most_decomposed_form() -> None:
    composed = "\u1f82" * 256
    decomposed = unicodedata.normalize("NFD", composed)
    assert len(decomposed) == 4 * 256  # no character decomposes further than this
    checker = CredentialChecker([new_account("a", composed, SECRET, FAST)])
    assert checker.check("a", decomposed, CODE, NOW) is not None
    assert checker.check("a", decomposed + "q", CODE, NOW) is None


def test_composed_and_decomposed_accents_match() -> None:
    composed, decomposed = "caf\xe9 au lait chaud", "cafe\u0301 au lait chaud"
    checker = CredentialChecker([new_account("a", composed, SECRET, FAST)])
    assert checker.check("a", decomposed, CODE, NOW) is not None


def test_a_password_set_decomposed_signs_in_composed() -> None:
    composed, decomposed = "caf\xe9 au lait chaud", "cafe\u0301 au lait chaud"
    checker = CredentialChecker([new_account("a", decomposed, SECRET, FAST)])
    assert checker.check("a", composed, CODE, NOW) is not None


def test_password_hashes_are_compared_in_constant_time(checker, monkeypatch) -> None:
    compared = []
    real_compare = hmac.compare_digest

    def compare(a, b):
        compared.append(len(a))
        return real_compare(a, b)

    monkeypatch.setattr(ui_credentials.hmac, "compare_digest", compare)
    assert checker.check("alice", PW, CODE, NOW) is not None
    assert compared.count(32) == 1  # the others are the 6-digit code comparisons


@pytest.mark.parametrize(
    ("password", "ok"),
    [
        ("a" * 11, False),
        ("a" * 12, True),
        ("a" * 256, True),
        ("a" * 257, False),
        ("\ud800" * 12, False),
        ("e\u0301" * 6, False),  # 6 characters once composed
        ("e\u0301" * 256, True),  # 512 as typed, 256 once composed
    ],
)
def test_password_rules(password: str, ok: bool) -> None:
    assert (password_problem(password) is None) is ok


@pytest.mark.parametrize("password", ["Zq7!kV", "Zq7!" * 100, "Zq7!Zq7!Zq7!\udfff"])
def test_a_password_problem_never_quotes_the_password(password: str) -> None:
    problem = password_problem(password)
    assert problem is not None and problem.isprintable()
    assert "Zq7" not in problem


def test_two_accounts_with_one_password_get_different_salts() -> None:
    a, b = (new_account(n, PW, SECRET, FAST) for n in ("a", "b"))
    assert a.salt != b.salt and a.password_hash != b.password_hash


def test_a_new_account_holds_what_it_was_given() -> None:
    account = new_account("a", PW, SECRET, FAST)
    assert (account.username, account.params, account.totp_secret) == ("a", FAST, SECRET)
    assert len(account.salt) == 16
    assert account.password_hash == hash_password(PW, account.salt, FAST)


def test_default_parameters_fit_the_memory_cap() -> None:
    assert len(hash_password(PW, b"s" * 16, DEFAULT_PARAMS)) == 32
    assert len(hash_password(PW, b"s" * 16, ScryptParams(65536, 8, 1))) == 32


def test_published_constants() -> None:
    assert ui_credentials.MIN_PASSWORD_CHARS == 12
    assert ui_credentials.MAX_PASSWORD_CHARS == 256
    assert ui_credentials.SCRYPT_MAXMEM == 96 * 1024 * 1024


def test_no_accounts_is_an_error() -> None:
    with pytest.raises(ValueError):
        CredentialChecker([])


@pytest.mark.parametrize(("length", "normalised"), [(1025, 1), (1026, 0), (100_000, 0)])
def test_an_overlong_new_password_is_refused_before_normalising(
    monkeypatch, length: int, normalised: int
) -> None:
    calls: list[int] = []
    real = unicodedata.normalize

    def normalize(form: str, text: str) -> str:
        calls.append(len(text))
        return real(form, text)

    monkeypatch.setattr(ui_credentials.unicodedata, "normalize", normalize)
    assert password_problem("x" * length) == "password must be at most 256 characters"
    assert len(calls) == normalised


@pytest.mark.parametrize(
    ("second", "reason"),
    [
        (("zz-first", FAST), "account usernames must be unique"),
        (
            ("zz-other", ScryptParams(16384, 8, 2)),
            "accounts must share one set of scrypt parameters",
        ),
    ],
)
def test_accounts_that_cannot_be_checked_alike_are_refused(second, reason: str) -> None:
    first = Account("zz-first", FAST, bytes(16), bytes(32), SECRET)
    name, params = second
    with pytest.raises(ValueError) as caught:
        CredentialChecker([first, Account(name, params, bytes(16), bytes(32), SECRET)])
    assert str(caught.value) == reason

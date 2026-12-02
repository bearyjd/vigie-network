from __future__ import annotations

import threading
from concurrent.futures import Future, ThreadPoolExecutor

import pytest
from ui_race_helpers import PausingDict

from vigie_api import totp, ui_signin
from vigie_api.ratelimit import FailureLimiter
from vigie_api.ui_accounts import ScryptParams
from vigie_api.ui_credentials import CredentialChecker, SignIn, new_account
from vigie_api.ui_signin import Blocked, SignInService

FAST = ScryptParams(16384, 8, 1)
ALICE_PW = "correct horse battery"
BOB_PW = "staple battery horse"
ALICE_SECRET = b"12345678901234567890"
BOB_SECRET = b"09876543210987654321"
NOW = 1_792_000_000.0
STEP = totp.time_step(NOW)
SOURCE, OTHER, THIRD = "192.0.2.1", "192.0.2.2", "192.0.2.3"
WAIT_S = 5


def code_for(secret: bytes, step: int = STEP) -> str:
    return totp.hotp(secret, step)


@pytest.fixture(scope="module")
def checker() -> CredentialChecker:
    return CredentialChecker(
        [
            new_account("alice", ALICE_PW, ALICE_SECRET, FAST),
            new_account("bob", BOB_PW, BOB_SECRET, FAST),
        ]
    )


@pytest.fixture
def now() -> list[float]:
    return [NOW]


@pytest.fixture
def service(checker: CredentialChecker, now: list[float]) -> SignInService:
    return SignInService(checker, lambda: now[0])


def alice(service: SignInService, source: str = SOURCE, step: int = STEP):
    return service.attempt(source, "alice", ALICE_PW, code_for(ALICE_SECRET, step))


def wrong(service: SignInService, source: str = SOURCE):
    return service.attempt(source, "alice", ALICE_PW + "x", code_for(ALICE_SECRET))


def test_right_credentials_sign_in(service: SignInService) -> None:
    assert alice(service) == SignIn("alice", STEP)


def test_code_step_cannot_be_used_twice(service: SignInService, now: list[float]) -> None:
    assert alice(service) == SignIn("alice", STEP)
    assert alice(service) is None
    assert alice(service, step=STEP - 1) is None
    now[0] += totp.STEP_S
    assert alice(service, step=STEP + 1) == SignIn("alice", STEP + 1)


def test_replay_state_is_per_account(service: SignInService) -> None:
    assert alice(service) == SignIn("alice", STEP)
    bob = service.attempt(SOURCE, "bob", BOB_PW, code_for(BOB_SECRET))
    assert bob == SignIn("bob", STEP)


def test_replay_refusal_counts_as_failure(service: SignInService) -> None:
    assert alice(service) == SignIn("alice", STEP)
    assert [alice(service) for _ in range(5)] == [None] * 5
    assert alice(service) == Blocked(300)


def test_wrong_password_does_not_consume_the_step(service: SignInService) -> None:
    assert wrong(service) is None
    assert alice(service) == SignIn("alice", STEP)


def test_five_failures_then_blocked_with_retry_after(
    service: SignInService, now: list[float]
) -> None:
    assert [wrong(service) for _ in range(5)] == [None] * 5
    assert wrong(service) == Blocked(300)
    assert alice(service) == Blocked(300)  # also with the right credentials
    assert alice(service, source=OTHER) == SignIn("alice", STEP)
    now[0] += 300
    assert alice(service, step=STEP + 10) == SignIn("alice", STEP + 10)


def test_blocked_attempts_do_not_extend_the_block(service: SignInService, now: list[float]) -> None:
    for _ in range(5):
        wrong(service)
    now[0] += 200
    assert [wrong(service) for _ in range(10)] == [Blocked(100)] * 10
    now[0] += 100
    assert wrong(service) is None


def test_success_does_not_clear_failures(service: SignInService) -> None:
    for _ in range(4):
        assert wrong(service) is None
    assert alice(service) == SignIn("alice", STEP)
    assert wrong(service) is None
    assert wrong(service) == Blocked(300)


class GatedChecker:
    """Stands in for CredentialChecker: refuses, or returns `result`, once the gate is open."""

    def __init__(self) -> None:
        self.result: SignIn | None = None
        self.error: Exception | None = None
        self.gate = threading.Event()
        self.gate.set()
        self.entered = threading.Semaphore(0)
        self.calls: list[str] = []

    def check(self, username: str, password: str, code: str, now: float) -> SignIn | None:
        self.calls.append(username)
        self.entered.release()
        if not self.gate.wait(WAIT_S):
            raise TimeoutError("the gate was never opened")
        if self.error is not None:
            raise self.error
        return self.result


class InFlight:
    """Attempts held inside the check on their own threads until `finish`."""

    def __init__(self, service: SignInService, stub: GatedChecker) -> None:
        self.service, self.stub = service, stub
        self.threads: list[threading.Thread] = []
        self.outcomes: list[object] = []
        stub.entered = threading.Semaphore(0)  # forget the calls made before now
        stub.gate.clear()

    def start(self, source: str) -> None:
        thread = threading.Thread(target=self._run, args=(source,), daemon=True)
        self.threads.append(thread)
        thread.start()
        assert self.stub.entered.acquire(timeout=WAIT_S), "the attempt was not admitted"

    def _run(self, source: str) -> None:
        self.outcomes.append(self.service.attempt(source, "alice", "pw", "000000"))

    def finish(self) -> None:
        self.stub.gate.set()
        for thread in self.threads:
            thread.join(WAIT_S)
            assert not thread.is_alive()


@pytest.fixture
def stub() -> GatedChecker:
    return GatedChecker()


@pytest.fixture
def gated(stub: GatedChecker) -> SignInService:
    return SignInService(stub, lambda: NOW)


def try_once(service: SignInService, source: str):
    return service.attempt(source, "alice", "pw", "000000")


def refused_at_the_door(service: SignInService, stub: GatedChecker, source: str) -> bool:
    before = len(stub.calls)
    outcome = try_once(service, source)
    return outcome == Blocked(1) and len(stub.calls) == before


def test_one_check_per_source_at_a_time(gated: SignInService, stub: GatedChecker) -> None:
    held = InFlight(gated, stub)
    try:
        held.start(SOURCE)
        assert refused_at_the_door(gated, stub, SOURCE)
        assert len(stub.calls) == 1
    finally:
        held.finish()
    assert held.outcomes == [None]
    assert try_once(gated, SOURCE) is None  # the slot was released


def test_two_checks_at_most(gated: SignInService, stub: GatedChecker) -> None:
    held = InFlight(gated, stub)
    try:
        held.start(SOURCE)
        held.start(OTHER)
        assert refused_at_the_door(gated, stub, THIRD)
    finally:
        held.finish()
    assert try_once(gated, THIRD) is None


def test_second_slot_is_reserved_for_a_clean_source(
    gated: SignInService, stub: GatedChecker
) -> None:
    assert try_once(gated, SOURCE) is None
    assert try_once(gated, OTHER) is None
    held = InFlight(gated, stub)
    try:
        held.start(SOURCE)
        assert refused_at_the_door(gated, stub, OTHER)
        held.start(THIRD)
    finally:
        held.finish()
    assert try_once(gated, OTHER) is None


def test_a_failed_source_may_take_the_slot_beside_a_clean_one(
    gated: SignInService, stub: GatedChecker
) -> None:
    assert try_once(gated, OTHER) is None
    held = InFlight(gated, stub)
    try:
        held.start(SOURCE)
        held.start(OTHER)
    finally:
        held.finish()


def test_ipv6_sources_group_by_64(gated: SignInService, stub: GatedChecker) -> None:
    held = InFlight(gated, stub)
    try:
        held.start("2001:db8::1")
        assert refused_at_the_door(gated, stub, "2001:db8::2")
        held.start("2001:db8:0:1::1")  # another /64
    finally:
        held.finish()


def test_slot_released_when_the_check_raises(gated: SignInService, stub: GatedChecker) -> None:
    stub.error = RuntimeError("boom")
    for _ in range(6):  # more than the failure limit and than the slots
        with pytest.raises(RuntimeError, match="boom"):
            try_once(gated, SOURCE)
    stub.error = None
    assert [try_once(gated, SOURCE) for _ in range(5)] == [None] * 5  # nothing was recorded
    assert try_once(gated, SOURCE) == Blocked(300)


def test_a_refusal_is_recorded_before_the_slot_is_released(monkeypatch, stub: GatedChecker) -> None:
    during_record: list[object] = []

    class Probing(FailureLimiter):
        def record(self, source: str) -> None:
            during_record.append(try_once(service, source))
            super().record(source)

    monkeypatch.setattr(ui_signin, "FailureLimiter", Probing)
    service = SignInService(stub, lambda: NOW)
    assert try_once(service, SOURCE) is None
    assert during_record == [Blocked(1)]


def test_concurrent_burst_cannot_exceed_five_checks(
    gated: SignInService, stub: GatedChecker
) -> None:
    start = threading.Barrier(20)

    def burst() -> None:
        start.wait(WAIT_S)
        for _ in range(50):
            try_once(gated, SOURCE)

    threads = [threading.Thread(target=burst, daemon=True) for _ in range(20)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(WAIT_S)
        assert not thread.is_alive()
    assert 1 <= len(stub.calls) <= 5


def at_once(service: SignInService, stub: GatedChecker, sources: list[str]) -> list[Future]:
    """Attempts started together; no check ends before each is in one or has been refused."""
    stub.gate.clear()

    def run(source: str):
        try:
            return try_once(service, source)
        finally:
            stub.entered.release()  # counts a refused attempt too

    with ThreadPoolExecutor(len(sources)) as pool:
        attempts = [pool.submit(run, source) for source in sources]
        try:
            for _ in sources:
                assert stub.entered.acquire(timeout=WAIT_S)
        finally:
            stub.gate.set()
    return attempts


def test_two_attempts_at_once_from_one_source_get_one_check(
    gated: SignInService, stub: GatedChecker
) -> None:
    gated._in_flight = PausingDict(gated._in_flight, pause_on="set")
    attempts = at_once(gated, stub, [SOURCE, SOURCE])
    assert len(stub.calls) == 1
    outcomes = [attempt.result() for attempt in attempts]
    assert sorted(outcomes, key=repr) == [Blocked(1), None]


def test_one_code_wins_when_two_sources_present_it_at_once(
    gated: SignInService, stub: GatedChecker
) -> None:
    stub.result = SignIn("alice", STEP)
    gated._last_step = PausingDict(gated._last_step, pause_on="get")
    attempts = at_once(gated, stub, [SOURCE, OTHER])
    outcomes = [attempt.result() for attempt in attempts]
    assert sorted(outcomes, key=repr) == [None, SignIn("alice", STEP)]


def test_the_check_gets_the_clock_time(now: list[float]) -> None:
    seen: list[tuple[str, str, str, float]] = []

    class Recording:
        def check(self, *args) -> None:
            seen.append(args)

    service = SignInService(Recording(), lambda: now[0])
    now[0] += 7
    service.attempt(SOURCE, "alice", "pw", "123456")
    assert seen == [("alice", "pw", "123456", NOW + 7)]


def test_has_failures_follows_the_window(now: list[float]) -> None:
    limiter = FailureLimiter(5, 300, lambda: now[0])
    assert limiter.has_failures(SOURCE) is False
    limiter.record(SOURCE)
    assert limiter.has_failures(SOURCE) is True
    assert limiter.has_failures(OTHER) is False
    now[0] += 299
    assert limiter.has_failures(SOURCE) is True
    now[0] += 1
    assert limiter.has_failures(SOURCE) is False


def test_has_failures_groups_ipv6_by_64(now: list[float]) -> None:
    limiter = FailureLimiter(5, 300, lambda: now[0])
    limiter.record("2001:db8::1")
    assert limiter.has_failures("2001:db8::2") is True


def test_published_constants() -> None:
    assert ui_signin.SIGNIN_FAILURES == 5
    assert ui_signin.SIGNIN_WINDOW_S == 300
    assert ui_signin.MAX_CHECKS == 2
    assert ui_signin.BUSY_RETRY_S == 1

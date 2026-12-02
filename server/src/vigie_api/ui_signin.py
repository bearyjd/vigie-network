"""Web UI sign-in: the credential check behind its limits, one use per code.

A source is slowed by its own failures only: there is no global or per-account lockout.
"""

from __future__ import annotations

import threading
from collections.abc import Callable
from dataclasses import dataclass

from vigie_api.ratelimit import FailureLimiter, source_key
from vigie_api.ui_credentials import CredentialChecker, SignIn

SIGNIN_FAILURES = 5
SIGNIN_WINDOW_S = 300
MAX_CHECKS = 2  # password checks at once; each costs memory and processor time
BUSY_RETRY_S = 1


@dataclass(frozen=True)
class Blocked:
    retry_after: int


class SignInService:
    def __init__(self, checker: CredentialChecker, clock: Callable[[], float]) -> None:
        self._checker, self._clock = checker, clock
        self._failures = FailureLimiter(SIGNIN_FAILURES, SIGNIN_WINDOW_S, clock)
        # source key of each running check -> whether it had a recent failure when admitted
        self._in_flight: dict[str, bool] = {}
        self._last_step: dict[str, int] = {}  # only accounts that have signed in
        self._lock = threading.Lock()

    def attempt(
        self, source: str, username: str, password: str, code: str
    ) -> SignIn | Blocked | None:
        """Sign in, or Blocked without any check, or None when refused.

        Blocks while the password is checked, so call it from a worker thread.
        """
        key = source_key(source)
        blocked = self._admit(key)
        if blocked is not None:
            return blocked
        try:
            checked = self._checker.check(username, password, code, self._clock())
            accepted = None if checked is None else self._use_once(checked)
            if accepted is None:
                self._failures.record(key)  # before the slot is free again
            return accepted
        finally:
            with self._lock:
                del self._in_flight[key]

    def _admit(self, key: str) -> Blocked | None:
        """Take a check slot for this source, or say how long to wait. Never waits itself."""
        with self._lock:
            wait = self._failures.retry_after(key)
            if wait is not None:
                return Blocked(wait)
            failed = self._failures.has_failures(key)
            # a source with failures may hold only one slot, so one stays for the others
            if (
                key in self._in_flight
                or len(self._in_flight) >= MAX_CHECKS
                or (failed and any(self._in_flight.values()))
            ):
                return Blocked(BUSY_RETRY_S)
            self._in_flight[key] = failed
            return None

    def _use_once(self, sign_in: SignIn) -> SignIn | None:
        """None unless the code's time step is later than the account's last accepted one."""
        with self._lock:
            last = self._last_step.get(sign_in.username)
            if last is not None and sign_in.step <= last:
                return None
            self._last_step[sign_in.username] = sign_in.step
            return sign_in

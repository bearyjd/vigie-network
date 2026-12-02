"""Web UI sessions, held in memory, so a restart signs everyone out.

Only the SHA-256 of a session id is kept. A session ends IDLE_S after its last touch and
ABSOLUTE_S after it was made, by whichever of the wall and boot clocks says more time has
passed. The boot clock is monotonic and counts suspend, so neither a clock set back nor a
suspended host makes a session last longer.
"""

from __future__ import annotations

import hashlib
import secrets
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field, replace

# CLOCK_BOOTTIME counts the time a host is suspended; time.monotonic does not (Linux)
_BOOT_CLOCK: Callable[[], float] = (
    (lambda: time.clock_gettime(time.CLOCK_BOOTTIME))
    if hasattr(time, "CLOCK_BOOTTIME")
    else time.monotonic
)
IDLE_S = 1800
ABSOLUTE_S = 43200
MAX_PER_USER = 5
_TOKEN_BYTES = 32


@dataclass(frozen=True)
class Session:
    username: str
    key: str = field(repr=False)  # sent by the page with every change


@dataclass(frozen=True)
class _Moment:
    wall: float
    mono: float

    def seconds_since(self, earlier: _Moment) -> float:
        return max(self.wall - earlier.wall, self.mono - earlier.mono)


@dataclass(frozen=True)
class _Entry:
    session: Session
    created: _Moment
    touched: _Moment

    def expired(self, now: _Moment) -> bool:
        return (
            now.seconds_since(self.created) >= ABSOLUTE_S
            or now.seconds_since(self.touched) >= IDLE_S
        )


def _digest(session_id: str) -> bytes:
    """What a session is stored under in place of its id."""
    # surrogatepass: a hostile string must hash and match nothing, not raise
    return hashlib.sha256(session_id.encode("utf-8", "surrogatepass")).digest()


class SessionStore:
    """Thread-safe: every method works under one lock."""

    def __init__(
        self, clock: Callable[[], float], monotonic: Callable[[], float] = _BOOT_CLOCK
    ) -> None:
        self._clock, self._monotonic = clock, monotonic
        self._entries: dict[bytes, _Entry] = {}  # in order of creation
        self._lock = threading.Lock()

    def create(self, username: str) -> tuple[str, Session]:
        """A new session id and its session. The user's oldest goes if they have too many."""
        session_id = secrets.token_urlsafe(_TOKEN_BYTES)
        session = Session(username, secrets.token_urlsafe(_TOKEN_BYTES))
        with self._lock:
            now = self._now()
            self._drop_expired(now)
            self._make_room(username)
            self._entries[_digest(session_id)] = _Entry(session, now, now)
        return session_id, session

    def find(self, session_id: str) -> Session | None:
        """The live session with this id. Looking one up does not extend it."""
        key = _digest(session_id)
        with self._lock:
            entry = self._live(key, self._now())
        return None if entry is None else entry.session

    def touch(self, session_id: str) -> None:
        """Start the idle limit of a live session again. An expired one stays ended."""
        key = _digest(session_id)
        with self._lock:
            now = self._now()
            entry = self._live(key, now)
            if entry is not None:
                self._entries[key] = replace(entry, touched=now)

    def end(self, session_id: str) -> None:
        key = _digest(session_id)
        with self._lock:
            self._entries.pop(key, None)

    def _now(self) -> _Moment:
        return _Moment(self._clock(), self._monotonic())

    def _live(self, key: bytes, now: _Moment) -> _Entry | None:
        """The entry if it has not expired; an expired one is removed for good."""
        entry = self._entries.get(key)
        if entry is not None and entry.expired(now):
            del self._entries[key]
            return None
        return entry

    def _drop_expired(self, now: _Moment) -> None:
        for key in [k for k, entry in self._entries.items() if entry.expired(now)]:
            del self._entries[key]

    def _make_room(self, username: str) -> None:
        held = [k for k, entry in self._entries.items() if entry.session.username == username]
        for key in held[: max(0, len(held) - MAX_PER_USER + 1)]:
            del self._entries[key]

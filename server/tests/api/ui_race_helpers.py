"""Makes a race certain, so that a test fails when the lock preventing it is removed."""

from __future__ import annotations

import contextlib
import threading
from typing import Any

PAUSE_S = 0.5  # how long a caller is held when nobody else can arrive, as under a lock


class PausingDict(dict[Any, Any]):
    """Holds a caller inside `get` or an assignment until a second one is there too.

    Without a lock both arrive and go on from the same state. With one, the second cannot
    arrive, so the first goes on alone after PAUSE_S and later callers are not held.
    """

    def __init__(self, items: dict[Any, Any], *, pause_on: str) -> None:
        super().__init__(items)
        self.reached = threading.Event()  # set once a caller is being held
        self._pause_on = pause_on
        self._barrier = threading.Barrier(2)

    def get(self, key: Any, default: Any = None) -> Any:
        value = super().get(key, default)
        self._pause("get")
        return value

    def __setitem__(self, key: Any, value: Any) -> None:
        self._pause("set")
        super().__setitem__(key, value)

    def _pause(self, operation: str) -> None:
        if operation != self._pause_on:
            return
        self.reached.set()
        with contextlib.suppress(threading.BrokenBarrierError):
            self._barrier.wait(PAUSE_S)

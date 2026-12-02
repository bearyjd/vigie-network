from __future__ import annotations

import dataclasses
import hashlib
import time
from concurrent.futures import ThreadPoolExecutor

import pytest
from ui_race_helpers import PausingDict

from vigie_api import ui_sessions
from vigie_api.ui_sessions import Session, SessionStore

START = 1_792_000_000.0
WAIT_S = 5


@pytest.fixture
def wall() -> list[float]:
    return [START]


@pytest.fixture
def mono() -> list[float]:
    return [500.0]


@pytest.fixture
def store(wall: list[float], mono: list[float]) -> SessionStore:
    return SessionStore(lambda: wall[0], lambda: mono[0])


@pytest.fixture
def advance(wall: list[float], mono: list[float]):
    def move(seconds: float) -> None:
        wall[0] += seconds
        mono[0] += seconds

    return move


def test_create_find_and_end(store: SessionStore) -> None:
    session_id, session = store.create("alice")
    assert store.find(session_id) == session
    assert session.username == "alice"
    assert len(session_id) >= 43 and len(session.key) >= 43
    assert session_id != session.key
    store.end(session_id)
    assert store.find(session_id) is None
    store.end("nope")


def test_ids_and_keys_are_never_reused(store: SessionStore) -> None:
    created = [store.create("alice") for _ in range(3)]
    values = [value for session_id, session in created for value in (session_id, session.key)]
    assert len(set(values)) == len(values)


def test_store_keeps_no_session_id(store: SessionStore) -> None:
    session_id, _ = store.create("alice")
    assert store.find(session_id) is not None
    assert session_id not in repr(vars(store))
    assert list(store._entries) == [hashlib.sha256(session_id.encode("ascii")).digest()]


def test_the_key_is_in_no_repr(store: SessionStore) -> None:
    _, session = store.create("alice")
    assert session.key not in repr(session)
    assert session.key not in repr(vars(store))


def test_a_session_cannot_be_changed(store: SessionStore) -> None:
    _, session = store.create("alice")
    with pytest.raises(dataclasses.FrozenInstanceError):
        session.username = "bob"  # type: ignore[misc]


def test_idle_limit(store: SessionStore, advance) -> None:
    session_id, _ = store.create("alice")
    advance(1799)
    assert store.find(session_id) is not None
    advance(1)
    assert store.find(session_id) is None


def test_touch_extends_idle_only_to_the_absolute_limit(store: SessionStore, advance) -> None:
    session_id, _ = store.create("alice")
    for _ in range(43):
        advance(1000)
        store.touch(session_id)
    advance(199)  # t + 43199
    assert store.find(session_id) is not None
    store.touch(session_id)
    advance(1)  # t + 43200
    assert store.find(session_id) is None


def test_find_does_not_extend(store: SessionStore, advance) -> None:
    session_id, _ = store.create("alice")
    advance(1000)
    assert store.find(session_id) is not None
    advance(800)
    assert store.find(session_id) is None


def test_touch_never_revives(
    store: SessionStore, advance, wall: list[float], mono: list[float]
) -> None:
    session_id, _ = store.create("alice")
    advance(1800)
    store.touch(session_id)
    assert store.find(session_id) is None
    advance(-1800)
    assert store.find(session_id) is None


def test_an_expired_session_found_once_stays_gone(store: SessionStore, advance) -> None:
    session_id, _ = store.create("alice")
    advance(1800)
    assert store.find(session_id) is None
    advance(-1800)
    assert store.find(session_id) is None


def test_wall_clock_set_back_still_expires(
    store: SessionStore, wall: list[float], mono: list[float]
) -> None:
    session_id, _ = store.create("alice")
    wall[0] -= 3600
    mono[0] += 1800
    assert store.find(session_id) is None


def test_monotonic_stalled_wall_advances_expires(store: SessionStore, wall: list[float]) -> None:
    session_id, _ = store.create("alice")
    wall[0] += 1800
    assert store.find(session_id) is None


def test_sixth_session_drops_the_oldest_of_that_user(store: SessionStore) -> None:
    bob_id, _ = store.create("bob")
    ids = [store.create("alice")[0] for _ in range(5)]
    store.touch(ids[0])  # use does not make a session any younger
    sixth, _ = store.create("alice")
    assert store.find(ids[0]) is None
    assert all(store.find(session_id) is not None for session_id in [*ids[1:], sixth, bob_id])


def test_expired_sessions_do_not_count_toward_the_limit(store: SessionStore, advance) -> None:
    keep, _ = store.create("alice")  # the oldest, so the first to go if the limit were reached
    newer = [store.create("alice")[0] for _ in range(4)]
    advance(1000)
    store.touch(keep)
    advance(800)  # the four newer ones are now expired, the oldest is not
    new = [store.create("alice")[0] for _ in range(4)]
    assert store.find(keep) is not None
    assert all(store.find(session_id) is None for session_id in newer)
    assert all(store.find(session_id) is not None for session_id in new)


def test_creating_discards_every_expired_session(store: SessionStore, advance) -> None:
    store.create("bob")
    advance(1800)
    store.create("alice")
    assert "bob" not in repr(vars(store))


@pytest.mark.parametrize("session_id", ["é\udcff", "é", "\udcff", "", "a" * 10_000])
def test_non_ascii_id_matches_nothing(store: SessionStore, session_id: str) -> None:
    live, _ = store.create("alice")
    assert store.find(session_id) is None
    store.touch(session_id)
    store.end(session_id)
    assert store.find(live) is not None


def test_creating_at_once_keeps_the_five_session_limit(store: SessionStore) -> None:
    ids = [store.create("alice")[0] for _ in range(4)]
    store._entries = PausingDict(store._entries, pause_on="set")
    with ThreadPoolExecutor(2) as pool:
        made = [pool.submit(store.create, "alice") for _ in range(2)]
        ids += [future.result(WAIT_S)[0] for future in made]
    assert sum(store.find(session_id) is not None for session_id in ids) == 5


def test_a_session_ended_while_being_touched_stays_ended(store: SessionStore) -> None:
    session_id, _ = store.create("alice")
    entries = store._entries = PausingDict(store._entries, pause_on="set")
    with ThreadPoolExecutor(1) as pool:
        touching = pool.submit(store.touch, session_id)
        assert entries.reached.wait(WAIT_S)
        store.end(session_id)
        touching.result(WAIT_S)
    assert store.find(session_id) is None


def test_an_expired_session_can_be_looked_up_twice_at_once(store: SessionStore, advance) -> None:
    session_id, _ = store.create("alice")
    advance(1800)
    store._entries = PausingDict(store._entries, pause_on="get")
    with ThreadPoolExecutor(2) as pool:
        looks = [pool.submit(store.find, session_id) for _ in range(2)]
        assert [future.result(WAIT_S) for future in looks] == [None, None]


def test_published_constants() -> None:
    assert ui_sessions.IDLE_S == 1800
    assert ui_sessions.ABSOLUTE_S == 43200
    assert ui_sessions.MAX_PER_USER == 5
    assert [f.name for f in dataclasses.fields(Session)] == ["username", "key"]


def test_default_expiry_clock_counts_suspend() -> None:
    clock = SessionStore(lambda: START)._monotonic
    if hasattr(time, "CLOCK_BOOTTIME"):
        assert abs(clock() - time.clock_gettime(time.CLOCK_BOOTTIME)) < 1
    else:
        assert clock is time.monotonic

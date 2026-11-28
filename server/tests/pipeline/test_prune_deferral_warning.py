"""A prune that defers (`overrides_changed`) pass after pass says so once: one WARNING after 20
deferrals without a completed pass, a count and never an id. A completed pass (one that got past
its re-check) restarts the count and re-arms the WARNING; a skipped pass neither counts nor resets.

It also pins the fail-closed deferral in the real flap condition: overrides.db with a 0-byte -wal
and a -shm this reader cannot write, no live process attached. SQLite then moves
`PRAGMA data_version` on every read, and that state cannot tell a stopped API from one running on a
detached WAL whose new decisions the file does not show, so every pass defers."""

from __future__ import annotations

import logging
import os
import sqlite3
import subprocess
import sys
from pathlib import Path

import pytest
from pipeline_helpers import data  # noqa: F401
from test_prune_guards import migrated_overrides, prune, retire, rows

from vigie_pipeline import prune as prune_module
from vigie_pipeline.overrides import open_overrides_ro, overrides_data_version

# Opens rw, reads, and dies without closing: leaves a 0-byte -wal and a 32 KiB -shm behind.
_CRASH = "import os,sqlite3,sys;c=sqlite3.connect(sys.argv[1]);c.execute('SELECT 1 FROM sqlite_master').fetchall();os._exit(0)"  # noqa: E501
UNRELATED = "INSERT INTO api_tokens (id, token_hash, scope) VALUES (?, 'h', 'read')"
not_root = pytest.mark.skipif(
    os.geteuid() == 0, reason="root ignores 0444: the unwritable -shm cannot be reproduced"
)


@pytest.fixture(autouse=True)
def _visible_pipeline_log(monkeypatch):
    logger = logging.getLogger("vigie_pipeline")
    monkeypatch.setattr(logger, "propagate", True)
    monkeypatch.setattr(logger, "disabled", False)


@pytest.fixture(autouse=True)
def _fresh_deferral_watch(monkeypatch):
    monkeypatch.setattr(prune_module, "_DEFERRALS", prune_module._DeferralWatch())


def detached_wal(root: Path) -> Path:
    path = migrated_overrides(root)
    subprocess.run([sys.executable, "-c", _CRASH, str(path)], check=True)  # noqa: S603
    files = [path, Path(f"{path}-wal"), Path(f"{path}-shm")]
    assert [f.stat().st_size for f in files][1:] == [0, 32768]
    for f in files:
        f.chmod(0o444)
    return path


def _warnings(caplog) -> list[logging.LogRecord]:
    return [r for r in caplog.records if r.msg == "prune_deferred_repeatedly"]


@not_root
def test_the_flap_condition_defers_every_pass_fail_closed(data, caplog):
    retire(data)
    conn = open_overrides_ro(detached_wal(data.root))
    try:
        assert len({overrides_data_version(conn) for _ in range(3)}) == 3  # the premise
    finally:
        conn.close()
    with caplog.at_level(logging.INFO, logger="vigie_pipeline"):
        assert [prune(data) for _ in range(3)] == [0, 0, 0]
    assert rows(data) == 1
    assert [r.fields for r in caplog.records if r.msg == "prune_deferred"] == [
        {"reason": "overrides_changed"}
    ] * 3


@not_root
def test_twenty_deferrals_in_a_row_warn_once_with_a_count_only(data, caplog):
    macs = retire(data)
    detached_wal(data.root)  # the real never-ending deferral
    with caplog.at_level(logging.INFO, logger="vigie_pipeline"):
        for _ in range(19):
            prune(data)
        assert _warnings(caplog) == []
        prune(data)
        (warning,) = _warnings(caplog)
        for _ in range(30):
            prune(data)
    assert len(_warnings(caplog)) == 1  # once per run
    assert warning.levelno == logging.WARNING
    assert warning.fields == {"count": 20}  # a count, never an id
    assert not any(m in caplog.text or d in caplog.text for m, d in macs.items())


def test_a_pass_that_is_not_deferred_restarts_the_count(data, monkeypatch, caplog):
    retire(data, 3)
    path = migrated_overrides(data.root)
    monkeypatch.setattr(prune_module, "PRUNE_BATCH_ROWS", 1)
    real = prune_module.protected_device_ids
    tokens = iter(range(100))

    def read_then_commit(conn):  # a commit after the protected read: the pass defers
        protected = real(conn)
        writer = sqlite3.connect(path)
        writer.execute(UNRELATED, (f"t{next(tokens)}",))
        writer.commit()
        writer.close()
        return protected

    def deferred_passes(count):
        with monkeypatch.context() as m:
            m.setattr(prune_module, "protected_device_ids", read_then_commit)
            for _ in range(count):
                assert prune(data) == 0

    with caplog.at_level(logging.INFO, logger="vigie_pipeline"):
        deferred_passes(19)
        assert prune(data) == 1  # one row goes: the run of deferrals is broken
        deferred_passes(19)
        assert _warnings(caplog) == []
        deferred_passes(1)  # 20 since the reset: the threshold counts from there
        assert len(_warnings(caplog)) == 1
        assert prune(data) == 1  # a completed pass re-arms the warning
        deferred_passes(20)
    assert [r.fields for r in _warnings(caplog)] == [{"count": 20}] * 2  # a second run warns again


@pytest.mark.parametrize("skip", ["missing_overrides", "unusable_overrides"])
def test_a_skipped_pass_neither_counts_nor_resets(data, monkeypatch, caplog, skip):
    """Not strictly "in a row": a pass skipped for another reason leaves the count alone."""
    retire(data)
    path = migrated_overrides(data.root)
    aside = path.with_name("aside.db")
    real = prune_module.protected_device_ids
    tokens = iter(range(100))

    def read_then_commit(conn):
        protected = real(conn)
        writer = sqlite3.connect(path)
        writer.execute(UNRELATED, (f"t{next(tokens)}",))
        writer.commit()
        writer.close()
        return protected

    monkeypatch.setattr(prune_module, "protected_device_ids", read_then_commit)
    with caplog.at_level(logging.INFO, logger="vigie_pipeline"):
        for _ in range(19):
            assert prune(data) == 0
        path.rename(aside)
        if skip == "unusable_overrides":
            path.write_bytes(b"not a database" * 100)
        for _ in range(5):
            assert prune(data) == 0  # skipped: not a deferral
        assert _warnings(caplog) == []  # did not count
        path.unlink(missing_ok=True)
        aside.rename(path)
        assert prune(data) == 0  # the 20th deferral: the skips did not reset the count
    assert [r.fields for r in _warnings(caplog)] == [{"count": 20}]
    assert rows(data) == 1

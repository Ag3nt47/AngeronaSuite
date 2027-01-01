"""Small, deterministic checks of SQLite access plans, snapshots and failure isolation."""
from __future__ import annotations

import sqlite3
import threading
import time

import pytest

from angerona.core.eventbus import Event
from angerona.core.evidence_ingestion import EvidenceIngestionWorker
from angerona.core.evidence_store import (
    EvidenceEnvelope, EvidenceStore, HuntPredicate, HuntQuery,
)


def _item(identifier, ts, *, message="fixture", module="monitor"):
    return EvidenceEnvelope(str(identifier), ts, "test", "observe", 1, message, module)


def _ids(result):
    return [row.event_id for row in result.evidence]


def test_overflow_deletes_oldest_by_time_then_sequence_after_age_cutoff(tmp_path):
    now = time.time()
    with EvidenceStore(tmp_path / "test.db", max_rows=3, retention_seconds=60) as store:
        assert store.append_many([
            _item("newest", now + 1), _item("tied-first", now),
            _item("expired", now - 100), _item("tied-middle", now),
            _item("tied-last", now), _item("tied-last", now),
        ]) == (5, 1)
        assert store.append(_item("late-arrival", now - 1))
        assert _ids(store.hunt(HuntQuery())) == ["newest", "tied-last", "tied-middle"]
        store.enforce_retention(now=now + 60)
        assert store.count() == 3
        store.enforce_retention(now=now + 61)
        assert _ids(store.hunt(HuntQuery())) == ["newest"]


def test_overflow_uses_committed_count_after_other_writer_and_reopen(tmp_path):
    path = tmp_path / "test.db"
    now = time.time()
    with EvidenceStore(path, max_rows=2) as first, EvidenceStore(path) as second:
        first.append(_item("0", now))
        second.append_many([_item(i, now + i) for i in range(1, 6)])
        first.append(_item("6", now + 6))
        assert _ids(second.hunt(HuntQuery())) == ["6", "5"]
    with EvidenceStore(path, max_rows=1) as reopened:
        reopened.enforce_retention(now=now)
        assert _ids(reopened.hunt(HuntQuery())) == ["6"]


def test_failed_batch_and_retention_rollback_before_next_write(tmp_path):
    now = time.time()
    with EvidenceStore(tmp_path / "test.db", max_rows=1) as store:
        store._db.execute("""
            CREATE TRIGGER test_reject BEFORE INSERT ON normalized_evidence
            WHEN NEW.event_id = 'bad' BEGIN SELECT RAISE(ABORT, 'insert failed'); END
        """)
        with pytest.raises(sqlite3.IntegrityError, match="insert failed"):
            store.append_many([_item("partial", now), _item("bad", now)])
        assert not store._db.in_transaction
        assert store.count() == 0
        assert store.append(_item("good", now))
        store._db.execute("""
            CREATE TRIGGER test_full BEFORE DELETE ON normalized_evidence
            BEGIN SELECT RAISE(ABORT, 'retention failed'); END
        """)
        with pytest.raises(sqlite3.IntegrityError, match="retention failed"):
            store.append(_item("would-evict", now + 1))
        assert not store._db.in_transaction
        assert store.count() == 1
        assert _ids(store.hunt(HuntQuery())) == ["good"]


def test_full_store_append_does_not_walk_retained_rows(tmp_path):
    now = time.time()
    with EvidenceStore(tmp_path / "test.db", max_rows=10_000) as store:
        with store._db:
            store._db.executemany(
                "INSERT INTO normalized_evidence "
                "(event_id,observed_at,category,activity,severity,module,source,envelope_json) "
                "VALUES (?,?,'test','observe',1,'monitor','local','{}')",
                ((str(i), now) for i in range(store.max_rows)),
            )
        # Count SQLite VM work instead of timing the host. The previous OFFSET
        # query takes over 20,000 instructions even for a single eviction.
        ticks = []
        store._db.set_progress_handler(lambda: ticks.append(1), 100)
        try:
            assert store.append(_item("new", now))
        finally:
            store._db.set_progress_handler(None, 0)
        assert len(ticks) < 30
        assert store.count() == store.max_rows
        assert store._db.execute(
            "SELECT event_id FROM normalized_evidence ORDER BY observed_at, seq LIMIT 1"
        ).fetchone() == ("1",)


def test_query_plans_use_time_and_module_indexes_without_temp_sorts(tmp_path):
    now = time.time()
    with EvidenceStore(tmp_path / "test.db", max_rows=2) as store:
        trace = []
        store._db.set_trace_callback(trace.append)
        store._reader.set_trace_callback(trace.append)
        store.append_many([_item(i, now) for i in range(3)])
        assert not store.hunt(HuntQuery(
            (HuntPredicate("module", "eq", "absent"),), start_time=now - 1,
        )).evidence
        store._db.set_trace_callback(None)
        store._reader.set_trace_callback(None)
        deletes = [sql for sql in trace if sql.startswith("DELETE") and "ORDER BY" in sql]
        hunts = [sql for sql in trace if sql.startswith("SELECT") and "ORDER BY" in sql]
        assert len(deletes) == len(hunts) == 1
        for sql, index in ((deletes[0], "idx_evidence_time"),
                           (hunts[0], "idx_evidence_module_time")):
            plan = " ".join(row[-1] for row in store._db.execute("EXPLAIN QUERY PLAN " + sql))
            assert index in plan
            assert "TEMP B-TREE" not in plan


@pytest.mark.parametrize("newest_first", [True, False])
@pytest.mark.parametrize("residual", [True, False])
def test_hunt_preserves_candidate_window_and_order_with_ties(tmp_path, newest_first, residual):
    now = time.time()
    with EvidenceStore(tmp_path / "test.db", candidate_limit=75) as store:
        store.append_many([_item(i, now, message="hit" if i % 2 else "other") for i in range(125)])
        filters = (HuntPredicate("module", "eq", "monitor"),)
        if residual:
            filters += (HuntPredicate("message", "contains", "HIT"),)
        result = store.hunt(HuntQuery(filters, limit=40, newest_first=newest_first))
        ordered = sorted(range(125), reverse=newest_first)[:75]
        assert _ids(result) == [str(i) for i in ordered if not residual or i % 2][:40]
        assert result.scanned == 75
        assert result.truncated


def test_small_hunt_fetches_only_returned_payloads_and_preserves_scan_count(tmp_path):
    now = time.time()
    with EvidenceStore(tmp_path / "test.db") as store:
        store.append_many([_item(i, now) for i in range(501)])
        delivered = []

        def count_payloads(cursor, row):
            if "envelope_json" in [field[0] for field in cursor.description]:
                delivered.append(1)
            return row

        store._reader.row_factory = count_payloads
        result = store.hunt(HuntQuery(limit=50))
        assert len(delivered) == 50
        assert result.scanned == 500 and result.truncated
        assert _ids(result) == [str(i) for i in range(500, 450, -1)]


def test_hunt_snapshot_survives_concurrent_eviction_without_holding_up_ingestion(tmp_path):
    now = time.time()
    with EvidenceStore(tmp_path / "test.db", max_rows=100) as store:
        store.append_many([_item(i, now) for i in range(100)])
        begin_write = threading.Event()
        finished = threading.Event()
        outcome = []

        def replace_all():
            if begin_write.wait(5):
                outcome.append(store.append_many([_item(i, now + 1) for i in range(100, 200)]))
                finished.set()

        def trigger_write(cursor, row):
            if not begin_write.is_set():
                begin_write.set()
                assert finished.wait(5), "reader blocked ingestion"
            return row

        writer = threading.Thread(target=replace_all, daemon=True)
        store._reader.row_factory = trigger_write
        writer.start()
        try:
            result = store.hunt(HuntQuery(limit=100))
        finally:
            store._reader.row_factory = None
            writer.join(5)
        assert not writer.is_alive()
        assert outcome == [(100, 0)]
        assert _ids(result) == [str(i) for i in range(99, -1, -1)]
        assert result.scanned == 100 and not result.truncated
        assert _ids(store.hunt(HuntQuery(limit=1))) == ["199"]


def test_failed_hunt_releases_snapshot_and_in_memory_store_stays_usable():
    with EvidenceStore(":memory:") as store:
        store.append(_item("test", time.time()))
        store._db.execute("UPDATE normalized_evidence SET envelope_json = 'malformed'")
        store._db.commit()
        with pytest.raises(ValueError):
            store.hunt(HuntQuery())
        assert not store._db.in_transaction
        assert store.append(_item("next", time.time() + 1))
        assert _ids(store.hunt(HuntQuery(limit=1))) == ["next"]


@pytest.mark.parametrize("invalid", [
    Event("bad", "invalid", details={"confidence": 101}),
    Event("bad", "lone surrogate \ud800"),
    Event("bad", "invalid timestamp", ts=float("nan")),
    Event("bad", "invalid details", details={"label": "\ud800"}),
])
def test_bad_event_cannot_discard_healthy_evidence_in_same_batch(tmp_path, invalid):
    with EvidenceStore(tmp_path / "test.db") as store:
        worker = EvidenceIngestionWorker(store, queue_capacity=10, batch_size=10)
        assert worker.submit_event(Event("A", "before"))
        assert worker.submit_event(invalid)
        assert worker.submit_event(Event("B", "after"))
        worker.start()
        assert worker.stop(drain_timeout=5)
        metrics = worker.metrics()
        assert metrics.failed == 1 and metrics.persisted == 2 and metrics.batches == 1
        assert [row.message for row in store.hunt(HuntQuery(newest_first=False)).evidence] == [
            "before", "after",
        ]


def test_unencodable_mapping_and_invalid_module_are_isolated_before_flush(tmp_path):
    with EvidenceStore(tmp_path / "test.db") as store:
        worker = EvidenceIngestionWorker(store)
        envelope = _item("bad", time.time())
        assert worker.submit(envelope)
        assert worker.submit(_item("bad-module", time.time(), module=["invalid"]))
        assert worker.submit(_item("oversized-timestamp", 2**80))
        assert worker.submit(_item("good", time.time()))
        envelope.attributes["label"] = "\ud800"
        worker.start()
        assert worker.stop(drain_timeout=5)
        assert worker.metrics().failed == 3
        assert _ids(store.hunt(HuntQuery())) == ["good"]


def test_large_queue_batch_does_not_exceed_store_transaction_limit(tmp_path):
    with EvidenceStore(tmp_path / "test.db") as store:
        worker = EvidenceIngestionWorker(store, queue_capacity=1100, batch_size=1100, flush_interval=60)
        record = _item("repeated", time.time())
        for _ in range(1001):
            assert worker.submit(record)
        worker.start()
        assert worker.stop(drain_timeout=5)
        metrics = worker.metrics()
        assert metrics.failed == 0 and metrics.persisted == 1
        assert metrics.duplicates == 1000 and metrics.batches == 2

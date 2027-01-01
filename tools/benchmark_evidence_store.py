"""Compare normalized evidence stores with deterministic, synthetic SQLite rows.

From the repository root, run this same script twice in separate processes,
setting PYTHONPATH to each reviewed checkout's src directory. All databases
are temporary. The JSON report excludes paths, identities and event contents.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import platform
import sqlite3
import statistics
import tempfile
import time
import tracemalloc

from angerona.core import evidence_store
from angerona.core.evidence_store import EvidenceEnvelope, EvidenceStore, HuntPredicate, HuntQuery


_ROWS = 100_000
_WARMUP = 5
_REPEATS = 60
_HUNT_LIMIT = 200
_LARGE_ROWS = 2_001
_LARGE_MESSAGE = 8192


def _seed(store: EvidenceStore, rows: int, size: int) -> float:
    """Fill a new fixture outside measured regions, bypassing per-insert pruning."""
    base = float(int(time.time()) - rows)
    item = EvidenceEnvelope("0", base, "test", "observe", 1, "a" * size, "probe").to_dict()

    def values():
        for index in range(rows):
            item.update(event_id=str(index), observed_at=base + index)
            yield str(index), base + index, json.dumps(item, separators=(",", ":"))

    with store._db:
        store._db.executemany(
            "INSERT INTO normalized_evidence "
            "(event_id,observed_at,category,activity,severity,module,source,envelope_json) "
            "VALUES (?,?, 'test','observe',1,'probe','local',?)", values(),
        )
    store._db.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchall()
    return base


def _timings(path: Path) -> dict:
    append_ms, miss_ms = [], []
    query = HuntQuery((HuntPredicate("module", "eq", "missing"),), limit=_HUNT_LIMIT)
    with EvidenceStore(path, max_rows=_ROWS) as store:
        base = _seed(store, _ROWS, 64)
        for index in range(_WARMUP + _REPEATS):
            event = EvidenceEnvelope(
                f"append-{index}", base + _ROWS + index, "test", "observe", 1, "offline", "probe",
            )
            start = time.perf_counter_ns()
            inserted = store.append(event)
            middle = time.perf_counter_ns()
            result = store.hunt(query)
            end = time.perf_counter_ns()
            if not inserted or result.evidence or result.truncated or result.scanned:
                raise RuntimeError("Unexpected append or module filter result")
            if index >= _WARMUP:
                append_ms.append((middle - start) / 1e6)
                miss_ms.append((end - middle) / 1e6)
        oldest = store.hunt(HuntQuery(limit=1, newest_first=False))
        if store.count() != _ROWS or oldest.evidence[0].event_id != str(_WARMUP + _REPEATS):
            raise RuntimeError("Evidence retention changed")
    return {
        "rows": _ROWS, "message_characters": 64, "warmup": _WARMUP, "repeats": _REPEATS,
        "append_median_ms": round(statistics.median(append_ms), 4),
        "absent_module_hunt_median_ms": round(statistics.median(miss_ms), 4),
    }


def _memory(path: Path) -> dict:
    with EvidenceStore(path) as store:
        _seed(store, _LARGE_ROWS, _LARGE_MESSAGE)
        query = HuntQuery(limit=_HUNT_LIMIT)
        tracemalloc.start()
        try:
            result = store.hunt(query)
            peak = tracemalloc.get_traced_memory()[1]
        finally:
            tracemalloc.stop()
        expected = [str(_LARGE_ROWS - 1 - i) for i in range(_HUNT_LIMIT)]
        if ([entry.event_id for entry in result.evidence] != expected
                or result.scanned != 2000 or not result.truncated):
            raise RuntimeError("Hunt window, order or truncation changed")
        return {
            "rows": _LARGE_ROWS, "message_characters": _LARGE_MESSAGE,
            "scanned": result.scanned, "returned": len(result.evidence),
            "truncated": result.truncated, "peak_python_bytes": peak,
        }


def run() -> dict:
    source = Path(evidence_store.__file__).read_bytes().replace(b"\r\n", b"\n")
    with tempfile.TemporaryDirectory() as root:
        return {
            "evidence_store_sha256_lf": hashlib.sha256(source).hexdigest(),
            "platform": platform.system(), "python": platform.python_version(),
            "sqlite": sqlite3.sqlite_version, "hunt_limit": _HUNT_LIMIT,
            "timings": _timings(Path(root) / "timings.db"),
            "hunt_memory": _memory(Path(root) / "memory.db"),
            "scope": "Synthetic normalized evidence only. Python peak excludes native SQLite and RSS.",
        }


if __name__ == "__main__":
    print(json.dumps(run(), indent=2, sort_keys=True))

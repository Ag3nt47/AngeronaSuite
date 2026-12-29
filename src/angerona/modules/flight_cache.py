"""flight_cache.py — In-Memory Ephemeral Flight Cache (Code: MEMC).

Purpose
    A fast, bounded read-cache tier that sits in front of the on-disk
    flight-recorder ledger. The GUI and threat-hunting console can query hot,
    recent events from an ``sqlite3`` ``:memory:`` mirror instead of hitting the
    persistent DB on every 1.5s refresh — cutting disk I/O and query latency.

Behaviour
    - Windows warms from flight-recorder.db, then subscribes to live events.
    - macOS reads only signed, retained bus events. The worker polls revision
      deltas without opening the ledger or adding work to publisher callbacks.
      Skipped rows and retention gaps are exposed through module health.
    - Bounded: keeps at most ``CAP`` rows, evicting the oldest (LRU by id) so
      memory stays flat. The on-disk ledger remains the durable source of truth;
      this tier is purely ephemeral and lost on exit (by design).

Drop-in contract: BaseModule subclass + CODE/NAME/state/health_pct/self_test +
module-level register().
"""
from __future__ import annotations

import json
import math
import re
import sqlite3
import threading
import time
from collections import deque
from dataclasses import replace

from angerona.core.eventbus import Event
from angerona.core.module_base import BaseModule, Severity
from angerona.core.platforms import current_platform

SUPPORTED_PLATFORMS = ("windows", "macos")
_MAC_ROW_BYTES = 8192

_READONLY_RE = re.compile(r"^\s*(select|with)\b", re.IGNORECASE)
_FORBIDDEN_RE = re.compile(r"\b(insert|update|delete|drop|alter|attach|pragma|create)\b",
                           re.IGNORECASE)


class FlightCache:
    """Thread-safe bounded in-memory mirror of the events ledger."""

    _COMMIT_EVERY = 128
    _QUERY_VM_STEPS = 50_000

    def __init__(self, cap: int = 5000) -> None:
        self.cap = cap
        self._lock = threading.Lock()
        self._db = sqlite3.connect(":memory:", check_same_thread=False)
        self._db.row_factory = sqlite3.Row
        self._closed = False
        self._pending_writes = 0
        self._seq = 0
        self._nrows = 0   # authoritative live row count (put() is the only mutator)
        self._row_ids: deque[int] = deque()  # successful insertion order; failed ID gaps stay absent
        self.hits = 0
        self.misses = 0
        with self._lock:
            self._db.execute(
                "CREATE TABLE events (id INTEGER PRIMARY KEY, ts REAL, module TEXT, "
                "severity INTEGER, message TEXT, details TEXT)")
            self._db.execute("CREATE INDEX idx_ts ON events(ts)")
            self._db.commit()

    def put(self, ts: float, module: str, severity: int, message: str,
            details: dict | str | None = None) -> None:
        self._insert(ts, module, severity, message, details)

    def _insert(self, ts: float, module: str, severity: int, message: str,
                details: dict | str | None) -> bool:
        if self._closed:
            return False
        # Serialization needs no database lock. Large event details otherwise
        # block cache readers and unrelated producers before SQLite work begins.
        det = details if isinstance(details, str) else json.dumps(details or {})
        with self._lock:
            if self._closed:
                return False   # The module stopped during serialization.
            try:
                self._seq += 1
                self._db.execute(
                    "INSERT INTO events (id, ts, module, severity, message, details) "
                    "VALUES (?,?,?,?,?,?)",
                    (self._seq, ts, module, int(severity), message, det))
                # put() is the sole mutator. Retain only successful row IDs so a
                # failed insert's sequence gap never changes which row is oldest.
                self._row_ids.append(self._seq)
                self._nrows += 1
                over = self._nrows - self.cap
                while over > 0 and self._row_ids:
                    oldest = self._row_ids[0]
                    self._db.execute(
                        "DELETE FROM events WHERE id = ?", (oldest,))
                    self._row_ids.popleft()
                    self._nrows -= 1
                    over -= 1
                # This cache is process-local and all access uses this one
                # connection under the lock, so readers see pending writes
                # immediately. Batch transaction finalization to keep EventBus
                # producers from paying a SQLite COMMIT for every event.
                self._pending_writes += 1
                if self._pending_writes >= self._COMMIT_EVERY:
                    self._commit_locked()
            except sqlite3.Error:
                # Never crash a publisher. The macOS worker reports skipped rows.
                return False
            return True

    def _configure_mac_memory(self) -> None:
        """Keep temporary tables in memory and bound SQLite values where supported."""
        with self._lock:
            if not self._closed:
                self._db.execute("PRAGMA temp_store=MEMORY")
                if hasattr(self._db, "setlimit"):  # Python 3.11+
                    self._db.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, 2 * _MAC_ROW_BYTES)

    def _commit_locked(self) -> None:
        if self._pending_writes:
            self._db.commit()
            self._pending_writes = 0

    def _count_locked(self) -> int:
        return self._db.execute("SELECT COUNT(*) FROM events").fetchone()[0]

    def count(self) -> int:
        with self._lock:
            return self._nrows

    def recent(self, limit: int = 100) -> list[dict]:
        with self._lock:
            if self._closed:
                return []
            try:
                rows = self._db.execute(
                    "SELECT * FROM events ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
            except sqlite3.Error:
                return []
        self.hits += 1
        return [dict(r) for r in rows]

    def query(self, sql: str, params: tuple = ()) -> list[dict]:
        """Read-only SQL served from the memory tier (SELECT/WITH only)."""
        if not _READONLY_RE.match(sql) or _FORBIDDEN_RE.search(sql):
            raise ValueError("flight cache is read-only (SELECT/WITH only)")
        with self._lock:
            if self._closed:
                return []
            steps = 0

            def budget_exhausted() -> int:
                nonlocal steps
                steps += 1000
                return int(steps >= self._QUERY_VM_STEPS)

            self._db.set_progress_handler(budget_exhausted, 1000)
            try:
                cursor = self._db.execute(sql, params)
                try:
                    rows = cursor.fetchmany(self.cap + 1)
                finally:
                    cursor.close()
                if len(rows) > self.cap:
                    raise ValueError("flight cache query exceeds result-row budget")
            except sqlite3.Error as exc:
                if steps >= self._QUERY_VM_STEPS:
                    raise ValueError("flight cache query exceeds SQLite work budget") from exc
                return []
            finally:
                self._db.set_progress_handler(None, 0)
        self.hits += 1
        return [dict(r) for r in rows]

    def warm(self, disk_db_path: str, limit: int = 2000) -> int:
        try:
            src = sqlite3.connect(f"file:{disk_db_path}?mode=ro", uri=True)
            rows = src.execute(
                "SELECT ts, module, severity, message, details FROM events "
                "ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
            src.close()
        except Exception:
            return 0
        for ts, module, severity, message, details in reversed(rows):
            self.put(ts, module, severity, message, details)
        with self._lock:
            if not self._closed:
                self._commit_locked()
        return len(rows)

    def close(self) -> None:
        with self._lock:
            self._closed = True   # idempotent; reads/writes short-circuit after this
            try:
                self._commit_locked()
                self._db.close()
            except Exception:
                pass


def _snapshot_details(details: dict) -> dict:
    """Detach a small, plain JSON tree before verifying or storing any fields."""
    remaining = _MAC_ROW_BYTES
    nodes = 512

    def copy_value(value, depth):
        nonlocal nodes, remaining
        nodes -= 1
        if nodes < 0 or depth > 16:
            raise ValueError("cache structure budget")
        if type(value) is str:
            remaining -= len(value)
            if remaining < 0:
                raise ValueError("cache text budget")
        elif type(value) is dict:
            if len(value) * 2 > nodes or any(type(key) is not str for key in value):
                raise ValueError("cache object budget")
            return {copy_value(k, depth + 1): copy_value(v, depth + 1) for k, v in value.items()}
        elif type(value) in (list, tuple):
            if len(value) > nodes:
                raise ValueError("cache list budget")
            return [copy_value(v, depth + 1) for v in value]
        elif type(value) is int:
            if value.bit_length() > 64:
                raise ValueError("cache integer budget")
        elif type(value) is float:
            if not math.isfinite(value):
                raise ValueError("nonfinite cache value")
        elif value is not None and type(value) is not bool:
            raise ValueError("unsupported cache value")
        return value

    if type(details) is not dict:
        raise ValueError("invalid details")
    return copy_value(details, 0)


class FlightCacheModule(BaseModule):
    CODE = "MEMC"
    NAME = "In-Memory Flight Cache"
    name = "In-Memory Flight Cache"
    description = ("Read-only view of recent events in memory. Windows warms from the "
                   "recorder. macOS uses signed EventBus history and live updates.")
    category = "Performance"
    version = "1.17.1"
    supported_platforms = SUPPORTED_PLATFORMS
    capability_mode = "observe"
    response_authority = "none"
    egress = "none"
    retention = "ephemeral-in-memory-5000-rows"
    platform_requirements = ("macOS requires a signed EventBus",)

    CAP = 5000

    def __init__(self) -> None:
        super().__init__()
        self.state_lock = threading.Lock()
        self.cache = FlightCache(cap=self.CAP)
        self._subscribed = False
        self.enabled_by_default = current_platform() != "macos"

    def bind_manager(self, manager) -> None:
        self.enabled_by_default = manager.platform != "macos"

    @property
    def state(self) -> str:
        return self.status

    @property
    def health_pct(self) -> int:
        return self.health

    # passthroughs
    def recent(self, limit: int = 100) -> list[dict]:
        return self.cache.recent(limit)

    def query(self, sql: str, params: tuple = ()) -> list[dict]:
        return self.cache.query(sql, params)

    def _on_event(self, event) -> None:
        if self.stopping:
            return
        try:
            self.cache.put(event.ts, event.module, int(event.severity),
                           event.message, event.details or {})
        except Exception:
            pass

    def _cache_mac_event(self, event: Event) -> bool:
        # Reject rather than truncate. Verify the very same detached data
        # passed to SQLite, even if a publisher mutates a nested dictionary.
        if (type(event) is not Event or type(event.ts) not in (int, float)
                or not math.isfinite(event.ts) or type(event.module) is not str
                or type(event.message) is not str or type(event.hmac_sig) is not str
                or len(event.hmac_sig) != 64 or type(event.severity) not in (Severity, int)
                or not 0 <= event.severity <= Severity.CRITICAL
                or len(event.module) + len(event.message) > _MAC_ROW_BYTES):
            return False
        snapshot = replace(event, details=_snapshot_details(event.details))
        text = json.dumps(snapshot.details, ensure_ascii=False, separators=(",", ":"))
        if sum(len(v.encode("utf-8")) for v in (snapshot.module, snapshot.message, text)) > _MAC_ROW_BYTES:
            return False
        if self._bus.verify(snapshot) is not True:
            return False
        return self.cache._insert(snapshot.ts, snapshot.module, snapshot.severity,
                                  snapshot.message, text)

    def _run_macos(self) -> None:
        # Begin each new cache with the retained bus suffix. This path never
        # opens the durable ledger or subscribes a SQLite writer to the bus.
        self._bus_revision = 0
        skipped = gaps = 0
        try:
            self.cache._configure_mac_memory()
            while not self.stopping:
                # An unarmed EventBus.verify permits unsigned fixtures.
                if getattr(self._bus, "_authority", None) is None:
                    self.set_health(0, "Signed EventBus unavailable. Cache intake paused.")
                    self.sleep(2.0)
                    continue
                try:
                    # Track loss locally. Publishing a gap diagnostic to a
                    # zero-length ring would itself trigger the next overflow.
                    revision, newest, overflow = self._bus.recent_since(self._bus_revision)
                    self.commit_bus_cursor(revision)
                except Exception:
                    self.set_health(0, "EventBus history unavailable. Cache intake paused.")
                    self.sleep(2.0)
                    continue
                gaps += int(overflow)
                self._bus_overflow_count += int(overflow)
                skipped += max(0, len(newest) - self.CAP)
                for event in reversed(newest[:self.CAP]):
                    if self.stopping:
                        return
                    try:
                        if self._cache_mac_event(event):
                            continue
                    except (TypeError, ValueError, OverflowError, RuntimeError, sqlite3.Error):
                        pass
                    skipped += 1
                note = f"{self.cache.count()}/{self.CAP} signed bus rows cached"
                if gaps or skipped:
                    self.set_health(60, f"{note}. Retention gaps: {gaps}. Rows skipped: {skipped}.")
                else:
                    self.set_health(100, note)
                self.sleep(0.25)
        finally:
            self.cache.close()

    def run(self) -> None:
        # If a previous stop()/Eco-pause closed the cache, start a fresh one.
        # (Recreate ONLY when actually closed, so a benign restart doesn't throw
        # away a live warm cache.)
        if getattr(self.cache, "_closed", False):
            self.cache = FlightCache(cap=self.CAP)

        availability = getattr(self, "_angerona_platform_availability", None)
        if getattr(availability, "platform", None) == "macos" or (
                availability is None and current_platform() == "macos"):
            self._run_macos()
            return

        from angerona.core.config import Config

        warmed = self.cache.warm(str(Config().db_path), limit=2000)

        # Subscribe once for the Windows module's lifetime. The retained
        # callback always uses the current cache after resume.
        if self._bus is not None and not self._subscribed:
            try:
                self._bus.subscribe(self._on_event)
                self._subscribed = True
            except Exception:
                pass

        self.emit(f"MEMC online — warmed {warmed} events into the in-memory tier.",
                  Severity.INFO)
                  
        while not self.stopping:
            n = self.cache.count()
            self.set_health(100, f"{n}/{self.CAP} cached rows")
            self.sleep(10.0)

    def stop(self) -> None:
        super().stop()
        self.cache.close()

    def self_test(self) -> tuple[bool, str]:
        """Verify insert, read-back, eviction cap, and read-only guard."""
        c = FlightCache(cap=10)
        for i in range(25):
            c.put(time.time(), "TEST", 0, f"msg{i}", {"i": i})
        count = c.count()
        newest = c.recent(1)[0]["message"]
        guarded = False
        try:
            c.query("DELETE FROM events")
        except ValueError:
            guarded = True
        sel = c.query("SELECT COUNT(*) AS n FROM events")[0]["n"]
        c.close()
        ok = count == 10 and newest == "msg24" and guarded and sel == 10
        return (ok, f"cache verified (cap-held={count}, newest={newest}, ro-guard={guarded})"
                if ok else f"cache broken (count={count}, newest={newest}, guard={guarded})")


def register() -> FlightCacheModule:
    return FlightCacheModule()

"""Aggregate worker liveness on the existing opt-in metrics cadence.

The source retains just the previous active roster in memory. Even a recovery
that finishes between file reads changes a generation or a cumulative counter.
No names, exception text, object identities or host paths leave the process.
"""
from __future__ import annotations

import threading
import weakref
from typing import NamedTuple

MAX_MODULES = 512
STATES = ("ready", "degraded", "starting", "recovering", "stalled", "failed",
          "unknown", "held", "excluded")
COUNTERS = ("incomplete_observations", "roster_changes", "overflow_changes", "crash_changes")


class _Worker(NamedTuple):
    instance: weakref.ReferenceType
    generation: int
    overflow: int
    crashes: int


def complete(row: dict) -> bool:
    return (row["inventory_available"] and row["ready"] + row["degraded"] > 0
            and not any(row[k] for k in ("starting", "recovering", "stalled", "failed", "unknown")))


def validate_summary(row: object) -> None:
    if (type(row) is not dict or set(row) != {"inventory_available", *STATES, *COUNTERS}
            or type(row["inventory_available"]) is not bool):
        raise ValueError("Invalid runtime module summary")
    if (any(type(row[k]) is not int or not 0 <= row[k] <= 2**63 - 1 for k in STATES + COUNTERS)
            or sum(row[k] for k in STATES) > (MAX_MODULES if row["inventory_available"] else 0)
            or (not complete(row) and not row["incomplete_observations"])):
        raise ValueError("Inconsistent runtime module counts")


def _state(sample: dict) -> str:
    from .module_base import watchdog_fault_kind

    if (any(type(sample[k]) is not int or sample[k] < 0
            for k in ("health", "lifecycle_generation", "event_overflow_count", "crash_count"))
            or sample["health"] > 100
            or any(type(sample[k]) is not bool for k in
                   ("thread_alive", "first_cycle_complete", "restart_pending", "watchdog_deadline_missed"))):
        return "unknown"
    if sample.get("restart_pending") or sample["status"] == "restarting":
        return "recovering"
    if watchdog_fault_kind(sample) == "deadline":
        return "stalled"
    if sample["status"] == "starting":
        return "starting"
    if sample["status"] != "running" or not sample["thread_alive"] or sample["health"] <= 0:
        return "failed"
    if not sample["first_cycle_complete"]:
        return "starting"
    return "ready" if sample["health"] >= 90 else "degraded"


class ModuleObserver:
    """A point-in-time view, independent of the watchdog's restart authority."""

    def __init__(self, manager):
        self.manager = manager
        self._lock = threading.Lock()
        self._previous: dict[str, _Worker] | None = None
        self._counters = dict.fromkeys(COUNTERS, 0)

    def _inventory(self):
        manager = self.manager
        if not manager._module_control_lock.acquire(blocking=False):
            return None
        try:
            if (manager._shutdown or manager.ugcap_paused or not manager._runtime_active
                    or len(manager.modules) > MAX_MODULES):
                return None
            return tuple(manager.modules.items())
        finally:
            manager._module_control_lock.release()

    def snapshot(self) -> dict:
        # File publishing and a direct authenticated read can overlap. Never
        # take a blocking lifecycle lock or ask a worker to perform a self-test.
        with self._lock:
            counts = dict.fromkeys(STATES, 0)
            roster = {}
            inventory = self._inventory()
            for name, worker in inventory or ():
                try:
                    if not self.manager.is_enabled(name):
                        counts["excluded"] += 1
                        continue
                    if self.manager.module_runtime_hold_reason(worker):
                        counts["held"] += 1
                        continue
                    sample = worker.try_watchdog_snapshot()
                    if sample is None:
                        counts["unknown"] += 1
                        continue
                    state = _state(sample)
                    roster[name] = _Worker(weakref.ref(worker), sample["lifecycle_generation"],
                                           sample["event_overflow_count"], sample["crash_count"])
                    counts[state] += 1
                except Exception:
                    counts["unknown"] += 1
            row = {"inventory_available": inventory is not None, **counts}
            if not complete(row):
                self._counters["incomplete_observations"] += 1
            # Busy workers are a gap, not proof that the roster changed.
            if inventory is not None and not counts["unknown"]:
                previous = self._previous
                if previous is not None:
                    shared = previous.keys() & roster.keys()
                    if (previous.keys() != roster.keys()
                            or any(previous[k].instance() is not roster[k].instance()
                                   or previous[k].generation != roster[k].generation for k in shared)):
                        self._counters["roster_changes"] += 1
                    if any(previous[k].overflow != roster[k].overflow for k in shared):
                        self._counters["overflow_changes"] += 1
                    if any(previous[k].crashes != roster[k].crashes for k in shared):
                        self._counters["crash_changes"] += 1
                self._previous = roster
            return {**row, **self._counters}

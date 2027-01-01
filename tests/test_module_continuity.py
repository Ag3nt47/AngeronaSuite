"""Real worker generations, synthetic pressure, no host collection."""
from __future__ import annotations

from contextlib import contextmanager
import json
import threading
from types import SimpleNamespace

import pytest

from angerona.core.eventbus import EventBus
from angerona.core.module_base import BaseModule
from angerona.core.module_continuity import MAX_MODULES, complete
from angerona.core.module_manager import ModuleManager
from angerona.core.runtime_metrics import MODULE_SCHEMA, SCHEMA, RuntimeMetrics, validate_metrics
from tools.run_soak import _MetricsContinuity, _ContinuityError


class _Probe(BaseModule):
    def __init__(self, name):
        super().__init__()
        self.name = name

    def run(self):
        self.sleep(600)


@pytest.fixture
def graph():
    config = SimpleNamespace(module_states={}, eco_mode=False)
    manager = ModuleManager(EventBus(), config, target_platform="windows")
    manager._runtime_active = True
    worker = _Probe("private-worker")
    worker.bind(manager.bus)
    manager.modules[worker.name] = worker
    metrics = RuntimeMetrics(gui=False, manager=manager,
                             extra_queues={"inbox": lambda: dict(depth=0, capacity=3, dropped=0)})
    try:
        worker.start()
        assert worker.wait_for_first_cycle(3)
        yield manager, worker, metrics
    finally:
        manager.stop_all()
        for thread in (worker._thread, worker._restart_waiter):
            if thread is not None:
                thread.join(3)
                assert not thread.is_alive()


def _read(metrics):
    value = metrics.snapshot()
    validate_metrics(value, pid=metrics.pid, process_started_at=metrics.process_started_at)
    return value["module_health"]


def test_aggregate_is_private_and_disabled_and_chill_are_not_worker_failures(graph):
    manager, worker, metrics = graph
    worker.set_health(55, "private-path-pressure")
    manager.modules["disabled"] = _Probe("disabled")
    manager.config.module_states["disabled"] = False
    held = _Probe("AI Triage (Ollama)")
    manager.modules[held.name] = held
    manager.config.runtime_chill_active = True
    value = metrics.snapshot()
    assert value["schema"] == MODULE_SCHEMA
    row = value["module_health"]
    assert row["excluded"] == row["held"] == row["degraded"] == 1
    assert complete(row)
    assert "private-" not in json.dumps(value) and held.name not in json.dumps(value)
    assert worker.lifecycle_generation == 1 and held.lifecycle_generation == 0


@pytest.mark.parametrize("state", ["failed", "stalled", "starting", "recovering", "unknown"])
def test_a_single_bad_worker_does_not_hide_its_live_peer(graph, state, monkeypatch):
    manager, worker, metrics = graph
    peer = _Probe("private-peer")
    manager.modules[peer.name] = peer
    if state == "unknown":
        def unavailable():
            raise RuntimeError("private-error")
        monkeypatch.setattr(peer, "try_watchdog_snapshot", unavailable)
    else:
        snapshot = worker.try_watchdog_snapshot()
        snapshot.update({
            "failed": {"thread_alive": False},
            "stalled": {"watchdog_deadline_missed": True},
            "starting": {"first_cycle_complete": False},
            "recovering": {"restart_pending": True},
        }[state])
        monkeypatch.setattr(peer, "try_watchdog_snapshot", lambda: snapshot)
    row = _read(metrics)
    assert row["ready"] == row[state] == row["incomplete_observations"] == 1
    assert not complete(row)
    assert "private-" not in json.dumps(row)


@contextmanager
def _held(lock):
    ready, release = threading.Event(), threading.Event()

    def block():
        with lock:
            ready.set()
            release.wait(5)

    holder = threading.Thread(target=block)
    holder.start()
    try:
        assert ready.wait(3)
        yield release
    finally:
        release.set()
        holder.join(3)
        assert not holder.is_alive()


@pytest.mark.parametrize("field", ["_module_control_lock", "_cycle_lock", "_health_lock", "_lifecycle_lock"])
def test_contention_is_a_gap_even_if_worker_recovers_between_file_reads(graph, field):
    manager, worker, metrics = graph
    tracker = _MetricsContinuity(require_modules=True)
    tracker._observe_modules(_read(metrics))
    lock = getattr(manager if field == "_module_control_lock" else worker, field)
    with _held(lock):
        gap = _read(metrics)
        assert not complete(gap)
        assert gap["unknown"] == 1 or not gap["inventory_available"]
    restored = _read(metrics)
    assert complete(restored) and restored["roster_changes"] == 0
    with pytest.raises(_ContinuityError):
        tracker._observe_modules(restored)
    assert "Worker readiness gap" in tracker.module_report()["issues"]


def test_fast_worker_replacement_is_visible_without_a_failed_poll(graph):
    _, worker, metrics = graph
    tracker = _MetricsContinuity(require_modules=True)
    tracker._observe_modules(_read(metrics))
    first = worker._thread
    worker.stop()
    first.join(3)
    assert not first.is_alive()
    worker.start()
    assert worker.wait_for_first_cycle(3)
    second = _read(metrics)
    assert complete(second) and second["roster_changes"] == 1
    with pytest.raises(_ContinuityError):
        tracker._observe_modules(second)
    assert tracker.module_report()["issues"] == ["Active workers or generations changed"]


def test_overflow_is_sticky_even_after_another_healthy_sample(graph):
    _, worker, metrics = graph
    tracker = _MetricsContinuity(require_modules=True)
    tracker._observe_modules(_read(metrics))
    worker._bus_overflow_count += 1
    assert _read(metrics)["overflow_changes"] == 1
    with pytest.raises(_ContinuityError):
        tracker._observe_modules(_read(metrics))
    assert tracker.module_report()["counter_deltas"]["overflow_changes"] == 1


@pytest.mark.parametrize("state", ["empty", "paused", "stopped", "over-limit", "off"])
def test_no_active_inventory_is_not_a_continuity_pass(graph, state):
    manager, worker, metrics = graph
    if state == "empty":
        manager.modules.clear()
    if state == "off":
        manager.config.module_states[worker.name] = False
    if state == "paused":
        manager._ugcap_paused = True
    if state == "stopped":
        manager.fence_module_startup()
    if state == "over-limit":
        manager.modules.update({f"private-{i}": worker for i in range(MAX_MODULES)})
    try:
        assert not complete(_read(metrics))
    finally:
        manager.modules = {worker.name: worker}


@pytest.mark.parametrize("change", [
    lambda value: value.update(schema=SCHEMA),
    lambda value: value.pop("module_health"),
    lambda value: value["module_health"].update(unknown=True),
    lambda value: value["module_health"].update(ready=-1),
    lambda value: value["module_health"].update(ready=MAX_MODULES + 1),
    lambda value: value["module_health"].update(roster_changes=1.5),
    lambda value: value["module_health"].update(name="private-name"),
    lambda value: value["module_health"].update(inventory_available=False),
    lambda value: value["module_health"].update(ready=0),
])
def test_malformed_or_downgraded_projection_rejected(graph, change):
    _, _, metrics = graph
    value = metrics.snapshot()
    change(value)
    with pytest.raises(ValueError):
        validate_metrics(value, pid=metrics.pid, process_started_at=metrics.process_started_at)


def test_same_generation_crash_detected_even_when_retry_finishes_between_polls(graph, monkeypatch):
    from angerona.core import module_base
    manager, _, metrics = graph
    proceed, recovered = threading.Event(), threading.Event()

    class Retry(_Probe):
        def run(self):
            if not proceed.is_set():
                self.mark_cycle_complete()
                if proceed.wait(5):
                    raise RuntimeError("private failure detail")
                return
            self.set_health(100)
            self.mark_cycle_complete()
            recovered.set()
            self.sleep(600)

    monkeypatch.setattr(module_base, "_RESTART_DELAYS", (0, 0))
    retry = Retry("private-retry")
    retry.bind(manager.bus)
    manager.modules[retry.name] = retry
    tracker = _MetricsContinuity(require_modules=True)
    try:
        retry.start()
        assert retry.wait_for_first_cycle(3)
        tracker._observe_modules(_read(metrics))
        proceed.set()
        assert recovered.wait(3)
        row = _read(metrics)
        assert row["ready"] == 2 and row["roster_changes"] == 0
        assert row["crash_changes"] == 1
        with pytest.raises(_ContinuityError):
            tracker._observe_modules(row)
        assert tracker.module_report()["issues"] == ["Worker crash counter changed"]
        assert "private" not in json.dumps(tracker.module_report())
    finally:
        proceed.set()
        retry.stop()
        retry._thread.join(3)
        assert not retry._thread.is_alive()

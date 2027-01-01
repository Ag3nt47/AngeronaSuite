"""Exercise real worker threads and watchdog sweeps with inert local modules."""
from __future__ import annotations

import threading
import time
from types import SimpleNamespace

import pytest

from angerona.core import module_base
from angerona.core.eventbus import EventBus, Severity
from angerona.core.module_base import BaseModule
from angerona.core.module_manager import ModuleManager
from angerona.modules import watchdog_monitor
from angerona.modules.watchdog_monitor import WatchdogMonitor


class _Worker(BaseModule):
    name = "Recovery fixture"
    _RESTART_JOIN_TIMEOUT = 0.0

    def __init__(self):
        super().__init__()
        self.crash = False
        self.release = threading.Event()
        self.runs = []
        self.snapshots = []

    def _write_crash_snapshot(self, exc, tb):
        # Exercise the wrapper's terminal path without collecting host data.
        self.snapshots.append(self.lifecycle_generation)
        return "held_busy"

    def run(self):
        generation = self.lifecycle_generation
        self.runs.append(generation)
        if self.crash:
            raise RuntimeError("inert worker failure")
        if generation == 1:
            self.mark_cycle_complete()
            # Model an operation that cannot react to cancellation until return.
            self.release.wait(30)
        else:
            self.sleep(600)


class _Peer(BaseModule):
    name = "Unrelated fixture"

    def __init__(self):
        super().__init__()
        self.request = threading.Event()
        self.reply = threading.Event()

    def run(self):
        self.mark_cycle_complete(interval_seconds=600)
        while not self.stopping:
            if self.request.wait(0.05):
                self.request.clear()
                self.emit("inert heartbeat")
                self.mark_cycle_complete(interval_seconds=600)
                self.reply.set()

    def check_progress(self):
        self.reply.clear()
        self.request.set()
        assert self.reply.wait(3)
        assert self.lifecycle_generation == 1 and self._thread.is_alive()
        assert self._bus.recent(1)[0].module == self.name


def _join(thread):
    thread.join(3)
    assert not thread.is_alive()


@pytest.fixture
def rig(monkeypatch):
    # Drive only the lifecycle clock. Thread scheduling and joins stay real.
    clock = SimpleNamespace(now=1000.0, time=time.time)
    clock.monotonic = lambda: clock.now
    monkeypatch.setattr(module_base, "time", clock)
    monkeypatch.setattr(watchdog_monitor, "time", clock)
    bus = EventBus()
    config = SimpleNamespace(module_states={}, save=lambda: None, eco_mode=False)
    manager = ModuleManager(bus, config, target_platform="windows")
    worker, peer = _Worker(), _Peer()
    for module in (worker, peer):
        module.bind(bus)
        manager.modules[module.name] = module
    watchdog = WatchdogMonitor()
    watchdog.bind(bus)
    watchdog.bind_manager(manager)
    try:
        manager.set_enabled(peer.name, True)
        assert peer.wait_for_first_cycle(3)
        yield manager, watchdog, worker, peer, clock
    finally:
        manager.stop_all()
        worker.release.set()
        for module in (worker, peer):
            for thread in (module._thread, module._restart_waiter):
                if thread is not None:
                    _join(thread)


@pytest.mark.parametrize("action", ["recover", "disable", "stop", "fence"])
def test_stalled_generation_has_one_waiter_and_honors_later_stop(rig, action):
    manager, watchdog, worker, peer, clock = rig
    manager.set_enabled(worker.name, True)
    assert worker.wait_for_first_cycle(3)
    first = worker._thread
    clock.now += worker.watchdog_work_budget_seconds + 1
    watchdog._sweep()
    waiter = worker._restart_waiter
    assert waiter is not None and waiter.is_alive()
    assert first.is_alive() and worker.stopping
    assert worker.status == "restarting" and worker.runs == [1]
    peer.check_progress()
    # A second eligible sweep cannot run a replacement beside the old thread.
    clock.now += watchdog.RESTART_BACKOFF_SECONDS[0]
    watchdog._sweep()
    assert worker._restart_waiter is waiter and worker._thread is first
    assert worker.runs == [1]
    if action == "disable":
        manager.set_enabled(worker.name, False)
    elif action == "stop":
        manager.stop_all()
    elif action == "fence":
        manager.fence_module_startup()
    worker.release.set()
    _join(first)
    _join(waiter)
    assert not manager.restart_faulted_module_generation(worker.name, worker, 1)
    if action == "recover":
        assert worker.wait_for_first_cycle(3)
        assert worker.runs == [1, 2] and worker._thread.is_alive()
        watchdog._sweep()
        assert watchdog.health == 85
        clock.now += watchdog.STABILITY_RESET_SECONDS
        watchdog._sweep()
        assert worker.name not in watchdog._restart_state
        assert watchdog.health == 100
        peer.check_progress()
    else:
        assert worker.lifecycle_generation == 1 and worker.runs == [1]
        assert not worker._thread.is_alive()
        if action == "disable":
            peer.check_progress()


def test_stop_fence_does_not_wait_on_a_stalled_module_lock(rig):
    manager, watchdog, worker, peer, clock = rig
    manager.set_enabled(worker.name, True)
    assert worker.wait_for_first_cycle(3)
    clock.now += worker.watchdog_work_budget_seconds + 1
    watchdog._sweep()
    waiter = worker._restart_waiter
    assert waiter is not None and waiter.is_alive()
    # Some workers hold the lifecycle lock across a host operation. STOP
    # must still be able to close pending starts before the operation ends.
    fence = threading.Thread(target=manager.fence_module_startup)
    try:
        with worker._lifecycle_lock:
            fence.start()
            _join(fence)
            assert manager._shutdown and peer._thread.is_alive()
    finally:
        _join(fence)
    worker.release.set()
    _join(waiter)
    assert worker._restart_request is None and worker.status == "stopped"
    assert worker.runs == [1]


def test_watchdog_releases_manager_if_retiring_worker_reclaims_lifecycle_lock(rig, monkeypatch):
    manager, watchdog, worker, peer, clock = rig
    manager.set_enabled(worker.name, True)
    assert worker.wait_for_first_cycle(3)
    clock.now += worker.watchdog_work_budget_seconds + 1
    first = worker._thread
    original_join = first.join
    joining, locked, release = threading.Event(), threading.Event(), threading.Event()

    def hold_during_retirement():
        if joining.wait(3):
            with worker._lifecycle_lock:
                locked.set()
                release.wait(6)

    def observe_join(timeout=None):
        joining.set()
        assert locked.wait(3)
        original_join(timeout)

    holder = threading.Thread(target=hold_during_retirement)
    sweep = threading.Thread(target=watchdog._sweep)
    monkeypatch.setattr(first, "join", observe_join)
    holder.start()
    sweep.start()
    try:
        assert locked.wait(3)
        sweep.join(2)
        assert not sweep.is_alive(), "watchdog blocked on a second lifecycle lock acquisition"
        manager.fence_module_startup()
        assert manager._shutdown and peer._thread.is_alive()
    finally:
        release.set()
        _join(holder)
        _join(sweep)
        waiter = worker._restart_waiter
        worker.release.set()
        if waiter is not None:
            _join(waiter)
    assert worker.runs == [1]


def test_terminal_crashes_obey_cooldown_budget_and_explicit_reenable(rig, monkeypatch):
    manager, watchdog, worker, peer, clock = rig
    # Skip only the worker's local delays. Leave both retry budgets intact.
    monkeypatch.setattr(module_base, "_RESTART_DELAYS", (0, 0, 0))
    worker.crash = True
    manager.set_enabled(worker.name, True)
    _join(worker._thread)
    for attempt in range(1, watchdog.MAX_RESTARTS + 1):
        assert worker.status == "error" and not worker.first_cycle_complete
        if attempt > 1:
            clock.now += watchdog.RESTART_BACKOFF_SECONDS[attempt - 2] - 0.5
            watchdog._sweep()
            assert worker.lifecycle_generation == attempt
            assert watchdog.health == 45
            clock.now += 0.5
        watchdog._sweep()
        _join(worker._thread)
        assert worker.lifecycle_generation == attempt + 1
        assert watchdog.health == 55
        peer.check_progress()

    for _ in range(2):
        clock.now += watchdog.RESTART_BACKOFF_SECONDS[-1]
        watchdog._sweep()
        assert watchdog.health == 20
    assert worker.snapshots == [1, 2, 3, 4]
    assert worker.runs == [g for g in worker.snapshots for _ in range(3)]
    events = [e for e in manager.bus.recent(100) if e.module == watchdog.name]
    assert [e.details["finding_code"] for e in events] == [
        "watchdog.restart.exhausted", *(["watchdog.restart.accepted"] * 3),
    ]
    assert events[0].severity == Severity.CRITICAL
    assert events[0].details["response_authorized"] is False
    manager.set_enabled(worker.name, False)
    watchdog._sweep()
    assert worker.name not in watchdog._restart_state
    worker.crash = False
    manager.set_enabled(worker.name, True)
    assert worker.wait_for_first_cycle(3)
    assert worker.lifecycle_generation == 5
    assert not manager.restart_faulted_module_generation(worker.name, worker, 4)
    peer.check_progress()


def test_disable_interrupts_local_retry_without_watchdog_restart(rig, monkeypatch):
    manager, watchdog, worker, peer, _ = rig
    # Hold the real interruptible retry until the manager signals cancellation.
    monkeypatch.setattr(module_base, "_RESTART_DELAYS", (600, 600, 600))
    crashed = threading.Event()

    def observe(event):
        if event.module == worker.name and event.severity == Severity.HIGH:
            crashed.set()

    manager.bus.subscribe(observe)
    worker.crash = True
    manager.set_enabled(worker.name, True)
    assert crashed.wait(3) and worker.status == "restarting"
    watchdog._sweep()
    assert worker.name not in watchdog._restart_state
    manager.set_enabled(worker.name, False)
    _join(worker._thread)
    watchdog._sweep()
    assert worker.status == "stopped"
    assert worker.runs == [1] and not worker.snapshots
    assert worker._restart_waiter is None
    peer.check_progress()


def test_one_long_retirement_cannot_consume_the_next_workers_retry_budget(rig):
    manager, watchdog, worker, peer, clock = rig
    manager.set_enabled(worker.name, True)
    assert worker.wait_for_first_cycle(3)
    clock.now += worker.watchdog_work_budget_seconds + 1
    watchdog._sweep()
    waiter = worker._restart_waiter
    assert waiter is not None
    serial = worker._lifecycle_serial
    for interval in (8, 30, 120, 300, 300):
        clock.now += interval
        peer.check_progress()
        watchdog._sweep()
        assert worker._restart_waiter is waiter
        assert worker._lifecycle_serial == serial
        assert watchdog._restart_state[worker.name].attempts == 1
    assert worker.try_watchdog_snapshot()["restart_pending"] is True
    assert not manager.restart_faulted_module_generation(worker.name, worker, 1)
    assert worker.runs == [1]
    assert watchdog.health == 20 and "retirement" in watchdog.health_note
    events = [e for e in manager.bus.recent(100) if e.module == watchdog.name]
    assert [e.details["finding_code"] for e in events] == [
        "watchdog.restart.retirement_stalled", "watchdog.restart.accepted",
    ]
    assert events[0].severity == Severity.CRITICAL
    assert events[0].details["response_authorized"] is False
    peer.check_progress()
    worker.release.set()
    _join(waiter)
    assert worker.wait_for_first_cycle(3)
    assert worker.try_watchdog_snapshot()["restart_pending"] is False
    watchdog._sweep()
    assert watchdog.health == 85
    # The next actual failure can still use attempt two.
    with worker._cycle_lock:
        worker._watchdog_deadline_at = clock.now - 1
    watchdog._sweep()
    assert watchdog._restart_state[worker.name].attempts == 2
    with worker._lifecycle_lock:
        waiter = worker._restart_waiter
    if waiter is not None:
        _join(waiter)
    assert worker.wait_for_first_cycle(3)
    assert worker.runs == [1, 2, 3]


def test_waiter_admission_failure_is_visible_and_retryable(rig, monkeypatch):
    manager, watchdog, worker, peer, clock = rig
    manager.set_enabled(worker.name, True)
    assert worker.wait_for_first_cycle(3)
    start = threading.Thread.start

    def refuse_waiter(thread):
        if thread.name == f"{worker.name}-restart":
            raise RuntimeError("private host details")
        return start(thread)

    clock.now += worker.watchdog_work_budget_seconds + 1
    with monkeypatch.context() as patch:
        patch.setattr(threading.Thread, "start", refuse_waiter)
        watchdog._sweep()
    assert worker.status == "error" and worker.health == 0
    assert "RuntimeError" in worker.last_error and "private" not in worker.last_error
    assert worker._restart_waiter is None and worker._restart_request is None
    assert worker.stopping
    peer.check_progress()
    worker.release.set()
    _join(worker._thread)
    watchdog._sweep()
    assert worker.runs == [1]  # rejected admission still observes backoff
    clock.now += watchdog.RESTART_BACKOFF_SECONDS[0]
    watchdog._sweep()
    assert worker.wait_for_first_cycle(3)
    assert worker.runs == [1, 2]


def test_superseded_waiter_cannot_strand_a_newer_retirement(rig, monkeypatch):
    manager, _, worker, peer, _ = rig
    release_second = threading.Event()
    original_run = worker.run

    def block_second():
        if worker.lifecycle_generation == 2:
            worker.runs.append(2)
            worker.mark_cycle_complete()
            release_second.wait(10)
        else:
            original_run()

    monkeypatch.setattr(worker, "run", block_second)
    manager.set_enabled(worker.name, True)
    assert worker.wait_for_first_cycle(3)
    try:
        with worker._lifecycle_lock:
            assert worker.restart_if_generation(1)
            retiring = worker._restart_waiter
            worker.release.set()
            _join(worker._thread)
            # Hold back the first waiter until a new start and restart have
            # both arrived. Its first target is dead but the second is live.
            worker.start()
            assert worker.wait_for_first_cycle(3)
            assert worker.restart_if_generation(2)
            assert worker.runs == [1, 2]
            assert worker._restart_waiter is retiring
        release_second.set()
        _join(retiring)
        assert worker.lifecycle_generation == 3
        assert worker.wait_for_first_cycle(3)
        assert worker.runs == [1, 2, 3]
        assert worker._restart_request is None and worker._restart_waiter is None
        peer.check_progress()
    finally:
        release_second.set()


@pytest.mark.parametrize("field,value", [
    ("status", "restarting"), ("status", "stopped"),
    ("first_cycle_complete", False), ("lifecycle_generation", 3), ("crash_count", 1),
])
def test_retry_debt_needs_one_stable_live_generation(rig, monkeypatch, field, value):
    manager, watchdog, worker, _, clock = rig
    manager.set_enabled(worker.name, True)
    assert worker.wait_for_first_cycle(3)
    state = watchdog_monitor._RestartState(id(worker), attempts=1)
    watchdog._restart_state[worker.name] = state
    sample = worker.try_watchdog_snapshot()
    monkeypatch.setattr(worker, "try_watchdog_snapshot", lambda: sample)
    watchdog._sweep()
    assert state.stable_since == clock.now
    clock.now += watchdog.STABILITY_RESET_SECONDS
    sample[field] = value
    watchdog._sweep()
    assert watchdog._restart_state[worker.name].attempts == 1
    assert watchdog.health < 100
    assert worker.runs == [1]


@pytest.mark.parametrize("lock_name", ["_lifecycle_lock", "_cycle_lock", "_health_lock"])
def test_contended_worker_does_not_block_sample_or_fault_admission(rig, lock_name):
    manager, watchdog, worker, peer, clock = rig
    manager.set_enabled(worker.name, True)
    assert worker.wait_for_first_cycle(3)
    clock.now += worker.watchdog_work_budget_seconds + 1
    stop = worker.generation_stop_event()
    results = []

    def observe():
        results.append(worker.try_watchdog_snapshot())
        results.append(manager.restart_faulted_module_generation(worker.name, worker, 1))
        watchdog._sweep()

    observer = threading.Thread(target=observe)
    try:
        with getattr(worker, lock_name):
            observer.start()
            _join(observer)
            assert results == [None, False]
            assert not stop.is_set() and worker.runs == [1]
            assert watchdog.health == 60
            peer.check_progress()
    finally:
        _join(observer)
    # Re-enter from a thread other than the observer. Reentrant locks
    # would mask an incomplete release if checked by the original owner.
    assert worker.try_watchdog_snapshot()["watchdog_deadline_missed"] is True
    watchdog._sweep()
    assert stop.is_set() and worker._restart_waiter is not None


@pytest.mark.parametrize("method", ["construct", "start"])
def test_failed_deferred_worker_launch_remains_retryable(rig, monkeypatch, method):
    manager, watchdog, worker, peer, clock = rig
    manager.set_enabled(worker.name, True)
    assert worker.wait_for_first_cycle(3)
    clock.now += worker.watchdog_work_budget_seconds + 1
    watchdog._sweep()
    waiter = worker._restart_waiter
    unhandled = []
    original_hook = threading.excepthook
    original_init, original_start = threading.Thread.__init__, threading.Thread.start

    def record_unhandled(args):
        if args.thread is waiter:
            unhandled.append(args.exc_type)
        else:
            original_hook(args)

    def refuse_construction(thread, *args, **kwargs):
        if kwargs.get("name") == worker.name:
            raise RuntimeError("private host details")
        original_init(thread, *args, **kwargs)

    def refuse_start(thread):
        if thread.name == worker.name:
            raise RuntimeError("private host details")
        return original_start(thread)

    with monkeypatch.context() as patch:
        patch.setattr(threading, "excepthook", record_unhandled)
        if method == "construct":
            patch.setattr(threading.Thread, "__init__", refuse_construction)
        else:
            patch.setattr(threading.Thread, "start", refuse_start)
        worker.release.set()
        _join(waiter)
    assert unhandled == []
    assert worker.lifecycle_generation == 2 and worker.status == "error"
    assert worker.health == 0 and "private" not in worker.last_error
    assert worker._restart_waiter is None and worker._restart_request is None
    assert not worker.first_cycle_complete
    watchdog._sweep()
    assert worker.runs == [1]
    peer.check_progress()
    clock.now += watchdog.RESTART_BACKOFF_SECONDS[0]
    watchdog._sweep()
    assert worker.wait_for_first_cycle(3)
    assert worker.runs == [1, 3]


def test_first_worker_construction_failure_has_recoverable_generation(rig, monkeypatch):
    manager, watchdog, worker, peer, _ = rig
    assert not manager.restart_faulted_module_generation(worker.name, worker, 0)
    original_init = threading.Thread.__init__

    def refuse_construction(thread, *args, **kwargs):
        if kwargs.get("name") == worker.name:
            raise RuntimeError("inert refusal")
        original_init(thread, *args, **kwargs)

    with monkeypatch.context() as patch:
        patch.setattr(threading.Thread, "__init__", refuse_construction)
        with pytest.raises(RuntimeError, match="inert refusal"):
            manager.set_enabled(worker.name, True)
    assert worker._thread is None
    assert worker.lifecycle_generation == 1 and worker.status == "error"
    watchdog._sweep()
    assert worker.wait_for_first_cycle(3)
    assert worker.runs == [2]
    peer.check_progress()


def test_failed_watchdog_notice_does_not_skip_later_workers(rig, monkeypatch):
    manager, watchdog, worker, peer, clock = rig
    manager.set_enabled(worker.name, True)
    assert worker.wait_for_first_cycle(3)
    with peer._cycle_lock:
        peer._watchdog_deadline_at = clock.now - 1
    clock.now += worker.watchdog_work_budget_seconds + 1
    attempts = []

    def record_attempt(name, module, generation):
        attempts.append((name, generation))
        return True

    def reject_notice(*args, **kwargs):
        raise RuntimeError("private delivery failure")

    monkeypatch.setattr(manager, "restart_faulted_module_generation", record_attempt)
    monkeypatch.setattr(watchdog, "emit", reject_notice)
    watchdog._sweep()
    assert attempts == [(worker.name, 1), (peer.name, 1)]
    assert "2 recovery alert delivery failure" in watchdog.health_note
    assert "RuntimeError" in watchdog.last_error and "private" not in watchdog.last_error
    watchdog._sweep()
    assert len(attempts) == 2  # neither failure bypasses backoff
    peer.check_progress()

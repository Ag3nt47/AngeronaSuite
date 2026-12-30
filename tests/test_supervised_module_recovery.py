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

"""Inert worker generations, failed callbacks and simulated clock transitions."""
from __future__ import annotations

import threading
from types import SimpleNamespace

import pytest

from angerona.core import module_base
from angerona.core.eventbus import EventBus
from angerona.core.module_base import BaseModule
from angerona.core.module_manager import ModuleManager
from angerona.modules.watchdog_monitor import WatchdogMonitor, _RestartState


class _Probe(BaseModule):
    def __init__(self, name):
        super().__init__()
        self.name = name

    def run(self):
        self.mark_cycle_complete()
        self.generation_stop_event().wait(5.0)


def _manager(*modules):
    bus = EventBus()
    manager = ModuleManager(bus, SimpleNamespace(module_states={}), target_platform="windows")
    for mod in modules:
        mod.bind(bus)
        manager.modules[mod.name] = mod
    return manager


@pytest.mark.parametrize("failure", ["snapshot", "generation", "policy"])
def test_bad_sample_cannot_starve_later_recovery(failure):
    broken = _Probe("broken")
    sibling = _Probe("sibling")
    manager = _manager(broken, sibling)
    watchdog = WatchdogMonitor()
    watchdog.bind_manager(manager)

    def fail():
        raise RuntimeError("inert adapter failure")

    if failure == "policy":
        manager.is_enabled = lambda name: fail() if name == broken.name else True
    elif failure == "snapshot":
        broken.try_watchdog_snapshot = fail
    else:
        broken.try_watchdog_snapshot = lambda: {"status": "error", "lifecycle_generation": None}
    debt = _RestartState(id(broken), attempts=1, stable_since=1.0)
    watchdog._restart_state[broken.name] = debt
    sibling.status = "error"
    attempts = []
    manager.restart_faulted_module_generation = lambda *args: attempts.append(args) or True
    watchdog._sweep()
    assert attempts == [(sibling.name, sibling, sibling.lifecycle_generation)]
    assert watchdog._restart_state[broken.name] is debt
    assert debt.attempts == 1 and debt.stable_since == 0
    assert "1 lifecycle sample(s) unavailable" in watchdog.health_note
    assert watchdog.health < 100


@pytest.mark.parametrize("invalid", [None, {"status": "running", "health": float("nan")}])
def test_inventory_keeps_other_modules_when_one_snapshot_is_unavailable(invalid):
    first, second = _Probe("first"), _Probe("second")
    manager = _manager(first, second)

    def snapshot():
        if invalid is None:
            raise RuntimeError("private diagnostic")
        return invalid

    first.operational_snapshot = snapshot
    first.status = "running"
    unavailable, healthy = manager.capability_inventory()
    assert unavailable["status"] == unavailable["operational"]["status"] == "unavailable"
    assert unavailable["health"] == unavailable["assurance_score"] == 0
    assert "lifecycle_generation" not in unavailable["operational"]
    assert "private diagnostic" not in str(unavailable)
    assert healthy["name"] == second.name
    assert healthy["operational"]["schema"] == "angerona.module-operational.v12"


def test_watchdog_self_test_does_not_replace_live_supervision(monkeypatch):
    watchdog = WatchdogMonitor()
    manager = _manager(_Probe("live"))
    watchdog.bind_manager(manager)
    watchdog.bind(manager.bus)
    watchdog.set_health(20, "real worker unavailable")
    debt = watchdog._restart_state
    sweep = WatchdogMonitor._sweep

    def inspect_during_probe(probe):
        assert watchdog._mgr is manager and watchdog._bus is manager.bus
        assert watchdog._restart_state is debt
        sweep(probe)

    monkeypatch.setattr(WatchdogMonitor, "_sweep", inspect_during_probe)
    assert watchdog.self_test()[0]
    assert watchdog.health == 20 and watchdog.health_note == "real worker unavailable"
    assert manager.bus.recent(10) == [] and not debt


def test_retry_budget_survives_faulting_diagnostics_and_backoff(monkeypatch):
    class BadError(Exception):
        def __str__(self):
            raise RuntimeError("cannot render")

    class Crashes(BaseModule):
        def run(self):
            raise BadError()

        def emit(self, *args, **kwargs):
            raise RuntimeError("inert delivery error")

    class Clock:
        now = 100.0
        waits = []

        def wait(self, timeout):
            self.waits.append(timeout)
            self.now += timeout
            # An intentional retry delay cannot be a missed deadline.
            assert module.operational_snapshot()["watchdog_deadline_missed"] is False
            return False

        def is_set(self):
            return False

    clock = Clock()
    monkeypatch.setattr(module_base, "time", SimpleNamespace(monotonic=lambda: clock.now))
    module = Crashes()
    module._thread = SimpleNamespace(is_alive=lambda: True)
    module._watchdog_deadline_at = clock.now + 1
    snapshots = []
    monkeypatch.setattr(module, "_write_crash_snapshot",
                        lambda exc, tb: snapshots.append((exc, tb)) or "held_busy")
    module._wrapped_run(0, clock, 0.0)
    assert clock.waits == [5, 30] and len(snapshots) == 1
    assert isinstance(snapshots[0][0], BadError) and "BadError" in module.last_error
    assert module._crash_count == 3 and module.status == "error"
    assert module.health == 0 and "delivery" in module.health_note
    assert not module.first_cycle_complete


def test_late_worker_failure_cannot_reverse_operator_stop():
    class LateFailure(BaseModule):
        def run(self):
            self.stop()
            raise RuntimeError("interrupted on teardown")

    module = LateFailure()
    module.start()
    module._thread.join(2.0)
    assert not module._thread.is_alive()
    assert module.status == "stopped"
    assert module.stopping and not module.first_cycle_complete


def test_refused_thread_start_leaves_recoverable_error_and_starts_siblings(monkeypatch):
    broken = _Probe("Network Monitor")
    sibling = _Probe("staged")
    manager = _manager(broken, sibling)
    start = module_base.threading.Thread.start

    def refuse_one(thread):
        if thread.name == broken.name:
            raise RuntimeError("inert start refusal")
        return start(thread)

    try:
        with monkeypatch.context() as patch:
            patch.setattr(module_base.threading.Thread, "start", refuse_one)
            manager.start_enabled(min_settle=0, cycle_timeout=1)
        assert sibling.first_cycle_complete
        assert broken.status == "error" and broken.health == 0
        assert not broken.first_cycle_complete
        assert manager.bus.recent(1)[0].details["finding_code"] == "module.lifecycle.start_failed"
        generation = broken.lifecycle_generation
        assert manager.restart_faulted_module_generation(broken.name, broken, generation)
        assert broken.lifecycle_generation == generation + 1
        assert broken.wait_for_first_cycle(2.0)
    finally:
        manager.stop_all()
        for mod in (broken, sibling):
            if mod._thread is not None and mod._thread.ident is not None:
                mod._thread.join(2.0)
                assert not mod._thread.is_alive()


def test_failed_stop_keeps_shutdown_incomplete_but_still_signals_siblings(monkeypatch):
    broken = _Probe("broken")
    sibling = _Probe("sibling")
    manager = _manager(broken, sibling)

    def fail():
        raise RuntimeError("inert stop refusal")

    closed = []
    monkeypatch.setattr(manager.bus, "close_mesh", lambda: closed.append(True))
    monkeypatch.setattr(broken, "stop", fail)
    with pytest.raises(RuntimeError, match="inert stop refusal"):
        manager.stop_all()
    assert manager._shutdown and sibling.stopping
    assert closed == [True]


def test_late_initial_queue_cannot_clear_stop_fence(monkeypatch):
    module = _Probe("staged")
    manager = _manager(module)
    starts = []
    monkeypatch.setattr(module, "start", lambda: starts.append(module.name))
    manager.fence_module_startup()
    generation = manager._control_generation
    assert manager.start_enabled(sequential_cycles=False, min_settle=0) == []
    assert starts == [] and manager._shutdown and not manager._runtime_active
    assert manager._control_generation == generation


def test_stop_interrupts_first_cycle_wait_without_marking_readiness():
    entered = threading.Event()
    first = _Probe("waiting")
    later = _Probe("later")
    manager = _manager(first, later)

    def stall():
        entered.set()
        first.generation_stop_event().wait(5.0)

    first.run = stall
    starter = threading.Thread(
        target=manager.start_enabled, kwargs={"cycle_timeout": 3, "min_settle": 0},
    )
    starter.start()
    try:
        assert entered.wait(2.0)
        manager.fence_module_startup()
        starter.join(1.0)
        assert not starter.is_alive(), "STOP blocked behind a first-cycle wait"
        assert not first.first_cycle_complete and first._thread.is_alive()
        assert not manager.bus.recent(1) and later._thread is None
    finally:
        manager.stop_all()
        starter.join(4.0)
        if first._thread is not None:
            first._thread.join(2.0)
            assert not first._thread.is_alive()
        assert not starter.is_alive()


def test_integrity_hold_cancels_pending_worker_retry():
    module = _Probe("held")
    manager = _manager(module)
    module.status = "restarting"
    module._restart_request = (module._lifecycle_serial, 0.0)
    result = manager.pause_for_ugcap("inert integrity hold")
    assert result["held"] == [module.name]
    assert module.stopping and module.status == "stopped"
    assert module._restart_request is None
    assert not manager.start_if_enabled(module)

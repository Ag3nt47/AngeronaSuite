"""Replay host load with a synthetic clock. No stress processes or live collectors."""
from __future__ import annotations

import threading
from collections import Counter
from types import SimpleNamespace

import pytest

from angerona.core import background_pacing as pacing
from angerona.core import perf_governor
from angerona.core.eventbus import EventBus, Severity
from angerona.core.module_base import BaseModule
from angerona.modules import resource_governor


class Clock:
    now = 100.0

    def __call__(self):
        return self.now


class Analytics(BaseModule):
    adaptive_throttle_allowed = True
    adaptive_throttle_max = 8.0


@pytest.mark.parametrize("cpu,ram,free", [
    (99, 40, 2048), (20, 96, 2048), (20, 60, 128),
    (float("nan"), 60, 128), (99, float("nan"), None),
])
def test_pressure_reaches_analytics_and_scans_even_without_process_cpu(monkeypatch, cpu, ram, free):
    clock = Clock()
    controller = pacing.BackgroundPacingController(clock=clock)
    monkeypatch.setattr(pacing, "_CONTROLLER", controller)
    governor = resource_governor.ResourceGovernor()
    analytics, sensor = Analytics(), BaseModule()
    analytics.status = sensor.status = "running"
    governor.bind_manager(SimpleNamespace(
        modules={"analytics": analytics, "sensor": sensor}, module_trust={},
    ))
    busy = (cpu, ram, free)
    # Same four-second sampler as the live governor. Pause in the dead band
    # and omit a reading before allowing a measured, gradual recovery.
    samples = [busy] * 4 + [(80, 60, 1024), (20, 60, 600), (None, 60, 2048)] + [(20, 60, 2048)] * 7
    index = -1
    calls = Counter()

    def process():
        if index < 2:
            raise OSError("process collector unavailable")
        return SimpleNamespace(cpu_percent=lambda interval: 0)

    def host_cpu(interval):
        assert interval is None
        calls["cpu"] += 1
        return 0 if index < 0 else samples[index][0]

    def memory():
        calls["memory"] += 1
        _, used, available = samples[index]
        return SimpleNamespace(percent=used, available=available and available * 1024 ** 2)

    monkeypatch.setattr(resource_governor, "psutil", SimpleNamespace(
        Process=process, cpu_count=lambda: 8, cpu_percent=host_cpu, virtual_memory=memory,
    ))
    levels, factors = [], []

    def tick(seconds):
        nonlocal index
        if index >= 0:
            levels.append(analytics._throttle)
            factors.append(controller.multiplier())
            assert sensor._throttle == 1
        index += 1
        clock.now += seconds
        if index == len(samples):
            governor.stop()

    monkeypatch.setattr(governor, "sleep", tick)
    governor.run()
    assert levels == [3, 5, 7, 8, 8, 8, 8, 7, 6, 5, 4, 3, 2, 1]
    assert factors[:4] == [2, 4, 8, 8]
    assert factors[-1] == 1
    assert calls == {"cpu": 1 + len(samples), "memory": len(samples)}
    assert governor._level == analytics._throttle == sensor._throttle == 1


def test_only_fresh_feedback_can_complete_recovery():
    clock = Clock()
    controller = pacing.BackgroundPacingController(clock=clock)
    for _ in range(3):
        controller.report_host(99)
        clock.now += 2
    controller.report_host(20)
    clock.now += controller.RECOVERY_SECONDS
    for _ in range(100):
        assert controller.multiplier() == 8
    controller.report_host(20)
    assert controller.multiplier() == 4
    clock.now += 2
    controller.report_host(99)
    assert controller.multiplier() == 8


@pytest.mark.parametrize("host", [
    pacing.HostLoad.from_values(99, 45, 2 * 1024 ** 3),
    pacing.HostLoad.from_values(20, 55, 128 * 1024 ** 2),
])
def test_same_work_yields_in_short_bursts_without_losing_evidence_or_stop(monkeypatch, host):
    def replay(sample):
        clock = Clock()
        controller = pacing.BackgroundPacingController(clock=clock)
        monkeypatch.setattr(pacing, "_CONTROLLER", controller)
        for _ in range(3):
            controller.report_load(sample)
            clock.now += 2
        worker = BaseModule()
        worker._thread = threading.current_thread()
        worker._run_context.routine_pacer = pacing.RoutineWorkPacer(controller, clock=clock)
        waits, delivered = [], []

        class Stop(threading.Event):
            def wait(self, timeout):
                waits.append(timeout)
                clock.now += timeout
                return self.is_set()

        worker._stop = Stop()
        bus = EventBus()
        bus.subscribe(lambda event: delivered.append(event.message))
        worker.bind(bus)
        started = clock.now
        for index in range(1, 129):
            clock.now += 0.002
            worker.emit(str(index), Severity.CRITICAL)
            assert delivered[-1] == str(index)
            assert worker.background_checkpoint(index, batch_size=32)
        assert delivered == [str(index) for index in range(1, 129)]
        worker._stop.set()
        assert not worker.background_checkpoint(129, batch_size=32)
        return clock.now - started, waits

    normal, ordinary_waits = replay(pacing.HostLoad.from_values(20, 50, 2 * 1024 ** 3))
    busy, paced_waits = replay(host)
    assert normal == pytest.approx(0.256)
    assert not ordinary_waits
    assert busy == pytest.approx(1.856)
    assert len(paced_waits) == 32 and max(paced_waits) <= 0.050


@pytest.mark.parametrize("sample", [
    {"cpu": 99, "ram": 20}, {"cpu": None, "ram": 60, "available": 128 * 1024 ** 2},
])
def test_system_pulse_load_reaches_default_and_opt_in_display_paths(monkeypatch, sample):
    from angerona.gui.responsiveness_monitor import ResponsivenessMonitor

    clock = Clock()
    controller = pacing.BackgroundPacingController(clock=clock)
    monkeypatch.setattr(pacing, "_CONTROLLER", controller)
    governor = perf_governor.PerfGovernor(enabled=True, clock=clock)
    monkeypatch.setattr(governor, "_default_vitals", lambda: pytest.fail("GUI sampled the OS"))
    window = SimpleNamespace(aria_governor=governor)
    monitor = SimpleNamespace(_closed=False, _controller=controller, parent=lambda: window)
    for _ in range(6):
        ResponsivenessMonitor.update_host_sample(monitor, sample)
        clock.now += 2
    assert governor.band == perf_governor.Band.CRITICAL
    assert controller.multiplier() == 8
    assert perf_governor.panel_refresh_stride(2000) == 3
    assert perf_governor.panel_refresh_stride(2000, governor) == 3
    assert perf_governor.panel_refresh_stride(30000, governor) == 1
    controller.set_enabled(False)
    assert perf_governor.panel_refresh_stride(2000) == 1
    assert perf_governor.panel_refresh_stride(2000, governor) == 3
    for _ in range(6):
        ResponsivenessMonitor.update_host_sample(monitor, {"cpu": 30, "ram": 40})
        clock.now += 2
    assert governor.band == perf_governor.Band.NOMINAL
    assert perf_governor.panel_refresh_stride(2000, governor) == 1


def test_failed_pulse_expires_without_masking_live_feedback(monkeypatch):
    from angerona.gui.responsiveness_monitor import ResponsivenessMonitor

    clock = Clock()
    controller = pacing.BackgroundPacingController(clock=clock)
    monkeypatch.setattr(pacing, "_CONTROLLER", controller)
    governor = perf_governor.PerfGovernor(enabled=True, clock=clock)
    window = SimpleNamespace(aria_governor=governor)
    monitor = SimpleNamespace(_closed=False, _controller=controller, parent=lambda: window)
    for _ in range(6):
        clock.now += 2
        ResponsivenessMonitor.update_host_sample(monitor, {"cpu": 99, "ram": 40})
    assert governor.profile().band == perf_governor.Band.CRITICAL

    # Only the heartbeat and Resource Governor keep providing usable data.
    for second in range(1, 29):
        clock.now += 1
        controller.report_ui(30)
        if second % 4 == 0:
            controller.report_load(pacing.HostLoad.from_values(20, 40))
        if second % 2 == 0:
            ResponsivenessMonitor.update_host_sample(monitor, {"error": "network unavailable"})
        if second <= controller.SIGNAL_TTL:
            assert governor.profile().band == perf_governor.Band.CRITICAL
        else:
            assert governor.profile().band == perf_governor.Band.NOMINAL
            assert perf_governor.panel_refresh_stride(2000, governor) == perf_governor.panel_refresh_stride(2000)
    assert perf_governor.panel_refresh_stride(2000, governor) == 1
    ResponsivenessMonitor.update_host_sample(monitor, {"cpu": 20, "ram": 40})
    assert perf_governor.panel_refresh_stride(2000, governor) == 1


@pytest.fixture
def run_dashboard(monkeypatch):
    from angerona.gui.main_window import MainWindow, _dashboard_refresh_plan

    clock = Clock()
    controller = pacing.BackgroundPacingController(clock=clock)
    monkeypatch.setattr(pacing, "_CONTROLLER", controller)

    def run(cpu, ticks=60):
        calls = Counter()
        card_ticks = []

        def panel(name):
            return SimpleNamespace(refresh=lambda: calls.update([name]))

        alerts = panel("alerts")
        window = SimpleNamespace(
            _usage_reconciler=SimpleNamespace(request=lambda: None),
            _quiet_chill_active=lambda: False,
            _current_refresh_plan=lambda: _dashboard_refresh_plan(False, visible=True, active=True),
            timer=SimpleNamespace(interval=lambda: 1000),
            status_strip=panel("status"), resource_strip=panel("resource"),
            red_swords=SimpleNamespace(set_active=lambda active: None),
            shark_engine=SimpleNamespace(is_running=False), red_team_engine=SimpleNamespace(is_running=False),
            _check_threat_animation=panel("security").refresh, _refresh_posture=panel("posture").refresh,
            modules_panel=panel("modules"), cards=panel("cards"), live_defense_activity=panel("live"),
            _orbital_view_active=lambda: False, _right_tabs=SimpleNamespace(currentWidget=lambda: alerts),
            alerts_panel=alerts, soar_panel=panel("receipts"), _write_flow_metrics_async=panel("flow").refresh,
        )
        for _ in range(3):
            controller.report_host(cpu)
            clock.now += 2
        for tick in range(1, ticks + 1):
            window._tick_count = tick
            if tick % 4 == 0:
                controller.report_host(cpu)
            MainWindow._refresh_body(window)
            if calls["cards"] > len(card_ticks):
                card_ticks.append(tick)
            clock.now += 1
        return calls, card_ticks

    return run


def test_full_dashboard_reduces_ordinary_snapshots_only(run_dashboard):
    normal, _ = run_dashboard(20)
    busy, _ = run_dashboard(99)
    for key in ("cards", "modules", "alerts"):
        assert (normal.pop(key), busy.pop(key)) == (30, 10)
    assert normal == busy
    assert busy["security"] == busy["status"] == 60
    assert busy["receipts"] == busy["live"] == 30


@pytest.mark.parametrize("third_stride", [2, 3])
def test_dashboard_counts_from_last_refresh_across_band_changes(monkeypatch, run_dashboard, third_stride):
    strides = iter([2, 2, third_stride, 3, 3, 2, 2])
    monkeypatch.setattr(perf_governor, "panel_refresh_stride", lambda *_: next(strides))
    calls, card_ticks = run_dashboard(20, ticks=14)
    assert card_ticks == [4, 10, 14]
    assert calls["receipts"] == calls["live"] == 7

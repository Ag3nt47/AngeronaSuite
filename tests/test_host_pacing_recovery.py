"""Deterministic routine pacing across gaps in host and GUI observations."""
from __future__ import annotations

import pytest

from angerona.core.background_pacing import BackgroundPacingController, HostLoad


MIB = 1024 ** 2


@pytest.fixture
def pacing():
    now = [100.0]
    controller = BackgroundPacingController(clock=lambda: now[0])
    for _ in range(3):
        now[0] += controller.STEP_SECONDS
        controller.report_load(HostLoad.from_values(20, 60, 128 * MIB))
    assert controller.multiplier() == 8
    return controller, now


@pytest.mark.parametrize("resume, expected", [
    pytest.param(lambda c: c.report_host(15), 1, id="quiet-cpu"),
    pytest.param(lambda c: c.report_host(99), 2, id="busy-cpu"),
    pytest.param(lambda c: c.report_memory(50), 1, id="quiet-ram"),
    pytest.param(lambda c: c.report_ui(30), 1, id="healthy-ui"),
    pytest.param(lambda c: c.begin_ui_monitoring(), 1, id="ui-warmup"),
])
def test_first_report_after_gap_does_not_revive_expired_pacing(pacing, resume, expected):
    controller, now = pacing
    now[0] += controller.SIGNAL_TTL + 1
    # No worker has read the multiplier during the gap.
    resume(controller)
    assert controller.multiplier() == expected


def test_percent_only_updates_neither_erase_nor_extend_recent_low_bytes(pacing):
    controller, now = pacing
    for _ in range(6):
        now[0] += 2
        controller.report_load(HostLoad.from_values(10, 30))
        assert controller.snapshot()["reason"] == "Host memory pressure"
        assert controller.multiplier() == 8
    now[0] += 1
    controller.report_memory(30)
    assert controller.snapshot()["reason"] == "Recovering"
    for expected in (4, 2, 1):
        now[0] += controller.RECOVERY_SECONDS
        controller.report_memory(30)
        assert controller.multiplier() == expected


def test_fresh_bytes_replace_previous_pressure_and_disable_forgets_it(pacing):
    controller, now = pacing
    controller.report_memory(40, 2048 * MIB)
    now[0] += controller.RECOVERY_SECONDS
    controller.report_memory(40)
    assert controller.multiplier() == 4
    controller.report_memory(40, 0)
    controller.set_enabled(False)
    controller.set_enabled(True)
    controller.report_memory(40)
    assert controller.multiplier() == 1


def test_invalid_direct_load_cannot_erase_or_extend_pressure(pacing):
    controller, now = pacing
    for _ in range(3):
        now[0] += 4
        controller.report_load(HostLoad(cpu=float("nan"), ram=20, available=-1))
        assert controller.snapshot()["reason"] == "Host memory pressure"
    now[0] += 1
    assert controller.multiplier() == 1
    assert controller.snapshot()["reason"] == "No recent pressure"


def test_expired_ram_does_not_erase_live_cpu_pressure(pacing):
    controller, now = pacing
    now[0] += controller.SIGNAL_TTL
    controller.report_host(99)
    now[0] += 1
    controller.report_memory(20)
    assert controller.snapshot()["reason"] == "Host CPU pressure"
    assert controller.multiplier() == 8


def test_expiry_preserves_frozen_ui_and_independent_operator_settings(pacing):
    controller, now = pacing
    controller.begin_ui_monitoring()
    controller.begin_priority_focus("a" * 32)
    controller.set_chill_active(True)
    now[0] += controller.SIGNAL_TTL + 1
    controller.report_host(20)
    assert controller.multiplier() == 8
    assert controller.snapshot()["reason"] == "UI responsiveness"
    now[0] += controller.UI_STALE_SECONDS
    controller.report_host(20)
    assert controller.multiplier() == 2
    assert controller.work_multiplier() == 10
    assert controller.end_priority_focus("a" * 32)
    assert controller.work_multiplier() == 8

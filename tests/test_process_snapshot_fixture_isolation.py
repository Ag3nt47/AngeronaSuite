"""Ordered regression for the real per-test process-inventory boundary."""
from __future__ import annotations

import time
from types import MappingProxyType

import pytest

from angerona.telemetry import sensors


def test_01_retirement_stays_fenced_for_the_rest_of_its_test(monkeypatch):
    provider = object()
    generation = sensors.configure_process_snapshot_provider(provider)
    monkeypatch.setattr(
        sensors, "_collect_process_snapshot",
        lambda: pytest.fail("retirement must not enable the local collector"),
    )

    assert sensors.retire_process_snapshot_provider(provider, generation=generation)
    receipt = sensors.process_snapshot(max_age=0)
    assert not receipt.complete
    assert "process snapshot provider retired" in receipt.error
    # Deliberately leave the production fence set. Only the next test's
    # isolation fixture may give its inert collector a fresh registration.


def test_02_next_test_can_collect_its_own_inert_process_inventory(monkeypatch):
    calls = []
    row = MappingProxyType({
        "pid": 123, "ppid": 1, "name": "fixture.exe", "exe": "fixture.exe",
        "cmdline": ("fixture.exe",), "create_time": 10.0,
    })
    expected = sensors.ProcessSnapshot((row,), time.time(), True, 1, 0)

    def collect():
        calls.append(True)
        return expected

    monkeypatch.setattr(sensors, "_collect_process_snapshot", collect)
    assert sensors.process_snapshot(max_age=0) is expected
    assert calls == [True]

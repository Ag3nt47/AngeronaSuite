"""Exercise macOS discovery and the actual cache worker with inert signed events."""
from __future__ import annotations

import json
import secrets
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

from angerona.core.eventbus import BusAuthority, Event, EventBus
from angerona.core.module_manager import ModuleManager
from angerona.core.platforms import availability_for, declared_platforms_from_source
from angerona.modules import flight_cache


def _bus(*, ring_size=500):
    bus = EventBus(ring_size=ring_size)
    bus.arm(BusAuthority(secrets.token_bytes(32)))
    return bus


def _module(bus, platform="macos"):
    module = flight_cache.register()
    module._angerona_platform_availability = availability_for(module, platform)
    module.bind(bus)
    return module


def _stop(module):
    module.stop()
    if module._thread is not None:
        module._thread.join(5)
        assert not module._thread.is_alive()


def test_mac_manager_discovers_and_runs_cache_without_pack_or_host_ledger(monkeypatch):
    monkeypatch.delenv("ANGERONA_EXTERNAL_MODULES", raising=False)
    name = flight_cache.FlightCacheModule.name
    config = SimpleNamespace(module_states={}, save=lambda: None)
    bus = _bus()
    manager = ModuleManager(bus, config, target_platform="darwin")
    manager.discover()
    module = manager.modules[name]
    assert not any(name in message or "flight_cache" in message for message in manager.discovery_errors)
    assert declared_platforms_from_source(Path(flight_cache.__file__)) == {"windows", "macos"}
    assert not availability_for(module, "linux").available
    assert module._angerona_contract.mode == "observe"
    assert module._angerona_contract.response_authority == module._angerona_contract.egress == "none"
    assert not manager.is_enabled(name)
    assert module._thread is None
    monkeypatch.setattr(flight_cache.FlightCache, "warm", lambda *_a, **_kw: pytest.fail("disk warm"))
    bus.publish(Event("fixture", "before", details={"items": [1, 2]}))
    try:
        # Only this module is started. No platform sensor or collector is run.
        manager.set_enabled(name, True)
        assert module.wait_for_first_cycle(5)
        assert module.health == 100
        assert module.recent()[0]["message"] == "before"
        assert not module._subscribed
        assert module.cache._db.execute("PRAGMA temp_store").fetchone()[0] == 2
        bus.publish(Event("fixture", "after", details={"items": [3]}))
        deadline = time.monotonic() + 5
        while module.cache.count() < 2 and time.monotonic() < deadline:
            time.sleep(0.01)
        assert [row["message"] for row in module.recent()] == ["after", "before"]
        assert json.loads(module.recent(1)[0]["details"]) == {"items": [3]}
        assert module.query("SELECT COUNT(*) AS n FROM events") == [{"n": 2}]
        with pytest.raises(ValueError, match="read-only"):
            module.query("DELETE FROM events")
        manager.set_enabled(name, False)
        module._thread.join(5)
        assert not module._thread.is_alive()
        assert module.recent() == []
        manager.set_enabled(name, True)
        assert module.wait_for_first_cycle(5)
        assert [row["message"] for row in module.recent()] == ["after", "before"]
    finally:
        _stop(module)


def test_mac_cache_rejects_changed_and_over_budget_rows_without_altering_originals():
    bus = _bus()
    bus.publish(Event("fixture", "altered", details={"items": [1]}))
    bus.recent(1)[0].details["items"].append(2)
    bus.publish(Event("fixture", "長" * 3000))
    bus.publish(Event("fixture", "oversized", details={"a": [0] * 513}))
    bus.publish(Event("fixture", "retained"))
    module = _module(bus)
    try:
        module.start()
        assert module.wait_for_first_cycle(5)
        assert [row["message"] for row in module.recent()] == ["retained"]
        assert module.health < 100 and "Rows skipped: 3" in module.health_note
        assert bus.revision() == 4 and len(bus.recent()) == 4
    finally:
        _stop(module)


def test_mac_cache_reports_unarmed_bus_and_retention_gaps():
    bus = EventBus()
    bus.publish(Event("fixture", "no signing authority", hmac_sig="a" * 64))
    module = _module(bus)
    try:
        module.start()
        assert module.wait_for_first_cycle(5)
        assert module.health == 0 and "unavailable" in module.health_note
        assert module.recent() == []
    finally:
        _stop(module)

    bus = _bus(ring_size=2)
    for i in range(4):
        bus.publish(Event("fixture", str(i)))
    module = _module(bus)
    try:
        module.start()
        assert module.wait_for_first_cycle(5)
        assert module.health < 100 and "Retention gaps: 1" in module.health_note
        assert [r["message"] for r in module.recent()] == ["3", "2"]
        assert bus.revision() == 4
        assert module.operational_snapshot()["event_overflow_count"] == 1
    finally:
        _stop(module)


def test_windows_retains_warm_and_live_subscription(monkeypatch, tmp_path):
    from angerona.core import config

    ledger = tmp_path / "inert.db"
    warmed = []
    monkeypatch.setattr(config, "Config", lambda: SimpleNamespace(db_path=ledger))

    def warm(_cache, path, limit):
        warmed.append((path, limit))
        return 0

    monkeypatch.setattr(flight_cache.FlightCache, "warm", warm)
    bus = _bus()
    module = _module(bus, "windows")
    try:
        module.start()
        assert module.wait_for_first_cycle(5)
        assert warmed == [(str(ledger), 2000)]
        bus.publish(Event("fixture", "on publisher"))
        assert module.recent(1)[0]["message"] == "on publisher"
    finally:
        _stop(module)

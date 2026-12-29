from __future__ import annotations

import json

from angerona.core.eventbus import EventBus
from angerona.modules import wlan_monitor
from angerona.modules.wlan_monitor import WLANMonitorModule, _WLANQuery


def _state(
    bssid: str,
    *,
    ssid: str = "Corp",
    authentication: str = "WPA3-Personal",
    cipher: str = "CCMP",
    signal: int = 50,
) -> dict[str, object]:
    return {
        "ssid": ssid,
        "bssid": bssid,
        "signal": signal,
        "radio": "802.11ax",
        "authentication": authentication,
        "cipher": cipher,
    }


def _runtime(tmp_path, monkeypatch):
    root = tmp_path / "runtime"
    root.mkdir()
    (root / "bus.key").write_text((b"w" * 32).hex(), encoding="ascii")
    monkeypatch.setattr(wlan_monitor, "data_dir", lambda: root)
    return root


def test_query_distinguishes_disconnect_from_collector_failure(monkeypatch) -> None:
    monkeypatch.setattr(
        wlan_monitor,
        "_netsh_interfaces",
        lambda *_args, **_kwargs: "    State : disconnected\n",
    )
    assert wlan_monitor._query_wlan().status == "disconnected"

    def fail(*_args, **_kwargs):
        raise OSError("netsh unavailable")

    monkeypatch.setattr(wlan_monitor, "_netsh_interfaces", fail)
    failed = wlan_monitor._query_wlan()
    assert failed.status == "error"
    assert "unavailable" in failed.reason


def test_disconnect_reconnect_to_unapproved_bssid_is_critical(
    tmp_path,
    monkeypatch,
) -> None:
    _runtime(tmp_path, monkeypatch)
    bus = EventBus()
    module = WLANMonitorModule()
    module.bind(bus)
    assert module._load_baseline() == "new"
    module._observe_query(_WLANQuery("connected", _state("AA:BB:CC:DD:EE:01")))
    assert module.approve_current_network()[0] is True

    module._observe_query(_WLANQuery("disconnected", None))
    assert module._last["bssid"] == "AA:BB:CC:DD:EE:01"
    module._observe_query(
        _WLANQuery("connected", _state("AA:BB:CC:DD:EE:99", signal=90))
    )

    findings = [event.details.get("finding_code") for event in bus.recent(50)]
    assert "wlan.identity.unapproved_bssid" in findings
    assert "wlan.identity.transition" in findings
    assert module.health == 25
    assert "unapproved BSSID" in module.health_note


def test_collector_failure_retains_last_identity_and_degrades_health() -> None:
    module = WLANMonitorModule()
    original = _state("AA:BB:CC:DD:EE:01")
    module._last = original

    module._observe_query(_WLANQuery("error", None, "access denied"))

    assert module._last is original
    assert module.health == 35
    assert "access denied" in module.health_note


def test_observation_never_auto_approves_a_new_network(tmp_path, monkeypatch) -> None:
    _runtime(tmp_path, monkeypatch)
    module = WLANMonitorModule()
    assert module._load_baseline() == "new"
    observation = _state("AA:BB:CC:DD:EE:01")

    module._observe_query(_WLANQuery("connected", observation))
    module._observe_query(_WLANQuery("connected", observation))

    assert module._baseline["networks"] == {}
    assert module.health == 65
    assert "not operator-approved" in module.health_note


def test_security_downgrade_on_approved_bssid_is_critical(tmp_path, monkeypatch) -> None:
    _runtime(tmp_path, monkeypatch)
    bus = EventBus()
    module = WLANMonitorModule()
    module.bind(bus)
    assert module._load_baseline() == "new"
    module._observe_query(_WLANQuery("connected", _state("AA:BB:CC:DD:EE:01")))
    assert module.approve_current_network()[0] is True

    downgraded = _state(
        "AA:BB:CC:DD:EE:01",
        authentication="Open",
        cipher="None",
    )
    module._observe_query(_WLANQuery("connected", downgraded))

    assert module.health == 25
    assert any(
        event.details.get("finding_code") == "wlan.security.changed"
        for event in bus.recent(20)
    )


def test_tampered_approved_baseline_is_not_overwritten(tmp_path, monkeypatch) -> None:
    _runtime(tmp_path, monkeypatch)
    module = WLANMonitorModule()
    assert module._load_baseline() == "new"
    module._observe_query(_WLANQuery("connected", _state("AA:BB:CC:DD:EE:01")))
    assert module.approve_current_network()[0] is True
    path = module._baseline_path()
    document = json.loads(path.read_text(encoding="utf-8"))
    document["networks"]["Corp"]["bssids"] = ["AA:BB:CC:DD:EE:99"]
    path.write_text(json.dumps(document), encoding="utf-8")

    attacked = WLANMonitorModule()
    assert attacked._load_baseline() == "invalid"
    attacked._observe_query(_WLANQuery("connected", _state("AA:BB:CC:DD:EE:99")))
    before = path.read_bytes()
    approved, reason = attacked.approve_current_network()

    assert approved is False
    assert "not writable" in reason
    assert path.read_bytes() == before


def test_disconnected_stale_and_failed_observations_cannot_be_approved(tmp_path, monkeypatch):
    _runtime(tmp_path, monkeypatch)
    module = WLANMonitorModule()
    assert module._load_baseline() == "new"
    query = _WLANQuery("connected", _state("AA:BB:CC:DD:EE:01"))
    for gap in (_WLANQuery("disconnected", None), _WLANQuery("error", None, "fixture unavailable")):
        module._observe_query(query)
        module._observe_query(gap)
        assert module._last == query.state
        assert not module.approve_current_network()[0]
    module._observe_query(query)
    module._last_query_success_at -= 3 * wlan_monitor._POLL_INTERVAL
    assert not module.approve_current_network()[0]
    assert not module._baseline_path().exists()
    module._observe_query(query)
    assert module.approve_current_network()[0]


def test_missing_authentication_is_not_an_approved_security_tuple(tmp_path, monkeypatch):
    _runtime(tmp_path, monkeypatch)
    module = WLANMonitorModule()
    assert module._load_baseline() == "new"
    module._observe_query(_WLANQuery("connected", _state("AA:BB:CC:DD:EE:01", authentication="unknown")))
    assert module.health == 35
    assert not module.approve_current_network()[0]
    assert not module._baseline_path().exists()


def test_failed_persistence_cannot_add_network_to_memory_or_disk(tmp_path, monkeypatch):
    _runtime(tmp_path, monkeypatch)
    module = WLANMonitorModule()
    assert module._load_baseline() == "new"
    module._observe_query(_WLANQuery("connected", _state("AA:BB:CC:DD:EE:01")))
    assert module.approve_current_network()[0]
    before = module._baseline_path().read_bytes()

    def unavailable(*_args):
        raise PermissionError("inert fixture")

    monkeypatch.setattr(wlan_monitor, "replace_with_retry", unavailable)
    module._observe_query(_WLANQuery("connected", _state("AA:BB:CC:DD:EE:02")))
    assert not module.approve_current_network()[0]
    assert module._baseline_path().read_bytes() == before
    assert module._baseline["networks"]["Corp"]["bssids"] == ["AA:BB:CC:DD:EE:01"]


def test_identical_pending_notices_coalesce_but_reconnect_change_and_reminder_are_visible():
    module = WLANMonitorModule()
    module._baseline_status = "new"
    bus = EventBus()
    module.bind(bus)
    first = _WLANQuery("connected", _state("AA:BB:CC:DD:EE:01"))
    module._observe_query(first)
    for signal in range(40, 80):
        module._observe_query(_WLANQuery("connected", _state("AA:BB:CC:DD:EE:01", signal=signal)))
    assert len(bus.recent(50)) == 1 and module.health == 65
    module._last_pending_notice -= wlan_monitor._PENDING_REMINDER_SECONDS
    module._observe_query(first)
    module._observe_query(_WLANQuery("disconnected", None))
    module._observe_query(first)
    module._observe_query(_WLANQuery("connected", _state("AA:BB:CC:DD:EE:02")))
    findings = [item.details.get("finding_code") for item in bus.recent(50)]
    assert findings.count("wlan.identity.pending_approval") == 4
    assert "wlan.identity.transition" in findings


def test_removed_baseline_cannot_be_silently_recreated_on_approval(tmp_path, monkeypatch):
    _runtime(tmp_path, monkeypatch)
    module = WLANMonitorModule()
    assert module._load_baseline() == "new"
    module._observe_query(_WLANQuery("connected", _state("AA:BB:CC:DD:EE:01")))
    assert module.approve_current_network()[0]
    module._baseline_path().unlink()
    assert not module.approve_current_network()[0]
    assert module._baseline_status == "missing" and not module._baseline_path().exists()


def test_approval_cannot_change_security_of_another_approved_bssid(tmp_path, monkeypatch):
    _runtime(tmp_path, monkeypatch)
    module = WLANMonitorModule()
    assert module._load_baseline() == "new"
    module._observe_query(_WLANQuery("connected", _state("AA:BB:CC:DD:EE:01")))
    assert module.approve_current_network()[0]
    before = module._baseline_path().read_bytes()
    module._observe_query(_WLANQuery("connected", _state("AA:BB:CC:DD:EE:02", authentication="Open")))
    result, reason = module.approve_current_network()
    assert not result and "other approved BSSIDs" in reason
    assert module._baseline_path().read_bytes() == before
    module._observe_query(_WLANQuery("connected", _state("AA:BB:CC:DD:EE:02")))
    assert module.approve_current_network()[0]


def test_incomplete_security_is_a_coverage_gap_but_does_not_hide_an_unknown_bssid(tmp_path, monkeypatch):
    _runtime(tmp_path, monkeypatch)
    module = WLANMonitorModule()
    bus = EventBus()
    module.bind(bus)
    assert module._load_baseline() == "new"
    original = _state("AA:BB:CC:DD:EE:01")
    module._observe_query(_WLANQuery("connected", original))
    assert module.approve_current_network()[0]
    for key in ("authentication", "cipher"):
        module._observe_query(_WLANQuery("connected", {**original, key: "unknown"}))
        assert module.health == 35 and "unavailable" in module.health_note
        assert not module.approve_current_network()[0]
    module._observe_query(_WLANQuery("connected", _state("AA:BB:CC:DD:EE:02", cipher="unknown")))
    assert module.health == 25
    findings = [item.details.get("finding_code") for item in bus.recent(50)]
    assert "wlan.security.changed" not in findings
    assert "wlan.identity.unapproved_bssid" in findings

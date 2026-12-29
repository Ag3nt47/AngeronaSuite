"""Late detection stages of the documented breach walkthrough, driven inertly.

Persistence (new Run value), credential access (handle request to LSASS),
command and control (web-port cadence), ATT&CK heat and SentinelLens technique
mapping are exercised through the real classes with synthetic input only: a
fake registry module, supplied process/connection rows, an injected
process-access provider and locally constructed events. No host registry,
process, handle, socket or firewall is touched.
"""
from __future__ import annotations

import json
import secrets
import time
from collections import Counter
from datetime import datetime, timezone
from types import SimpleNamespace

import pytest

from angerona.core.attack_tracker import TECHNIQUE_CATALOG, AttackTracker
from angerona.core.causal_incident_graph import build_graph
from angerona.core.chill_mode import ChillPolicy
from angerona.core.eventbus import BusAuthority, Event, EventBus, Severity
from angerona.core.sentinel_lens import build_sentinel_snapshot, render_narrative
from angerona.core.threat import active_threat_events, event_disposition
from angerona.modules import beacon_detector, lsass_guard
from angerona.modules import persistence_sweep as persistence_module
from angerona.modules import sysmon_listener
from angerona.modules.adversary_combat import AdversaryCombat
from angerona.modules.persistence_sweep import PersistenceSweepModule
from angerona.telemetry.sensors import ProcessSnapshot

_PAYLOAD = r"C:\Users\demo\AppData\Local\Temp\upd-svc.exe"
_LSASS = r"C:\Windows\System32\lsass.exe"
_SYSTEM32 = r"C:\Windows\System32"
_BORN = 1_792_000_000.0


# ── Stage 3: Persistence Sweep ───────────────────────────────────────────────
class _FakeKey:
    def __init__(self, values):
        self.values = values

    def __enter__(self):
        return self

    def __exit__(self, *_exc) -> bool:
        return False


class _FakeRegistry:
    """Stands in for ``winreg``: one HKCU Run key held in memory."""

    HKEY_CURRENT_USER = "HKCU"

    def __init__(self) -> None:
        self.values: dict[str, tuple[str, int]] = {}
        self.opened = 0
        self.fail = False

    def OpenKey(self, _hive, _subkey):
        self.opened += 1
        if self.fail:
            raise PermissionError("access denied")
        return _FakeKey(list(self.values.items()))

    @staticmethod
    def EnumValue(key, index):
        try:
            name, (value, kind) = key.values[index]
        except IndexError:
            error = OSError("no more data")
            error.winerror = 259
            raise error from None
        return name, value, kind


def _persistence_fixture(monkeypatch):
    registry = _FakeRegistry()
    registry.values["OneDrive"] = (
        r'"C:\Program Files\Microsoft OneDrive\OneDrive.exe" /background', 1)
    monkeypatch.setattr(persistence_module, "winreg", registry)
    monkeypatch.setattr(persistence_module, "_RUN_KEYS", [(
        registry.HKEY_CURRENT_USER,
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
        "HKCU\\Run",
        "T1547.001",
    )])
    module = PersistenceSweepModule()
    bus = EventBus(ring_size=100)
    module.bind(bus)
    calls: Counter[str] = Counter()

    def collector(name: str, surface: str):
        def collect() -> None:
            calls[name] += 1
            module._surface_complete(surface, set())
        return collect

    monkeypatch.setattr(module, "_collect_startup", collector("startup", "Startup\\User"))
    monkeypatch.setattr(module, "_collect_services", collector("services", "Service"))
    monkeypatch.setattr(module, "_collect_scheduled", collector("scheduled", "ScheduledTask"))
    monkeypatch.setattr(module, "_collect_wmi", collector("wmi", "WMISubscription"))
    return module, bus, registry, calls


def _changes(bus, module):
    return [
        event for event in reversed(bus.recent(100))
        if event.module == module.name and event.details.get("change")
    ]


@pytest.mark.parametrize("value,kind", [
    (r"%TEMP%\upd-svc.exe", 2),   # REG_EXPAND_SZ, as written
    (_PAYLOAD, 1),                # REG_SZ, already expanded
])
def test_new_run_value_is_reported_within_one_fast_interval(monkeypatch, value, kind) -> None:
    module, bus, registry, calls = _persistence_fixture(monkeypatch)
    sleeps: list[float] = []
    at_write: Counter[str] = Counter()

    def fake_sleep(seconds: float) -> None:
        sleeps.append(seconds)
        if len(sleeps) == 2:
            # The payload writes its autorun value during this wait.
            registry.values["UpdSvc"] = (value, kind)
            at_write.update(calls)
            assert _changes(bus, module) == []
        elif len(sleeps) == 3:
            # The very next (registry-only) pass has already reported it.
            assert len(_changes(bus, module)) == 1
        elif len(sleeps) == 4:
            module.stop()

    monkeypatch.setattr(module, "sleep", fake_sleep)
    module.run()

    assert PersistenceSweepModule.FAST_SECONDS == 5
    assert PersistenceSweepModule.SWEEP_SECONDS == 60
    assert sleeps == [5.0, 5.0, 5.0, 5.0]
    added, = _changes(bus, module)   # reported once, not on every fast pass
    assert added.severity == Severity.HIGH
    assert added.message.startswith("New persistence entry: ")
    assert "HKCU\\Run\\UpdSvc" in added.message and added.message.endswith("[T1547.001]")
    assert added.details["change"] == "added"
    assert added.details["surface"] == "HKCU\\Run"
    assert added.details["entry"] == "UpdSvc"
    assert json.loads(added.details["value"]) == {"value": value, "type": kind}
    assert added.details["mitre"] == "T1547.001"
    # Detect-only: the sweep never authorizes a response and never promotes drift.
    assert added.details["response_authorized"] is False
    assert "response_contract" not in added.details
    assert AdversaryCombat._response_actions(added) is None
    assert (module.capability_mode, module.response_authority) == ("detect", "none")
    assert "UpdSvc" not in module._baseline["HKCU\\Run"]
    # Only enrollment collected the other surfaces; every pass since, including
    # the two after the write, re-read only the registry.
    assert at_write == {"startup": 1, "services": 1, "scheduled": 1, "wmi": 1}
    assert calls == at_write
    assert registry.opened == 4


def test_fast_pass_keeps_slow_cadence_and_carries_surface_coverage(monkeypatch) -> None:
    module, bus, registry, calls = _persistence_fixture(monkeypatch)
    monkeypatch.setattr(module, "SLOW_EVERY", 2)
    monkeypatch.setattr(module, "SWEEP_SECONDS", 15)   # three fast ticks per sweep
    scheduled_ok = [True]

    def collect_scheduled() -> None:
        calls["scheduled"] += 1
        if scheduled_ok[0]:
            module._surface_complete("ScheduledTask", {"\\Task"})
            module._values["ScheduledTask\x00\\Task"] = '{"id":"\\\\Task"}'
        else:
            module._surface_unknown("ScheduledTask", "access denied")

    monkeypatch.setattr(module, "_collect_scheduled", collect_scheduled)
    tiers: list[str] = []
    real_sweep = module._sweep

    def recording_sweep(include_slow: bool):
        tiers.append("fast" if module._registry_only else "slow" if include_slow else "regular")
        return real_sweep(include_slow)

    monkeypatch.setattr(module, "_sweep", recording_sweep)
    coverage_after_pass: list[dict] = []

    def fake_sleep(_seconds: float) -> None:
        coverage_after_pass.append(module.coverage_snapshot())
        passes = len(coverage_after_pass) - 1   # index 0 is the enrollment sweep
        if passes == 1:
            scheduled_ok[0] = False     # fails at the next slow sweep (pass 6)
        if passes == 6:
            registry.fail = True        # the registry read fails on a fast pass
        if passes == 7:
            module.stop()

    monkeypatch.setattr(module, "sleep", fake_sleep)
    module.run()

    assert tiers == ["slow", "fast", "fast", "regular", "fast", "fast", "slow", "fast"]
    assert calls["scheduled"] == 2 and calls["startup"] == 3 and calls["wmi"] == 2
    # Regular (non-slow) sweeps keep their existing coverage view; the fast
    # passes that follow carry whatever the last collecting sweep recorded.
    assert coverage_after_pass[2]["ScheduledTask"]["status"] == "complete"
    assert coverage_after_pass[6]["ScheduledTask"]["status"] == "unknown"
    final = coverage_after_pass[7]
    # After the fast pass that follows the failed slow sweep, the slow surface
    # is still UNKNOWN: a fast pass cannot hide an earlier failure.
    assert final["ScheduledTask"] == {"status": "unknown", "error": "access denied"}
    assert final["Startup\\User"]["status"] == "complete"
    # The failed fast registry read is UNKNOWN, never an empty Run key.
    assert final["HKCU\\Run"] == {"status": "unknown", "error": "access denied"}
    assert not any(event.details.get("change") == "removed" for event in bus.recent(100))
    assert module.health == 50


# ── Stage 4: LSASS credential-access guard ───────────────────────────────────
class _AccessProvider:
    name = "synthetic-process-access"

    def __init__(self, *batches, live: bool = True) -> None:
        self.batches = list(batches)
        self.live = live
        self.polls = 0

    def availability(self) -> tuple[bool, str]:
        return self.live, "synthetic provider"

    def poll(self):
        self.polls += 1
        return (self.batches.pop(0) if self.batches else ()), False


def _payload_row(**changes) -> dict:
    return {"pid": 5120, "name": "upd-svc.exe", "exe": _PAYLOAD,
            "cmdline": [_PAYLOAD], "create_time": _BORN, **changes}


def _run_guard(monkeypatch, module, rows, *, cycles: int = 1):
    monkeypatch.setattr(lsass_guard, "psutil", SimpleNamespace())
    monkeypatch.setattr(lsass_guard, "process_snapshot", lambda **_kwargs: ProcessSnapshot(
        tuple(rows), time.time(), True, len(rows), 0))
    monkeypatch.setattr(lsass_guard, "_system32_directory", lambda: _SYSTEM32)
    if module._bus is None:
        module.bind(EventBus())
    remaining = [cycles]

    def fake_sleep(_seconds: float) -> None:
        remaining[0] -= 1
        if remaining[0] <= 0:
            module.stop()

    monkeypatch.setattr(module, "sleep", fake_sleep)
    module.run()   # Supplied rows and observations only; no live process or handle.
    return [event for event in reversed(module._bus.recent(50))
            if event.module == module.name]


def _handle_request(**changes) -> lsass_guard.ProcessAccessObservation:
    fields = dict(source_pid=5120, source_image=_PAYLOAD, target_image=_LSASS,
                  granted_access="0x1410", observed_at=_BORN + 13.0,
                  evidence_source="synthetic")
    fields.update(changes)
    return lsass_guard.ProcessAccessObservation(**fields)


def test_plain_command_line_handle_request_to_lsass_raises_the_alarm(monkeypatch) -> None:
    request = _handle_request()
    provider = _AccessProvider([request], [request])   # the sensor repeats itself
    module = lsass_guard.LsassGuardModule(process_access_provider=provider)
    events = _run_guard(monkeypatch, module, [_payload_row()], cycles=2)

    # The command line carries no dump-tool words: the old path stays silent.
    assert lsass_guard._looks_like_lsass_dump(_PAYLOAD) is None
    assert module._detections == 0
    alarm, = [event for event in events if event.severity == Severity.CRITICAL]
    assert alarm.module == "LSASS Credential-Access Guard"
    assert alarm.message == (
        "⚠ LSASS credential-access attempt: upd-svc.exe (pid 5120) — requested a "
        "handle to lsass.exe (access 0x1410). Possible credential theft."
    )
    details = alarm.details
    assert details["mitre"] == "T1003.001"
    assert (details["pid"], details["process_create_time"]) == (5120, _BORN)
    assert details["process_identity"] == "exact"
    assert details["exe"] == _PAYLOAD and details["name"] == "upd-svc.exe"
    assert details["target_image"] == _LSASS and details["granted_access"] == "0x1410"
    assert details["evidence_provider"] == "synthetic-process-access"
    assert provider.polls == 2 and module._access_detections == 1
    # Alert-only: no process contract, no host scope, no active-attack claim.
    assert details["detector_policy"] == "lsass-handle-request-alert-only"
    assert details["active_attack"] is False
    assert details["response_authorized"] is False
    assert "response_contract" not in details
    assert AdversaryCombat._response_actions(alarm) is None
    assert event_disposition(alarm) == "observation"
    chill = ChillPolicy()
    chill.enable()
    assert chill.observe_active(active_threat_events([alarm])) is None
    coverage = module.coverage_snapshot()["process_access"]
    assert coverage["status"] == "available" and coverage["evidence_gap"] is False
    assert "handle requests observed via synthetic provider" in module.health_note


def test_source_identity_is_exact_only_when_the_live_generation_is_proven(monkeypatch) -> None:
    # Same PID, but the live process was born after the access: PID reuse.
    provider = _AccessProvider([_handle_request()])
    module = lsass_guard.LsassGuardModule(process_access_provider=provider)
    events = _run_guard(monkeypatch, module, [_payload_row(create_time=_BORN + 60.0)])
    alarm, = [event for event in events if event.severity == Severity.CRITICAL]
    assert alarm.details["process_create_time"] is None
    assert alarm.details["process_identity"] == "unverified"
    assert "cmdline" not in alarm.details
    assert AdversaryCombat._response_actions(alarm) is None


@pytest.mark.parametrize("observation", [
    # OS components the suite already treats as protected, from real System32.
    _handle_request(source_pid=700, source_image=_SYSTEM32 + r"\services.exe"),
    _handle_request(source_pid=4, source_image="System"),
    # Query-only access: no memory-read right was requested.
    _handle_request(granted_access="0x1000"),
    _handle_request(granted_access=0x1400),
    # Not LSASS, or a same-named file that is not the System32 image.
    _handle_request(target_image=_SYSTEM32 + r"\notepad.exe"),
    _handle_request(target_image=r"C:\Users\demo\lsass.exe"),
    # Malformed provider output is not evidence.
    _handle_request(granted_access="read-everything"),
    _handle_request(source_pid=True),
    _handle_request(source_pid=0),
    _handle_request(source_image=""),
    {"source_pid": 5120, "source_image": _PAYLOAD, "target_image": _LSASS},
])
def test_benign_opener_and_non_read_requests_raise_nothing(monkeypatch, observation) -> None:
    provider = _AccessProvider([observation])
    module = lsass_guard.LsassGuardModule(process_access_provider=provider)
    events = _run_guard(monkeypatch, module, [_payload_row()])
    assert provider.polls == 1 and module._access_detections == 0
    assert [event for event in events if event.severity >= Severity.MEDIUM] == []


def test_protected_name_outside_system32_and_unknown_mask_still_alarm(monkeypatch) -> None:
    impostor = r"C:\Users\demo\AppData\Local\Temp\svchost.exe"
    provider = _AccessProvider([
        _handle_request(source_pid=6001, source_image=impostor),
        _handle_request(source_pid=6002, granted_access=None),
    ])
    module = lsass_guard.LsassGuardModule(process_access_provider=provider)
    events = _run_guard(monkeypatch, module, [])
    alarms = [event for event in events if event.severity == Severity.CRITICAL]
    assert [event.details["pid"] for event in alarms] == [6001, 6002]
    assert "svchost.exe (pid 6001)" in alarms[0].message
    assert "(access mask unavailable)" in alarms[1].message
    assert alarms[1].details["granted_access"] is None
    assert all(event.details["process_identity"] == "unverified" for event in alarms)


def test_own_process_and_unresolved_system32_are_handled_conservatively(monkeypatch) -> None:
    monkeypatch.setattr(lsass_guard.os, "getpid", lambda: 5120)
    assert lsass_guard._lsass_access_request(_handle_request()) is None
    monkeypatch.setattr(lsass_guard.os, "getpid", lambda: 1)
    monkeypatch.setattr(lsass_guard, "_system32_directory", lambda: None)
    # Without a trusted System32 location a protected *name* excuses nothing.
    assert lsass_guard._lsass_access_request(
        _handle_request(source_pid=700, source_image=_SYSTEM32 + r"\services.exe")
    ) == (700, _SYSTEM32 + r"\services.exe", 0x1410)


def test_without_a_provider_the_handle_coverage_gap_is_explicit(monkeypatch) -> None:
    module = lsass_guard.LsassGuardModule()   # default provider, no Sysmon bridge
    bus = EventBus()
    module.bind(bus)
    # Even a record that names the bridge is ignored when no bridge is loaded.
    bus.publish(Event("Sysmon Event Bridge", "ProcessAccess: upd-svc.exe → lsass.exe",
                      Severity.CRITICAL, details={
                          "eid": 10, "sensor_source": "sysmon-native",
                          "raw_sensor_evidence": True, "source_pid": "5120",
                          "source_image": _PAYLOAD, "target_image": _LSASS,
                          "granted_access": "0x1410"}))
    events = _run_guard(monkeypatch, module, [_payload_row()], cycles=2)

    assert [event for event in events if event.severity >= Severity.MEDIUM] == []
    gap, = [event for event in events
            if event.details.get("finding_code") == "lsass.process_access.unavailable"]
    assert gap.severity == Severity.LOW
    assert gap.message.startswith("CREDG handle-request coverage unavailable — ")
    assert "is not observed" in gap.message
    assert gap.details["coverage_state"] == "unavailable"
    assert gap.details["response_authorized"] is False
    assert gap.details["disposition"] == "health"
    assert event_disposition(gap) != "active" and active_threat_events([gap]) == []
    coverage = module.coverage_snapshot()["process_access"]
    assert coverage == {"provider": "sysmon-process-access", "status": "unavailable",
                        "reason": "event bus is not authenticated", "evidence_gap": False}
    assert "LSASS handle-request coverage UNAVAILABLE" in module.health_note
    assert "command-line signatures only" in module.health_note
    assert "handle requests observed" not in module.health_note
    assert module._access_detections == 0

    unavailable = _AccessProvider(live=False)
    silent = lsass_guard.LsassGuardModule(process_access_provider=unavailable)
    _run_guard(monkeypatch, silent, [_payload_row()])
    assert silent.coverage_snapshot()["process_access"]["status"] == "unavailable"
    assert "UNAVAILABLE (synthetic provider)" in silent.health_note


def test_lost_or_failed_provider_delivery_is_a_stated_evidence_gap(monkeypatch) -> None:
    class Lossy(_AccessProvider):
        def poll(self):
            return (), True

    module = lsass_guard.LsassGuardModule(process_access_provider=Lossy())
    _run_guard(monkeypatch, module, [_payload_row()])
    assert module.coverage_snapshot()["process_access"]["evidence_gap"] is True
    assert module.health == 70
    assert module.health_note.startswith("LSASS handle-request evidence gap")

    class Broken(_AccessProvider):
        def poll(self):
            raise OSError("sensor unavailable")

    broken = lsass_guard.LsassGuardModule(process_access_provider=Broken())
    events = _run_guard(monkeypatch, broken, [_payload_row()])
    assert broken.coverage_snapshot()["process_access"]["evidence_gap"] is True
    assert broken.health == 70 and broken._access_detections == 0
    assert [event for event in events if event.severity >= Severity.MEDIUM] == []


def _sysmon_bridge(bus):
    bridge = sysmon_listener.SysmonListenerModule()
    bridge.bind(bus)
    bridge._channel_generation = bridge._generation("observed", 1, "a" * 64)
    bridge._collection_cache = bridge._collection_state(
        "native", True, "inert verified-channel fixture")
    return bridge


def _process_access_record(*, target: str = _LSASS, access: str = "0x1410"):
    stamp = datetime.fromtimestamp(_BORN + 13.0, tz=timezone.utc)
    fields = {
        "UtcTime": stamp.strftime("%Y-%m-%d %H:%M:%S.") + f"{stamp.microsecond // 1000:03d}",
        "SourceProcessGUID": "{11111111-2222-3333-4444-555555555555}",
        "SourceProcessId": "5120",
        "SourceImage": _PAYLOAD,
        "TargetProcessId": "712",
        "TargetImage": target,
        "GrantedAccess": access,
    }
    data = "".join(f'<Data Name="{name}">{value}</Data>' for name, value in fields.items())
    payload = f'<Event xmlns="{sysmon_listener._NS}"><EventData>{data}</EventData></Event>'
    return SimpleNamespace(EventID=10, SourceName=sysmon_listener._SYSMON_PROVIDER,
                           StringInserts=[payload])


def test_default_provider_consumes_sysmon_process_access_from_the_bus(monkeypatch) -> None:
    bus = EventBus()
    bus.arm(BusAuthority(secrets.token_bytes(32)))
    bridge = _sysmon_bridge(bus)
    module = lsass_guard.LsassGuardModule()
    module.bind(bus)
    module.bind_manager(SimpleNamespace(modules={bridge.name: bridge}))
    # The bridge's own decoder publishes the records; nothing native is read.
    bridge._process_record(_process_access_record())
    bridge._process_record(_process_access_record(target=_SYSTEM32 + r"\notepad.exe"))
    bridge._process_record(_process_access_record(access="0x1000"))

    events = _run_guard(monkeypatch, module, [_payload_row()])

    alarm, = [event for event in events if event.severity == Severity.CRITICAL]
    assert "upd-svc.exe (pid 5120) — requested a handle to lsass.exe (access 0x1410)" \
        in alarm.message
    details = alarm.details
    assert details["mitre"] == "T1003.001"
    assert (details["pid"], details["process_create_time"]) == (5120, _BORN)
    assert details["evidence_source"] == "sysmon-native"
    assert details["evidence_provider"] == "sysmon-process-access"
    assert details["source_process_guid"] == "{11111111-2222-3333-4444-555555555555}"
    assert details["observed_at"] == pytest.approx(_BORN + 13.0, abs=0.001)
    assert len(details["source_event_digest"]) == 64
    assert details["response_authorized"] is False and "response_contract" not in details
    assert AdversaryCombat._response_actions(alarm) is None
    coverage = module.coverage_snapshot()["process_access"]
    assert coverage["status"] == "available"
    assert coverage["reason"] == "Sysmon Event ID 10 (ProcessAccess) via Sysmon Event Bridge"
    announced, = [event for event in events
                  if event.details.get("finding_code") == "lsass.process_access.available"]
    assert announced.severity == Severity.INFO

    # Once the native channel stops being live the guard says so.
    bridge._collection_cache = bridge._collection_state("fallback", False, "inert fallback")
    live, reason = module._process_access_provider.availability()
    assert live is False and reason == "Sysmon native channel is not live (mode: fallback)"


def test_default_provider_ignores_unauthenticated_or_non_native_records(monkeypatch) -> None:
    bus = EventBus()
    bus.arm(BusAuthority(secrets.token_bytes(32)))
    bridge = _sysmon_bridge(bus)
    module = lsass_guard.LsassGuardModule()
    module.bind(bus)
    module.bind_manager(SimpleNamespace(modules={bridge.name: bridge}))
    forged = {"eid": 10, "raw_sensor_evidence": True, "source_pid": "5120",
              "source_image": _PAYLOAD, "target_image": _LSASS, "granted_access": "0x1410"}
    # Wrong producer name, a fallback (non-native) record, and remote evidence.
    bus.publish(Event("Some Other Module", "ProcessAccess", Severity.CRITICAL,
                      details={**forged, "sensor_source": "sysmon-native"}))
    bus.publish(Event(bridge.name, "ProcessAccess", Severity.CRITICAL,
                      details={**forged, "sensor_source": "psutil-fallback"}))
    bus.publish(Event(bridge.name, "ProcessAccess", Severity.CRITICAL,
                      details={**forged, "sensor_source": "sysmon-native",
                               "response_authority": "remote-observe-only"}))
    events = _run_guard(monkeypatch, module, [_payload_row()])
    assert module._access_detections == 0
    assert [event for event in events if event.severity == Severity.CRITICAL] == []


def test_lsass_self_test_covers_the_handle_request_classifier() -> None:
    passed, detail = lsass_guard.LsassGuardModule().self_test()
    assert passed and "handle-request classifier verified" in detail


# ── Stage 5: C2 beacon detector ──────────────────────────────────────────────
def _run_cadence(monkeypatch, endpoint: str, *, callbacks: int = 4, tracker=None):
    state = {"now": 1000.0, "present": True}

    class Process:
        def __init__(self, _pid) -> None:
            pass

        @staticmethod
        def name() -> str:
            return "upd-svc.exe"

        @staticmethod
        def create_time() -> float:
            return 900.0

    monkeypatch.setattr(beacon_detector.psutil, "Process", Process)
    monkeypatch.setattr(beacon_detector, "is_ip_flagged", lambda _ip: False)
    monkeypatch.setattr(beacon_detector.time, "time", lambda: state["now"])
    monkeypatch.setattr(beacon_detector, "list_connections", lambda: [{
        "pid": 5120, "status": "ESTABLISHED", "raddr": endpoint,
    }] if state["present"] else [])
    bus = EventBus()
    if tracker is not None:
        bus.subscribe(tracker.on_event)
    module = beacon_detector.BeaconDetectorModule()
    module.bind(bus)
    alerts_after_callback = []
    for callback in range(callbacks):
        state.update(now=1000.0 + callback * 60.0, present=True)
        module._poll_once()
        alerts_after_callback.append(len(bus.recent(50)))
        state["present"] = False
        module._poll_once()
    return module, list(reversed(bus.recent(50))), alerts_after_callback


def test_sixty_second_web_cadence_alerts_on_the_fourth_callback(monkeypatch) -> None:
    tracker = AttackTracker()
    module, events, alerts_after_callback = _run_cadence(
        monkeypatch, "8.8.8.8:443", tracker=tracker)

    # The rhythm cannot be called earlier than the unchanged four-callback rule.
    assert beacon_detector._MIN_CALLBACKS == 4
    assert alerts_after_callback == [0, 0, 0, 1]
    alert, = events
    assert alert.module == "C2 Beacon Detector"
    assert alert.severity == Severity.MEDIUM
    assert alert.message.startswith(
        "Regular connection cadence observed: upd-svc.exe → 8.8.8.8 — 4 callbacks at a "
        "regular ~60s cadence")
    details = alert.details
    assert details["mitre"] == "T1071.001"
    assert details["remote"] == "8.8.8.8"
    assert details["remote_port"] == 443 and details["remote_ports"] == [443]
    assert details["interval_s"] == 60.0
    assert (details["pid"], details["process_create_time"]) == (5120, 900.0)
    # Unchanged policy: timing alone is an alert-only observation.
    assert details["detector_policy"] == "cadence-indicator-alert-only"
    assert details["threat_intel_corroborated"] is False
    assert details["active_attack"] is False and details["disposition"] == "observation"
    assert "response_contract" not in details
    assert module._detections == 1
    # The live heat map registers the detector's own tag (and its parent).
    matrix = tracker.snapshot()["matrix"]
    assert matrix["T1071.001"]["count"] == 1 and matrix["T1071"]["count"] == 1


def test_non_web_port_keeps_the_generic_technique(monkeypatch) -> None:
    _module, events, _ = _run_cadence(monkeypatch, "8.8.8.8:4444")
    alert, = events
    assert alert.details["mitre"] == "T1071"
    assert alert.details["remote_port"] == 4444


def test_mixed_ports_are_not_labelled_web_protocols(monkeypatch) -> None:
    state = {"now": 1000.0, "rows": []}
    process = SimpleNamespace(name=lambda: "upd-svc.exe", create_time=lambda: 900.0)
    monkeypatch.setattr(beacon_detector.psutil, "Process", lambda _pid: process)
    monkeypatch.setattr(beacon_detector, "is_ip_flagged", lambda _ip: False)
    monkeypatch.setattr(beacon_detector.time, "time", lambda: state["now"])
    monkeypatch.setattr(beacon_detector, "list_connections", lambda: state["rows"])
    bus = EventBus()
    module = beacon_detector.BeaconDetectorModule()
    module.bind(bus)
    for callback, port in enumerate((443, 443, 8080, 22)):
        state.update(now=1000.0 + callback * 60.0, rows=[{
            "pid": 5120, "status": "ESTABLISHED", "raddr": f"8.8.8.8:{port}"}])
        module._poll_once()
        state["rows"] = []
        module._poll_once()
    alert, = bus.recent(10)
    assert alert.details["mitre"] == "T1071"
    assert alert.details["remote_port"] == 22
    assert alert.details["remote_ports"] == [22, 443, 8080]


def test_documentation_range_address_is_still_never_flagged(monkeypatch) -> None:
    module, events, alerts_after_callback = _run_cadence(
        monkeypatch, "203.0.113.44:443", callbacks=6)
    assert events == [] and alerts_after_callback == [0] * 6
    assert module._callbacks == {} and module._detections == 0
    assert not beacon_detector._is_external("203.0.113.44")


# ── ATT&CK tracker ───────────────────────────────────────────────────────────
def _catalog() -> dict[str, tuple[str, str, str]]:
    return {tid: (label, tactic, name) for tid, label, tactic, name in TECHNIQUE_CATALOG}


def test_catalog_names_the_walkthrough_techniques() -> None:
    catalog = _catalog()
    assert catalog["T1071.001"] == ("Web Protocols", "TA0011", "Web Protocols")
    assert catalog["T1566.001"][1:] == ("TA0001", "Spearphishing Attachment")
    assert catalog["T1059.001"][1:] == ("TA0002", "PowerShell")
    assert catalog["T1105"][1:] == ("TA0011", "Ingress Tool Transfer")
    assert catalog["T1547.001"][1:] == ("TA0003", "Registry Run Keys / Startup Folder")
    assert catalog["T1003.001"][1:] == ("TA0006", "LSASS Memory")
    assert len(catalog) == len(TECHNIQUE_CATALOG)   # one cell per technique


def test_tracker_reads_technique_tags_from_real_bus_events() -> None:
    bus = EventBus()
    bus.arm(BusAuthority(secrets.token_bytes(32)))
    tracker = AttackTracker()
    bus.subscribe(tracker.on_event)

    bus.publish(Event("Persistence Sweep", "New persistence entry", Severity.HIGH,
                      details={"mitre": "T1547.001"}))                       # string
    bus.publish(Event("Fast Path", "credential access", Severity.CRITICAL,
                      details={"mitre_tags": ["T1003.001", "T1055"]}))       # list
    bus.publish(Event("Sigma", "ingress", Severity.MEDIUM,
                      details={"attack_ids": ("T1105",)}))                   # tuple
    bus.publish(Event("Decoder", "exec", Severity.LOW,
                      details={"techniques": "T1059.001, T1566.001"}))       # joined text
    bus.publish(Event("Upgrade", "legacy id", Severity.HIGH,
                      details={"mitre": "T1562.001"}))                       # v18 alias
    bus.publish(Event("Kinds", "kind map", Severity.MEDIUM,
                      details={"event_type": "shadow_delete"}))
    bus.publish(Event("Procs", "process inference", Severity.MEDIUM,
                      details={"image": r"C:\Windows\System32\mshta.exe"}))
    bus.publish(Event("Targets", "target inference", Severity.HIGH,
                      details={"target_image": _LSASS}))

    matrix = tracker.snapshot()["matrix"]
    assert matrix["T1547.001"]["count"] == 1
    assert matrix["T1003.001"]["count"] == 2      # explicit tag + exact LSASS target
    assert matrix["T1055"]["count"] == 1
    assert matrix["T1105"]["count"] == 1
    assert matrix["T1059.001"]["count"] == 1 and matrix["T1566.001"]["count"] == 1
    assert matrix["T1566"]["count"] == 1          # parent of a sub-technique
    assert matrix["T1685"]["count"] == 1          # normalized to the pinned release
    assert matrix["T1490"]["count"] == 1 and matrix["T1218"]["count"] == 1
    assert tracker.snapshot()["summary"]["techniques_active"] >= 9
    event_id, = matrix["T1547.001"]["event_ids"]
    assert event_id.startswith("EV:") and len(event_id) == 27


def test_tracker_does_not_heat_from_telemetry_labels_practice_or_health() -> None:
    bus = EventBus()
    tracker = AttackTracker()
    bus.subscribe(tracker.on_event)

    bus.publish(Event("Intel", "catalog note", Severity.INFO, details={"mitre": "T1190"}))
    bus.publish(Event("Sysmon Event Bridge", "Process Created", Severity.CRITICAL,
                      details={"mitre_tags": ["T1106"], "raw_sensor_evidence": True}))
    bus.publish(Event("Red Team", "drill", Severity.CRITICAL, details={"mitre": "T1486"}))
    bus.publish(Event("Watchdog Monitor", "restart", Severity.HIGH,
                      details={"mitre": "T1489"}))
    bus.publish(Event("Fleet Peer", "remote finding", Severity.CRITICAL,
                      details={"mitre": "T1021.001",
                               "response_authority": "remote-observe-only"}))
    # Lookalike names and paths that merely mention LSASS infer nothing.
    bus.publish(Event("Procs", "lookalike", Severity.MEDIUM,
                      details={"image": r"C:\Tools\network-tool.exe",
                               "target": r"C:\reports\lsass-notes.txt"}))
    bus.publish(Event("Text", "prose", Severity.HIGH,
                      details={"mitre": "see T10035 or XT1003.001x", "mitre_tags": [7, None]}))

    snapshot = tracker.snapshot()
    assert snapshot["summary"]["techniques_active"] == 0
    assert all(cell["count"] == 0 for cell in snapshot["matrix"].values())


def test_tracker_keeps_attribute_style_records_working() -> None:
    tracker = AttackTracker()
    tracker.on_event(SimpleNamespace(mitre_tags=["T1071.001"], id="evt-1"))
    tracker.on_event(SimpleNamespace(mitre="T1003.001", id="evt-2"))
    matrix = tracker.snapshot()["matrix"]
    assert matrix["T1071.001"]["event_ids"] == ["evt-1"]
    assert matrix["T1071"]["count"] == 1
    assert matrix["T1003.001"]["event_ids"] == ["evt-2"]
    tracker.reset()
    assert tracker.snapshot()["summary"]["techniques_active"] == 0


# ── SentinelLens ─────────────────────────────────────────────────────────────
def _walkthrough_events() -> list[Event]:
    process = {"pid": 5120, "exe": _PAYLOAD, "process_create_time": _BORN}
    return [
        Event("Persistence Sweep", "New persistence entry: HKCU\\Run\\UpdSvc",
              Severity.HIGH, ts=_BORN + 13.0, details={"mitre": "T1547.001"}),
        Event("LSASS Credential-Access Guard", "LSASS credential-access attempt",
              Severity.CRITICAL, ts=_BORN + 20.0, details={**process, "mitre": "T1003.001"}),
        Event("C2 Beacon Detector", "Regular connection cadence observed",
              Severity.MEDIUM, ts=_BORN + 200.0,
              details={**process, "mitre": "T1071.001", "remote": "8.8.8.8",
                       "remote_port": 443}),
        Event("Console", "operator note", Severity.INFO, ts=_BORN + 201.0, details={}),
        Event("Analyst Notes", "free text", Severity.LOW, ts=_BORN + 202.0,
              details={"technique": "Token theft", "mitre_id": "T99"}),
    ]


def test_sentinel_lens_links_evidence_to_the_techniques_it_carried() -> None:
    snapshot = build_sentinel_snapshot(_walkthrough_events())
    nodes = {node["id"]: node for node in snapshot["nodes"]}
    techniques = {key: node for key, node in nodes.items() if node["kind"] == "technique"}

    # Exactly the identifiers the detectors emitted; nothing inferred or invented.
    assert set(techniques) == {"TECH:T1547.001", "TECH:T1003.001", "TECH:T1071.001"}
    assert techniques["TECH:T1547.001"]["label"] == \
        "T1547.001 · Registry Run Keys / Startup Folder"
    assert techniques["TECH:T1003.001"]["tactic"] == "TA0006"
    assert techniques["TECH:T1003.001"]["severity"] == int(Severity.CRITICAL)
    assert techniques["TECH:T1071.001"]["label"] == "T1071.001 · Web Protocols"

    mapped = [edge for edge in snapshot["edges"] if edge["relation"] == "maps-to-technique"]
    assert len(mapped) == 3
    by_technique = {edge["target"]: edge for edge in mapped}
    for technique_id, module in (("TECH:T1547.001", "Persistence Sweep"),
                                 ("TECH:T1003.001", "LSASS Credential-Access Guard"),
                                 ("TECH:T1071.001", "C2 Beacon Detector")):
        edge = by_technique[technique_id]
        source = nodes[edge["source"]]
        assert source["kind"] == "event" and source["module"] == module
        assert edge["evidence"] == [edge["source"]]
        assert "producer-supplied ATT&CK technique identifier" in edge["basis"]
    assert snapshot["stats"]["nodes"] == len(snapshot["nodes"])
    narrative = render_narrative(snapshot, "TECH:T1003.001")
    assert narrative.startswith("Selected technique: T1003.001 · LSASS Memory")
    assert "[maps-to-technique]" in narrative

    from angerona.gui.sentinel_lens import _KIND_ORDER
    assert "technique" in _KIND_ORDER


def test_shared_technique_label_never_merges_unrelated_incidents() -> None:
    events = [
        Event("Process Monitor", "first", Severity.HIGH, ts=10.0,
              details={"pid": 100, "exe": r"C:\a.exe", "mitre": "T1059.001"}),
        Event("Process Monitor", "second", Severity.HIGH, ts=20.0,
              details={"pid": 200, "exe": r"C:\b.exe", "mitre": "T1059.001"}),
    ]
    with_techniques = build_graph(events, technique_nodes=True)
    plain = build_graph(events)

    assert with_techniques["stats"]["incidents"] == plain["stats"]["incidents"] == 2
    assert with_techniques["incidents"] == plain["incidents"]
    assert build_sentinel_snapshot(events)["stats"]["incidents"] == 2
    technique, = [node for node in with_techniques["nodes"] if node["kind"] == "technique"]
    assert technique["id"] == "TECH:T1059.001"
    assert sum(edge["target"] == technique["id"] for edge in with_techniques["edges"]) == 2
    # The causal graph used elsewhere is unchanged unless a caller opts in.
    assert not any(node["kind"] == "technique" for node in plain["nodes"])
    assert not any(edge["relation"] == "maps-to-technique" for edge in plain["edges"])


def test_technique_nodes_share_the_existing_graph_bounds() -> None:
    events = [
        Event("Detector", f"finding {index}", Severity.HIGH, ts=float(index),
              details={"mitre_tags": [f"T{1000 + index}", f"T{2000 + index}.001"]})
        for index in range(40)
    ]
    graph = build_graph(events, max_nodes=32, max_edges=32, technique_nodes=True)
    assert len(graph["nodes"]) == 32 and len(graph["edges"]) <= 32
    assert graph["stats"]["dropped_nodes"] > 0
    assert all(edge["source"] in {node["id"] for node in graph["nodes"]}
               and edge["target"] in {node["id"] for node in graph["nodes"]}
               for edge in graph["edges"])

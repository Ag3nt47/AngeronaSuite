"""Offline checks for optional, local-only Scan Center reviews."""
from __future__ import annotations

import json
import os
import threading
import time
from dataclasses import asdict
from types import SimpleNamespace

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

import pytest
from PySide6.QtWidgets import QApplication

from angerona.core import security_scan_center
from angerona.core.automatic_scan import (
    COMPONENT_SECONDS, COOLDOWN_SECONDS, MAX_CANDIDATES, eligible_alert,
)
from angerona.core.config import Config
from angerona.core.eventbus import BusAuthority, Event, EventBus, Severity
from angerona.gui.scan_center import ScanCenterPanel
from angerona.modules.network_monitor import NetworkMonitorModule


@pytest.fixture
def source():
    bus = EventBus(priority_ring_size=32)
    bus.arm(BusAuthority(b"k" * 32))
    detector = NetworkMonitorModule()
    detector.bind(bus)
    detector._angerona_origin = "builtin"
    detector.status = "running"
    manager = SimpleNamespace(modules={detector.name: detector}, ugcap_paused=False)
    return bus, detector, manager


def _latest(bus, manager):
    revision, events, _ = bus.priority_since(-1)
    return eligible_alert(bus, manager, revision, events[0])


@pytest.mark.parametrize("details", [
    {"node_origin": "other"}, {"response_authority": "remote-observe-only"},
    {"response_authority": "unattributed-advisory"}, {"practice": True},
    {"simulated": True}, {"synthetic": True}, {"imported": True},
    {"auto_scan": True}, {"observation_only": True}, {"disposition": "observation"},
])
def test_nonlocal_practice_observations_and_self_events_ignored(source, details):
    bus, detector, manager = source
    detector.emit("offline fixture", Severity.CRITICAL, **details)
    assert not _latest(bus, manager)


def test_reject_stale_unsigned_modified_raw_or_inactive_origin(source):
    bus, detector, manager = source
    for ts in (time.time() - 60, time.time() + 60):
        detector.publish_event(Event(detector.name, "fixture", Severity.HIGH, ts=ts))
        assert not _latest(bus, manager)
    bus.publish(Event(detector.name, "fixture", Severity.HIGH))
    assert bus.verify(bus.recent(1)[0]) and not _latest(bus, manager)
    detector.emit("fixture", Severity.HIGH)
    retained = bus.recent(1)[0]
    assert asdict(retained)["details"] == {} and _latest(bus, manager)
    detector.status = "stopped"
    assert not _latest(bus, manager)
    detector.status = "running"
    detector._angerona_origin = "external"
    assert not _latest(bus, manager)
    detector._angerona_origin = "builtin"
    retained.details["unexpected"] = True
    assert not _latest(bus, manager)
    unsigned = EventBus()
    detector.bind(unsigned)
    detector.emit("fixture", Severity.CRITICAL)
    assert not _latest(unsigned, manager)


def test_live_mesh_receipt_must_still_be_valid(source):
    bus, detector, manager = source
    bus.require_mesh()
    try:
        bus.activate_mesh()
        detector._mesh_publishers = {
            detector.name: bus.enroll_mesh_publisher(detector.name, "a" * 64)
        }
        detector.emit("fixture", Severity.CRITICAL)
        assert _latest(bus, manager)
        bus.freeze_mesh()
        assert not _latest(bus, manager)
    finally:
        bus.close_mesh()


@pytest.mark.parametrize("value", [
    "{}", '{"auto_scan_on_alert":1}', '{"auto_scan_on_alert":"true"}',
    '{"auto_scan_on_alert":false,"auto_scan_on_alert":true}',
])
def test_setting_defaults_off_on_missing_or_ambiguous_input(tmp_path, monkeypatch, value):
    config = Config(data_dir=tmp_path)
    monkeypatch.setenv("ANGERONA_DATA", str(tmp_path))
    config.settings_path.write_text(value, encoding="utf-8")
    assert Config.load().auto_scan_on_alert is False
    config.auto_scan_on_alert = "true"
    with pytest.raises(ValueError, match="auto_scan_on_alert"):
        config.save()


@pytest.fixture
def ui(source, monkeypatch, tmp_path):
    app = QApplication.instance() or QApplication([])
    bus, detector, manager = source
    monkeypatch.setenv("ANGERONA_DATA", str(tmp_path))
    calls = []

    class Service:
        def __init__(self, *, max_duration_seconds, **limits):
            calls.append(("create", max_duration_seconds, threading.get_ident()))
            if limits:
                calls.append(("limits", limits))

        def audit_listening_exposure(self, *, cancellation):
            calls.append("listeners")
            return {"operation": "listening_exposure_audit", "executed": True,
                    "status": "limited", "findings": [{"title": "sample"}]}

        def summarize_network_posture(self, *, cancellation):
            calls.append("posture")
            return {"operation": "network_posture_summary", "executed": True,
                    "status": "completed", "findings": []}

        def _remote_mount(self, target):
            return False

        def scan_path(self, target, *, cancellation):
            calls.append(("files", target))
            return {"operation": "local_path_scan", "executed": True, "status": "limited",
                    "findings": [{"title": "sample file"}], "errors": ["fixture-limit"]}

    monkeypatch.setattr(security_scan_center, "SecurityScanCenter", Service)
    panel = ScanCenterPanel(bus=bus, config=Config(data_dir=tmp_path), manager=manager)
    try:
        yield panel, detector, calls, app
    finally:
        panel.close()
        panel.deleteLater()
        app.processEvents()


def _settle(panel, app):
    worker = panel._auto_worker_thread
    assert worker is not None
    worker.join(2)
    assert not worker.is_alive()
    app.processEvents()
    assert not panel.auto_scan_busy


def test_consent_bounded_flood_cooldown_passive_scope_and_separate_result(ui):
    panel, detector, calls, app = ui
    assert not panel._auto_timer.isActive() and not panel.auto_scan_checkbox.isChecked()
    detector.emit("old", Severity.HIGH)
    panel.auto_scan_checkbox.click()
    assert Config.load().auto_scan_on_alert and panel._auto_timer.isActive()
    panel._poll_auto_scan()
    assert not panel.auto_scan_busy
    panel._result = {"operation": "manual"}
    for _ in range(200):
        detector.emit("never forwarded", Severity.CRITICAL, path="event-selected")
    assert len(panel.bus._priority_origins) == 32
    panel._poll_auto_scan()
    _settle(panel, app)
    assert calls[0][:2] == ("create", COMPONENT_SECONDS)
    assert calls[0][2] != threading.get_ident()
    assert calls[1:] == ["listeners", "posture"]
    assert panel._result == {"operation": "manual"}
    report = panel._auto_result
    assert report["operation"] == "automatic_local_review"
    assert report["status"] == "limited" and len(report["findings"]) == 1
    assert len(report["components"]) == 2 and panel.auto_report_button.isEnabled()
    assert "event-selected" not in json.dumps(report)
    assert "limited" in panel.auto_scan_status.text()
    assert "Cooldown" in panel.auto_scan_status.text()
    panel.auto_scan_checkbox.click()
    assert not Config.load().auto_scan_on_alert and not panel._auto_timer.isActive()
    panel.auto_scan_checkbox.click()
    detector.emit("cooldown", Severity.HIGH)
    panel._poll_auto_scan()
    assert not panel.auto_scan_busy and len(calls) == 3
    panel._auto_next_time -= COOLDOWN_SECONDS
    panel._poll_auto_scan()
    assert not panel.auto_scan_busy
    detector.emit("new", Severity.HIGH)
    panel._poll_auto_scan()
    _settle(panel, app)
    assert len(calls) == 6


def test_discard_when_busy_paused_or_no_eligible_alert_in_bounded_sample(ui):
    panel, detector, calls, app = ui
    panel.auto_scan_checkbox.click()
    panel._busy = True
    detector.emit("manual scan underway", Severity.CRITICAL)
    panel._poll_auto_scan()
    panel._busy = False
    panel._manager.ugcap_paused = True
    detector.emit("paused", Severity.CRITICAL)
    panel._poll_auto_scan()
    panel._manager.ugcap_paused = False
    panel._poll_auto_scan()
    assert not panel.auto_scan_busy
    detector.emit("outside batch", Severity.HIGH)
    for _ in range(MAX_CANDIDATES):
        detector.emit("practice", Severity.HIGH, simulated=True)
    panel._poll_auto_scan()
    _settle(panel, app)
    assert not calls and panel._auto_result is None


@pytest.mark.parametrize("action", ["off", "shutdown", "manual"])
def test_cancel_prevents_second_stage_and_late_result(ui, monkeypatch, action):
    panel, detector, calls, app = ui
    started = threading.Event()

    def hold(self, *, cancellation):
        started.set()
        cancellation.wait(2)
        return {"operation": "listeners", "status": "cancelled"}

    monkeypatch.setattr(security_scan_center.SecurityScanCenter, "audit_listening_exposure", hold)
    panel.auto_scan_checkbox.click()
    detector.emit("fixture", Severity.HIGH)
    panel._poll_auto_scan()
    assert started.wait(1)
    worker, token = panel._auto_worker_thread, panel._auto_cancellation
    detector.emit("second", Severity.CRITICAL)
    panel._poll_auto_scan()
    assert panel._auto_worker_thread is worker
    if action == "off":
        panel.auto_scan_checkbox.click()
    elif action == "shutdown":
        panel.shutdown_auto_scan()
    else:
        monkeypatch.setattr(panel, "_service", lambda: object())
        panel._start("Manual", lambda *_: {"operation": "manual", "status": "completed"})
        panel._worker_thread.join(2)
    assert token.cancelled
    _settle(panel, app)
    assert panel._auto_result is None and "posture" not in calls
    if action == "manual":
        assert panel._result["operation"] == "manual"
    else:
        assert not panel._auto_timer.isActive()


def test_save_failure_keeps_background_work_off(ui, monkeypatch):
    panel, detector, calls, _ = ui

    def failed():
        raise OSError("offline")

    monkeypatch.setattr(panel._config, "save", failed)
    panel.auto_scan_checkbox.click()
    assert not panel.auto_scan_checkbox.isChecked() and not panel._config.auto_scan_on_alert
    assert "Could not save" in panel.auto_scan_status.text()
    detector.emit("fixture", Severity.HIGH)
    panel._poll_auto_scan()
    assert not panel.auto_scan_busy and not calls


def test_setup_changes_sync_and_degraded_profiles_stay_inactive(ui):
    panel, detector, calls, _ = ui
    detector.emit("before setup", Severity.HIGH)
    panel._config.auto_scan_on_alert = True
    panel.refresh_auto_scan_setting()
    assert panel.auto_scan_checkbox.isChecked() and panel._auto_timer.isActive()
    panel._poll_auto_scan()
    assert not panel.auto_scan_busy and not calls
    panel._config.auto_scan_on_alert = False
    panel.refresh_auto_scan_setting()
    assert not panel.auto_scan_checkbox.isChecked() and not panel._auto_timer.isActive()
    panel._config.auto_scan_on_alert = True
    panel._config.settings_degraded = True
    panel.refresh_auto_scan_setting()
    assert not panel.auto_scan_checkbox.isEnabled() and not panel._auto_timer.isActive()


def test_failure_private_and_rate_limited(ui, monkeypatch):
    panel, detector, calls, app = ui

    def unavailable(self, *, cancellation):
        raise RuntimeError("sensitive context")

    monkeypatch.setattr(security_scan_center.SecurityScanCenter, "audit_listening_exposure", unavailable)
    panel.auto_scan_checkbox.click()
    detector.emit("fixture", Severity.HIGH)
    panel._poll_auto_scan()
    _settle(panel, app)
    assert panel._auto_result["status"] == "error"
    assert "sensitive context" not in json.dumps(panel._auto_result)
    detector.emit("cooldown", Severity.HIGH)
    panel._poll_auto_scan()
    assert not panel.auto_scan_busy and len(calls) == 1


def test_session_file_scope_is_explicit_bounded_and_never_taken_from_alert(ui, tmp_path):
    panel, detector, calls, app = ui
    chosen = tmp_path / "operator-selection"
    chosen.mkdir()
    panel.path_edit.setText(str(chosen))
    assert not panel.auto_path_checkbox.isEnabled()
    panel.auto_scan_checkbox.click()
    assert panel.auto_path_checkbox.isEnabled()
    assert not panel.auto_path_checkbox.isChecked()
    detector.emit("before session consent", Severity.HIGH)
    panel.auto_path_checkbox.click()
    panel.include_defender.setChecked(True)
    panel._poll_auto_scan()
    assert not panel.auto_scan_busy
    detector.emit("fixture", Severity.CRITICAL, path=str(tmp_path / "other"))
    panel._poll_auto_scan()
    _settle(panel, app)
    assert calls[0][1] == 3
    assert calls[1] == ("limits", {
        "max_files": 64, "max_total_bytes": 16 * 1024**2,
        "max_file_bytes": 4 * 1024**2, "max_directory_entries": 512,
        "max_directories": 64,
    })
    assert calls[2:] == ["listeners", "posture", ("files", chosen)]
    report = panel._auto_result
    assert report["status"] == "limited"
    assert report["summary"]["requested_components"] == 3
    assert report["components"][2]["operation"] == "local_path_scan"
    assert len(report["findings"]) == 2
    assert "local_path_scan:fixture-limit" in report["errors"]
    assert "File check limited" in panel.auto_scan_status.text()
    assert chosen.name not in json.dumps(report)
    panel._config.save()
    assert chosen.name not in panel._config.settings_path.read_text(encoding="utf-8")
    reopened = ScanCenterPanel(bus=panel.bus, manager=panel._manager, config=Config.load())
    try:
        assert reopened.auto_scan_checkbox.isChecked()
        assert not reopened.auto_path_checkbox.isChecked() and reopened._auto_target is None
    finally:
        reopened.close()
        reopened.deleteLater()


def test_session_permission_does_not_follow_new_or_invalid_path(ui, tmp_path):
    panel, detector, calls, app = ui
    panel.auto_scan_checkbox.click()
    panel.path_edit.setText(str(tmp_path))
    panel.auto_path_checkbox.click()
    assert panel._auto_target == tmp_path
    panel.path_edit.setText(str(tmp_path / "another"))
    assert not panel.auto_path_checkbox.isChecked() and panel._auto_target is None
    panel.auto_path_checkbox.click()
    panel.auto_scan_checkbox.click()
    panel.auto_scan_checkbox.click()
    assert not panel.auto_path_checkbox.isChecked() and panel._auto_target is None
    for raw in ("", "relative", "~/Downloads", "//server/share", r"\\server\share",
                tmp_path.anchor, str(tmp_path / ".." / "sibling")):
        panel.path_edit.setText(raw)
        assert not panel.auto_path_checkbox.isEnabled()
        panel.auto_path_checkbox.click()
        assert panel._auto_target is None
    detector.emit("fixture", Severity.CRITICAL, path=str(tmp_path))
    panel._poll_auto_scan()
    _settle(panel, app)
    assert calls[1:] == ["listeners", "posture"]


def test_path_change_cancels_inflight_file_check(ui, tmp_path, monkeypatch):
    panel, detector, calls, app = ui
    started = threading.Event()

    def hold(self, target, *, cancellation):
        started.set()
        cancellation.wait(2)
        return {"operation": "local_path_scan", "status": "completed"}

    monkeypatch.setattr(security_scan_center.SecurityScanCenter, "scan_path", hold)
    panel.auto_scan_checkbox.click()
    panel.path_edit.setText(str(tmp_path))
    panel.auto_path_checkbox.click()
    detector.emit("fixture", Severity.HIGH)
    panel._poll_auto_scan()
    assert started.wait(1)
    panel.path_edit.setText(str(tmp_path / "other"))
    assert panel._auto_cancellation.cancelled and not panel.auto_path_checkbox.isChecked()
    _settle(panel, app)
    assert panel._auto_result is None


def test_rejected_mount_preserves_passive_results_without_file_access(ui, tmp_path, monkeypatch):
    panel, detector, calls, app = ui
    monkeypatch.setattr(security_scan_center.SecurityScanCenter, "_remote_mount", lambda *_: True)
    panel.auto_scan_checkbox.click()
    panel.path_edit.setText(str(tmp_path))
    panel.auto_path_checkbox.click()
    detector.emit("fixture", Severity.HIGH)
    panel._poll_auto_scan()
    _settle(panel, app)
    assert calls[2:] == ["listeners", "posture"]
    report = panel._auto_result
    assert report["status"] == "partial" and len(report["findings"]) == 1
    assert report["components"][2]["status"] == "rejected"
    assert "local_path_scan:invalid-local-scope" in report["errors"]


def test_optional_files_real_reader_preserves_signature_coverage(tmp_path, monkeypatch):
    from angerona.gui.scan_center import _AUTO_PATH_LIMITS

    body = b"benign data"
    (tmp_path / "tiny.txt").write_bytes(body)
    with (tmp_path / "large.txt").open("wb") as stream:
        stream.truncate(4 * 1024**2 + 1)
    reads = []

    def scan(data):
        reads.append(data)
        return SimpleNamespace(matching_rules=[])

    center = security_scan_center.SecurityScanCenter(
        max_duration_seconds=COMPONENT_SECONDS, **_AUTO_PATH_LIMITS,
        psutil_module=SimpleNamespace(disk_partitions=lambda **_: []),
        usb_authorizer=lambda path: (True, "fixture"),
    )
    monkeypatch.setattr(center, "_make_yara_scanner", lambda: (SimpleNamespace(scan=scan), "active"))
    report = ScanCenterPanel._scan_auto_path(
        center, tmp_path, security_scan_center.ScanCancellationToken())
    assert report.status == "limited"
    assert reads == [body]
    assert report.metrics["signature_files_completed"] == 1
    assert report.metrics["oversize_files_skipped"] == 1

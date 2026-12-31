"""Offscreen checks of the local review workflow with synthetic file selections."""
from __future__ import annotations

import json
import threading
import time
from types import SimpleNamespace

import pytest
from PySide6.QtCore import QCoreApplication, QEvent
from PySide6.QtWidgets import QApplication, QFileDialog

from angerona.core.operations_center import LocalOperationsCenter
from angerona.gui import action_worker
from angerona.gui.operations_center import OperationsCenterDialog


def _settle(dashboard):
    deadline = time.monotonic() + 6
    while dashboard._tasks and time.monotonic() < deadline:
        QApplication.processEvents()
        time.sleep(0.005)
    assert not dashboard._tasks and not dashboard._task_workers


@pytest.fixture
def dashboard(tmp_path, monkeypatch):
    # Skip unrelated collectors. Keep the real finite worker and retirement path.
    monkeypatch.setattr(OperationsCenterDialog, "refresh_all", lambda self: None)
    service = LocalOperationsCenter(
        tmp_path, config=SimpleNamespace(ui_motion_enabled=False), master_key=b"r" * 32,
    )
    window = OperationsCenterDialog(service)
    window.show()
    window.transfer_button.click()
    try:
        yield window
    finally:
        _settle(window)
        window.close()
        window.deleteLater()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)
        service.close()


def _choose(dialog, field, path, monkeypatch):
    monkeypatch.setattr(QFileDialog, "getOpenFileName", lambda *_: (str(path), ""))
    dialog.inputs.layout().labelForField(field).click()


def _normalized(dashboard, tmp_path, monkeypatch):
    dialog = dashboard.transfer_review
    dialog.source.setCurrentIndex(dialog.source.findData("normalized"))
    _choose(dialog, dialog.policy, tmp_path / "policy.json", monkeypatch)
    _choose(dialog, dialog.flows, tmp_path / "flows.jsonl", monkeypatch)
    return dialog


def _report(**changes):
    return {
        "status": "within_policy", "total": 1, "reviewed": 1, "ineligible": 0,
        "out_of_scope": 0, "unmatched": 0, "unmatched_tls": 0, "native_matches": 0,
        "native_status": "unavailable", "violations": [], "response_authorized": False,
        **changes,
    }


def test_zeek_review_is_modeless_off_qt_and_bounded(dashboard, tmp_path, monkeypatch):
    dialog = dashboard.transfer_review
    assert dialog.isVisible() and not dialog.isModal()
    assert dialog.result.isReadOnly() and not dialog.run.isEnabled()
    calls = []
    entered, release = threading.Event(), threading.Event()

    def review(policy, flows, *, tls_path):
        calls.append((policy, flows, tls_path, threading.get_ident()))
        entered.set()
        assert release.wait(5)
        return _report(
            status="review", total=30, reviewed=21, ineligible=2, out_of_scope=3,
            unmatched=4, unmatched_tls=5, native_matches=2, native_status="ambiguous",
            violations=[{"line": 3, "reason": "outside_grant"}] + [
                {"line": n, "reason": "over_budget"} for n in range(5, 25)
            ],
        )

    dashboard.service.review_encrypted_flows = review
    policy, conn, ssl = (tmp_path / name for name in ("policy.json", "conn.log", "ssl.log"))
    _choose(dialog, dialog.policy, policy, monkeypatch)
    _choose(dialog, dialog.flows, conn, monkeypatch)
    _choose(dialog, dialog.tls, "", monkeypatch)
    assert not dialog.run.isEnabled() and not calls and not dialog.result.toPlainText()
    _choose(dialog, dialog.tls, ssl, monkeypatch)
    try:
        dialog.run.click()
        assert entered.wait(2)
        assert not dialog.run.isEnabled() and not dialog.inputs.isEnabled()
        assert calls[0][:3] == (policy, conn, ssl)
        assert calls[0][3] != threading.get_ident()
        dialog.run.click()
    finally:
        release.set()
    _settle(dashboard)
    assert len(calls) == 1 and dialog.run.isEnabled()
    text = dialog.result.toPlainText()
    for expected in (
        "Review required", "Total flows 30", "Reviewed 21", "Ineligible 2", "Out of scope 3",
        "conn.log 4", "ssl.log 5", "Matches to signed local process observations 2",
        "ambiguous matches excluded", "conn.log lines", "showing 20 of 21",
        "Line 3", "outside the grant", "Line 23", "byte limit exceeded",
    ):
        assert expected in text
    assert "Line 24" not in text and str(tmp_path) not in text
    assert "No import run" in dashboard.interop_result.text()
    dialog.source.setCurrentIndex(dialog.source.findData("normalized"))
    assert not dialog.result.toPlainText() and not dialog.tls.isVisible()
    assert not dialog.flows.text() and not dialog.tls.text() and not dialog.run.isEnabled()


def test_paired_files_reach_service_without_importing_or_exposing_addresses(
    dashboard, tmp_path, monkeypatch,
):
    dialog = dashboard.transfer_review
    policy = {
        "schema": "angerona.transfer-policy.v1",
        "sources": [{"network": "10.0.0.0/24", "grants": []}],
    }
    pair = {
        "uid": "fixture", "id.orig_h": "10.0.0.1", "id.orig_p": 30001,
        "id.resp_h": "192.0.2.1", "id.resp_p": 8443,
    }
    conn = dict(pair, ts=100, duration=2, proto="tcp", service="ssl", conn_state="SF",
                missed_bytes=0, orig_bytes=1024)
    ssl = dict(pair, ts=101, established=True, version="TLSv13")
    for field, name, rows in (
        (dialog.policy, "policy.json", [policy]),
        (dialog.flows, "conn.log", [dict(conn, uid="unpaired"), conn]),
        (dialog.tls, "ssl.log", [ssl]),
    ):
        path = tmp_path / name
        path.write_text("\n".join(map(json.dumps, rows)), encoding="utf-8")
        _choose(dialog, field, path, monkeypatch)
    dialog.run.click()
    _settle(dashboard)
    text = dialog.result.toPlainText()
    assert "Review required" in text and "Line 2" in text and "matching unavailable" in text
    assert "10.0.0.1" not in text and "192.0.2.1" not in text
    assert dashboard.service.evidence_store is None
    assert dashboard.service.audit_records()[0].entry.action == "interop.transfer-review"


def test_normalized_result_replaced_on_file_change_retry_and_error(dashboard, tmp_path, monkeypatch):
    dialog = _normalized(dashboard, tmp_path, monkeypatch)
    calls = []

    def review(policy, flows, *, tls_path):
        calls.append((policy, flows, tls_path))
        if len(calls) == 1:
            return _report()
        if len(calls) == 2:
            return _report(status="unmeasured", reviewed=0, ineligible=1)
        raise ValueError("private input <b>must stay private</b>")

    dashboard.service.review_encrypted_flows = review
    dialog.run.click()
    _settle(dashboard)
    assert calls == [(tmp_path / "policy.json", tmp_path / "flows.jsonl", None)]
    assert "Within policy for the reviewed flows only" in dialog.result.toPlainText()
    _choose(dialog, dialog.flows, tmp_path / "replacement.jsonl", monkeypatch)
    assert not dialog.result.toPlainText()
    dialog.run.click()
    _settle(dashboard)
    assert "Unmeasured" in dialog.result.toPlainText()
    assert "Process matching unavailable" in dialog.result.toPlainText()
    dialog.run.click()
    assert "Unmeasured" not in dialog.result.toPlainText()
    _settle(dashboard)
    assert "Review incomplete" in dialog.result.toPlainText()
    assert "private" not in dialog.result.toPlainText()
    assert dialog.run.isEnabled() and not hasattr(dashboard, "_task_notice")


def test_invalid_file_refreshes_audit_and_allows_corrected_retry(dashboard, tmp_path, monkeypatch):
    dialog = _normalized(dashboard, tmp_path, monkeypatch)
    (tmp_path / "policy.json").write_text(json.dumps({
        "schema": "angerona.transfer-policy.v1",
        "sources": [{"network": "10.0.0.0/24", "grants": []}],
    }), encoding="utf-8")
    flows = tmp_path / "flows.jsonl"
    flows.write_text("private malformed input", encoding="utf-8")
    refreshes = []
    monkeypatch.setattr(dashboard, "refresh_all", lambda: refreshes.append(
        sorted(row.entry.result for row in dashboard.service.audit_records())
    ))

    dialog.run.click()
    _settle(dashboard)
    assert refreshes == [["failure"]]
    assert "Review incomplete" in dialog.result.toPlainText()
    assert "private" not in dialog.result.toPlainText()
    assert dialog.run.isEnabled() and dialog.inputs.isEnabled()

    flows.write_text(json.dumps({
        "ts": 1, "flow_id": 1, "source_ip": "10.0.0.1", "destination_ip": "192.0.2.1",
        "destination_port": 443, "encrypted": True, "bytes_sent": 256,
    }), encoding="utf-8")
    dialog.run.click()
    _settle(dashboard)
    assert refreshes == [["failure"], ["failure", "success"]]
    assert "Review required" in dialog.result.toPlainText()
    assert "Review incomplete" not in dialog.result.toPlainText()


def test_closed_review_drops_late_result(dashboard, tmp_path, monkeypatch):
    dialog = _normalized(dashboard, tmp_path, monkeypatch)
    entered, release = threading.Event(), threading.Event()

    def review(*args, **kwargs):
        entered.set()
        assert release.wait(5)
        return _report()

    dashboard.service.review_encrypted_flows = review
    try:
        dialog.run.click()
        assert entered.wait(2)
        dashboard.close()
        assert not dialog.isVisible()
        assert not dashboard.transfer_button.isEnabled()
    finally:
        release.set()
    _settle(dashboard)
    dashboard.show()
    dashboard.transfer_button.click()
    assert dialog.isVisible() and not dialog.result.toPlainText()
    assert not dialog.run.isEnabled() and not dialog.policy.text() and not dialog.flows.text()


def test_held_worker_admission_can_be_retried(dashboard, tmp_path, monkeypatch):
    dialog = _normalized(dashboard, tmp_path, monkeypatch)
    refreshes = []
    monkeypatch.setattr(dashboard, "refresh_all", lambda: refreshes.append(True))
    monkeypatch.setattr(action_worker, "start_finite_action", lambda *args, **kwargs: None)
    dialog.run.click()
    assert "Review incomplete" in dialog.result.toPlainText()
    assert dialog.run.isEnabled() and dashboard.transfer_button.isEnabled()
    assert not refreshes and not dashboard.service.audit_records()

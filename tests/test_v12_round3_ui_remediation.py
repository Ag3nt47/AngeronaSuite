from __future__ import annotations

import inspect
import os
import threading
from pathlib import Path
from types import SimpleNamespace

import pytest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QApplication, QCheckBox, QDialog, QMessageBox

from angerona.core.eventbus import Event, Severity
from angerona.core.host_adaptation import HostAdaptationService
from angerona.gui.adaptation_workbench import AdaptationWorkbench
from angerona.gui.dashboard_details import ModuleResourceDialog
from angerona.gui.threat_intel_page import (
    ThreatIntelDashboard,
    _AnalysisReviewDialog,
)


def _app() -> QApplication:
    return QApplication.instance() or QApplication([])


def _pump_events(count: int = 8) -> None:
    app = _app()
    for _index in range(count):
        app.processEvents()


def _audit_report(findings: list[dict]) -> dict:
    return {
        "baseline_exists": True,
        "baseline_captured_at": "2026-08-27T00:00:00+00:00",
        "findings": findings,
        "active_findings": len(findings),
        "excluded_findings": 0,
        "risk_score": 50,
    }


def test_adaptation_findings_sort_by_typed_severity_and_numeric_risk(
    tmp_path: Path,
) -> None:
    _app()
    dialog = AdaptationWorkbench(HostAdaptationService(tmp_path))
    findings = [
        {"severity": "LOW", "category": "a", "change": "x", "key": "low", "score": 9},
        {"severity": "CRITICAL", "category": "a", "change": "x", "key": "critical", "score": 100},
        {"severity": "MEDIUM", "category": "a", "change": "x", "key": "medium", "score": 20},
        {"severity": "HIGH", "category": "a", "change": "x", "key": "high", "score": 2},
    ]
    try:
        dialog._display_audit(_audit_report(findings))
        dialog.findings_table.sortItems(0, Qt.SortOrder.DescendingOrder)
        assert [
            dialog.findings_table.item(row, 0).text()
            for row in range(dialog.findings_table.rowCount())
        ] == ["CRITICAL", "HIGH", "MEDIUM", "LOW"]

        dialog.findings_table.sortItems(4, Qt.SortOrder.DescendingOrder)
        assert [
            dialog.findings_table.item(row, 4).text()
            for row in range(dialog.findings_table.rowCount())
        ] == ["100.0", "20.0", "9.0", "2.0"]
    finally:
        dialog.close()


def test_auto_adapt_discards_consent_if_task_starts_while_dialog_is_open(
    tmp_path: Path, monkeypatch,
) -> None:
    _app()
    dialog = AdaptationWorkbench(HostAdaptationService(tmp_path))
    launched: list[str] = []
    notices: list[str] = []

    monkeypatch.setattr(QDialog, "exec", lambda *_: (_ for _ in ()).throw(AssertionError("nested modal event loop")))
    monkeypatch.setattr(
        dialog, "_show_notice", lambda _title, message, *_details: notices.append(message),
    )
    monkeypatch.setattr(
        dialog,
        "_run_task",
        lambda name, _operation: launched.append(name),
    )
    try:
        dialog._show_auto_adapt()
        prompt = dialog._auto_intent_dialog
        assert prompt is not None and not prompt.isModal()
        dialog._busy_task = "audit"
        prompt.accept()
        assert launched == []
        assert any("request was discarded" in message for message in notices)
    finally:
        dialog._busy_task = ""
        dialog.close()


def test_auto_adapt_worker_uses_immutable_accepted_choices(
    tmp_path: Path, monkeypatch,
) -> None:
    _app()
    service = HostAdaptationService(tmp_path)
    dialog = AdaptationWorkbench(service)
    captured: dict[str, object] = {}
    baseline_captures: list[bool] = []

    monkeypatch.setattr(QDialog, "exec", lambda *_: (_ for _ in ()).throw(AssertionError("nested modal event loop")))
    monkeypatch.setattr(
        dialog,
        "_run_task",
        lambda name, operation: captured.update(name=name, operation=operation),
    )
    monkeypatch.setattr(service, "audit", lambda: {"current": {"firewall": {}}})
    monkeypatch.setattr(service, "build_plan", lambda profile, _current: profile)
    monkeypatch.setattr(
        service,
        "simulate_plan",
        lambda plan, _current: {"profile_id": plan, "changes": []},
    )
    monkeypatch.setattr(service, "_plan_relaxes_current", lambda *_args: False)
    monkeypatch.setattr(
        service,
        "security_baseline_status",
        lambda: {"available": bool(baseline_captures), "supported": True},
    )
    monkeypatch.setattr(
        service,
        "capture_security_baseline",
        lambda approved: (
            baseline_captures.append(approved)
            or {"available": True, "supported": True}
        ),
    )
    try:
        dialog._show_auto_adapt()
        prompt = dialog._auto_intent_dialog
        assert prompt is not None and not prompt.isModal()
        for checkbox in prompt.findChildren(QCheckBox):
            checkbox.setChecked(True)
        prompt.accept()
        assert captured["name"] == "auto_prepare"

        # These were the old mutable cross-dialog fields. Mutating them after
        # acceptance must not narrow or broaden the worker's consent snapshot.
        dialog._auto_apply_after_prepare = False
        dialog._auto_capture_recovery_baseline = False
        result = captured["operation"]()
        assert result["apply_requested"] is True
        assert result["recovery"]["available"] is True
        assert baseline_captures == [True]
    finally:
        dialog.close()


def test_safe_automatic_checkup_audits_once_and_simulates_every_profile(
    tmp_path: Path, monkeypatch,
) -> None:
    _app()
    service = HostAdaptationService(tmp_path)
    dialog = AdaptationWorkbench(service)
    captured: dict[str, object] = {}
    audit_calls: list[bool] = []
    simulated: list[tuple[str, dict]] = []
    profiles = tuple(service.profiles())
    current = {"firewall": {"Domain": True, "Private": True, "Public": True}}

    monkeypatch.setattr(
        dialog,
        "_run_task",
        lambda name, operation: captured.update(name=name, operation=operation),
    )
    monkeypatch.setattr(
        service,
        "audit",
        lambda: audit_calls.append(True) or {"current": current, "findings": []},
    )
    monkeypatch.setattr(
        service,
        "sandbox",
        lambda profile_id, snapshot: (
            simulated.append((profile_id, snapshot))
            or {"profile_id": profile_id, "changes": []}
        ),
    )
    monkeypatch.setattr(
        service,
        "apply_plan",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(
            AssertionError("safe checkup attempted a host mutation")
        ),
    )
    try:
        dialog._run_safe_checkup()
        assert captured["name"] == "safe_checkup"
        result = captured["operation"]()
        assert result["complete"] is True and result["holds"] == []
        assert audit_calls == [True]
        assert [item["profile_id"] for item in result["simulations"]] == [
            profile.profile_id for profile in profiles
        ]
        assert simulated == [(profile.profile_id, current) for profile in profiles]
    finally:
        dialog.close()


@pytest.mark.parametrize("gap", ["simulation", "missing-current", "collector", "baseline", "comparison"])
def test_safe_checkup_retains_partial_results_without_authorizing_changes(gap) -> None:
    current = {"firewall": {"supported": True}}
    literal = "Get-NetFirewallAddressFilter <AccessDenied>\nRetained diagnostics 🛡"
    report = {"current": current, "findings": [{"key": "retained audit evidence"}]}
    if gap == "missing-current":
        report.pop("current")
    elif gap == "collector":
        report["incomplete_collectors"] = ["firewall"]
    elif gap in {"baseline", "comparison"}:
        report[f"{gap}_error"] = literal
    attempted, completed, queued = [], [], {}

    def sandbox(profile_id, snapshot):
        assert snapshot is current
        attempted.append(profile_id)
        if gap == "simulation" and profile_id == "public":
            raise PermissionError(literal)
        value = {"profile_id": profile_id, "changes": []}
        completed.append(value)
        return value

    def mutation_forbidden(*_args, **_kwargs):
        raise AssertionError("A no-write checkup attempted a host mutation")

    service = SimpleNamespace(
        audit=lambda: report, profiles=HostAdaptationService.profiles, sandbox=sandbox,
        apply_plan=mutation_forbidden, rollback=mutation_forbidden,
        capture_security_baseline=mutation_forbidden, restore_security_baseline=mutation_forbidden,
    )
    owner = SimpleNamespace(service=service, _run_task=lambda name, operation: queued.update(name=name, operation=operation))
    AdaptationWorkbench._run_safe_checkup(owner)
    assert queued["name"] == "safe_checkup"
    result = queued["operation"]()
    assert result["report"] is report and result["complete"] is False
    assert result["simulations"] == completed
    assert all(actual is expected for actual, expected in zip(result["simulations"], completed))
    assert result["requested_profiles"] == 3 and result["holds"]
    assert attempted == ([] if gap == "missing-current" else ["balanced", "public", "lockdown"])
    if gap == "simulation":
        assert [row["profile_id"] for row in completed] == ["balanced", "lockdown"]
        assert result["holds"] == [{"stage": "public", "detail": literal}]
    elif gap in {"baseline", "comparison"}:
        assert literal in result["holds"][0]["detail"]

    # Exercise the real completion branch while retaining an unrelated exact
    # preview. Partial checkup evidence must not enable Apply or replace it.
    class Label:
        def setText(self, text): self.value = text
        def text(self): return self.value

    notices, audits, audit_enabled = [], [], []
    exact_plan = object()
    owner._latest_plan = owner._latest_review = exact_plan
    owner.audit_button = SimpleNamespace(setEnabled=audit_enabled.append)
    owner.apply_button = SimpleNamespace(setEnabled=mutation_forbidden)
    owner.busy_label = Label()
    owner.footer_detail = Label()
    owner._display_audit = audits.append
    owner._show_notice = lambda *args: notices.append(args)
    owner._refresh_status = lambda: None
    AdaptationWorkbench._on_task_finished(owner, "safe_checkup", result, None)
    assert audits == [report] and audit_enabled == [True]
    assert "incomplete" in owner.footer_detail.text() and "host untouched" in owner.footer_detail.text()
    assert len(notices) == 1 and notices[0][0] == "Safe checkup incomplete"
    assert owner._latest_plan is exact_plan and owner._latest_review is exact_plan
    if gap in {"simulation", "baseline", "comparison"}:
        assert literal in notices[0][2]


def test_module_event_refresh_identity_covers_details_and_hmac(monkeypatch) -> None:
    _app()
    current = [
        Event(
            "Process Monitor",
            "process created",
            Severity.HIGH,
            100.0,
            {"pid": 7, "path": "C:/one.exe"},
            "a" * 64,
        )
    ]

    def snapshot(_name: str) -> dict:
        return {"intensity": 1, "health": 100, "status": "running", "events": current}

    detail = ModuleResourceDialog("Process Monitor", snapshot)
    detail._timer.stop()
    rebuilds = 0
    original = detail.table.setRowCount

    def counted(rows: int) -> None:
        nonlocal rebuilds
        rebuilds += 1
        original(rows)

    monkeypatch.setattr(detail.table, "setRowCount", counted)
    try:
        current[0] = Event(
            "Process Monitor",
            "process created",
            Severity.HIGH,
            100.0,
            {"pid": 8, "path": "C:/two.exe"},
            "a" * 64,
        )
        detail._refresh()
        assert rebuilds == 1
        assert detail.table.item(0, 0).data(Qt.ItemDataRole.UserRole).details["pid"] == 8

        current[0] = Event(
            "Process Monitor",
            "process created",
            Severity.HIGH,
            100.0,
            {"pid": 8, "path": "C:/two.exe"},
            "b" * 64,
        )
        detail._refresh()
        assert rebuilds == 2
    finally:
        detail.close()


def test_per_row_cve_analysis_is_owned_nonblocking_and_close_safe(
    monkeypatch,
) -> None:
    _app()
    entered = threading.Event()
    release = threading.Event()
    analysis_thread_ids: list[tuple[int, int]] = []
    results: list[dict] = []

    def blocking_analysis(rec: dict) -> dict:
        # QThread is created by Qt. current_thread() would register a
        # persistent CPython DummyThread just to observe its identity.
        analysis_thread_ids.append((threading.get_ident(), threading.get_native_id()))
        entered.set()
        assert release.wait(5.0)
        return {
            "cve": rec["cve"],
            "fix_available": False,
            "reason": "bounded test result",
        }

    from angerona.core import cve_fix_advisor

    monkeypatch.setattr(cve_fix_advisor, "analyze", blocking_analysis)
    # The admission lives on the shared QApplication. An earlier test in the
    # session may have closed it (aboutToQuit) or left reservations behind, so
    # this test starts from its own fresh admission.
    monkeypatch.setattr(QApplication.instance(), "_angerona_cve_detail_admission", None, raising=False)
    dashboard = ThreatIntelDashboard()
    dashboard._timer.stop()
    review = _AnalysisReviewDialog(dashboard)
    review.show()
    main_thread_ids = (threading.get_ident(), threading.get_native_id())
    dashboard._row_recs["CVE-2026-1234"] = {"cve": "CVE-2026-1234"}
    dashboard._analysis_rows["CVE-2026-1234"] = (dashboard._row_recs["CVE-2026-1234"],)
    worker = dashboard._start_detail_analysis(
        "CVE-2026-1234",
        {"cve": "CVE-2026-1234"},
        results.append,
    )
    assert worker is not None
    review._analysis_worker = worker
    from angerona.gui.cve_detail_admission import detail_analysis_admission

    admission = detail_analysis_admission()
    assert worker.parent() is admission
    assert entered.wait(2.0)
    assert len(analysis_thread_ids) == 1
    assert analysis_thread_ids[0][0] != main_thread_ids[0]
    assert analysis_thread_ids[0][1] != main_thread_ids[1]

    # Both close paths hide immediately but retain the owned QThread until its
    # bounded advisor call returns; no GUI-thread wait or processEvents shim is used.
    review.close()
    dashboard.close()
    _pump_events()
    assert not review.isVisible()
    assert not dashboard.isVisible()

    release.set()
    assert worker.wait(5_000)
    assert not worker.isRunning()
    _pump_events(12)
    assert admission.active_count == 0
    assert "CVE-2026-1234" not in dashboard._detail_workers
    assert results == [{
        "cve": "CVE-2026-1234",
        "fix_available": False,
        "reason": "bounded test result",
    }]
    assert "_start_detail_analysis" in inspect.getsource(
        ThreatIntelDashboard._stage_review
    )
    assert "processEvents" not in inspect.getsource(ThreatIntelDashboard._stage_review)

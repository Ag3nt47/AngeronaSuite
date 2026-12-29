"""A breach rescan links only the next explicitly selected folder attempt."""
from __future__ import annotations

import os
import threading
import time
from types import SimpleNamespace

import pytest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
from PySide6.QtWidgets import QApplication

from angerona.core.breach_state import BreachDisplaySnapshot
from angerona.gui.scan_center import ScanCenterPanel, _case_scan_summary

_CASE = "c" * 32


@pytest.fixture
def scan(tmp_path, monkeypatch):
    app = QApplication.instance() or QApplication([])
    ctx = SimpleNamespace(
        calls=[], records=[], accepted=True,
        current=BreachDisplaySnapshot(active=True, case_id=_CASE, details=(("Case", "Synthetic"),)),
        report={"status": "completed", "findings": [{"title": "PRIVATE"}]},
    )

    def record(*args):
        ctx.records.append(args)
        return ctx.accepted

    def scan_path(target, **kwargs):
        ctx.calls.append(target)
        return ctx.report

    ctx.controller = SimpleNamespace(snapshot=lambda: ctx.current, record_case_scan=record)
    ctx.manager = SimpleNamespace(_breach_state_controller=ctx.controller)
    ctx.panel = ScanCenterPanel(manager=ctx.manager)
    ctx.folder = tmp_path / "PRIVATE"
    ctx.folder.mkdir()
    ctx.panel.path_edit.setText(str(ctx.folder))
    ctx.service = SimpleNamespace(scan_path=scan_path, audit_listening_exposure=lambda **kwargs: ctx.report,
                                  summarize_network_posture=lambda **kwargs: ctx.report)
    monkeypatch.setattr(ctx.panel, "_service", lambda: ctx.service)
    ctx.panel.show()
    app.processEvents()

    def finish():
        worker = ctx.panel._worker_thread
        assert worker is not None
        worker.join(5)
        assert not worker.is_alive()
        app.processEvents()
        assert not ctx.panel._busy

    ctx.finish = finish
    try:
        yield ctx
    finally:
        ctx.panel.close()
        worker = ctx.panel._worker_thread
        if worker is not None and worker.ident is not None:
            worker.join(5)
            assert not worker.is_alive()
        ctx.panel.deleteLater()
        app.processEvents()


def test_case_link_ignores_previous_results_and_unrelated_scans(scan):
    panel = scan.panel
    panel._apply_result(scan.report)
    assert panel.prepare_case_rescan(_CASE)
    assert panel._case_notice.isVisible() and panel._cancel_case_link.isVisible()
    assert panel.path_edit.text() == str(scan.folder) and not panel._busy
    assert not scan.calls and not scan.records
    panel._apply_result(scan.report)
    panel._apply_error("stale")
    for button in (panel.ports_button, panel.network_button):
        button.click()
        scan.finish()
        assert panel.last_attempt_state == "completed"
    # Even another entry point using the selected path has no local case grant.
    panel._start("Separate approved operation", lambda *_: scan.report)
    scan.finish()
    assert not scan.records
    panel.path_scan_button.click()
    scan.finish()
    assert scan.calls == [scan.folder] and scan.records == [(_CASE, "completed", 1)]
    assert "queued" in panel._case_notice.text()
    panel.path_scan_button.click()
    scan.finish()
    assert len(scan.calls) == 2 and len(scan.records) == 1


def test_dismiss_pending_link_preserves_scope_and_ordinary_scans(scan):
    panel = scan.panel
    assert panel.prepare_case_rescan(_CASE)
    panel._cancel_case_link.click()
    assert not panel._case_card.isVisible()
    panel.path_scan_button.click()
    scan.finish()
    assert scan.calls == [scan.folder] and scan.records == []


def test_case_replaced_during_confirmation_refuses_stale_request(scan, monkeypatch):
    def confirm(*args, **kwargs):
        scan.current = BreachDisplaySnapshot(active=True, case_id="b" * 32, details=(("Case", "Next"),))
        return True

    panel = scan.panel
    assert panel.prepare_case_rescan(_CASE)
    panel.include_defender.setChecked(True)
    monkeypatch.setattr(panel, "_confirm_defender", confirm)
    panel.path_scan_button.click()
    assert not panel._busy and panel._worker_thread is None
    assert not scan.calls and not scan.records
    assert "unavailable" in panel._case_notice.text()
    assert not panel.prepare_case_rescan(_CASE)
    assert not panel.prepare_case_rescan("PRIVATE")


@pytest.mark.parametrize("reason", ["raised", "cancelled", "launch-refused", "queue-full"])
def test_terminal_outcome_once_even_when_cancelled_or_unavailable(scan, monkeypatch, reason):
    panel = scan.panel
    started = threading.Event()

    def worker(target, *, cancellation, progress):
        started.set()
        if reason == "cancelled":
            assert cancellation.wait(5)
        if reason == "queue-full":
            return scan.report
        raise OSError("PRIVATE")

    scan.service.scan_path = worker
    scan.accepted = reason != "queue-full"
    assert panel.prepare_case_rescan(_CASE)
    if reason == "launch-refused":
        def refuse(_):
            raise RuntimeError("PRIVATE")
        monkeypatch.setattr(threading.Thread, "start", refuse)
    panel.path_scan_button.click()
    if reason == "cancelled":
        assert started.wait(2)
        panel.stop_button.click()
    if reason != "launch-refused":
        scan.finish()
    expected = {"queue-full": ("completed", 1), "cancelled": ("cancelled", 0)}
    assert scan.records == [(_CASE, *expected.get(reason, ("failed", 0)))]
    assert not panel._busy and "PRIVATE" not in panel._case_notice.text()
    assert ("queued" if scan.accepted else "not recorded") in panel._case_notice.text()


@pytest.mark.parametrize("gap", [
    {"errors": ["PRIVATE"]}, {"coverage_incomplete": True}, {"supported": False},
    {"metrics": {"signature_files_incomplete": 1}}, {"components": [{"status": "limited"}]},
])
def test_completed_with_gaps_never_earns_full_scope_credit(gap):
    assert _case_scan_summary({"status": "completed", "findings": [1, 2], **gap}) == ("partial", 2)
    assert _case_scan_summary({"status": "PRIVATE"}) == ("unknown", 0)


def test_case_controller_receives_only_current_scope_summary(scan, tmp_path):
    from test_video_parity_case_response import case_graph, publish_chain

    with case_graph(tmp_path) as graph:
        publish_chain(graph, start=time.time() - 4, skip=("File Integrity Monitor",))
        graph.controller.process_once()
        current = graph.controller.snapshot()
        assert current.active
        scan.manager._breach_state_controller = graph.controller
        scan.report["errors"] = [str(scan.folder)]
        assert scan.panel.prepare_case_rescan(current.case_id)
        scan.panel.path_scan_button.click()
        scan.finish()
        graph.controller.process_once()
        after = graph.controller.snapshot()
        assert after.active and after.case_id == current.case_id
        added = [line for line in after.timeline if line not in current.timeline]
        assert len(added) == 1
        text = added[0][1]
        assert "partial" in text and "1 reported" in text and "PRIVATE" not in text
        assert graph.combat._queue.empty()

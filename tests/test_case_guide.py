"""Follow the dashboard's case links with inert alerts and a local test folder."""
from dataclasses import replace
from types import SimpleNamespace
import time

import pytest
from PySide6.QtWidgets import QComboBox, QMainWindow, QLabel, QTabWidget, QWidget

from angerona.core import breach_state as breach
from angerona.gui import breach_display as ui, pages
from angerona.gui.main_window import MainWindow
from angerona.gui.scan_center import ScanCenterPanel
from test_soar_queue_controls import _app, _refresh_panel
from test_video_parity_case_response import case_graph, publish_chain, rows


class _Window(QMainWindow):
    _open_case_queue = MainWindow._open_case_queue
    _open_scan_center = MainWindow._open_scan_center


@pytest.fixture
def active_case(tmp_path, monkeypatch):
    app = _app()
    monkeypatch.setattr(ui, "motion_allowed", lambda _: False)
    monkeypatch.setattr(breach, "protect_authority", lambda: (False, "Observe only"))
    with case_graph(tmp_path) as graph:
        controller = graph.controller
        graph.manager._breach_state_controller = controller
        window = _Window()
        window.manager, window.config = graph.manager, graph.config
        window.posture_lbl = QLabel(window)
        window._workspace_tabs = QTabWidget()
        window.setCentralWidget(window._workspace_tabs)
        window._body_splitter = window._right_tabs = QTabWidget()
        window._workspace_tabs.addTab(window._body_splitter, "Dashboard")
        window._right_tabs.addTab(QWidget(), "Alerts")
        window.soar_panel = pages.SoarPanel(graph.bus, graph.manager)
        window._right_tabs.addTab(window.soar_panel, "SOAR Queue")
        window.scan_center = ScanCenterPanel(manager=graph.manager)
        window._right_tabs.addTab(window.scan_center, "Scan Center")
        window.show()
        bridge = ui.BreachDisplayBridge(window)
        window._breach_view = bridge
        try:
            publish_chain(graph)
            controller.process_once()
            assert bridge.apply(controller.snapshot())
            app.processEvents()
            yield graph, bridge
        finally:
            bridge.shutdown()
            window.soar_panel.close()
            window.scan_center._cancel()
            worker = window.scan_center._worker_thread
            if worker is not None and worker.ident is not None:
                worker.join(5)
                assert not worker.is_alive()
            window.scan_center.close()
            window.close()
            window.deleteLater()
            app.processEvents()


def test_case_links_select_exact_queue_rows_without_approval(active_case):
    graph, bridge = active_case
    panel = bridge.window.soar_panel
    dialog = bridge.dialog
    assert "CASE-0001" in dialog.guide.steps["timeline"].text()
    assert "RESPONSE" in dialog.text.toPlainText() and "EVIDENCE" in dialog.text.toPlainText()
    dialog.json_button.click()
    assert '"Response authority"' in dialog.text.toPlainText()
    dialog.actions["investigate"].click()
    assert "RESPONSE" in dialog.text.toPlainText()
    dialog.startup_button.click()
    assert "Updater" in dialog.text.toPlainText() and "manual" in dialog.text.toPlainText()
    for route, kind in (("queue", "kill_process"), ("quarantine_file", "quarantine_file")):
        bridge.open_report().guide.buttons[route].click()
        _refresh_panel(panel)
        assert bridge.window._right_tabs.currentWidget() is panel
        assert panel._selected_record() == rows(graph)[kind]
        assert not panel._btn_execute.isEnabled() and graph.controller._requests.empty()
    panel.focus_case_response("f" * 32, "quarantine_file")
    _refresh_panel(panel)
    assert panel._selected_record() is None and not panel._btn_approve.isEnabled()
    assert graph.combat._queue.empty()


def test_real_local_scan_summary_and_reviewed_report(active_case, tmp_path, monkeypatch):
    from angerona.core.security_scan_center import SecurityScanCenter

    graph, bridge = active_case
    panel = bridge.window.scan_center
    service = SecurityScanCenter(psutil_module=SimpleNamespace(disk_partitions=lambda **_: []),
                                 usb_authorizer=lambda _path: (None, "untracked"))
    monkeypatch.setattr(panel, "_service", lambda: service)
    target = tmp_path / "private-folder-name"
    target.mkdir()
    (target / "note.txt").write_text("Local case workflow fixture.")
    bridge.dialog.guide.buttons["scan"].click()
    assert bridge.window._right_tabs.currentWidget() is panel and not panel._busy
    assert graph.controller._requests.empty()
    panel.path_edit.setText(str(target))
    panel.include_defender.setChecked(False)
    panel.path_scan_button.click()
    deadline = time.monotonic() + 10
    while (panel._busy or panel._active_case_scan) and time.monotonic() < deadline:
        _app().processEvents()
        time.sleep(0.005)
    assert not panel._busy and not panel._active_case_scan
    graph.controller.process_once()
    snapshot = graph.controller.snapshot()
    assert snapshot.active and snapshot.timeline[-1][1].startswith("Folder re-scan · ")
    assert "private-folder-name" not in str(snapshot.timeline)
    assert panel.last_attempt_state in {"completed", "partial", "limited"}
    bridge.apply(snapshot)
    dialog = bridge.open_report()
    dialog.guide.buttons["timeline"].click()
    assert "Folder re-scan" in dialog.text.toPlainText()
    monkeypatch.setattr(ui.QMessageBox, "question", lambda *_: ui.QMessageBox.StandardButton.Yes)
    dialog.actions["review_resolved"].click()
    graph.controller.process_once()
    assert bridge.apply(graph.controller.snapshot()) and not bridge.active
    assert not dialog.guide.buttons["scan"].isEnabled()
    history = bridge.open_history()
    assert history.findChild(QComboBox).count() == 1
    assert "TIMELINE" in history.text.toPlainText()
    assert "Folder re-scan" in history.text.toPlainText()
    assert "reviewed / resolved" in history.text.toPlainText()
    assert not history.actions["kill"].isEnabled() and history.guide is None
    history.actions["investigate"].click()
    assert "EVIDENCE" in history.text.toPlainText()
    history.actions["trace"].click()
    assert "TRACE  /  Read-only" in history.text.toPlainText()
    assert graph.combat._queue.empty()


def test_new_case_refreshes_open_report_even_with_popups_disabled(active_case):
    graph, bridge = active_case
    graph.config.breach_alert_popup_enabled = False
    original = bridge.snapshot
    bridge.dialog.startup_button.click()
    changed = replace(original, sequence=original.sequence + 1, case_id="e" * 32)
    assert bridge.apply(changed)
    assert changed.case_id in bridge.dialog.text.toPlainText()
    assert bridge.dialog._view == "investigate"
    bridge.dialog.guide.buttons["scan"].click()
    assert "changed or unavailable" in bridge.dialog.notice.text()
    assert not bridge.window.scan_center._pending_case_scan
    assert graph.controller._requests.empty()


def test_review_rechecks_same_case_and_row_after_target_change(active_case, monkeypatch):
    graph, bridge = active_case
    controller = graph.controller
    initial = controller.snapshot()
    panel = bridge.window.soar_panel
    row = rows(graph)["kill_process"]

    def change_during_confirmation(*_args):
        case = controller._cases[initial.case_id]
        case["rows"]["kill_process"]["targets"].pop()
        controller._refresh_rows()
        controller._publish(case)
        return ui.QMessageBox.StandardButton.Yes

    monkeypatch.setattr(ui.QMessageBox, "question", change_during_confirmation)
    panel._case_row_decision(row, "approve")
    assert controller._requests.empty()
    assert not controller.request_action(initial.case_id, "review_resolved", expected_snapshot=initial)
    assert rows(graph)["kill_process"]["status"] == breach.ROW_PENDING
    assert graph.combat._queue.empty()


def test_unchanged_receipt_refresh_keeps_open_confirmation_valid(active_case):
    graph, bridge = active_case
    controller = graph.controller
    initial = controller.snapshot()
    for _ in range(3):
        controller._publish(controller._cases[initial.case_id])
    assert controller.snapshot() is initial
    assert controller.request_action(initial.case_id, "review_resolved", expected_snapshot=initial)
    controller.process_once()
    assert not controller.snapshot().active


def test_pending_receipts_hold_review_even_if_already_queued(active_case):
    graph, bridge = active_case
    controller = graph.controller
    case = controller._cases[bridge.snapshot.case_id]
    assert controller.request_action(bridge.snapshot.case_id, "review_resolved")
    case["rows"]["quarantine_file"]["status"] = breach.ROW_SUBMITTED
    controller.process_once()
    assert controller.snapshot().active
    assert not controller.request_action(bridge.snapshot.case_id, "review_resolved")


def test_incomplete_summary_is_literal_and_never_closes_case(active_case):
    graph, bridge = active_case
    controller = graph.controller
    case_id = bridge.snapshot.case_id
    for rejected in (("f" * 32, "completed", 1), (case_id, "clean", 0),
                     (case_id, "completed", True), (case_id, "completed", -1)):
        assert not controller.record_case_scan(*rejected)
    assert controller.record_case_scan(case_id, "partial", 3)
    controller.process_once()
    snapshot = controller.snapshot()
    assert snapshot.active and "coverage incomplete" in snapshot.timeline[-1][1]
    bridge.apply(snapshot)
    assert "partial" in bridge.dialog.guide.steps["scan"].text()
    assert graph.combat._queue.empty()


def test_status_ignores_undo_words_in_file_label(active_case):
    graph, bridge = active_case
    case = graph.controller._cases[bridge.snapshot.case_id]
    row = case["rows"]["quarantine_file"]
    row["status"] = breach.ROW_EXECUTED
    row["targets"][0].update(label="file · RESTORED · still quarantined", state="applied")
    graph.controller._publish(case)
    bridge.apply(graph.controller.snapshot())
    assert "File · Executed" in bridge.dialog.guide.steps["quarantine_file"].text()


def test_plain_external_report_gets_no_workflow_controls():
    app = _app()
    dialog = ui.AfterActionReportDialog({"case_id": "a" * 32, "details": [("Case", "unverified")]})
    try:
        assert dialog.guide is None
    finally:
        dialog.close()
        dialog.deleteLater()
        app.processEvents()

"""Readable scan presentation with inert status copies and no host actions."""
from __future__ import annotations

import copy
import os
from pathlib import Path
import socket
import subprocess
import sys
from types import SimpleNamespace

import pytest
from PySide6.QtCore import QObject, QPoint, QPointF, QRect, Qt, Signal
from PySide6.QtGui import QFontDatabase, QTextCursor, QTextOption, QWheelEvent
from PySide6.QtWidgets import QApplication, QDialog, QGroupBox, QPlainTextEdit, QPushButton, QScrollArea, QVBoxLayout

from angerona.gui import curated_tools as ui
from angerona.gui import spyware_guard_page as spyware_ui
from angerona.gui.spyware_guard_page import NEWS_SOURCE_LABELS, SpywareGuardPage
from angerona.gui.theme import build_qss
from test_spyware_guard_page import FakeModule


class MemoryController(QObject):
    status_changed = Signal(dict)
    credits_ready = Signal(object)
    settings_saved = Signal()

    def __init__(self, manager):
        super().__init__()
        self.manager = manager
        self._closed = False
        self.requests = []
        self.cancels = 0
        self.storage_reviews = 0
        self.value = dict(state="ready", busy=False, installed=True, verified=True,
                          version="3.0.2", execution_available=True)

    def snapshot(self):
        return copy.deepcopy(self.value)

    def publish(self, **values):
        self.value.update(values)
        self.status_changed.emit(self.snapshot())

    def priority_scan(self, **options):
        self.requests.append(options)
        return True

    def cancel(self):
        self.cancels += 1

    def prepare(self): pass
    def scan(self, **_kwargs): pass
    def load_credits(self): pass
    def self_test(self): pass
    def open_tool(self): pass
    def revert(self): pass
    def save_options(self, _values): pass
    def clear_reports(self): pass

    def show_storage_review(self):
        self.storage_reviews += 1


@pytest.fixture
def memory(monkeypatch):
    def forbidden(*_args, **_kwargs):
        raise AssertionError("Scan presentation cannot dispatch host work")

    for name in ("connect", "connect_ex"):
        monkeypatch.setattr(socket.socket, name, forbidden)
    monkeypatch.setattr(socket, "create_connection", forbidden)
    monkeypatch.setattr(subprocess, "Popen", forbidden)
    monkeypatch.setattr(os, "system", forbidden)
    module = FakeModule()
    config = SimpleNamespace(**module.snapshot["settings"], ui_motion_enabled=True,
                             spyware_scan_native_enabled=False, spyware_scan_zero_breach_enabled=True,
                             spyware_scan_priority="high", spyware_scan_cpu_percent=40,
                             spyware_scan_memory_mib=256)
    manager = SimpleNamespace(cfg=config, modules={"SpywareGuard": module})
    controller = MemoryController(manager)
    monkeypatch.setattr(ui, "get_curated_tools_controller", lambda _manager: controller)
    if sys.platform == "win32":
        for filename in ("segoeui.ttf", "segoeuib.ttf", "consola.ttf", "seguiemj.ttf"):
            path = Path("C:/Windows/Fonts") / filename
            if path.is_file():
                assert QFontDatabase.addApplicationFont(str(path)) >= 0
    return controller, manager, config, module


def progress(finished=1, total=4, stage="toolkit"):
    return dict(request_id="a" * 32, unit="workflow_stages", stage=stage,
                finished=finished, total=total,
                planned_stages=("preflight", "native", "toolkit", "aggregation"),
                finished_stages=("preflight",))


def test_full_scope_is_explicit_and_saved_selections_survive_status_updates(memory):
    controller, manager, config, module = memory
    panel = ui.SpywareScanControls(manager)
    try:
        assert {group.title() for group in panel.findChildren(QGroupBox)} >= {
            "Scope", "Included checks", "Progress", "What's happening now", "Computer specs",
        }
        assert "Entire PC" in panel.scope_button.text()
        assert panel.layout().itemAt(0).widget() is panel.progress_group
        assert (panel.layout().indexOf(panel.progress_group) < panel.layout().indexOf(panel.hits)
                < panel.layout().indexOf(panel.explanation_group) < panel.layout().indexOf(panel.resource_group)
                < panel.layout().indexOf(panel.setup_toggle))
        assert panel.explanation_group.layout().indexOf(panel.activity) < panel.explanation_group.layout().indexOf(panel.current_file)
        assert panel.setup_body.isHidden() and "Entire PC · Zero-Breach" in panel.setup_summary.text()
        assert not panel.native.isChecked() and panel.zero_breach.isChecked()
        assert panel.priority.currentData() == "high"
        assert panel.cpu.value() == 40 and panel.memory.value() == 256
        assert controller.requests == [] and module.calls == []
        assert panel.start()
        assert controller.requests[-1]["mode"] == "full"
        assert controller.requests[-1]["targets"] == ()
        assert controller.requests[-1]["native_enabled"] is False
        assert controller.requests[-1]["max_cpu_percent"] == 40
        panel._scope_actions["browser"].trigger()
        controller.publish(busy=True, scan_progress=progress())
        assert panel._scope_mode == "browser"
        assert panel.start()
        assert controller.requests[-1]["mode"] == "browser"
        assert config.spyware_scan_native_enabled is False
        assert module.calls == []
        panel._scope_actions["targeted"].trigger()
        before = len(controller.requests)
        assert not panel.start()
        assert len(controller.requests) == before
        assert panel.setup_toggle.isChecked() and not panel.setup_body.isHidden()
        assert "Choose local evidence" in panel.scope_error.text()
        panel.scope_paths.setPlainText("D:/synthetic/evidence")
        assert panel.start()
        assert controller.requests[-1]["targets"] == ("D:/synthetic/evidence",)
    finally:
        panel.close()


def test_hits_keep_exact_native_advisories_separate_from_toolkit_classification(memory):
    controller, manager, _, module = memory
    panel = ui.SpywareScanControls(manager)
    panel.show()
    QApplication.processEvents()
    try:
        controller.publish(busy=True, scan_progress=progress())
        assert "Native advisory counts pending" in panel.hits.text()
        assert "Zero-Breach counts pending" in panel.hits.text()
        assert "0" not in panel.hits.text()
        native = dict(request_id="b" * 32, lifecycle_generation=3, request_finished=True, collector_finished=True,
                      finding_counts={"advisory": 3, "omitted": 1}, coverage_incomplete=True)
        controller.publish(native_scan_completion=native)
        assert "3 advisory hits" not in panel.hits.text()
        native["request_id"] = "a" * 32
        toolkit = dict(match_counts={"total": 3, "tool_findings": 1, "references": 2, "withdrawn": 0,
                                     "displayed": 3, "omitted": 0}, coverage_incomplete=False)
        controller.publish(busy=False, lifecycle="terminal", scan_progress=progress(4, stage="finished"),
                           native_scan_completion=native, details={"zero_breach": toolkit},
                           match_counts=toolkit["match_counts"], coverage_incomplete=True)
        hits = panel.hits.text()
        assert "3 advisory hits · omitted details: 1. Coverage incomplete." in hits
        assert "1 tool finding · 2 contextual references" in hits and "Recorded coverage only" in hits
        assert not controller.requests and not module.calls
    finally:
        panel.close()


def test_scan_options_ignore_wheel_but_keep_click_and_keyboard_selection(memory):
    controller, manager, _, _ = memory
    widget = ui.CuratedScannerWidget(manager, controller=controller)
    try:
        assert widget.mode.currentData() == "full"
        for control in (widget.mode, widget.device, widget.priority_controls.priority,
                        widget.priority_controls.cpu, widget.priority_controls.memory):
            before = control.currentIndex() if hasattr(control, "currentIndex") else control.value()
            event = QWheelEvent(QPointF(10, 10), QPointF(10, 10), QPoint(), QPoint(0, -120),
                                Qt.MouseButton.NoButton, Qt.KeyboardModifier.NoModifier,
                                Qt.ScrollPhase.NoScrollPhase, False)
            control.wheelEvent(event)
            after = control.currentIndex() if hasattr(control, "currentIndex") else control.value()
            assert after == before
            assert not event.isAccepted()  # The surrounding scroll view retains the gesture.
        widget.mode.setCurrentIndex(widget.mode.findData("browser"))
        assert widget.mode.currentData() == "browser"
        assert "#b91c1c" in widget.priority_button.styleSheet()
    finally:
        widget.close()


@pytest.mark.parametrize("work", [QRect(-1920, 0, 1536, 816), QRect(-1920, 0, 640, 480)])
def test_real_github_hub_keeps_all_tabs_and_scope_edits_inside_work_area(memory, work):
    controller, manager, _, module = memory
    dialog = ui.GitHubToolsDialog(manager)
    dialog.screen = lambda: SimpleNamespace(availableGeometry=lambda: QRect(work))
    dialog.setStyleSheet(build_qss(scale=1.1))
    try:
        dialog.show()
        dialog.scanner.targets.setPlainText("D:/synthetic/kept-evidence")
        dialog.scanner.mode.setCurrentIndex(dialog.scanner.mode.findData("browser"))
        for index in range(dialog.tabs.count()):
            dialog.tabs.setCurrentIndex(index)
            QApplication.processEvents()
            dialog._window_fit.fit_now(work)
            assert work.contains(dialog.frameGeometry())
            assert dialog.tabs.currentIndex() == index
        assert [dialog.tabs.tabText(index) for index in range(dialog.tabs.count())] == [
            "Curated scanners", "Source library & analysis", "Suggested tools", "Rules & Playbooks", "Settings"]
        review = next(button for button in dialog.findChildren(ui.QPushButton)
                      if button.text() == "Review / export retained reports…")
        assert controller.storage_reviews == 0
        review.click()
        assert controller.storage_reviews == 1 and module.calls == []
        assert dialog.scanner.mode.currentData() == "browser"
        assert dialog.scanner.targets.toPlainText() == "D:/synthetic/kept-evidence"
        assert controller.requests == []
    finally:
        dialog.retire_view()
        dialog.deleteLater()


def test_progress_uses_only_stage_counters_and_stops_animation_when_hidden(memory, monkeypatch):
    controller, manager, config, _ = memory
    from angerona.gui import header_controls
    monkeypatch.setattr(header_controls, "_windows_client_animations_enabled", lambda: True)
    monkeypatch.delenv("ANGERONA_REDUCE_MOTION", raising=False)
    panel = ui.SpywareScanControls(manager)
    panel.show()
    QApplication.processEvents()
    try:
        controller.publish(busy=True, scan_progress=progress(),
                           message="Untrusted toolkit says <b>100% complete</b>",
                           resource_usage={"cpu_percent": 80, "rss_mib": 512,
                                           "read_bytes": 1024**2, "write_bytes": 0})
        assert panel.progress_ring.percent == 25
        assert "Toolkit process · liveness unavailable · latest available sample" in panel.resources.text()
        assert "1/4" in panel.progress_count.text()
        assert "exact file completion is unavailable" in panel.stage_explanation.text()
        assert panel.stage_explanation.textFormat() == Qt.TextFormat.PlainText
        assert panel.progress_ring._timer.isActive()
        for _ in range(5):
            panel.progress_ring._rotate()
        controller.publish(resource_usage={"cpu_percent": 90, "rss_mib": 1024})
        assert panel.progress_ring.percent == 25
        assert "100% complete" not in panel.stage_explanation.text()
        controller.publish(scan_progress=progress(finished=True))
        assert panel.progress_ring.percent is None
        assert "Indeterminate" in panel.progress_count.text()
        controller.publish(scan_progress=progress(2), admin_state={"verified": True, "elevated": False,
                                                                 "integrity": "medium"})
        assert panel.progress_ring.percent == 50
        assert "Ordinary-user token" in panel.privileges.text()
        assert "No new authority" in panel.privileges.text()
        controller.publish(busy=False, state="incomplete", scan_progress=progress(4, stage="finished"))
        assert panel.progress_ring.percent == 100
        assert "incomplete coverage" in panel.progress_stage.text()
        assert "unavailable or stopped early" in panel.stage_explanation.text()
        assert "A clean verdict requires more evidence" in panel.stage_explanation.text()
        controller.publish(resource_usage={"process_alive": False, "cpu_percent": 12, "rss_mib": 48})
        assert "Toolkit process · stopped · latest available sample" in panel.resources.text()
        assert "12.0%" in panel.resources.text()
        panel.explanation_toggle.setChecked(True)
        assert panel.explanation_details.isVisible()
        assert "External toolkit findings remain leads" in panel.explanation_details.text()
        assert "Coverage gaps are checks that were skipped, unavailable, or interrupted" in panel.explanation_details.text()
        config.ui_motion_enabled = False
        controller.publish(busy=True, scan_progress=progress(2))
        assert not panel.progress_ring._timer.isActive()
        panel.hide()
        assert not panel.progress_ring._timer.isActive()
        assert panel.progress_ring.percent == 50
    finally:
        panel.close()


def test_spyware_workspace_orders_sections_and_reuses_dashboard_sample_on_reopen(memory):
    from angerona.gui.main_window import MainWindow

    controller, manager, config, module = memory
    owner = QDialog()
    owner.manager, owner.config, owner.bus = manager, config, None
    owner._spyware_guard_dialog = None
    owner._spyware_guard_btn = QPushButton(owner)
    owner._show_settings = lambda _section: None
    sample = dict(cpu=18, ram=75, memory_total=16 * 1024**3, available=4 * 1024**3)
    reads = []
    receivers = []

    def latest_sample():
        reads.append(True)
        return dict(sample)

    owner.system_pulse = SimpleNamespace(
        latest_sample=latest_sample, sample_ready=SimpleNamespace(connect=receivers.append),
    )
    try:
        dialog = MainWindow._open_spyware_guard(owner)
        page = owner.spyware_guard_page
        panel = page.priority_scan
        assert page.layout().indexOf(page.news_strip) < page.layout().indexOf(panel)
        assert page.layout().indexOf(panel) < page.layout().indexOf(page.tabs)
        layout = panel.layout()
        assert layout.indexOf(panel.progress_group) < layout.indexOf(panel.explanation_group)
        assert panel.item_progress.parentWidget() is panel.explanation_group
        assert panel.explanation_group.layout().indexOf(panel.activity) < panel.explanation_group.layout().indexOf(panel.item_progress)
        assert layout.indexOf(panel.explanation_group) < layout.indexOf(panel.resource_group)
        assert layout.indexOf(panel.resource_group) < layout.indexOf(panel.setup_toggle)
        assert layout.indexOf(panel.resource_group) < layout.indexOf(panel.steps_scroll)
        assert "Host CPU load: 18.0%" in panel.host_specs.text()
        assert "16.0 GiB total · 4.0 GiB available · 75.0% used" in panel.host_specs.text()
        assert "Toolkit process" in panel.resources.text() and "Privilege" in panel.privileges.text()
        assert reads == [True] and len(receivers) == 1
        receivers[0](dict(sample, cpu=26))
        assert "Host CPU load: 26.0%" in panel.host_specs.text()
        receivers[0]({"error": "synthetic unavailable sample"})
        assert "Host CPU load: 26.0%" in panel.host_specs.text()
        dialog.close()
        assert MainWindow._open_spyware_guard(owner) is dialog
        assert reads == [True] and len(receivers) == 1

        standalone = page.zero_breach.priority_controls
        assert standalone.host_specs is None
        assert standalone.resource_group.title() == "Scan resources & permissions"
        assert (standalone.layout().indexOf(standalone.explanation_group)
                < standalone.layout().indexOf(standalone.resource_group)
                < standalone.layout().indexOf(standalone.steps_scroll))
        assert controller.requests == [] and module.calls == []
    finally:
        MainWindow._close_spyware_guard_window(owner)
        owner.close()
        owner.deleteLater()


@pytest.mark.parametrize("width,height", [(1536, 816), (1092, 582), (640, 480)])
def test_real_spyware_workspace_fits_with_scroll_and_preserves_tabs_and_edits(memory, width, height):
    controller, manager, config, module = memory
    dialog = QDialog()
    dialog.setMinimumSize(560, 420)
    dialog.resize(1080, 900)
    work = QRect(-1920, 0, width, height)
    dialog.screen = lambda: SimpleNamespace(availableGeometry=lambda: QRect(work))
    layout = QVBoxLayout(dialog)
    page = SpywareGuardPage(manager, config, None, dialog)
    layout.addWidget(page)
    dialog.setStyleSheet(build_qss(scale=1.1))
    try:
        dialog.show()
        for _ in range(5):
            QApplication.processEvents()
            page._window_fit.fit_now(work)
        assert work.contains(dialog.frameGeometry()), (work, dialog.frameGeometry())
        assert page._window_fit.scroll_area is not None
        assert "#b91c1c" in page.scan_button.styleSheet()
        assert tuple(page.tabs.tabText(index) for index in range(page.tabs.count())) == (
            "Dashboard", "Definitions", "Policy / Beacon", "Research / Rules",
            "Sandbox", "Field Guide", "Zero-Breach", "Mini Scanner",
        )
        page.priority_scan.scope_paths.setPlainText("D:/synthetic/kept-evidence")
        page.priority_scan._scope_actions["browser"].trigger()
        for index in range(page.tabs.count()):
            page.tabs.setCurrentIndex(index)
            QApplication.processEvents()
            page._window_fit.fit_now(work)
            assert page.tabs.currentIndex() == index
            assert work.contains(dialog.frameGeometry())
        scroll = page._window_fit.scroll_area
        scroll.ensureWidgetVisible(page.tabs, 0, 0)
        QApplication.processEvents()
        assert QRect(page.tabs.mapTo(scroll.viewport(), QPoint()), page.tabs.size()).intersects(scroll.viewport().rect())
        page.priority_scan.explanation_toggle.setChecked(True)
        QApplication.processEvents()
        page._window_fit.fit_now(work)
        assert work.contains(dialog.frameGeometry())
        assert page.priority_scan._scope_mode == "browser"
        assert page.priority_scan.scope_paths.toPlainText() == "D:/synthetic/kept-evidence"
        assert controller.requests == [] and module.calls == []
        assert config.spyware_scan_cpu_percent == 40
    finally:
        page.close()
        dialog.close()
        dialog.deleteLater()


def test_reader_rows_show_real_counts_unknown_eta_and_keep_widgets_and_scroll(memory):
    controller, manager, config, _ = memory
    panel = ui.SpywareScanControls(manager)
    panel.resize(620, 700)
    panel.show()
    steps = [dict(id=f"reader-{index}", label=f"Synthetic reader {index}", state="running" if index == 3 else "pending",
                  completed=25 if index == 3 else 0, total=100 if index == 3 else None,
                  percent=None, unit="records", elapsed_s=12, remaining_s=None)
             for index in range(12)]
    value = dict(operation_id="a" * 32, state="running", current_task="Read observed browser records",
                 current_file="D:/synthetic/<literal>/History", overall_percent=25, elapsed_s=12,
                 remaining_s=None, steps=steps)
    try:
        controller.publish(busy=True, scan_progress=progress(), timeout_seconds=600,
                           scanner_progress={"toolkit": value})
        QApplication.processEvents()
        row = panel.step_rows["toolkit:reader-3"]
        assert row.bar.value() == 25 and "25/100 records" in row.count.text()
        assert "ETA Calculating" in row.count.text()
        assert "Read observed browser records" in panel.activity.text()
        assert "D:/synthetic/<literal>/History" in panel.current_file.text()
        assert panel.current_file.textFormat() == Qt.TextFormat.PlainText
        assert "time budget 600s" in panel.timing.text() and "Calculating" in panel.timing.text()
        assert panel.progress_ring.percent < 100
        panel.steps_scroll.verticalScrollBar().setValue(80)
        position = panel.steps_scroll.verticalScrollBar().value()
        value["steps"][3]["completed"] = 30
        controller.publish(scanner_progress={"toolkit": value})
        assert panel.step_rows["toolkit:reader-3"] is row
        assert row.bar.value() == 30
        assert panel.steps_scroll.verticalScrollBar().value() == position
        controller.publish(busy=False, state="timed-out", message="Time budget reached (600s). Synthetic reader deadline.")
        assert "Time budget reached" in panel.progress_stage.text()
        assert "600s" in panel.outcome.text()
        assert panel.step_rows["toolkit:reader-3"] is row
        assert "no scan is running" not in panel.activity.text()  # Last observed task is retained.
        assert "incomplete coverage" in panel.stage_explanation.text()
        assert not panel.cancel_button.isEnabled()
        assert not panel.progress_ring._timer.isActive()
        panel.budget.setValue(900)
        assert panel.start()
        assert controller.requests[-1]["timeout_seconds"] == 900
        assert not hasattr(config, "github_tools_timeout_seconds")
    finally:
        panel.close()


def test_active_or_draining_workflow_never_displays_one_hundred_percent(memory):
    controller, manager, _, _ = memory
    panel = ui.SpywareScanControls(manager)
    panel.show()
    QApplication.processEvents()
    try:
        controller.publish(busy=True, scan_progress=progress(4, stage="aggregation"), lifecycle="draining")
        assert panel.progress_ring.percent == 99
        assert "Stopping" in panel.progress_stage.text()
        assert panel.cancel_button.isEnabled()
        controller.publish(busy=False, state="completed", lifecycle="terminal", scan_progress=progress(4, stage="finished"))
        assert panel.progress_ring.percent == 100
    finally:
        panel.close()


def test_current_query_item_has_separate_real_percent_eta_and_neutral_units(memory):
    controller, manager, _, _ = memory
    panel = ui.SpywareScanControls(manager)
    panel.show()
    QApplication.processEvents()
    value = dict(state="running", current_file="D:/synthetic/History", current_task="Process current query",
                 overall_percent=None, completed_steps=0, total_steps=8,
                 item_completed=40, item_total=100, item_unit="database rows processed", item_remaining_s=30,
                 remaining_s=None, steps=[])
    try:
        controller.publish(busy=True, scan_progress=progress(), scanner_progress={"toolkit": value})
        assert panel.item_progress.value() == 40 and "40%" in panel.item_progress.format()
        assert "40/100 database rows processed" in panel.item_caption.text()
        assert "item ETA 0:30" in panel.item_caption.text()
        assert "database rows processed read" not in panel.current_file.text()
        assert panel.progress_ring.percent == 25  # Current query is not whole-reader completion.
        assert "ETA Calculating" in panel.timing.text()
        value.update(item_completed=4096, item_total=8192, item_unit="bytes read", item_remaining_s=2)
        controller.publish(scanner_progress={"toolkit": value})
        assert panel.item_progress.value() == 50 and "4,096/8,192 bytes read" in panel.item_caption.text()
        value.update(item_total=None, item_remaining_s=None)
        controller.publish(scanner_progress={"toolkit": value})
        assert "indeterminate" in panel.item_progress.format()
        assert "4,096 observed" in panel.item_caption.text() and "Calculating" in panel.item_caption.text()
    finally:
        panel.close()


@pytest.mark.parametrize("state", ["running", "cancelled"])
def test_native_hash_step_includes_observed_partial_file_without_finishing_other_candidates(memory, state):
    row = ui.ScanStepRow()
    try:
        step = dict(id="hashes", label="Bounded file hashes", state=state, completed=1, total=4,
                    unit="candidate records", percent=99, item_completed=512, item_total=1024,
                    item_unit="bytes", percent_basis="completed candidate slots plus current file byte fraction")
        row.apply("Native SpywareGuard", step)
        assert row.bar.value() == 37 and row.bar.format() == "37.5%"
        assert "1/4 candidate records" in row.count.text()
        assert "includes this current-file byte fraction" in row.count.text()
        step["item_completed"] = 1024
        row.apply("Native SpywareGuard", step)
        assert row.bar.value() == 50  # One settled slot + one observed file's bytes, not all four.
        row.apply("Zero-Breach", step)
        assert row.bar.value() == 25  # A file/query item cannot advance an entire toolkit reader.
    finally:
        row.close()


@pytest.mark.parametrize("item_done,item_total", [
    (True, 1024), (512, False), (-1, 1024), (1025, 1024),
    (float("nan"), 1024), (512, float("inf")), (512, 0), (512, 17 * 1024**2),
])
def test_malformed_partial_file_counts_cannot_inflate_native_step_percent(memory, item_done, item_total):
    row = ui.ScanStepRow()
    try:
        row.apply("Native SpywareGuard", dict(id="hashes", state="running", completed=1, total=4,
                  unit="candidate records", percent=99, item_completed=item_done, item_total=item_total,
                  item_unit="bytes", percent_basis="completed candidate slots plus current file byte fraction"))
        assert row.bar.value() == 25 and row.bar.format() == "25%"
    finally:
        row.close()


@pytest.mark.parametrize("ended_state", ["completed", "timed-out", "cancelled", "failed"])
def test_retired_toolkit_rows_are_not_run_while_native_request_still_drains(memory, ended_state):
    controller, manager, _, _ = memory
    panel = ui.SpywareScanControls(manager)
    panel.show()
    QApplication.processEvents()
    try:
        native = dict(state="cancelling", current_task="Finishing an owned native collector", steps=[
            dict(id="persistence", label="Persistence", state="running", completed=0, total=1),
            dict(id="processes", label="Processes", state="pending", completed=0, total=None)])
        toolkit = dict(state=ended_state, current_file="D:/synthetic/History", steps=[
            dict(id="history", label="History", state="running", completed=20, total=100),
            dict(id="cookies", label="Cookies", state="queued", completed=0, total=None),
            dict(id="logs", label="Logs", state="pending", completed=0, total=None)])
        controller.publish(busy=True, state="stopping", lifecycle="draining", scan_progress=progress(),
                           scanner_progress={"native": native, "toolkit": toolkit})
        assert "running" in panel.step_rows["native:persistence"].caption.text()
        assert "pending" in panel.step_rows["native:processes"].caption.text()
        assert "Interrupted" in panel.step_rows["toolkit:history"].caption.text()
        assert panel.step_rows["toolkit:history"].bar.value() == 20
        assert "Not run" in panel.step_rows["toolkit:cookies"].caption.text()
        assert "Not run" in panel.step_rows["toolkit:logs"].caption.text()
        assert "Calculating" not in panel.step_rows["toolkit:logs"].count.text()
        assert panel.cancel_button.isEnabled()  # Native collector remains owned and active.
        assert panel.progress_ring.percent < 100
    finally:
        panel.close()


def test_longer_per_run_choice_preserves_saved_limit_and_completed_scanner_reaches_100(memory):
    controller, manager, config, _ = memory
    before = copy.deepcopy(vars(config))
    panel = ui.SpywareScanControls(manager)
    panel.show()
    QApplication.processEvents()
    try:
        assert panel.budget.minimum() == 30 and panel.budget.maximum() == 14400
        assert panel.budget.value() == 3600
        assert ui._LIMITS["github_tools_timeout_seconds"][1:] == (300, 30, 900)
        assert ui._LIMITS["spyware_scan_timeout_seconds"][1:] == (3600, 30, 14400)
        panel.budget.setValue(14400)
        assert panel.start()
        assert controller.requests[-1]["timeout_seconds"] == 14400
        assert vars(config) == before
        controller.publish(busy=True, scan_progress=progress(4, stage="aggregation"), scanner_progress={
            "native": {"state": "completed", "overall_percent": 100, "steps": []},
            "toolkit": {"state": "running", "overall_percent": 100, "steps": []},
        })
        assert "100%" in panel.scanner_summaries["native"].text()
        assert "99%" in panel.scanner_summaries["toolkit"].text()
        assert panel.progress_ring.percent < 100
        controller.publish(scanner_progress={
            "native": {"state": "running", "overall_percent": 100, "steps": []},
            "toolkit": {"state": "completed", "overall_percent": 100, "steps": []},
        })
        assert "99%" in panel.scanner_summaries["native"].text()
        assert "100%" in panel.scanner_summaries["toolkit"].text()
    finally:
        panel.close()


def _utf16_length(text):
    return len(text.encode("utf-16-le")) // 2


def _settle_layout():
    for _ in range(6):
        QApplication.processEvents()


def _inside_horizontally(widget, ancestor):
    origin = widget.mapTo(ancestor, QPoint())
    assert origin.x() >= 0, (widget.objectName(), widget.geometry())
    assert origin.x() + widget.width() <= ancestor.width(), (widget.objectName(), widget.geometry(), ancestor.size())


def _no_sibling_overlap(widgets, ancestor):
    rectangles = [QRect(widget.mapTo(ancestor, QPoint()), widget.size()) for widget in widgets]
    for index, rectangle in enumerate(rectangles):
        assert all(not rectangle.intersects(other) for other in rectangles[index + 1:]), rectangles


def _assert_observed_text_lines_fit(field):
    field.toggle.setChecked(True)
    _settle_layout()
    editor = field.editor
    assert editor.isVisible() and editor.isReadOnly()
    assert editor.lineWrapMode() == QPlainTextEdit.LineWrapMode.WidgetWidth
    assert editor.wordWrapMode() == QTextOption.WrapMode.WrapAtWordBoundaryOrAnywhere
    document = editor.document()
    document_layout = document.documentLayout()
    document_layout.documentSize()
    block = document.firstBlock()
    line_count = 0
    while block.isValid():
        # Public geometry access forces this block's actual layout at the
        # visible editor width, including blocks below its bounded viewport.
        document_layout.blockBoundingRect(block)
        block_layout = block.layout()
        covered = 0
        if block.text():
            assert block_layout.lineCount() > 0
        for index in range(block_layout.lineCount()):
            line = block_layout.lineAt(index)
            assert line.textStart() == covered
            covered += line.textLength()
            assert line.width() <= editor.viewport().contentsRect().width() + 1
            assert line.naturalTextWidth() <= editor.viewport().contentsRect().width() + 1
            line_count += 1
        assert covered == _utf16_length(block.text())
        block = block.next()
    assert editor.horizontalScrollBar().maximum() == 0
    return line_count


@pytest.mark.parametrize("width,scale", [(360, 1.0), (480, 1.35), (640, 1.6), (1100, 1.35)])
def test_live_scan_content_reflows_without_horizontal_overflow_or_lost_state(memory, width, scale):
    controller, manager, _, module = memory
    panel = ui.SpywareScanControls(manager)
    area = QScrollArea()
    area.setWidgetResizable(True)
    area.setWidget(panel)
    area.setStyleSheet(build_qss(scale=scale))
    area.resize(width, 600)
    # The deliberately unbroken component exercises actual native line breaks,
    # while exact text remains available for selection and copying.
    path = "D:/synthetic/<literal>/🧪/" + "very_long_evidence_component_" * 18 + "/History"
    reader = dict(state="running", current_file=path,
                  current_task="Review " + "a long observed task description " * 10,
                  overall_percent=25, steps=[
                      dict(id=f"reader-{index}", label="Synthetic reader with a long observation caption " * 3,
                           state="running", completed=25, total=100, unit="records", elapsed_s=12)
                      for index in range(14)])
    try:
        panel.setup_toggle.setChecked(True)
        panel._scope_actions["targeted"].trigger()
        panel.scope_paths.setPlainText("D:/synthetic/preserved-selection")
        panel.toggle.setChecked(True)
        panel.explanation_toggle.setChecked(True)
        controller.publish(busy=True, scan_progress=progress(), scanner_progress={"toolkit": reader})
        area.show()
        _settle_layout()
        assert area.horizontalScrollBar().maximum() == 0
        assert panel.steps_scroll.horizontalScrollBar().maximum() == 0
        assert panel.current_file.text() == "Current file: Zero-Breach: " + path
        assert panel.current_file.summary.accessibleName() == panel.current_file.text()
        assert "&lt;literal&gt;" in panel.current_file.toolTip()
        assert "…" in panel.current_file.summary.text()
        assert _assert_observed_text_lines_fit(panel.current_file) > 1
        assert _assert_observed_text_lines_fit(panel.activity) > 1
        panel.current_file.setSelection(_utf16_length("Current file: Zero-Breach: "), _utf16_length(path))
        assert panel.current_file.selectedText() == path
        for label in (panel.timing, panel.item_caption,
                      panel.progress_stage, panel.progress_count, panel.stage_explanation,
                      panel.explanation_details, panel.resources, panel.privileges):
            if not label.isHidden():
                _inside_horizontally(label, panel)
                assert label.height() >= label.heightForWidth(label.width()), (label.text(), label.size())
        for field in (panel.activity, panel.current_file):
            _inside_horizontally(field, panel)
            _no_sibling_overlap((field.summary, field.toggle, field.copy_button), field)
            assert (field.summary.fontMetrics().horizontalAdvance(field.summary.text())
                    <= field.summary.contentsRect().width() + 1)
        assert panel.activity.copy_button.text() == "Copy task"
        assert panel.current_file.copy_button.text() == "Copy file"
        for widget in (panel.scope_group, panel.checks_group, panel.progress_group,
                       panel.explanation_group, panel.resource_group):
            _inside_horizontally(widget, panel)
        _no_sibling_overlap((panel.progress_ring, panel._progress_captions, panel.cancel_button), panel.progress_group)
        _no_sibling_overlap(tuple(panel.stage_chips.values()), panel.explanation_group)
        if width == 360:
            assert panel._progress_mode != 0
        row = panel.step_rows["toolkit:reader-3"]
        ring = panel.progress_ring
        scope_document = panel.scope_paths.document()
        observed_documents = (panel.activity.editor.document(), panel.current_file.editor.document())
        for next_width, next_scale in ((width + 200, scale + 0.15), (width, scale)):
            area.resize(next_width, 600)
            area.setStyleSheet(build_qss(scale=next_scale))
            _settle_layout()
            assert area.horizontalScrollBar().maximum() == 0
            assert panel.steps_scroll.horizontalScrollBar().maximum() == 0
            assert panel.step_rows["toolkit:reader-3"] is row and panel.progress_ring is ring
            _no_sibling_overlap((panel.progress_ring, panel._progress_captions, panel.cancel_button), panel.progress_group)
            assert _assert_observed_text_lines_fit(panel.current_file) > 1
        assert panel.steps_scroll.verticalScrollBar().maximum() > 0
        panel.steps_scroll.verticalScrollBar().setValue(80)
        area.verticalScrollBar().setValue(120)
        inner_position = panel.steps_scroll.verticalScrollBar().value()
        outer_position = area.verticalScrollBar().value()
        reader["steps"][3]["completed"] = 30
        controller.publish(scanner_progress={"toolkit": reader})
        _settle_layout()
        assert panel.step_rows["toolkit:reader-3"] is row
        assert row.bar.value() == 30 and panel.progress_ring is ring
        assert panel.scope_paths.document() is scope_document
        assert panel.activity.editor.document() is observed_documents[0]
        assert panel.current_file.editor.document() is observed_documents[1]
        assert panel.activity.toggle.isChecked() and panel.current_file.toggle.isChecked()
        assert panel.steps_scroll.verticalScrollBar().value() == inner_position
        assert area.verticalScrollBar().value() == outer_position
        assert panel._scope_mode == "targeted" and panel.scope_paths.toPlainText() == "D:/synthetic/preserved-selection"
        assert panel.priority.currentData() == "high" and panel.cpu.value() == 40
        assert panel.toggle.isChecked() and panel.explanation_toggle.isChecked()
        assert panel.cancel_button.isEnabled() and panel.progress_ring.percent < 100
        assert "no scan is running" not in panel.activity.text()
        assert controller.requests == [] and controller.cancels == 0 and module.calls == []
    finally:
        panel._clock.stop()
        area.close()
        area.deleteLater()


@pytest.mark.parametrize("width,scale", [(360, 1.0), (480, 1.35), (640, 1.6)])
def test_news_and_scan_actions_reflow_and_full_summary_height_remains_readable(memory, width, scale):
    controller, manager, config, module = memory
    page = SpywareGuardPage(manager, config, None)
    area = QScrollArea()
    area.setWidgetResizable(True)
    area.setWidget(page)
    area.setStyleSheet(build_qss(scale=scale))
    area.resize(width, 600)
    try:
        area.show()
        _settle_layout()
        page._timer.stop()
        page._news_rotation_timer.stop()
        page._news_scroll_timer.stop()
        page.news_source_button.setText("Synthetic official research source")
        page.news_source_button.show()
        page.news_feed_details.setChecked(True)
        page.news_summary.setText("Synthetic copied news summary with full coverage caveats. " * 18)
        _settle_layout()
        assert area.horizontalScrollBar().maximum() == 0
        assert "#b91c1c" in page.scan_button.styleSheet()
        assert page.news_summary.height() > 44
        assert page.news_summary.height() >= page.news_summary.heightForWidth(page.news_summary.width())
        assert page.news_scroll.height() >= page.news_headline.sizeHint().height()
        for widget in (page._page_title, page.scan_button, page.news_strip, page.news_summary,
                       page.news_source_button, page.news_pause_button, page.news_refresh_button, page.news_settings_button):
            _inside_horizontally(widget, page)
        _no_sibling_overlap((page._page_title, page.scan_button), page)
        _no_sibling_overlap((page._news_identity, page.news_scroll, page._news_actions), page.news_strip)
        _no_sibling_overlap((page.news_source_button, page.news_pause_button, page.news_refresh_button,
                             page.news_settings_button), page._news_actions)
        headline = page.news_headline
        scan = page.priority_scan
        scope_document = scan.scope_paths.document()
        results_document = page.zero_breach.results.document()
        for next_width, next_scale in ((width + 200, scale + 0.15), (width, scale)):
            area.resize(next_width, 600)
            area.setStyleSheet(build_qss(scale=next_scale))
            _settle_layout()
            assert area.horizontalScrollBar().maximum() == 0
            assert page.news_headline is headline and page.priority_scan is scan
            _no_sibling_overlap((page._news_identity, page.news_scroll, page._news_actions), page.news_strip)
            assert page.news_summary.height() >= page.news_summary.heightForWidth(page.news_summary.width())
        page.tabs.setCurrentIndex(1)
        area.verticalScrollBar().setValue(100)
        position = area.verticalScrollBar().value()
        controller.publish(busy=True, scan_progress=progress())
        _settle_layout()
        assert page.news_headline is headline and page.priority_scan is scan
        assert scan.scope_paths.document() is scope_document
        assert page.zero_breach.results.document() is results_document
        assert page.tabs.currentIndex() == 1 and area.verticalScrollBar().value() == position
        assert controller.requests == [] and module.calls == []
    finally:
        page.priority_scan._clock.stop()
        page.zero_breach.priority_controls._clock.stop()
        page.close()
        area.close()
        area.deleteLater()


@pytest.mark.parametrize("scale", [1.0, 1.35])
def test_news_source_visibility_and_caption_changes_reflow_without_resizing(memory, monkeypatch, scale):
    controller, manager, config, module = memory
    page = SpywareGuardPage(manager, config, None)
    area = QScrollArea()
    area.setWidgetResizable(True)
    area.setWidget(page)
    area.setStyleSheet(build_qss(scale=scale))
    area.resize(800, 600)
    try:
        area.show()
        _settle_layout()
        page._timer.stop()
        page._news_rotation_timer.stop()
        page._news_scroll_timer.stop()
        source_key = next(iter(NEWS_SOURCE_LABELS))
        source_labels = dict(NEWS_SOURCE_LABELS)
        monkeypatch.setattr(spyware_ui, "NEWS_SOURCE_LABELS", source_labels)
        monkeypatch.setitem(source_labels, source_key, "Lab")
        page._news_items = [dict(source=source_key, published=1_700_000_000,
                                title="Synthetic inert headline", summary="Synthetic summary.",
                                url="https://example.invalid/synthetic", origin="bundled-reference")]
        page._news_index = 0
        widgets = (page.news_source_button, page.news_pause_button, page.news_refresh_button,
                   page.news_settings_button)
        source_document = page.priority_scan.scope_paths.document()
        viewport_size = area.size()
        grid = page._news_action_grid

        def check_layout(columns, source_visible):
            # Read the key before processing events: the content producer must
            # trigger reflow itself, without a resize or incidental parent event.
            assert page._news_layout_key[1] == columns
            assert page.news_source_button.isHidden() is not source_visible
            assert (grid.indexOf(page.news_source_button) >= 0) is source_visible
            _settle_layout()
            assert area.size() == viewport_size
            assert area.horizontalScrollBar().maximum() == 0
            assert (page.news_source_button, page.news_pause_button, page.news_refresh_button,
                    page.news_settings_button) == widgets
            assert page.priority_scan.scope_paths.document() is source_document
            active = tuple(widget for widget in widgets if not widget.isHidden())
            for widget in active:
                _inside_horizontally(widget, page)
            _no_sibling_overlap(active, page._news_actions)
            assert grid.columnStretch(columns) == 1
            assert all(grid.columnStretch(column) == 0
                       for column in range(grid.columnCount()) if column != columns)

        page._show_news_headline()
        check_layout(4, True)
        page._news_message("Synthetic offline message")
        check_layout(3, False)
        page._show_news_headline()
        check_layout(4, True)

        # Change only the actual source caption. Choose two bounded lengths
        # from all four current font/control measurements to require three then one column.
        margins = page._news_grid.contentsMargins()
        available = page.news_strip.contentsRect().width() - margins.left() - margins.right()
        gap = max(0, grid.horizontalSpacing())
        pause_width = page.news_pause_button.minimumSizeHint().width()
        refresh_width = page.news_refresh_button.minimumSizeHint().width()
        settings_width = page.news_settings_button.minimumSizeHint().width()
        metrics = page.news_source_button.fontMetrics()
        chrome = (page.news_source_button.minimumSizeHint().width()
                  - metrics.horizontalAdvance(page.news_source_button.text()))
        for columns, target in ((3, available - pause_width - refresh_width - 2 * gap - settings_width / 2),
                                (1, available - min(pause_width, refresh_width, settings_width) / 2)):
            for length in range(1, 256):
                label = "Synthetic " + "W" * length
                text_width = metrics.horizontalAdvance(label + " · 2023-11-14") + chrome
                if text_width >= target:
                    assert text_width <= available
                    monkeypatch.setitem(source_labels, source_key, label)
                    break
            else:
                pytest.fail("Bounded synthetic source caption did not reach the required width")
            page._show_news_headline()
            check_layout(columns, True)

        page._news_message("Synthetic unavailable message")
        check_layout(3, False)
        monkeypatch.setitem(source_labels, source_key, "Lab")
        page._show_news_headline()
        check_layout(4, True)
        assert controller.requests == [] and module.calls == []
    finally:
        page.priority_scan._clock.stop()
        page.zero_breach.priority_controls._clock.stop()
        page.close()
        area.close()
        area.deleteLater()


@pytest.mark.parametrize("width,scale", [(320, 1.0), (360, 1.6), (260, 2.0)])
@pytest.mark.parametrize("kind", ["file", "task"])
def test_observed_text_native_wrap_exact_copy_and_retained_review_state(memory, monkeypatch, width, scale, kind):
    controller, _, _, module = memory
    field = ui._ScanObservedText(kind)
    area = QScrollArea()
    area.setWidgetResizable(True)
    area.setWidget(field)
    area.setStyleSheet(build_qss(scale=scale))
    area.resize(width, 420)
    payload = (f"Current {kind}: D:/synthetic/🧪/<literal>&/" + "component_" * 35
               + "/History\r\nSecond observed source: " + "unbroken_" * 24 + "/🧪")
    normalized = payload.replace("\r\n", "\n")
    try:
        field.setText(payload)
        area.show()
        _settle_layout()
        assert not field.toggle.isChecked() and field.editor.isHidden()
        assert field.text() == payload and "…" in field.summary.text()
        assert field.copy_button.text() == f"Copy {kind}"
        if width == 260:
            assert field._header_mode != 0
        assert field.summary.textFormat() == Qt.TextFormat.PlainText
        assert "&lt;literal&gt;&amp;" in field.toolTip()
        assert (field.summary.fontMetrics().horizontalAdvance(field.summary.text())
                <= field.summary.contentsRect().width() + 1)
        assert _assert_observed_text_lines_fit(field) > 2
        _inside_horizontally(field, area.viewport())
        for widget in (field._header, field.summary, field.toggle, field.copy_button, field.editor):
            _inside_horizontally(widget, field)
        editor, document = field.editor, field.editor.document()
        assert editor.toPlainText() == normalized
        cursor = editor.textCursor()
        cursor.select(QTextCursor.SelectionType.Document)
        editor.setTextCursor(cursor)
        assert cursor.selection().toPlainText() == normalized
        assert field.selectedText() == normalized
        assert document.characterCount() - 1 == _utf16_length(normalized)
        copied = []
        fake_clipboard = SimpleNamespace(setText=copied.append)
        with monkeypatch.context() as copy_patch:
            copy_patch.setattr(ui, "QApplication", SimpleNamespace(clipboard=lambda: fake_clipboard))
            field.copy_button.click()
        assert copied == [payload]  # Preserve original CRLF and non-BMP text.

        editor.verticalScrollBar().setValue(min(3, editor.verticalScrollBar().maximum()))
        position = editor.verticalScrollBar().value()
        anchor, cursor_position, revision = cursor.anchor(), cursor.position(), document.revision()
        field.setText(payload)
        _settle_layout()
        assert document.revision() == revision
        assert editor.textCursor().anchor() == anchor and editor.textCursor().position() == cursor_position
        assert editor.verticalScrollBar().value() == position
        changed = payload.replace("component_", "revision__", 1)
        field.setText(changed)
        _settle_layout()
        assert field.editor is editor and editor.document() is document and field.toggle.isChecked()
        assert editor.verticalScrollBar().value() == position
        assert field.selectedText() == changed.replace("\r\n", "\n")
        assert _assert_observed_text_lines_fit(field) > 2
        for next_width, next_scale in ((width + 160, scale + 0.15), (width, scale)):
            area.resize(next_width, 420)
            area.setStyleSheet(build_qss(scale=next_scale))
            _settle_layout()
            assert field.editor is editor and editor.document() is document and field.toggle.isChecked()
            assert area.horizontalScrollBar().maximum() == 0
            assert _assert_observed_text_lines_fit(field) > 2
            _inside_horizontally(field, area.viewport())
            for widget in (field._header, field.summary, field.toggle, field.copy_button, field.editor):
                _inside_horizontally(widget, field)
            _no_sibling_overlap((field.summary, field.toggle, field.copy_button), field)
        field.setText("🧪 short file")
        _settle_layout()
        limit = document.characterCount() - 1
        assert editor.textCursor().anchor() == min(anchor, limit)
        assert editor.textCursor().position() == min(cursor_position, limit)
        assert field.selectedText() == "🧪 short file"
        assert field.toggle.isChecked() and editor.document() is document
        assert controller.requests == [] and controller.cancels == 0 and module.calls == []
    finally:
        area.close()
        area.deleteLater()


def test_completed_native_workflow_does_not_regress_when_detailed_percent_becomes_unknown(memory):
    controller, manager, _, module = memory
    panel = ui.SpywareScanControls(manager)
    panel.show()
    QApplication.processEvents()
    try:
        native = dict(state="running", overall_percent=89, completed_steps=7, total_steps=9,
                      steps=[dict(id="permissions", label="Restricted source", state="incomplete",
                                  completed=0, total=None, checked=0, skipped=1)])
        toolkit = dict(state="running", overall_percent=None, completed_steps=0, total_steps=None,
                       current_task="Reading browser evidence", steps=[])
        controller.publish(busy=True, state="running", scan_progress=progress(),
                           scanner_progress={"native": native, "toolkit": toolkit})
        assert panel.progress_ring.percent == 47
        native["state"], native["overall_percent"] = "completed", None
        completion = dict(request_id="a" * 32, lifecycle_generation=3, request_finished=True,
                          collector_finished=True, coverage_incomplete=True,
                          finding_counts={"advisory": 0, "omitted": 0})
        before = copy.deepcopy({"native": native, "toolkit": toolkit})
        controller.publish(scanner_progress=before, native_scan_completion=completion)
        assert panel.progress_ring.percent == 50  # Two equal workflow contributions, not file coverage.
        assert "1/4 stages finished" in panel.progress_count.text()
        assert "Native checks finished; report aggregation is pending" in panel.stage_explanation.text()
        assert "indeterminate" in panel.scanner_summaries["native"].text()
        assert "indeterminate" in panel.scanner_summaries["toolkit"].text()
        assert "Coverage incomplete" in panel.hits.text()
        assert controller.snapshot()["scanner_progress"] == before
        assert controller.snapshot()["scan_progress"]["finished_stages"] == ("preflight",)
        assert controller.requests == [] and module.calls == []
    finally:
        panel.close()


@pytest.mark.parametrize("native_state", ["running", "cancelled", "failed", "unavailable"])
def test_unfinished_or_failed_native_reader_is_not_promoted_to_completed_workflow(memory, native_state):
    controller, manager, _, module = memory
    panel = ui.SpywareScanControls(manager)
    panel.show()
    QApplication.processEvents()
    try:
        readers = {"native": dict(state=native_state, overall_percent=None,
                                   completed_steps=7, total_steps=9, steps=[]),
                   "toolkit": dict(state="running", overall_percent=None,
                                    completed_steps=0, total_steps=None, steps=[])}
        controller.publish(busy=True, state="running", scan_progress=progress(), scanner_progress=readers)
        assert panel.progress_ring.percent == 44
        assert "checks finished" not in panel.stage_chips["native"].text()
        assert "indeterminate" in panel.scanner_summaries["native"].text()
        assert controller.snapshot()["scanner_progress"] == readers
        assert controller.requests == [] and module.calls == []
    finally:
        panel.close()


def test_workflow_fraction_is_recomputed_instead_of_clamped_to_previous_value(memory):
    controller, manager, _, _ = memory
    panel = ui.SpywareScanControls(manager)
    panel.show()
    QApplication.processEvents()
    try:
        readers = {"native": dict(state="running", overall_percent=89, steps=[]),
                   "toolkit": dict(state="running", overall_percent=None, steps=[])}
        controller.publish(busy=True, scan_progress=progress(), scanner_progress=readers)
        assert panel.progress_ring.percent == 47
        readers["native"]["overall_percent"] = None
        controller.publish(scanner_progress=readers)
        assert panel.progress_ring.percent == 25  # Missing observations remain unknown, never latched.
        assert "indeterminate" in panel.scanner_summaries["native"].text()
    finally:
        panel.close()


@pytest.mark.parametrize("state", ["ready", "idle"])
def test_unbound_ready_timing_uses_next_spyware_budget_not_generic_status(memory, state):
    controller, manager, config, _ = memory
    controller.value.update(state=state, active_action="status", lifecycle="terminal",
                            elapsed_seconds=3, timeout_seconds=300,
                            scan_progress=None, scanner_progress={},
                            latest_report={"state": "partial", "coverage_incomplete": True})
    original = controller.snapshot()
    saved = copy.deepcopy(vars(config))
    panel = ui.SpywareScanControls(manager)
    panel.show()
    _settle_layout()
    try:
        assert panel.timing.text() == "Ready · next Spyware Scan budget 1:00:00 (3600s)"
        assert "Elapsed" not in panel.timing.text() and "run ended" not in panel.timing.text()
        assert "Retained reports" in panel.timing.toolTip()
        assert not panel.cancel_button.isEnabled()
        panel.budget.setValue(5400)
        _settle_layout()
        assert panel.timing.text() == "Ready · next Spyware Scan budget 1:30:00 (5400s)"
        assert "next run 1:30:00" in panel.setup_summary.text()
        assert controller.snapshot() == original
        assert vars(config) == saved and controller.requests == []
    finally:
        panel.close()


@pytest.mark.parametrize("state,busy", [("unknown", False), ("unavailable", True), ("ready", None)])
def test_unknown_scan_timing_is_not_reclassified_as_ready(memory, monkeypatch, state, busy):
    controller, manager, _, _ = memory
    monkeypatch.setattr(ui.time, "monotonic", lambda: 500.0)
    controller.value.update(state=state, busy=busy, active_action="status", lifecycle="terminal",
                            elapsed_seconds=3, timeout_seconds=300, started_monotonic=490.0,
                            scan_progress=None, scanner_progress={})
    panel = ui.SpywareScanControls(manager)
    panel.show()
    _settle_layout()
    try:
        assert "Ready · next" not in panel.timing.text()
        assert "time budget 300s" in panel.timing.text()
        expected_elapsed = "Elapsed 0:10" if busy is True else "Elapsed 0:03"
        assert expected_elapsed in panel.timing.text()
        assert panel.cancel_button.isEnabled() is (busy is True)
    finally:
        panel.close()


@pytest.mark.parametrize("state,busy,lifecycle", [
    ("running", True, "active"), ("completed", False, "terminal"),
    ("incomplete", False, "terminal"), ("held", False, "terminal"),
])
def test_bound_scan_timing_keeps_original_budget_when_next_run_choice_changes(memory, monkeypatch, state, busy, lifecycle):
    controller, manager, config, _ = memory
    monkeypatch.setattr(ui.time, "monotonic", lambda: 500.0)
    controller.value.update(state=state, busy=busy, lifecycle=lifecycle, active_action="priority_scan",
                            timeout_seconds=1800, elapsed_seconds=70, started_monotonic=490.0,
                            scan_progress=progress(), scanner_progress={
                                "toolkit": {"state": "running" if busy else "incomplete", "remaining_s": 120,
                                            "elapsed_s": 70, "overall_percent": None, "steps": []}},
                            partial_result={"coverage_incomplete": True} if not busy else None)
    saved = copy.deepcopy(vars(config))
    panel = ui.SpywareScanControls(manager)
    panel.show()
    _settle_layout()
    try:
        before = panel.timing.text()
        assert "time budget 1800s" in before and "Ready · next" not in before
        expected_elapsed = "Elapsed 0:10" if busy else "Elapsed 1:10"
        assert expected_elapsed in before
        panel.budget.setValue(5400)
        _settle_layout()
        assert panel.timing.text() == before
        assert "next run 1:30:00" in panel.setup_summary.text()
        assert panel.cancel_button.isEnabled() is busy
        assert vars(config) == saved and controller.requests == []
    finally:
        panel.close()


@pytest.mark.parametrize("binding", [
    {"request_id": "b" * 32},
    {"native_scan_completion": {"request_id": "b" * 32, "request_finished": True}},
    {"scan_progress": progress(stage="finished")},
    {"partial_result": {"state": "incomplete", "coverage_incomplete": True}},
    {"previous_attempt": {"state": "failed", "coverage_incomplete": True}},
])
def test_ready_status_with_current_request_evidence_keeps_retained_timing(memory, binding):
    controller, manager, _, _ = memory
    controller.value.update(state="ready", busy=False, active_action="status", lifecycle="terminal",
                            elapsed_seconds=70, timeout_seconds=1800, scan_progress=None, scanner_progress={})
    controller.value.update(binding)
    panel = ui.SpywareScanControls(manager)
    panel.show()
    _settle_layout()
    try:
        assert "Elapsed 1:10" in panel.timing.text()
        assert "time budget 1800s" in panel.timing.text()
        assert "Ready · next" not in panel.timing.text()
    finally:
        panel.close()


def test_standalone_tool_timing_keeps_its_separate_budget(memory):
    controller, manager, _, _ = memory
    controller.value.update(state="ready", busy=False, active_action="status", lifecycle="terminal",
                            elapsed_seconds=3, timeout_seconds=300, scan_progress=None, scanner_progress={})
    panel = ui.SpywareScanControls(manager, scope_controls=False)
    panel.show()
    _settle_layout()
    try:
        assert "Elapsed 0:03" in panel.timing.text() and "time budget 300s" in panel.timing.text()
        panel.budget.setValue(5400)
        _settle_layout()
        assert "time budget 300s" in panel.timing.text() and "Ready · next" not in panel.timing.text()
        assert controller.requests == []
    finally:
        panel.close()

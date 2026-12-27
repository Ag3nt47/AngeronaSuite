"""Exercise the toolkit view using copied, inert controller publications."""

import json

import pytest
from PySide6.QtWidgets import QApplication, QScrollArea

from angerona.gui.curated_tools import CuratedScannerWidget
from angerona.gui.theme import build_qss
from test_spyware_scan_presentation import memory, progress  # noqa: F401


@pytest.fixture
def scanner(memory):
    controller, manager, _, _ = memory
    view = CuratedScannerWidget(manager, controller=controller)
    area = QScrollArea()
    area.setWidgetResizable(True)
    area.setWidget(view)
    area.setStyleSheet(build_qss(scale=1.35))
    area.resize(640, 520)
    area.show()
    QApplication.processEvents()
    try:
        yield controller, view, area
    finally:
        area.close()
        area.deleteLater()


def mixed_report():
    return dict(
        state="findings",
        coverage_incomplete=True,
        match_counts=dict(total=4, tool_findings=2, references=1, withdrawn=1, displayed=3, omitted=1),
        findings=[
            dict(classification="tool-finding", indicator="<b>synthetic.invalid</b>", location="Example profile"),
            dict(classification="reference", indicator="reference.invalid"),
            dict(classification="withdrawn", indicator="withdrawn.invalid"),
        ],
        coverage=dict(
            checked=json.dumps([dict(module="Synthetic history")]),
            not_checked=json.dumps([dict(name="Example records", reason="Unavailable")]),
        ),
    )


def test_sections_fit_small_windows_and_progress_does_not_steal_focus(scanner):
    controller, view, area = scanner
    assert view.sections.currentIndex() == view.SETUP
    controller.publish(active_action="scan", busy=True, state="running", scan_progress=progress())
    assert view.sections.currentIndex() == view.PROGRESS
    assert not view.priority_controls.cancel_button.isVisible()
    for index in (view.PROGRESS, view.RESULTS, view.TOOLKIT, view.SETUP):
        view.sections.setCurrentIndex(index)
        controller.publish(message="Scanning synthetic records")
        for _ in range(3):
            QApplication.processEvents()
        assert view.sections.currentIndex() == index
        assert view.cancel_button.isVisible() and view.cancel_button.isEnabled()
        assert area.horizontalScrollBar().maximum() == 0
        assert view.install_button.isVisible() == (index == view.TOOLKIT)
        assert view.mode.isVisible() == (index == view.SETUP)
    view.cancel_button.click()
    assert controller.cancels == 1
    assert not controller.requests


@pytest.mark.parametrize("priority", [False, True])
def test_terminal_report_shows_literal_hits_separately_from_context_and_gaps(scanner, priority):
    controller, view, _ = scanner
    toolkit = mixed_report()
    report = toolkit
    if priority:
        native = dict(state="completed", coverage_incomplete=False, finding_counts={"advisory": 1, "omitted": 0},
                      findings=[dict(classification="advisory", evidence_type="hosts-override",
                                     response_authorized=False, summary="Synthetic advisory")])
        report = dict(state="incomplete", coverage_incomplete=True, details=dict(native=native, zero_breach=toolkit))
    controller.publish(active_action="priority_scan" if priority else "scan", lifecycle="terminal", **report)
    assert view.sections.currentIndex() == view.RESULTS and view.report_tabs.currentWidget() == view.findings
    assert "Coverage incomplete" in view.coverage_notice.text()
    assert "3/4 matches displayed" in view.status.text()
    assert "<b>synthetic.invalid</b>" in view.findings.toPlainText()
    assert "Example profile" in view.findings.toPlainText()
    assert ("Synthetic advisory" in view.findings.toPlainText()) == priority
    for label in ("reference.invalid", "withdrawn.invalid"):
        assert label in view.context.toPlainText() and label not in view.findings.toPlainText()
    checks = view.checks.toPlainText()
    assert "Synthetic history" in checks and "Unavailable" in checks and checks.count("Example records") == 1
    assert '"match_counts"' in view.results.toPlainText()
    view.report_tabs.setCurrentWidget(view.checks)
    controller.publish(review_available=True)
    assert view.report_tabs.currentWidget() == view.checks
    assert view.priority_controls.review_button.isVisible()


@pytest.mark.parametrize("outcome", ["error", "cancelled", "failed", "timed-out", "incomplete", "preview"])
def test_new_attempt_clears_old_results_and_failed_attempts_never_imply_complete_coverage(scanner, outcome):
    controller, view, _ = scanner
    controller.publish(active_action="scan", **mixed_report())
    controller.value = {}
    controller.publish(active_action="scan", busy=True, state="running")
    for editor in (view.findings, view.context, view.checks, view.results):
        assert not editor.toPlainText()
    controller.publish(busy=False, lifecycle="terminal", state=outcome, coverage_incomplete=False)
    assert view.sections.currentIndex() == view.RESULTS
    assert "incomplete" in view.coverage_notice.text()
    assert "synthetic.invalid" not in view.findings.toPlainText()


def test_partial_report_preserves_hits_and_unreadable_coverage_warning(scanner):
    controller, view, _ = scanner
    partial = mixed_report()
    partial["coverage"]["not_checked"] = '[{"check":'
    controller.publish(active_action="scan", state="cancelled", partial_result=partial)
    assert "incomplete" in view.coverage_notice.text()
    assert "synthetic.invalid" in view.findings.toPlainText()
    assert "unreadable" in view.checks.toPlainText()


@pytest.mark.parametrize("device", ["backup", "filesystem", "sysdiagnose", "android"])
def test_evidence_selection_matches_adapter_and_switching_to_full_drops_targets(scanner, device):
    controller, view, _ = scanner
    requests = []
    controller.scan = lambda **options: requests.append(options)
    view.device.setCurrentIndex(view.device.findData(device))
    assert view.mode.currentData() == "targeted" and view.options.isVisible()
    view.targets.setPlainText("D:/synthetic/export")
    if device != "android":
        view.priority_controls.native.setChecked(True)
        view.priority_button.click()
        assert not controller.requests and "iPhone" in view.status.text()
        view.targets.appendPlainText("D:/synthetic/other")
        view.run_button.click()
        assert not requests and "one iPhone" in view.status.text()
        view.targets.setPlainText("D:/synthetic/export")
    view.run_button.click()
    assert requests[-1]["mode"] == ("targeted" if device == "android" else "default")
    assert requests[-1]["phone"] == (device != "android")
    assert requests[-1]["targets"] == ("D:/synthetic/export",)
    view.mode.setCurrentIndex(view.mode.findData("full"))
    view.run_button.click()
    assert requests[-1]["mode"] == "full" and not requests[-1]["targets"] and not requests[-1]["phone"]

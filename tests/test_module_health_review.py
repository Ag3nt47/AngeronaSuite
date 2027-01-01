"""Operator guidance must never start workers, change policy or collect extra evidence."""
from __future__ import annotations

from types import SimpleNamespace

import pytest
from PySide6.QtCore import QCoreApplication, QEvent, Qt
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QApplication

from angerona.core.eventbus import EventBus
from angerona.core.module_base import BaseModule
from angerona.gui.pages import ModuleInspector, ModulesPanel, ModulesStatusWindow
from angerona.gui.theme import build_qss


class _InertWorker(BaseModule):
    def __init__(self, name):
        super().__init__()
        self.name = name
        self._thread = SimpleNamespace(is_alive=lambda: True)
        self.status = "running"
        self._first_cycle_complete.set()

    def run(self):
        pytest.fail("review must not start workers")


@pytest.fixture
def inventory():
    modules = {name: _InertWorker(name) for name in (
        "Current", "Retry", "Late", "Partial", "Loss", "Disabled", "Held", "Starting",
    )}
    modules["Retry"].status = "restarting"
    modules["Retry"].set_health(30, "Reader failed on first attempt")
    # A deadline from the retiring worker must not obscure a queued restart.
    modules["Retry"]._watchdog_deadline_at = 0.001
    modules["Late"]._watchdog_deadline_at = 0.001
    modules["Partial"].set_health(95, "Missing a sample")
    modules["Loss"]._bus_overflow_count = 2
    modules["Disabled"].status = "error"
    modules["Starting"]._first_cycle_complete.clear()
    return SimpleNamespace(
        modules=modules, platform="windows", bus=EventBus(),
        is_enabled=lambda name: name != "Disabled",
        module_runtime_hold_reason=lambda mod: "Waiting for setup" if mod.name == "Held" else "",
        set_enabled=lambda *_: pytest.fail("review changed policy"),
    )


def _dispose(view):
    view.close()
    view.deleteLater()
    QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)


def _visible(table, column=1):
    return {table.item(i, column).data(Qt.UserRole): i for i in range(table.rowCount())}


@pytest.mark.parametrize("scale", [1.0, 1.35])
def test_dashboard_review_is_compact_reversible_and_preserves_active_filters(inventory, scale):
    panel = ModulesPanel(inventory, inventory.bus)
    panel.setStyleSheet(build_qss(scale=scale))
    panel.resize(370, 380)
    panel.show()
    QApplication.processEvents()
    try:
        button = panel._review_button
        assert panel.width() == 370 and panel._module_search.width() > 180
        assert button.isVisible() and button.text() == "Review 5"
        assert button.geometry().left() >= panel._title.geometry().right()
        assert button.geometry().right() < panel._columns_button.geometry().left()
        assert "5 of 8" in button.accessibleName()
        QTest.keyClick(button, Qt.Key_Space)
        rows = _visible(panel.table)
        assert set(rows) == {"Retry", "Late", "Partial", "Loss", "Held"}
        for name, status in (("Retry", "recovering"), ("Late", "overdue"), ("Loss", "evidence loss")):
            cell = panel.table.item(rows[name], 2)
            assert cell.text() == status
            assert "Needs attention" in cell.data(Qt.AccessibleDescriptionRole)
        assert "Missing a sample" in panel.table.item(rows["Partial"], 2).toolTip()
        assert "Waiting for setup" in panel.table.item(rows["Held"], 2).toolTip()
        panel._module_search.setText("Late")
        assert set(_visible(panel.table)) == {"Late"}
        inventory.modules["Late"]._watchdog_deadline_at = 0
        panel.refresh()
        assert not panel.table.rowCount() and button.isEnabled()
        assert "0 of 1" in button.toolTip()
        button.click()
        assert set(_visible(panel.table)) == {"Late"}
        assert panel.table.item(0, 2).text() == "running 100%"
        assert not button.isEnabled()
        panel._module_search.clear()
        assert button.isEnabled() and button.text() == "Review 4"
    finally:
        _dispose(panel)


def test_filter_toggles_reuse_complete_rows_without_new_health_or_policy_reads(inventory, monkeypatch):
    panel = ModulesPanel(inventory, inventory.bus)
    try:
        def unexpected(*_args):
            pytest.fail("toggle performed a new health or policy read")

        monkeypatch.setattr(inventory, "is_enabled", unexpected)
        for module in inventory.modules.values():
            monkeypatch.setattr(module, "health_summary", unexpected)
            monkeypatch.setattr(module, "operational_snapshot", unexpected)
        panel._review_button.click()
        assert panel.table.rowCount() == 5
        panel._review_button.click()
        assert panel.table.rowCount() == 8
    finally:
        _dispose(panel)


def test_review_filter_reprojects_a_replaced_worker_before_restoring_its_checkbox(inventory):
    panel = ModulesPanel(inventory, inventory.bus)
    try:
        panel._review_button.click()
        assert "Current" not in _visible(panel.table)
        replacement = _InertWorker("Current")
        replacement.status = "error"
        inventory.modules["Current"] = replacement
        panel._review_button.click()
        assert panel._refresh_timer.isActive()
        assert "Current" not in _visible(panel.table)
        for _ in range(10):
            if not panel._refresh_timer.isActive():
                break
            panel._advance_refresh()
        assert not panel._refresh_timer.isActive()
        assert panel.table.item(_visible(panel.table)["Current"], 2).text() == "error"
        assert panel._review_button.text() == "Review 6"
    finally:
        _dispose(panel)


def test_center_tracks_selected_issue_and_clears_recovered_or_replaced_rows(inventory, monkeypatch):
    for module in inventory.modules.values():
        monkeypatch.setattr(module, "operational_snapshot", lambda: pytest.fail("unexpected full snapshot"))
    center = ModulesStatusWindow(inventory, inventory.bus)
    center._timer.stop()
    try:
        center.review_btn.click()
        assert "Needs attention 5/8" in center.attention_summary.text()
        assert "1 recovering" in center.attention_summary.text()
        assert center.review_details.isReadOnly()
        for issue, name, message in (
            ("overdue", "Late", "missed its check-in"),
            ("held", "Held", "Waiting for setup"),
            ("evidence loss", "Loss", "event overflows — 2"),
            ("recovering", "Retry", "Reader failed on first attempt"),
            ("degraded", "Partial", "Missing a sample"),
        ):
            center.status_filter.setCurrentText(issue)
            assert set(_visible(center.table, 0)) == {name}
            center.table.setCurrentCell(0, 1)
            assert message in center.review_details.toPlainText()
            if issue in {"overdue", "evidence loss"}:
                cell = center.table.item(0, 1)
                assert cell.text() == issue
                assert "Worker: running" in cell.toolTip()
                assert "Worker: running" in cell.data(Qt.AccessibleDescriptionRole)
                assert "1 running" in center.summary.text()
            if issue == "overdue":
                assert center.table.item(0, 2).text() == "—"
                assert "100%" not in center.review_details.toPlainText()
        # A changing explanation with unchanged percentage still updates.
        module = inventory.modules["Partial"]
        module.set_health(95, "<img src=fixture>\n" + "x" * 900)
        center._refresh()
        detail = center.review_details.toPlainText()
        assert "<img src=fixture>" in detail and "x" * 241 not in detail
        assert "&lt;img" in center.table.item(0, 1).toolTip()
        module.set_health(100)
        center._refresh()
        assert center.table.rowCount() == 0
        assert not center.review_details.toPlainText() and center.review_details.isHidden()
        center.status_filter.setCurrentText("recovering")
        center.table.setCurrentCell(0, 0)
        assert "Reader failed" in center.review_details.toPlainText()
        inventory.modules["Retry"] = _InertWorker("Retry")
        center._refresh()
        assert not center.review_details.toPlainText()
        center.status_filter.setCurrentText("running")
        assert {"Late", "Loss"} <= set(_visible(center.table, 0))
    finally:
        _dispose(center)


def test_inspector_uses_snapshot_restart_receipt_and_clears_after_a_fresh_cycle(inventory, monkeypatch):
    module = inventory.modules["Retry"]
    snapshot = dict(module.operational_snapshot(), restart_pending=True)
    monkeypatch.setattr(module, "operational_snapshot", lambda: dict(snapshot))
    inspector = ModuleInspector(inventory, inventory.bus, module)
    inspector._timer.stop()
    try:
        assert "A replacement is queued" in inspector.status_lbl.text()
        assert "overdue" not in inspector.status_lbl.text()
        snapshot.update(status="running", restart_pending=False, health=100, health_note="",
                        health_state="ok", health_evidence=None, watchdog_deadline_missed=False)
        inspector._refresh()
        assert "Needs attention" not in inspector.status_lbl.text()
        assert "Reader failed" not in inspector.status_lbl.text()
        snapshot.update(watchdog_deadline_missed=True)
        inspector._refresh()
        assert "missed its check-in" in inspector.status_lbl.text()
    finally:
        _dispose(inspector)

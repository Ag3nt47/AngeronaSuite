"""Exercise the real dashboard drop and menu with controlled backend transitions."""
from __future__ import annotations

import threading
import time
from types import SimpleNamespace

import pytest
from PySide6.QtCore import QEvent, QPointF, Qt
from PySide6.QtGui import QEnterEvent
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QApplication, QMainWindow

from angerona.core import blood_telemetry
from angerona.gui import blood_indicator
from angerona.gui.action_worker import finite_action_retirement_proven
from angerona.gui.blood_indicator import BloodIndicator
from angerona.gui.component_heartbeat import ComponentHeartbeatStrip
from angerona.gui.dashboard_footer import DashboardFooter


def settle(drop):
    worker = drop._worker
    assert worker is not None
    deadline = time.monotonic() + 5
    while drop._worker is not None and time.monotonic() < deadline:
        QTest.qWait(10)
    assert drop._worker is None and finite_action_retirement_proven(worker)


@pytest.fixture
def stage(monkeypatch):
    session = SimpleNamespace(calls=[], state=SimpleNamespace(
        enabled=False, active=False, reason=""))

    def request(enabled):
        session.calls.append(enabled)
        session.state = SimpleNamespace(enabled=enabled, active=enabled, reason="")
        return session.state

    monkeypatch.setattr(blood_telemetry, "status", lambda: session.state)
    monkeypatch.setattr(blood_telemetry, "set_enabled", request)
    window = QMainWindow()
    window.config = SimpleNamespace(ui_motion_enabled=False)
    window.resize(640, 400)
    bar = window.statusBar()
    bar.setSizeGripEnabled(False)
    footer = DashboardFooter(window)
    heartbeat = ComponentHeartbeatStrip(window)
    drop = BloodIndicator(window)
    bar.addPermanentWidget(footer, 1)
    bar.addPermanentWidget(heartbeat)
    bar.addPermanentWidget(drop)
    window.show()
    QApplication.processEvents()
    try:
        assert bar.contentsRect().contains(drop.geometry())
        assert not heartbeat.geometry().intersects(drop.geometry())
        assert not footer.geometry().intersects(heartbeat.geometry())
        yield drop, session
    finally:
        window.close()
        window.deleteLater()
        QApplication.sendPostedEvents(window, QEvent.DeferredDelete)


def test_hover_explains_current_state_then_click_pins_and_toggle_runs_in_place(stage):
    drop, session = stage
    menu = drop._tree.menu()
    panel = drop._tree.panel()
    point = QPointF(5, 5)
    QApplication.sendEvent(drop, QEnterEvent(point, point, point))
    menu._timer.stop()
    menu._due()
    assert panel.isVisible() and not menu.is_pinned()
    assert "Blood is off" in panel.caption() == drop.toolTip()
    assert panel.geometry().bottom() < drop.mapTo(drop.window(), drop.rect().topLeft()).y()
    QTest.mouseClick(drop, Qt.LeftButton)
    assert menu.is_pinned() and not session.calls
    row, = panel.rows()
    assert row.isCheckable() and not row.isChecked()
    QTest.mouseClick(row, Qt.LeftButton)
    settle(drop)
    assert session.calls == [True]
    assert menu.is_pinned() and row.isChecked()
    assert "Experimental Blood code is running" in panel.caption() == drop.toolTip()
    assert drop.accessibleDescription() == drop.toolTip()
    assert not drop.grab().isNull()
    QTest.mouseClick(row, Qt.LeftButton)
    assert session.calls == [True, False]
    assert not row.isChecked() and "off" in drop.accessibleName()
    QTest.mouseClick(drop, Qt.LeftButton)
    assert not panel.isVisible()


def test_keyboard_switch_and_live_failure_never_report_an_active_backend(stage):
    drop, session = stage
    QTest.keyClick(drop, Qt.Key_Return)
    panel = drop._tree.panel()
    row, = panel.rows()
    assert row.hasFocus()
    QTest.keyClick(row, Qt.Key_Space)
    settle(drop)
    assert row.hasFocus()
    assert row.isChecked() and "running" in drop.accessibleName()
    session.state = SimpleNamespace(enabled=True, active=False, reason="Backend check failed.")
    drop.refresh()
    assert row.isChecked() and "running" not in panel.caption()
    assert "Python fallback" in drop.accessibleName()
    assert "Backend check failed." in panel.caption() == drop.accessibleDescription()
    assert drop.window().rect().contains(panel.geometry())
    assert panel.geometry().bottom() < drop.mapTo(drop.window(), drop.rect().topLeft()).y()
    assert not drop.grab().isNull()
    QTest.keyClick(row, Qt.Key_Return)
    QTest.keyClick(row, Qt.Key_Return)
    settle(drop)
    assert session.calls == [True, False, True]
    assert "running" in panel.caption() and "failed" not in panel.caption()
    QTest.keyClick(row, Qt.Key_Escape)
    assert panel.isHidden() and drop.hasFocus()


def test_disabling_the_trigger_dismisses_an_open_menu(stage):
    drop, session = stage
    QTest.mouseClick(drop, Qt.LeftButton)
    assert drop._tree.panel().isVisible()
    drop.setEnabled(False)
    assert drop._tree.panel().isHidden()
    QTest.mouseClick(drop, Qt.LeftButton)
    assert drop._tree.panel().isHidden() and not session.calls


def test_slow_start_is_off_qt_single_flight_and_cancelled_by_workspace_lock(stage, monkeypatch):
    drop, session = stage
    activate = blood_telemetry.set_enabled
    entered, release = threading.Event(), threading.Event()
    threads = []

    def slow_start(enabled):
        if enabled:
            threads.append(threading.get_ident())
            entered.set()
            release.wait(5)
        return activate(enabled)

    monkeypatch.setattr(blood_telemetry, "set_enabled", slow_start)
    QTest.mouseClick(drop, Qt.LeftButton)
    panel = drop._tree.panel()
    row, = panel.rows()
    try:
        QTest.mouseClick(row, Qt.LeftButton)
        assert entered.wait(2) and threads[0] != threading.get_ident()
        assert not row.isEnabled() and "Starting experimental Blood" in panel.caption()
        QTest.mouseClick(row, Qt.LeftButton)
        drop.refresh()
        assert len(threads) == 1 and "running" not in drop.toolTip()
        drop.setEnabled(False)
        assert panel.isHidden()
    finally:
        release.set()
        settle(drop)
    drop.setEnabled(True)
    assert session.calls == [True, False] and not session.state.enabled
    QTest.mouseClick(drop, Qt.LeftButton)
    assert not row.isChecked() and row.isEnabled() and "off" in drop.accessibleName()


def test_no_free_worker_keeps_python_and_allows_retry(stage, monkeypatch):
    drop, session = stage
    QTest.mouseClick(drop, Qt.LeftButton)
    panel = drop._tree.panel()
    row, = panel.rows()
    with monkeypatch.context() as context:
        context.setattr(blood_indicator, "start_finite_action", lambda *a, **k: None)
        QTest.mouseClick(row, Qt.LeftButton)
        assert row.isEnabled() and not row.isChecked() and not session.calls
        assert "could not start" in panel.caption()
    QTest.mouseClick(row, Qt.LeftButton)
    settle(drop)
    assert row.isChecked() and "running" in panel.caption()

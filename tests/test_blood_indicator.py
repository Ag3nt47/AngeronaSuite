"""Exercise the Settings → General session switch with an isolated backend."""
from __future__ import annotations

import threading
import time
from types import SimpleNamespace

import pytest
from PySide6.QtCore import QEvent, QPointF, QRect, Qt
from PySide6.QtGui import QEnterEvent
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QApplication, QLabel, QTabWidget, QWidget

from angerona.core import blood_telemetry
from angerona.core.config import Config
from angerona.gui import blood_indicator, ollama_status, watchdog_settings
from angerona.gui.action_worker import finite_action_retirement_proven
from angerona.gui.blood_indicator import BloodIndicator
from angerona.gui.main_window import MainWindow
from angerona.gui.pages import SettingsDialog


def settle(drop):
    worker = drop._worker
    assert worker is not None
    deadline = time.monotonic() + 5
    while drop._worker is not None and time.monotonic() < deadline:
        QTest.qWait(10)
    assert drop._worker is None and finite_action_retirement_proven(worker)


@pytest.fixture
def settings_parent(monkeypatch, tmp_path):
    session = SimpleNamespace(calls=[], state=SimpleNamespace(
        enabled=False, active=False, reason=""))

    def request(enabled):
        session.calls.append(enabled)
        session.state = SimpleNamespace(enabled=enabled, active=enabled, reason="")
        return session.state

    monkeypatch.setattr(blood_telemetry, "status", lambda: session.state)
    monkeypatch.setattr(blood_telemetry, "set_enabled", request)
    # Leave General and the search/navigation wiring intact. Other pages can
    # probe OS startup tasks, stored credentials and local services.
    for name in ("overview", "information", "system", "adversary_combat", "enterprise",
                 "integrations", "aria", "trusted_processes", "mobile", "apikeys"):
        monkeypatch.setattr(SettingsDialog, f"_tab_{name}", lambda self: QWidget(self))
    monkeypatch.setattr(SettingsDialog, "_save", lambda self: session.calls.append("save"))
    monkeypatch.setattr(ollama_status, "OllamaStatusPanel",
                        lambda host, parent, **kw: QWidget(parent))
    monkeypatch.setattr(watchdog_settings, "_cached_status", dict)
    monkeypatch.setenv("ANGERONA_REDUCE_MOTION", "1")
    owner = QWidget()
    owner.config = Config(data_dir=tmp_path, ui_motion_enabled=False)
    owner._ugcap_workspace_locked = False
    owner._right_tabs = QTabWidget(owner)
    owner.ugcap_page = QWidget()
    owner._right_tabs.addTab(owner.ugcap_page, "UGCAP")
    try:
        yield owner, session
    finally:
        for dialog in owner.findChildren(SettingsDialog):
            dialog.close()
        owner.deleteLater()
        QApplication.sendPostedEvents(owner, QEvent.DeferredDelete)


def show_settings(owner, initial_tab):
    dialog = SettingsDialog(owner.config, lambda: None, lambda _: None, owner,
                            initial_tab=initial_tab)
    owner._settings_dialog = dialog
    dialog.resize(800, 560)
    dialog.show()
    QApplication.processEvents()
    return dialog


@pytest.fixture
def stage(settings_parent):
    owner, session = settings_parent
    dialog = show_settings(owner, "General")
    drop = dialog._blood_indicator
    assert isinstance(drop, BloodIndicator)
    page = dialog.tabs.currentWidget()
    assert page.widget().isAncestorOf(drop)
    page.ensureWidgetVisible(drop)
    QApplication.processEvents()
    assert drop.isVisible() and drop.isEnabled()
    assert page.viewport().rect().contains(drop.mapTo(page.viewport(), drop.rect().center()))
    return drop, session


def assert_flyout_position(drop, panel):
    dialog = drop.window()
    trigger = QRect(drop.mapTo(dialog, drop.rect().topLeft()), drop.size())
    assert dialog.rect().contains(panel.geometry())
    assert panel.geometry().top() > trigger.bottom() or panel.geometry().bottom() < trigger.top()


def test_search_finds_general_but_cannot_enable_blood_in_a_locked_workspace(settings_parent):
    owner, session = settings_parent
    owner._ugcap_workspace_locked = True
    dialog = show_settings(owner, "Overview")
    assert dialog.tabs.tabText(dialog.tabs.currentIndex()) == "Overview"
    dialog._settings_search.setText("blood")
    QApplication.processEvents()
    assert dialog.tabs.tabText(dialog.tabs.currentIndex()) == "General"
    drop = dialog._blood_indicator
    assert drop.isVisible() and not drop.isEnabled()
    viewport = dialog.tabs.currentWidget().viewport()
    assert viewport.rect().contains(drop.mapTo(viewport, drop.rect().center()))
    QTest.mouseClick(drop, Qt.LeftButton)
    assert drop._tree.panel().isHidden() and not session.calls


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
    assert_flyout_position(drop, panel)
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
    labels = drop.parentWidget().findChildren(QLabel)
    assert any(label.text() == drop.accessibleName() for label in labels)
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
    assert drop._poll.isActive()
    drop._poll.timeout.emit()
    assert row.isChecked() and "running" not in panel.caption()
    assert "Python fallback" in drop.accessibleName()
    assert "Backend check failed." in panel.caption() == drop.accessibleDescription()
    assert_flyout_position(drop, panel)
    assert not drop.grab().isNull()
    QTest.keyClick(row, Qt.Key_Return)
    QTest.keyClick(row, Qt.Key_Return)
    settle(drop)
    assert session.calls == [True, False, True]
    assert "running" in panel.caption() and "failed" not in panel.caption()
    QTest.keyClick(row, Qt.Key_Escape)
    assert panel.isHidden() and drop.hasFocus() and drop.window().isVisible()


def test_locking_the_workspace_dismisses_an_open_settings_menu(stage):
    drop, session = stage
    owner = drop.window().parentWidget()
    QTest.mouseClick(drop, Qt.LeftButton)
    assert drop._tree.panel().isVisible()
    MainWindow._set_ugcap_workspace_locked(owner, True)
    assert not drop.isEnabled() and drop._tree.panel().isHidden()
    QTest.mouseClick(drop, Qt.LeftButton)
    assert drop._tree.panel().isHidden() and not session.calls
    MainWindow._set_ugcap_workspace_locked(owner, False)
    assert drop.isEnabled()


def test_closing_settings_retains_one_pending_switch_and_reopens_with_session_state(stage, monkeypatch):
    drop, session = stage
    dialog = drop.window()
    owner = dialog.parentWidget()
    activate = blood_telemetry.set_enabled
    release = threading.Event()
    retired = []

    def delayed(enabled):
        release.wait(5)
        return activate(enabled)

    monkeypatch.setattr(blood_telemetry, "set_enabled", delayed)
    drop._toggle.trigger()
    try:
        dialog.close()
        dialog.retire_after_workers(retired.append)
        assert not retired and not drop._poll.isActive()
    finally:
        release.set()
        settle(drop)
    dialog._poll_settings_retirement()
    assert retired == [dialog] and session.calls == [True]
    reopened = show_settings(owner, "General")
    assert "running" in reopened._blood_indicator.accessibleName()
    assert not owner.config.settings_path.exists()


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

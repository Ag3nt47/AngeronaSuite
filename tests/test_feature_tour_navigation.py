"""Offscreen feature-tour regression using the real dashboard and header menus."""

from __future__ import annotations

import os
from pathlib import Path
import subprocess
import sys


def test_dashboard_tour_and_nested_review_destinations(tmp_path):
    # Isolate Qt singletons and the parked worker factories from the rest of the suite.
    result = subprocess.run(
        [sys.executable, "-I", "-B", str(Path(__file__).resolve())],
        cwd=Path(__file__).resolve().parents[1],
        env={**os.environ, "QT_QPA_PLATFORM": "offscreen", "ANGERONA_REDUCE_MOTION": "1",
             "ANGERONA_DATA": str(tmp_path), "ANGERONA_DIAG_DIR": str(tmp_path / "diagnostics"),
             "ANGERONA_BLACKBOX_ENABLED": "0"},
        input=b"", capture_output=True, timeout=90, check=False,
    )
    assert result.returncode == 0, result.stderr.decode("utf-8", "replace")[-6000:]
    assert b"tour routes verified" in result.stdout


def test_tour_tracks_resizes_and_releases_each_overlay():
    from PySide6.QtCore import QCoreApplication, QEvent, Qt
    from PySide6.QtTest import QTest
    from PySide6.QtWidgets import QApplication, QWidget
    from shiboken6 import isValid

    from angerona.gui.main_window import MainWindow
    from angerona.gui.theme import build_qss
    from angerona.gui.tour import CoachMarks

    app = QApplication.instance() or QApplication([])
    host = QWidget()
    host.setStyleSheet(build_qss(scale=1.35))
    host.resize(1920, 1050)
    host.show()
    try:
        MainWindow._start_tour(host)
        tour = host._tour
        assert not tour._back.isEnabled()
        tour._next.click()
        second = tour._title.text()
        for width, height in ((900, 580), (640, 440), (1240, 720)):
            host.resize(width, height)
            app.processEvents()
            assert tour.geometry() == host.rect()
            assert host.rect().contains(tour._callout.geometry())
            assert tour._title.text() == second
            for button in (tour._back, tour._skip, tour._next):
                assert button.isVisible() and host.rect().contains(button.mapTo(host, button.rect().center()))
        MainWindow._start_tour(host)
        assert host._tour is tour and host.findChildren(CoachMarks) == [tour]
        tour._back.click()
        assert not tour._back.isEnabled() and tour._title.text() != second
        QTest.keyClick(tour._next, Qt.Key.Key_Escape)
        assert not tour.isVisible()
        for _ in range(4):
            MainWindow._start_tour(host)
            host._tour._skip.click()
            QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)
            assert not host.findChildren(CoachMarks)
        assert not isValid(tour)
    finally:
        host.close()
        host.deleteLater()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)


def _walk_dashboard():
    import socket
    import threading

    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
    from angerona.core import data_paths
    data_paths._elevated_source_runtime = lambda: False
    data_paths.configure_runtime_environment()
    from PySide6.QtCore import QThread, QTimer
    from PySide6.QtWidgets import QApplication, QPushButton

    app = QApplication([])
    app.setQuitOnLastWindowClosed(False)
    refused = []

    def forbid(*_args, **_kwargs):
        refused.append("host work")
        raise AssertionError("The guided tour must never request a process, network or detector")

    subprocess.Popen = socket.socket.connect = socket.socket.connect_ex = forbid
    threading.Thread.start = QThread.start = lambda *args: None

    from angerona.core.config import Config
    from angerona.core.eventbus import EventBus
    from angerona.core.module_base import BaseModule
    from angerona.core.module_manager import ModuleManager
    from angerona.core.storage import FlightRecorder
    from angerona.gui.flow_window import FlowWindow
    from angerona.gui.main_window import MainWindow
    from angerona.gui.sentinel_lens import SentinelLensDialog
    from angerona.gui.tour import build_default_steps

    BaseModule.start = forbid
    FlowWindow._refresh = lambda self: None
    SentinelLensDialog.refresh = lambda self, **kwargs: None
    config = Config(data_dir=Path(os.environ["ANGERONA_DATA"]), ui_motion_enabled=False,
                    ui_compact_header=True, ui_scale_mode="fixed", ui_scale_fixed=1.0)
    recorder = FlightRecorder(config.db_path)
    bus = EventBus()
    bus.arm(recorder.authority)
    manager = ModuleManager(bus, config, recorder=recorder)
    manager.start_enabled = forbid
    window = MainWindow(bus, recorder, manager, config)
    window._panel_reveal.enable_global_windows(False)
    window.resize(1280, 900)
    window.show()
    try:
        app.processEvents()
        for timer in window.findChildren(QTimer):
            timer.stop()
        menu = window._header_tree

        def visit(button):
            trigger = menu.trigger_for(button)
            assert trigger.isVisible()
            menu.open(trigger, pinned=True)
            row = menu.panel(trigger).row_for(button)
            assert row.isVisible() and row.isEnabled()
            row.click()
            app.processEvents()
            assert menu.open_trigger() is None

        # Start via the same Help button the operator uses. Visit every page,
        # including the targets hidden behind compact navigation.
        visit(window._help_btn)
        tour_button, = [button for button in window.findChildren(QPushButton)
                        if button.isVisible() and "interactive tour" in button.text().lower()]
        tour_button.click()
        tour = window._tour
        destinations = {window._spyware_guard_btn, window._github_tools_btn,
                        window._rules_playbooks_btn, window._suite_map_btn,
                        window._worldview_btn, window._attack_btn}
        seen = set()
        for step in build_default_steps(window):
            assert tour.isVisible() and tour._title.text() == step.title
            if step.target in destinations:
                trigger = menu.trigger_for(step.target)
                assert tour._target_rect() == trigger.rect().translated(
                    trigger.mapTo(window, trigger.rect().topLeft()))
                seen.add(step.target)
            tour._next.click()
        assert seen == destinations and not tour.isVisible()
        assert not manager.modules and not refused

        scan_link, = [button for button in window.alerts_panel.findChildren(QPushButton)
                      if "Scan Center" in button.text()]
        scan_link.click()
        assert window._right_tabs.currentWidget() is window.scan_center
        window._show_live_alerts_workspace()
        assert window._right_tabs.currentWidget() is window.alerts_panel

        visit(window._spyware_guard_btn)
        page = window.spyware_guard_page
        for panel in (page.mini_scanner, page.zero_breach):
            index, = [i for i in range(page.tabs.count()) if page.tabs.widget(i).isAncestorOf(panel)]
            page.tabs.setCurrentIndex(index)
            assert panel.isVisible()
        window._spyware_guard_dialog.hide()

        visit(window._github_tools_btn)
        tools = window._github_tools_dialog
        scanner_index, = [i for i in range(tools.tabs.count())
                          if tools.tabs.widget(i).isAncestorOf(tools.scanner)]
        tools.tabs.setCurrentIndex(scanner_index)
        assert tools.scanner.isVisible()
        assert tools.scanner.controller is page.zero_breach.controller
        tools.hide()

        visit(window._worldview_btn)
        flow = window.findChild(FlowWindow)
        launch = flow.findChild(QPushButton, "SentinelLensButton")
        assert launch.isVisible() and launch.isEnabled()
        launch.click()
        lens = window.findChild(SentinelLensDialog)
        assert lens.isVisible() and lens.manager is manager
        launch.click()
        assert window.findChildren(SentinelLensDialog) == [lens]
        lens.close()
        flow.close()

        config.ui_compact_header = False
        window._apply_header_folding()
        for step in build_default_steps(window):
            if step.target in destinations:
                assert step.target.isVisible()
                assert "→" not in step.title
        assert not refused
        print("tour routes verified", flush=True)
    finally:
        window._close_spyware_guard_window()
        window._close_github_tools_window()
        for timer in window.findChildren(QTimer):
            timer.stop()
        if window._ui_watchdog is not None:
            window._ui_watchdog.stop()
        window.system_pulse.shutdown()
        window._responsiveness_monitor.close()
        window._holographic_orb.shutdown()
        for name in ("_posture_reader", "_usage_reconciler", "_flow_writer", "_security_reader"):
            getattr(window, name).close()
        window.tray.hide()
        recorder.close()
        app.shutdown()


if __name__ == "__main__":
    _walk_dashboard()

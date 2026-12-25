"""Header tree menus: folded destinations stay reachable, proxied and counted."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import textwrap
from pathlib import Path
from types import SimpleNamespace

import pytest
from PySide6.QtCore import QEvent, QPoint, QPointF, Qt
from PySide6.QtGui import QAction, QEnterEvent, QMouseEvent
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QApplication, QHBoxLayout, QPushButton, QVBoxLayout, QWidget

from angerona.core.background_pacing import get_pacing_controller
from angerona.core.config import Config
from angerona.gui import header_tree
from angerona.gui.header_controls import HeaderActionButton, navigation_icon
from angerona.gui.header_tree import (
    HeaderTreeButton, HeaderTreeMenu, TreeBranch, leaf_for_action, leaf_for_button,
)
from angerona.gui.header_tree import MENU_CLOSE_MS as HOVER_CLOSE_MS, MENU_OPEN_MS as HOVER_OPEN_MS


@pytest.fixture(autouse=True)
def os_animations(monkeypatch):
    """Pin the operating system's animation preference, which CI runners turn off."""
    from angerona.gui import header_controls

    state = [True]
    monkeypatch.delenv("ANGERONA_REDUCE_MOTION", raising=False)
    monkeypatch.setattr(header_controls, "_windows_client_animations_enabled", lambda: state[0])
    return state


@pytest.fixture
def stage():
    app = QApplication.instance() or QApplication([])
    get_pacing_controller().set_chill_active(False)
    host = QWidget()
    host.config = SimpleNamespace(ui_motion_enabled=False)
    outer = QVBoxLayout(host)
    bar = QWidget(host)
    row = QHBoxLayout(bar)
    outer.addWidget(bar)
    outer.addStretch(1)
    outside = QPushButton("elsewhere", host)
    outer.addWidget(outside)
    clicks = []
    buttons = {}
    for name, kind in (("intel", "intel"), ("forensics", "forensics"), ("settings", "settings")):
        button = HeaderActionButton(name.upper(), kind, name.title(), f"Opens {name}.", bar)
        button.clicked.connect(lambda _checked=False, name=name: clicks.append(name))
        button.hide()
        buttons[name] = button
    check = QAction("Check GitHub now", host)
    apply_update = QAction("Update Now", host)
    apply_update.setEnabled(False)
    for action in (check, apply_update):
        action.triggered.connect(lambda _checked=False, action=action: clicks.append(action.text()))
    now = [50.0]
    menu = HeaderTreeMenu(host, clock=lambda: now[0])
    defense = HeaderTreeButton("DEFENSE", "intel", "Defense", "Intel and forensics.", bar)
    system = HeaderTreeButton("SYSTEM", "settings", "System", "Settings and updates.", bar)
    row.addWidget(defense)
    row.addWidget(system)
    row.addStretch(1)
    menu.add_group(defense, "Defense",
                   [leaf_for_button(buttons["intel"]), leaf_for_button(buttons["forensics"])])
    menu.add_group(system, "System", [
        leaf_for_button(buttons["settings"]),
        TreeBranch("Updates", "Check and apply.", navigation_icon("setup"),
                   (leaf_for_action(check), leaf_for_action(apply_update))),
    ])
    host.resize(900, 600)
    host.show()
    app.processEvents()
    try:
        yield SimpleNamespace(app=app, host=host, menu=menu, defense=defense, system=system,
                              buttons=buttons, clicks=clicks, outside=outside, now=now,
                              check=check, apply_update=apply_update)
    finally:
        menu.close()
        get_pacing_controller().set_chill_active(False)
        host.close()
        host.deleteLater()
        app.sendPostedEvents(host, QEvent.DeferredDelete)


def enter(widget):
    point = QPointF(3, 3)
    QApplication.sendEvent(widget, QEnterEvent(point, point, point))


def leave(widget):
    QApplication.sendEvent(widget, QEvent(QEvent.Leave))


def fire(stage):
    stage.menu._timer.stop()
    stage.menu._due()
    stage.app.processEvents()


def test_resting_on_a_trigger_opens_its_tree_and_leaving_closes_it(stage):
    menu, defense = stage.menu, stage.defense
    panel = menu.panel(defense)
    assert panel.isHidden() and not menu._watching
    enter(defense)
    assert menu._timer.isActive() and menu._timer.interval() == HOVER_OPEN_MS
    assert menu.open_trigger() is None                 # a sweep across opens nothing
    leave(defense)
    assert not menu._timer.isActive()
    enter(defense)
    fire(stage)
    assert menu.open_trigger() is defense and panel.isVisible() and not menu.is_pinned()
    assert defense.property("treeOpen") is True
    below = defense.mapTo(stage.host, QPoint(0, defense.height()))
    assert panel.y() >= below.y() and panel.geometry().right() <= stage.host.width()
    assert [row.label for row in panel.rows()] == ["Intel", "Forensics"]

    leave(defense)                                      # crossing the gap to the panel
    assert menu._timer.interval() == HOVER_CLOSE_MS
    enter(panel)
    assert not menu._timer.isActive() and menu.open_trigger() is defense
    leave(panel)
    fire(stage)
    assert menu.open_trigger() is None and panel.isHidden() and not menu._watching
    assert defense.property("treeOpen") is False


def test_only_one_tree_is_open_and_an_open_one_follows_the_pointer_quickly(stage):
    menu = stage.menu
    enter(stage.defense)
    fire(stage)
    leave(stage.defense)
    enter(stage.system)
    assert menu._timer.interval() == header_tree.SWITCH_MS
    fire(stage)
    assert menu.open_trigger() is stage.system
    assert menu.panel(stage.defense).isHidden() and menu.panel(stage.system).isVisible()


def test_a_click_pins_a_hover_opened_tree_and_a_second_click_closes_it(stage):
    menu, defense = stage.menu, stage.defense
    enter(defense)
    fire(stage)
    defense.click()
    assert menu.is_pinned()
    leave(defense)
    assert not menu._timer.isActive() and menu.open_trigger() is defense
    defense.click()
    assert menu.open_trigger() is None
    defense.click()                                     # closed: a click opens it pinned
    assert menu.is_pinned()
    QTest.mouseClick(stage.outside, Qt.LeftButton)      # a click elsewhere dismisses it
    assert menu.open_trigger() is None


def test_a_row_is_a_proxy_for_the_original_control(stage):
    menu, defense, system = stage.menu, stage.defense, stage.system
    menu.open(defense, pinned=True)
    forensics = menu.panel(defense).row_for(stage.buttons["forensics"])
    forensics.click()
    assert stage.clicks == ["forensics"] and menu.open_trigger() is None
    # The hidden original takes the trigger's place for "from the button" effects.
    assert stage.buttons["forensics"].geometry() == defense.geometry()

    stage.buttons["intel"].setEnabled(False)            # e.g. a workspace lock
    menu.open(defense, pinned=True)
    intel = menu.panel(defense).row_for(stage.buttons["intel"])
    assert not intel.isEnabled() and forensics.isEnabled()
    intel.click()
    assert stage.clicks == ["forensics"]

    menu.open(system, pinned=True)
    panel = menu.panel(system)
    branch = next(row for row in panel.rows() if row.branch)
    nested = [row for row in panel.rows() if row.depth == 1]
    assert all(row.isHidden() for row in nested)
    height = panel.height()
    branch.click()                                      # a branch expands in place
    assert menu.open_trigger() is system and all(not row.isHidden() for row in nested)
    assert panel.height() > height
    assert not panel.row_for(stage.apply_update).isEnabled()
    panel.row_for(stage.check).click()
    assert stage.clicks == ["forensics", "Check GitHub now"] and menu.open_trigger() is None


def test_attention_on_a_folded_destination_is_counted_on_its_trigger(stage):
    menu, defense, system = stage.menu, stage.defense, stage.system
    assert defense.attention() == 0
    menu.set_attention(stage.buttons["intel"], "REVIEW")
    menu.set_attention(stage.buttons["intel"], "REVIEW")
    menu.set_attention(stage.buttons["forensics"], "NEW")
    assert defense.attention() == 2 and system.attention() == 0
    assert "2 items need attention" in defense.accessibleDescription()
    menu.open(defense, pinned=True)
    panel = menu.panel(defense)
    assert panel.row_for(stage.buttons["intel"]).badge == "REVIEW"
    assert "REVIEW" in panel.row_for(stage.buttons["intel"]).accessibleName()
    menu.set_attention(stage.buttons["intel"], "")      # cleared while open
    assert panel.row_for(stage.buttons["intel"]).badge == "" and defense.attention() == 1

    stage.apply_update.setEnabled(True)
    stage.apply_update.setText("Update Now · 1.17.0")
    menu.set_attention(stage.apply_update, "READY")
    assert system.attention() == 1
    menu.open(system, pinned=True)
    panel = menu.panel(system)
    row = panel.row_for(stage.apply_update)
    assert row.badge == "READY" and row.isEnabled() and row.label == "Update Now · 1.17.0"
    assert next(item for item in panel.rows() if item.branch).badge == "1"


def test_keyboard_opens_navigates_and_escape_returns_to_the_trigger(stage):
    menu, system = stage.menu, stage.system
    stage.host.activateWindow()
    system.setFocus(Qt.TabFocusReason)
    QTest.keyClick(system, Qt.Key_Space)
    panel = menu.panel(system)
    rows = panel.rows()
    assert menu.is_pinned() and stage.app.focusWidget() is rows[0]
    QTest.keyClick(rows[0], Qt.Key_Down)
    branch = stage.app.focusWidget()
    assert branch.branch
    QTest.keyClick(branch, Qt.Key_Right)
    assert branch.expanded
    QTest.keyClick(branch, Qt.Key_Down)
    child = stage.app.focusWidget()
    assert child.depth == 1 and child.label == "Check GitHub now"
    QTest.keyClick(child, Qt.Key_Left)
    assert not branch.expanded and stage.app.focusWidget() is branch
    QTest.keyClick(branch, Qt.Key_Up)
    assert stage.app.focusWidget() is rows[0]
    QTest.keyClick(rows[0], Qt.Key_Escape)
    assert menu.open_trigger() is None and stage.app.focusWidget() is system
    QTest.keyClick(system, Qt.Key_Space)
    QTest.keyClick(stage.app.focusWidget(), Qt.Key_Return)
    assert stage.clicks == ["settings"]


def test_reveal_is_a_clip_over_the_final_geometry_and_is_skipped_without_motion(stage, os_animations):
    menu, defense = stage.menu, stage.defense
    panel = menu.panel(defense)
    menu.open(defense, pinned=True)
    assert not panel.animating() and panel.mask().isEmpty()
    menu.close()

    stage.host.config.ui_motion_enabled = True
    os_animations[0] = False                             # the system preference alone is enough
    menu.open(defense, pinned=True)
    assert not panel.animating() and panel.mask().isEmpty()
    menu.close()
    os_animations[0] = True
    menu.open(defense, pinned=True)
    geometry = panel.geometry()
    assert panel.animating() and panel.mask().boundingRect().height() <= 3
    stage.now[0] += (header_tree.LINE_MS + header_tree.BOX_MS / 2) / 1000
    panel._advance()
    assert 3 < panel.mask().boundingRect().height() < panel.height()
    assert panel.geometry() == geometry
    stage.now[0] += 1.0
    panel._advance()
    assert not panel.animating() and panel.mask().isEmpty() and not panel._frames.isActive()
    menu.close()

    get_pacing_controller().set_chill_active(True)
    menu.open(defense, pinned=True)
    assert not panel.animating() and panel.mask().isEmpty()


def test_a_pinned_tree_persists_until_it_is_closed_and_a_peek_does_not(stage):
    menu, defense, system = stage.menu, stage.defense, stage.system
    panel = menu.panel(defense)
    # Opened by resting the pointer: resizing or losing the window closes it.
    menu.open(defense)
    stage.host.resize(880, 600)
    stage.app.processEvents()
    assert menu.open_trigger() is None
    menu.open(defense)
    QApplication.sendEvent(stage.host, QEvent(QEvent.WindowDeactivate))
    assert menu.open_trigger() is None

    # Opened by a click: it stays, and follows its trigger when the window resizes.
    menu.open(defense, pinned=True)
    stage.host.resize(900, 620)
    stage.app.processEvents()
    assert menu.open_trigger() is defense and menu.is_pinned()
    assert panel.pos() == menu._origin(defense, panel, panel.width())
    QApplication.sendEvent(stage.host, QEvent(QEvent.WindowDeactivate))
    assert menu.open_trigger() is defense
    leave(defense)
    leave(panel)
    assert not menu._timer.isActive()                    # leaving never closes a pinned tree
    enter(system)                                        # nor does resting on another trigger
    assert not menu._timer.isActive() and menu.open_trigger() is defense
    stage.system.click()                                 # a click moves the pin
    assert menu.open_trigger() is system and menu.is_pinned()
    stage.system.click()                                 # and the trigger again closes it
    assert menu.open_trigger() is None

    menu.open(defense, pinned=True)
    stage.host.hide()
    stage.app.processEvents()
    assert menu.open_trigger() is None                   # a hidden window has no open tree
    stage.host.show()
    stage.app.processEvents()


def test_a_disabled_trigger_closes_and_does_not_open(stage):
    menu, defense = stage.menu, stage.defense
    menu.open(defense, pinned=True)
    defense.setEnabled(False)
    stage.app.processEvents()
    assert menu.open_trigger() is None
    menu.open(defense, pinned=True)
    assert menu.open_trigger() is None                  # a disabled trigger does not open
    enter(defense)
    fire(stage)
    assert menu.open_trigger() is None


def test_compact_header_setting_defaults_on_and_round_trips():
    assert Config().ui_compact_header is True
    config = Config.load()
    config.ui_compact_header = False
    config.save()
    assert Config.load().ui_compact_header is False
    stored = json.loads(config.settings_path.read_text(encoding="utf-8"))
    assert stored["ui_compact_header"] is False
    stored["ui_compact_header"] = "no"                 # only JSON booleans are accepted
    config.settings_path.write_text(json.dumps(stored), encoding="utf-8")
    assert Config.load().ui_compact_header is True


def test_main_window_folds_destinations_into_trees_and_restores_the_icon_row(tmp_path):
    root = Path(__file__).resolve().parents[1]
    script = textwrap.dedent(f"""
        import sys, json, threading, subprocess, socket
        from pathlib import Path
        sys.path.insert(0, {str(root / "src")!r})
        from angerona.core import data_paths
        data_paths._elevated_source_runtime = lambda: False
        data_paths.configure_runtime_environment()
        from PySide6.QtCore import QPoint, QRect, Qt, QTimer
        from PySide6.QtTest import QTest
        from PySide6.QtWidgets import QApplication
        app = QApplication([])
        app.setQuitOnLastWindowClosed(False)
        forbidden = []
        def forbid(*args, **kwargs):
            forbidden.append('host operation')
            raise AssertionError('No process, network, or detector may start in this fixture')
        subprocess.Popen = forbid
        socket.socket.connect = forbid
        socket.socket.connect_ex = forbid
        threading.Thread.start = lambda thread: None
        from angerona.core.config import Config
        from angerona.core.eventbus import EventBus
        from angerona.core.module_base import BaseModule
        from angerona.core.module_manager import ModuleManager
        from angerona.core.storage import FlightRecorder
        from angerona.gui.main_window import MainWindow
        BaseModule.start = forbid
        config = Config(data_dir=Path({str(tmp_path)!r}), ui_motion_enabled=False,
                        ui_scale_mode='fixed', ui_scale_fixed=1.0)
        assert config.ui_compact_header is True
        storage = FlightRecorder(config.db_path)
        bus = EventBus()
        bus.arm(storage.authority)
        manager = ModuleManager(bus, config, recorder=storage)
        manager.start_enabled = forbid
        window = MainWindow(bus, storage, manager, config)
        window._panel_reveal.enable_global_windows(False)
        window.show()
        try:
            menu = window._header_tree
            views, defense, system = triggers = list(menu.triggers())
            folded = list(window._header_folded_buttons)
            right = window._header_groups[2]
            bell, stop = window._notification_btn, window._header_stop_button
            spy = window._spyware_guard_btn
            assert len(folded) == 13 and bell not in folded and spy in folded
            assert not window.menuBar().isVisible()
            visible_counts = {{}}
            for width in (480, 850, 1280, 1920, 2560):
                window.resize(width, 900)
                window._apply_dashboard_layout()
                QTest.qWait(30)
                for timer in window.findChildren(QTimer):
                    timer.stop()
                shown = [*triggers, bell]
                assert all(button.isVisible() for button in shown), width
                assert all(button.isHidden() for button in folded), width
                assert all(not button.is_compact() and button.text() == button._full_label
                           for button in triggers), width
                for index, button in enumerate(shown):
                    assert button.parentWidget() is right
                    assert right.rect().contains(button.geometry()), (width, button.text())
                    assert not any(button.geometry().intersects(other.geometry())
                                   for other in shown[index + 1:]), width
                assert stop.isVisible() and stop.text() == stop._full_label
                strip = window._header_action_strip
                visible_counts[width] = strip._content.minimumWidth()
            # Window width never changes the row's own need, and next to STOP
            # the folded row fits a 1280-pixel window without scrolling.
            folded_width = visible_counts[1280]
            assert len(set(visible_counts.values())) == 1
            assert folded_width + stop.width() + 60 <= 1280, (folded_width, stop.width())
            controls = [*window._header_primary_buttons, *triggers, bell]
            controls[0].setFocus(Qt.TabFocusReason)
            seen = []
            for _ in range(len(controls) + 2):
                focused = app.focusWidget()
                seen.append(focused)
                if focused is stop:
                    break
                QTest.keyClick(focused, Qt.Key_Tab)
                app.processEvents()
            assert seen == [*controls, stop]

            # Descriptions and popup menus in this process open the Netrunner way.
            from PySide6.QtWidgets import QMenu, QToolTip
            from angerona.gui import netrunner_tip
            tips = window._hover_tips
            assert netrunner_tip.active_tips() is tips
            QToolTip.showText = staticmethod(lambda *a, **k: forbidden.append('native tooltip'))
            bell.setFocus(Qt.TabFocusReason)             # keyboard focus describes at once
            assert tips.visible_text().startswith('Notifications'), tips.visible_text()
            assert tips.tip().parentWidget() is window and not tips.tip().animating()
            QTest.keyClick(bell, Qt.Key_Escape)
            assert tips.visible_text() == ''
            primary = window._header_primary_buttons[0]
            assert tips.present(primary) and tips.visible_text()
            tips.dismiss()
            assert netrunner_tip.describe_at(views, QPoint(0, 0)) is None   # its tree explains it
            context = QMenu(window)
            context.addAction('Review details')
            context.popup(window.mapToGlobal(QPoint(60, 200)))
            app.processEvents()
            assert context.findChild(netrunner_tip.MenuReveal) is not None
            context.close()
            assert forbidden == []

            assert all(button._angerona_folded_into is menu.trigger_for(button) for button in folded)
            assert menu.trigger_for(spy) is defense and menu.trigger_for(window._settings_btn) is system
            assert menu.trigger_for(window._worldview_btn) is views

            window._header_attention(window.threat_intel_btn, 'REVIEW')
            window._header_attention(window._update_now_action, 'READY')
            assert defense.attention() == 1 and system.attention() == 1 and views.attention() == 0
            window._header_attention(window.threat_intel_btn, '')
            assert defense.attention() == 0

            menu.open(system, pinned=True)
            labels = [row.label for row in menu.panel(system).rows()]
            assert labels == ['Advanced Console', 'Guided Setup', 'Settings', 'Updates',
                              'Check GitHub now', 'Update Now', 'Source update storage',
                              'Help and Guided Tour'], labels
            assert not menu.panel(system).row_for(window._update_now_action).isEnabled()

            menu.open(defense, pinned=True)
            panel = menu.panel(defense)
            assert panel.isVisible() and panel.parentWidget() is window
            row = panel.row_for(spy)
            assert row.isEnabled() and row.label.startswith('SpywareGuard')
            row.click()
            app.processEvents()
            dialog = window._spyware_guard_dialog
            assert dialog is not None and dialog.isVisible() and menu.open_trigger() is None
            manager._ugcap_paused = True
            window._sync_ugcap_gate()
            menu.open(defense, pinned=True)
            assert not panel.row_for(spy).isEnabled()         # the workspace lock is mirrored
            panel.row_for(spy).click()
            manager._ugcap_paused = False
            window._sync_ugcap_gate()
            menu.close()
            window._close_spyware_guard_window()

            config.ui_compact_header = False
            window._apply_header_folding()
            window._apply_dashboard_layout()
            QTest.qWait(30)
            assert all(button.isHidden() for button in triggers)
            assert all(button.isVisible() for button in window._header_nav_buttons)
            assert all(button._angerona_folded_into is None for button in folded)
            assert window.menuBar().isVisible()
            buttons = window._header_nav_buttons
            for index, button in enumerate(buttons):
                assert not any(button.geometry().intersects(other.geometry())
                               for other in buttons[index + 1:])
            classic_width = window._header_action_strip._content.minimumWidth()
            assert classic_width > folded_width + 200, (classic_width, folded_width)
            config.ui_compact_header = True
            window._apply_header_folding()
            assert all(button.isHidden() for button in folded) and not window.menuBar().isVisible()
            assert forbidden == []
            print(json.dumps({{'folded': len(folded), 'row': [folded_width, classic_width]}}), flush=True)
        finally:
            window._close_spyware_guard_window()
            for timer in window.findChildren(QTimer):
                timer.stop()
            if window._ui_watchdog is not None:
                window._ui_watchdog.stop()
            window.system_pulse.shutdown()
            window._responsiveness_monitor.close()
            window._holographic_orb.shutdown()
            for name in ('_posture_reader', '_usage_reconciler', '_flow_writer', '_security_reader'):
                getattr(window, name).close()
            window.tray.hide()
            storage.close()
            app.shutdown()
        """)
    environment = dict(os.environ)
    environment.update({
        "QT_QPA_PLATFORM": "offscreen", "ANGERONA_REDUCE_MOTION": "1",
        "ANGERONA_DATA": str(tmp_path), "ANGERONA_DIAG_DIR": str(tmp_path / "diagnostics"),
        "ANGERONA_BLACKBOX_ENABLED": "0",
    })
    result = subprocess.run(
        [sys.executable, "-I", "-B", "-c", script], cwd=root, env=environment,
        input=b"", stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=120, check=False,
    )
    assert result.returncode == 0, result.stderr.decode("utf-8", "replace")[-10000:]
    evidence = json.loads(result.stdout.decode().splitlines()[-1])
    assert evidence["folded"] == 13

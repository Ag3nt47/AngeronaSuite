"""Netrunner hover descriptions, popup-menu opening and button tree menus."""

from __future__ import annotations

from types import SimpleNamespace

import pytest
from PySide6.QtCore import QEvent, QPoint, QPointF, QRect, Qt
from PySide6.QtGui import QAction, QActionGroup, QEnterEvent, QHelpEvent, QKeyEvent, QMouseEvent
from PySide6.QtWidgets import (
    QApplication, QHBoxLayout, QLabel, QMenu, QPushButton, QTabBar, QTableWidget,
    QTableWidgetItem, QToolTip, QVBoxLayout, QWidget,
)

from angerona.core.background_pacing import get_pacing_controller
from angerona.gui import header_tree, netrunner_tip, theme_interaction
from angerona.gui.header_tree import MENU_CLOSE_MS, MENU_OPEN_MS, attach_button_menu
from angerona.gui.netrunner_card import WRITING_STEP_MS
from angerona.gui.netrunner_tip import (
    HINT_BOX_DELAY_MS, HINT_BOX_MS, HINT_DELAY_MS, HINT_LINE_MS, HINT_WRITING_DELAY_MS,
    MAX_CHARS, MAX_WIDTH, MENU_BOX_MS, MENU_LINE_MS, HoverTips, MenuReveal, NetrunnerTip,
    describe_at, hint_frame, hint_ms, menu_frame, plain_description,
)


TEXT = "Run an on-demand scan of selected folders.\nNothing is quarantined without confirmation."


@pytest.fixture(autouse=True)
def os_animations(monkeypatch):
    """Pin the operating system's animation preference, which CI runners turn off."""
    from angerona.gui import header_controls

    state = [True]
    monkeypatch.delenv("ANGERONA_REDUCE_MOTION", raising=False)
    monkeypatch.setattr(header_controls, "_windows_client_animations_enabled", lambda: state[0])
    return state


@pytest.fixture
def app(monkeypatch):
    monkeypatch.delenv("ANGERONA_REDUCE_MOTION", raising=False)
    application = QApplication.instance() or QApplication([])
    get_pacing_controller().set_chill_active(False)
    yield application
    get_pacing_controller().set_chill_active(False)


@pytest.fixture
def stage(app):
    host = QWidget()
    host.config = SimpleNamespace(ui_motion_enabled=True)
    layout = QVBoxLayout(host)
    row = QHBoxLayout()
    layout.addLayout(row)
    scan = QPushButton("Scan Center")
    scan.setToolTip("<p>Run an on-demand scan.<br>Results open in <b>Live Alerts</b>.</p>")
    plain = QPushButton("No description")
    group = QWidget()
    group.setToolTip("Group description")
    inner = QLabel("Inside the group", group)
    row.addWidget(scan)
    row.addWidget(plain)
    row.addWidget(group)
    table = QTableWidget(2, 2)
    table.setHorizontalHeaderLabels(["Time", "Message"])
    table.horizontalHeaderItem(1).setToolTip("What the module reported")
    for r in range(2):
        for c in range(2):
            table.setItem(r, c, QTableWidgetItem(f"cell {r}{c}"))
    table.item(0, 1).setToolTip("Row description")
    layout.addWidget(table, 1)
    host.resize(640, 400)
    host.show()
    app.processEvents()
    clock = [100.0]
    tips = HoverTips(host, everywhere=True, clock=lambda: clock[0])
    try:
        yield SimpleNamespace(app=app, host=host, scan=scan, plain=plain, group=group, inner=inner,
                              table=table, tips=tips, clock=clock)
    finally:
        tips.shutdown()
        host.close()
        host.deleteLater()
        app.sendPostedEvents(host, QEvent.DeferredDelete)


def cell_point(table, row, column) -> QPoint:
    return table.viewport().mapToGlobal(table.visualItemRect(table.item(row, column)).center())


def tooltip_event(widget, position: QPoint) -> bool:
    event = QHelpEvent(QEvent.ToolTip, widget.mapFromGlobal(position), position)
    return QApplication.sendEvent(widget, event)


def press(widget) -> None:
    point = QPointF(2, 2)
    QApplication.sendEvent(widget, QMouseEvent(
        QEvent.MouseButtonPress, point, widget.mapToGlobal(point), Qt.LeftButton, Qt.LeftButton,
        Qt.NoModifier))


# ── timing ──────────────────────────────────────────────────────────────────
def test_description_opens_line_then_box_then_writing_and_always_ends():
    assert (HINT_DELAY_MS, HINT_LINE_MS, HINT_BOX_DELAY_MS, HINT_BOX_MS,
            HINT_WRITING_DELAY_MS) == (350, 65, 55, 115, 90)
    start = hint_frame(0, 40)
    assert (start.line, start.box, start.written, start.done) == (0.0, 0.0, 0, False)
    line = hint_frame(HINT_LINE_MS / 2, 40)
    assert 0.5 < line.line < 1.0 and line.box == 0.0 and line.written == 0
    box = hint_frame(HINT_BOX_DELAY_MS + HINT_BOX_MS / 2, 40)
    assert box.line == 1.0 and 0.5 < box.box < 1.0
    writing = hint_frame(HINT_WRITING_DELAY_MS + WRITING_STEP_MS * 2, 400)
    assert 0 < writing.written < 400 and not writing.done
    for length in (0, 1, 40, 400, MAX_CHARS):
        assert hint_ms(length) <= HINT_WRITING_DELAY_MS + 18 * WRITING_STEP_MS
        done = hint_frame(hint_ms(length), length)
        assert done.done and done.written == length and done == hint_frame(60_000, length)
    assert not hint_frame(float("nan"), 10).done


def test_menu_opens_line_then_box():
    assert menu_frame(0) == (0.0, 0.0, False)
    line, box, done = menu_frame(MENU_LINE_MS / 2)
    assert 0.5 < line < 1.0 and box == 0.0 and not done
    line, box, done = menu_frame(MENU_LINE_MS + MENU_BOX_MS / 2)
    assert line == 1.0 and 0.5 < box < 1.0 and not done
    assert menu_frame(MENU_LINE_MS + MENU_BOX_MS) == (1.0, 1.0, True)
    assert menu_frame(float("nan")) == (0.0, 0.0, False)


def test_plain_description_strips_markup_keeps_lines_and_is_bounded(app):
    assert plain_description("<p>Run a scan.<br>Results in <b>Live Alerts</b>.</p>") == \
        "Run a scan.\nResults in Live Alerts."
    assert plain_description("  two   spaces \n\n next  line ") == "two spaces\nnext line"
    assert plain_description("a < b and c > d") == "a < b and c > d"
    assert plain_description(None) == plain_description("") == ""
    long = plain_description("x" * (MAX_CHARS * 2))
    assert len(long) == MAX_CHARS and long.endswith("…")


# ── the bubble ──────────────────────────────────────────────────────────────
def test_bubble_writes_by_the_clock_into_a_fixed_size_and_lands(app):
    clock = [0.0]
    tip = NetrunnerTip(clock=lambda: clock[0])
    try:
        anchor = QRect(200, 100, 120, 30)
        tip.show_text(TEXT, anchor, animate=True)
        size = tip.size()
        assert tip.isVisible() and tip.animating() and tip.written() == ""
        assert size.width() <= MAX_WIDTH and tip.y() == anchor.bottom() + 1 + 8
        assert tip.testAttribute(Qt.WA_ShowWithoutActivating)
        assert tip.windowFlags() & Qt.ToolTip == Qt.ToolTip
        clock[0] = (HINT_WRITING_DELAY_MS + WRITING_STEP_MS * 3) / 1000.0
        tip._advance()
        part = tip.written()
        assert 0 < len(part) < len(TEXT) and TEXT.startswith(part) and tip.size() == size
        clock[0] = 5.0
        tip._advance()                                   # one late frame lands exactly
        assert not tip.animating() and tip.written() == TEXT and tip.size() == size
        assert not tip._frames.isActive() and not tip._deadline.isActive()

        tip.show_text("Short", anchor, animate=False)    # reduced motion: at once
        assert not tip.animating() and tip.written() == "Short"
        tip.show_text(TEXT, anchor, animate=True)
        tip.hide()
        assert not tip.animating() and not tip._frames.isActive()
    finally:
        tip.deleteLater()


def test_bubble_flips_above_and_stays_on_the_screen(app):
    tip = NetrunnerTip()
    try:
        area = app.primaryScreen().availableGeometry()
        low = QRect(area.left() + 40, area.bottom() - 20, 100, 18)
        tip.show_text(TEXT, low, animate=False)
        assert tip.geometry().bottom() < low.top()
        edge = QRect(area.right() - 10, area.top() + 50, 8, 18)
        tip.show_text(TEXT, edge, animate=False)
        assert tip.geometry().right() <= area.right() - 6 and tip.x() >= area.left() + 6
    finally:
        tip.deleteLater()


def test_chill_shows_the_bubble_at_once(app):
    get_pacing_controller().set_chill_active(True)
    tip = NetrunnerTip()
    try:
        tip.show_text(TEXT, QRect(100, 100, 50, 20), animate=True)
        assert not tip.animating() and tip.written() == TEXT and not tip._frames.isActive()
    finally:
        tip.deleteLater()


# ── what is described ───────────────────────────────────────────────────────
def test_describe_at_follows_qt_tooltip_lookup_plus_rows_and_headers(stage):
    scan, table = stage.scan, stage.table
    origin = QPoint(0, 0)
    assert describe_at(scan, origin) == (
        scan, "Run an on-demand scan.\nResults open in Live Alerts.", False)
    assert describe_at(stage.plain, origin) is None
    assert describe_at(stage.inner, origin) == (stage.group, "Group description", False)
    assert describe_at(None, origin) is None
    owner, text, part = describe_at(table.viewport(), cell_point(table, 0, 1))
    assert (owner, text, part) == (table, "Row description", True)
    assert describe_at(table.viewport(), cell_point(table, 1, 0)) is None
    assert describe_at(table.viewport(), cell_point(table, 1, 0), labels=True)[1] == "cell 10"
    header = table.horizontalHeader()
    point = header.mapToGlobal(QPoint(header.sectionPosition(1) + 5, 5))
    assert describe_at(header.viewport(), point) == (header, "What the module reported", True)
    # A scope limits descriptions to that widget and what it owns.
    other = QWidget()
    other.setToolTip("elsewhere")
    assert describe_at(other, origin, scope=stage.host) is None
    other.deleteLater()


def test_menu_actions_and_tabs_are_described_only_by_real_descriptions(app):
    menu = QMenu()
    plain = menu.addAction("&Restart module")
    explained = menu.addAction("Disable")
    explained.setToolTip("Waiting for bulk startup to finish.")
    menu.popup(QPoint(50, 50))
    app.processEvents()
    try:
        at = lambda action: menu.mapToGlobal(menu.actionGeometry(action).center())
        assert describe_at(menu, at(plain)) is None      # Qt's default only repeats the label
        assert describe_at(menu, at(explained)) == (
            menu, "Waiting for bulk startup to finish.", True)
        assert describe_at(menu, at(plain), labels=True)[1] == "Restart module"
    finally:
        menu.close()
        menu.deleteLater()
    tabs = QTabBar()
    tabs.addTab("General")
    tabs.addTab("ARIA")
    tabs.setTabToolTip(1, "Voice and assistant settings")
    tabs.show()
    app.processEvents()
    try:
        assert describe_at(tabs, tabs.mapToGlobal(tabs.tabRect(1).center())) == (
            tabs, "Voice and assistant settings", True)
        assert describe_at(tabs, tabs.mapToGlobal(tabs.tabRect(0).center())) is None
    finally:
        tabs.deleteLater()


# ── the controller ──────────────────────────────────────────────────────────
def test_resting_presents_the_bubble_and_the_native_tooltip_never_opens(stage, monkeypatch):
    tips, scan = stage.tips, stage.scan
    monkeypatch.setattr(QToolTip, "showText",
                        staticmethod(lambda *a, **k: pytest.fail("native tooltip opened")))
    target = describe_at(scan, QPoint(0, 0))
    tips._set_target(target)
    assert tips._dwell.isActive() and tips._dwell.interval() == HINT_DELAY_MS
    assert tips.visible_text() == ""                     # nothing before the pointer rests
    tips._dwell.stop()
    tips._reveal()
    bubble = tips.tip()
    assert tips.visible_text() == target[1] and bubble.parentWidget() is stage.host
    assert bubble.animating() and bubble.written() == ""
    # Below the control and centred on it.
    assert bubble.y() == scan.mapToGlobal(QPoint(0, scan.height())).y() + 8
    stage.clock[0] += 5.0
    bubble._advance()
    assert bubble.written() == target[1]

    # Qt's own tooltip event is answered by the bubble, not the native popup.
    tips._clear()
    assert tips.visible_text() == ""
    assert tooltip_event(scan, scan.mapToGlobal(QPoint(4, 4))) is True
    assert tips.visible_text() == target[1]
    # A control with no description leaves the event to Qt.
    tips._clear()
    tooltip_event(stage.plain, stage.plain.mapToGlobal(QPoint(4, 4)))
    assert tips.visible_text() == ""


def test_rows_are_described_at_the_pointer_and_polled_only_while_resting(stage):
    tips, table = stage.tips, stage.table
    position = cell_point(table, 0, 1)
    assert not tips._poll.isActive()
    assert tooltip_event(table.viewport(), position) is True
    bubble = tips.tip()
    assert tips.visible_text() == "Row description" and tips._poll.isActive()
    assert bubble.x() == position.x() + 12               # at the pointer, not under the table
    tips._set_target(None)
    assert tips.visible_text() == "" and not tips._poll.isActive()
    tips._set_target(describe_at(stage.scan, QPoint(0, 0)))
    assert not tips._poll.isActive()                     # a whole control needs no polling


def test_a_click_or_key_puts_the_description_away_until_the_pointer_moves_on(stage):
    tips, scan = stage.tips, stage.scan
    target = describe_at(scan, QPoint(0, 0))
    tips._set_target(target, immediate=True)
    assert tips.visible_text()
    press(scan)
    assert tips.visible_text() == "" and not tips._dwell.isActive()
    tips._set_target(target)                             # still resting on the same control
    assert tips.visible_text() == "" and not tips._dwell.isActive()
    tips._set_target(None)
    tips._set_target(target, immediate=True)             # came back: described again
    assert tips.visible_text()
    QApplication.sendEvent(scan, QKeyEvent(QEvent.KeyPress, Qt.Key_A, Qt.NoModifier, "a"))
    assert tips.visible_text() == ""
    tips._set_target(None)
    tips._set_target(target, immediate=True)
    QApplication.sendEvent(stage.host, QEvent(QEvent.WindowDeactivate))
    assert tips.visible_text() == "" and tips.target_text() == ""
    tips._set_target(target, immediate=True)
    scan.hide()
    assert tips.visible_text() == ""
    scan.show()


def test_keyboard_focus_presents_at_once_without_motion_and_escape_hides(stage):
    tips, scan = stage.tips, stage.scan
    assert tips.present(scan, focus=True) is True
    bubble = tips.tip()
    assert tips.visible_text() and not bubble.animating()
    tips._retarget()                                     # the pointer does not take it away
    assert tips.visible_text()
    QApplication.sendEvent(scan, QKeyEvent(QEvent.KeyPress, Qt.Key_Shift, Qt.NoModifier))
    assert tips.visible_text()                           # only Escape, or losing focus
    QApplication.sendEvent(scan, QKeyEvent(QEvent.KeyPress, Qt.Key_Escape, Qt.NoModifier))
    assert tips.visible_text() == ""
    tips._set_target(None)
    tips.present(scan, focus=True)
    QApplication.sendEvent(scan, QEvent(QEvent.FocusOut))
    assert tips.visible_text() == "" and tips._focused is None


def test_explicit_text_at_a_point_and_the_native_fallback(stage, monkeypatch):
    tips, plain = stage.tips, stage.plain
    theme_interaction.show_description(plain, "Service: updater", QPoint(300, 300))
    assert tips.visible_text() == "Service: updater" and tips.tip().x() == 312
    theme_interaction.hide_description(plain)
    assert tips.visible_text() == ""
    # Hover needs no call where the controller is installed.
    theme_interaction.show_description(stage.scan)
    assert tips.visible_text() == ""

    tips.shutdown()
    assert netrunner_tip.active_tips() is None
    shown, hidden = [], []
    monkeypatch.setattr(QToolTip, "showText", staticmethod(lambda *a: shown.append(a)))
    monkeypatch.setattr(QToolTip, "hideText", staticmethod(lambda: hidden.append(True)))
    theme_interaction.show_description(stage.scan)
    theme_interaction.hide_description(stage.scan)
    assert len(shown) == 1 and shown[0][1] == stage.scan.toolTip() and hidden == [True]


def test_a_large_control_is_described_only_once_the_pointer_rests(stage, monkeypatch):
    tips, host = stage.tips, stage.host
    host.resize(900, 700)
    stage.app.processEvents()
    host.setToolTip("Whole window description")
    where = [QPoint(100, 100)]
    monkeypatch.setattr(netrunner_tip.QCursor, "pos", staticmethod(lambda: QPoint(where[0])))
    tips._set_target((host, "Whole window description", False))
    where[0] = QPoint(180, 140)                          # still moving when the wait ends
    tips._dwell.stop()
    tips._reveal()
    assert tips.visible_text() == "" and tips._dwell.isActive()
    tips._dwell.stop()
    tips._reveal()                                       # now it has rested
    bubble = tips.tip()
    assert tips.visible_text() == "Whole window description"
    assert bubble.x() == 180 + 12                        # at the pointer, not under the window
    assert bubble.windowFlags() & Qt.WindowTransparentForInput
    tips._clear()
    host.setToolTip("")


def test_reduced_motion_and_chill_present_the_description_at_once(stage, os_animations):
    tips, scan = stage.tips, stage.scan
    target = describe_at(scan, QPoint(0, 0))
    stage.host.config.ui_motion_enabled = False
    tips._set_target(target, immediate=True)
    assert tips.visible_text() and not tips.tip().animating()
    stage.host.config.ui_motion_enabled = True
    tips._set_target(None)
    os_animations[0] = False                             # the system preference alone is enough
    tips._set_target(target, immediate=True)
    assert tips.visible_text() and not tips.tip().animating()
    menu = QMenu(stage.host)
    menu.addAction("Review details")
    menu.popup(stage.host.mapToGlobal(QPoint(40, 40)))
    stage.app.processEvents()
    try:
        assert not menu.findChild(MenuReveal).animating()
    finally:
        menu.close()
    os_animations[0] = True
    tips._set_target(None)
    get_pacing_controller().set_chill_active(True)
    tips._set_target(target, immediate=True)
    assert tips.visible_text() and not tips.tip().animating()


def test_filter_ignores_unrelated_events_and_shutdown_removes_it(stage, monkeypatch):
    tips = stage.tips
    calls = []
    monkeypatch.setattr(netrunner_tip, "describe_at", lambda *a, **k: calls.append(a))
    for kind in (QEvent.Paint, QEvent.MouseMove, QEvent.Timer, QEvent.UpdateRequest):
        assert tips.eventFilter(stage.scan, QEvent(kind)) is False
    assert tips.eventFilter(tips._dwell, QEvent(QEvent.Enter)) is False     # not a widget
    assert calls == [] and not tips._settle.isActive()
    assert tips.eventFilter(stage.scan, QEvent(QEvent.Enter)) is False
    assert tips._settle.isActive()                       # one coalesced look-up per burst
    tips.shutdown()
    assert not tips._settle.isActive() and not tips.alive()
    tooltip_event(stage.scan, stage.scan.mapToGlobal(QPoint(3, 3)))
    assert tips.visible_text() == ""


# ── popup menus ─────────────────────────────────────────────────────────────
def test_every_popup_menu_opens_with_the_line_then_the_box(stage):
    menu = QMenu(stage.host)
    for label in ("Review details", "Approve", "Copy message"):
        menu.addAction(label)
    menu.popup(stage.host.mapToGlobal(QPoint(40, 40)))
    stage.app.processEvents()
    try:
        reveal = menu.findChild(MenuReveal)
        assert reveal is not None and reveal.animating()
        assert reveal._line.geometry() == QRect(0, 0, menu.width(), 4)
        reveal._clock = lambda: (reveal._started or 0.0) + 5.0
        reveal._advance()
        assert not reveal.animating() and not reveal._frames.isActive()
        assert reveal._line.progress == 1.0
        menu.hide()
        menu.popup(stage.host.mapToGlobal(QPoint(40, 40)))   # the same menu, opened again
        stage.app.processEvents()
        assert menu.findChildren(MenuReveal) == [reveal] and reveal.animating()
        menu.hide()
        assert not reveal.animating() and not reveal._frames.isActive()

        get_pacing_controller().set_chill_active(True)
        menu.popup(stage.host.mapToGlobal(QPoint(40, 40)))
        stage.app.processEvents()
        assert not reveal.animating() and reveal._line.isVisible()
    finally:
        menu.close()
        menu.deleteLater()


# ── button tree menus ───────────────────────────────────────────────────────
@pytest.fixture
def columns(app):
    host = QWidget()
    layout = QVBoxLayout(host)
    button = QPushButton("Columns")
    button.setToolTip("Show paths or response shortcuts here.")
    native = QMenu(button)
    path = QAction("Artifact path", native, checkable=True)
    path.setToolTip("Show artifact locations in the table.")
    inline = QAction("Inline actions", native, checkable=True)
    native.addAction(path)
    native.addSeparator()
    native.addAction(inline)
    layout.addWidget(button)
    layout.addStretch(1)
    host.resize(620, 420)
    tree = attach_button_menu(button, "Columns", native.actions())
    host.show()
    app.processEvents()
    try:
        yield SimpleNamespace(app=app, host=host, button=button, tree=tree, path=path,
                              inline=inline, layout=layout)
    finally:
        tree.menu().close()
        host.close()
        host.deleteLater()
        app.sendPostedEvents(host, QEvent.DeferredDelete)


def enter(widget):
    point = QPointF(3, 3)
    QApplication.sendEvent(widget, QEnterEvent(point, point, point))


def test_button_menu_opens_on_rest_pins_on_click_and_toggles_in_place(columns):
    button, tree = columns.button, columns.tree
    menu, panel = tree.menu(), tree.panel()
    assert menu.parent() is columns.host and panel.parentWidget() is columns.host
    assert [row.label for row in panel.rows()] == ["Artifact path", "Inline actions"]
    assert panel.caption() == "Show paths or response shortcuts here."
    assert button.menu() is None and describe_at(button, QPoint(0, 0)) is None

    enter(button)
    assert menu._timer.isActive() and menu._timer.interval() == MENU_OPEN_MS == 140
    menu._timer.stop()
    menu._due()
    assert menu.open_trigger() is button and not menu.is_pinned()
    QApplication.sendEvent(button, QEvent(QEvent.Leave))
    assert menu._timer.isActive() and menu._timer.interval() == MENU_CLOSE_MS == 320
    menu._timer.stop()
    menu._due()
    assert menu.open_trigger() is None                   # a quick look closes by itself

    button.click()
    assert menu.open_trigger() is button and menu.is_pinned()
    QApplication.sendEvent(button, QEvent(QEvent.Leave))
    assert not menu._timer.isActive()                    # pinned: stays until closed
    row = panel.row_for(columns.path)
    assert row.isCheckable() and not row.isChecked()
    row.click()
    assert columns.path.isChecked() and row.isChecked()
    assert menu.open_trigger() is button                 # a setting toggles in place
    row.click()
    assert not columns.path.isChecked() and not row.isChecked()
    columns.inline.setChecked(True)                      # changed elsewhere while open
    menu.set_attention(columns.inline, "")
    panel.sync({})
    assert panel.row_for(columns.inline).isChecked()
    button.click()
    assert menu.open_trigger() is None


def test_a_cut_off_row_description_can_be_read_by_resting_on_the_row(app):
    host = QWidget()
    button = QPushButton("Columns", host)
    native = QMenu(button)
    long = native.addAction("Inline actions")
    long.setToolTip("Show per-row response shortcuts in the table. " * 4)
    short = native.addAction("Artifact path")
    short.setToolTip("Show paths.")
    tree = attach_button_menu(button, "Columns", native.actions())
    host.resize(620, 400)
    host.show()
    app.processEvents()
    try:
        panel = tree.panel()
        button.click()
        panel._settle()
        for row in panel.rows():
            row.grab()                                   # paints the row
        long_row, short_row = panel.row_for(long), panel.row_for(short)
        assert describe_at(long_row, QPoint(0, 0)) == (
            long_row, plain_description(long.toolTip()), False)
        assert describe_at(short_row, QPoint(0, 0)) is None
    finally:
        tree.menu().close()
        host.deleteLater()


def test_button_menu_follows_its_button_and_opens_above_when_low(columns):
    button, tree = columns.button, columns.tree
    menu, panel = tree.menu(), tree.panel()
    columns.layout.insertStretch(0, 100)                 # push the button to the bottom
    columns.app.processEvents()
    assert button.geometry().bottom() > columns.host.height() - 60
    button.click()
    assert panel.geometry().bottom() < button.mapTo(columns.host, QPoint(0, 0)).y()
    assert panel.y() >= 8
    menu.close()

    other = QWidget()
    other_layout = QVBoxLayout(other)
    other_layout.addWidget(button)
    other.resize(500, 300)
    other.show()
    columns.app.processEvents()
    try:
        assert tree.menu() is menu and menu.parent() is other
        assert panel.parentWidget() is other
        button.click()
        assert menu.open_trigger() is button and panel.isVisible()
        menu.close()
    finally:
        columns.layout.addWidget(button)
        other.deleteLater()


def test_exclusive_choices_show_as_one_selection(app):
    host = QWidget()
    button = QPushButton("Scope", host)
    native = QMenu(button)
    group = QActionGroup(native)
    actions = []
    for label in ("Entire PC", "Browser checks"):
        action = native.addAction(label)
        action.setCheckable(True)
        group.addAction(action)
        actions.append(action)
    actions[0].setChecked(True)
    tree = attach_button_menu(button, "Scan scope", native.actions())
    host.resize(500, 300)
    host.show()
    app.processEvents()
    try:
        panel = tree.panel()
        assert panel.caption() == ""
        button.click()
        panel.row_for(actions[1]).click()
        assert actions[1].isChecked() and not actions[0].isChecked()
        assert panel.row_for(actions[1]).isChecked() and not panel.row_for(actions[0]).isChecked()
        assert tree.menu().open_trigger() is button
        assert header_tree._checkable(actions[0]) and not header_tree._checkable(button)
    finally:
        tree.menu().close()
        host.deleteLater()

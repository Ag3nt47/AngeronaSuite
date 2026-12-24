"""Header tree menus: grouped destinations that open under the pointer.

The dashboard header used to show every destination as its own icon. A tree
menu folds a related set behind one labelled trigger. Resting the pointer on
the trigger opens a connected tree of the destinations, each with its name,
one line of explanation and any pending-attention badge; moving away closes it
again. A click or the keyboard pins it open, Escape closes it, and only one
tree is open at a time.

A tree row is a proxy, never a second implementation: activating it clicks
the original header button or triggers the original menu action, so
enablement, confirmation, animation and every existing connection stay in
one place. Attention raised for a folded destination is counted on its
trigger, so nothing that needs review is hidden by folding.

Opening is paint-only. The panel is placed at its final size and revealed by
a line and a widening clip region; reduced motion, the motion preference and
Chill mode show it at once. The panel is a child of the dashboard, not a
separate window, so it needs no window activation and costs nothing while
closed: there is no timer and no application event filter until one opens.
"""
from __future__ import annotations

import time
from dataclasses import dataclass

from PySide6.QtCore import QEvent, QObject, QPoint, QRect, QSize, Qt, QTimer, Signal
from PySide6.QtGui import QAction, QColor, QFontMetrics, QIcon, QLinearGradient, QPainter, QRegion
from PySide6.QtWidgets import (
    QAbstractButton, QApplication, QFrame, QSizePolicy, QVBoxLayout, QWidget,
)
from shiboken6 import isValid

from angerona.core.background_pacing import get_pacing_controller
from angerona.gui.header_controls import HeaderActionButton, motion_allowed
from angerona.gui.netrunner_card import (
    HOVER_CLOSE_MS, HOVER_OPEN_MS, LINE_END, LINE_GLOW, LINE_START, ease_out,
)
from angerona.gui.presentation_timer import PresentationTimer


SWITCH_MS = 110            # another tree is already open: follow the pointer
LINE_MS = 140
BOX_MS = 200
REVEAL_BUDGET_MS = 900
FRAME_MS = 16
ATTENTION = "#f59e0b"

_GUTTER = 22
_INDENT = 20
_ICON = 18


@dataclass(frozen=True)
class TreeLeaf:
    """One destination; ``source`` is the button or action it activates."""

    label: str
    description: str
    icon: QIcon
    source: QObject


@dataclass(frozen=True)
class TreeBranch:
    """A nested set of destinations that expands in place."""

    label: str
    description: str
    icon: QIcon
    children: tuple[TreeLeaf, ...]


def leaf_for_button(button: HeaderActionButton, icon: QIcon | None = None) -> TreeLeaf:
    return TreeLeaf(button.hover_title(), button.hover_definition(),
                    icon if icon is not None else button.icon(), button)


def leaf_for_action(action: QAction, description: str = "") -> TreeLeaf:
    label = action.text().replace("&", "").rstrip("…. ")
    return TreeLeaf(label, description or action.toolTip(), action.icon(), action)


class HeaderTreeButton(HeaderActionButton):
    """Trigger for one tree; shows how many folded destinations need attention."""

    def __init__(self, label: str, icon_kind: str, title: str, definition: str,
                 parent: QWidget | None = None) -> None:
        super().__init__(label, icon_kind, title, definition, parent)
        self._attention = 0
        self._summary = str(definition)
        self.setToolTip("")          # the tree itself explains the trigger

    def attention(self) -> int:
        return self._attention

    def set_attention(self, count: int) -> None:
        count = max(0, int(count))
        if count == self._attention:
            return
        self._attention = count
        suffix = (f" {count} item{'' if count == 1 else 's'} need attention." if count else "")
        self.setAccessibleDescription(self._summary + suffix)
        self.update()

    def paintEvent(self, event) -> None:  # noqa: N802 - Qt signature
        super().paintEvent(event)
        if not self._attention:
            return
        painter = QPainter(self)
        painter.setRenderHint(QPainter.Antialiasing)
        font = painter.font()
        font.setPixelSize(10)
        font.setBold(True)
        painter.setFont(font)
        label = str(self._attention) if self._attention < 100 else "99+"
        width = max(15, painter.fontMetrics().horizontalAdvance(label) + 6)
        badge = QRect(self.width() - width - 2, 2, width, 15)
        painter.setPen(Qt.NoPen)
        painter.setBrush(QColor(ATTENTION))
        painter.drawRoundedRect(badge, 7, 7)
        painter.setPen(QColor("#111827"))
        painter.drawText(badge, Qt.AlignCenter, label)
        painter.end()

    # The inherited immediate tooltip would cover the tree that opens here.
    def enterEvent(self, event) -> None:  # noqa: N802 - Qt signature
        super(HeaderActionButton, self).enterEvent(event)

    def leaveEvent(self, event) -> None:  # noqa: N802 - Qt signature
        super(HeaderActionButton, self).leaveEvent(event)


class _Row(QAbstractButton):
    """One tree row; paints its own connector so rows join into a spine."""

    step = Signal(int)
    escape = Signal()
    fold = Signal(bool)

    def __init__(self, entry, parent: QWidget, *, depth: int, last: bool,
                 guide: bool, accent: QColor) -> None:
        super().__init__(parent)
        self.entry = entry
        self.label = entry.label
        self.depth = depth
        self.last = last
        self.guide = guide          # the parent level continues below this row
        self.branch = isinstance(entry, TreeBranch)
        self.expanded = False
        self.badge = ""
        self._accent = QColor(accent)
        self.setCursor(Qt.PointingHandCursor)
        self.setFocusPolicy(Qt.StrongFocus)
        self.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Fixed)
        self.setAttribute(Qt.WA_Hover)
        self.setAccessibleName(entry.label)
        self.setAccessibleDescription(entry.description)

    def _content_left(self) -> int:
        return _GUTTER + self.depth * _INDENT

    def sizeHint(self) -> QSize:  # noqa: N802 - Qt signature
        metrics = QFontMetrics(self.font())
        lines = 2 if self.entry.description and self.depth == 0 else 1
        width = self._content_left() + _ICON + 16 + metrics.horizontalAdvance(self.label) + 90
        return QSize(max(300, width), metrics.height() * lines + (14 if lines == 2 else 12))

    minimumSizeHint = sizeHint

    def set_badge(self, text: str) -> None:
        text = str(text or "")
        if text != self.badge:
            self.badge = text
            self.setAccessibleName(self.label + (f", {text}" if text else ""))
            self.update()

    def set_label(self, label: str) -> None:
        if label and label != self.label:
            self.label = label
            self.setAccessibleName(label + (f", {self.badge}" if self.badge else ""))
            self.update()

    def set_expanded(self, expanded: bool) -> None:
        if expanded != self.expanded:
            self.expanded = expanded
            self.update()

    def keyPressEvent(self, event) -> None:  # noqa: N802 - Qt signature
        key = event.key()
        if key in (Qt.Key_Down, Qt.Key_Up):
            self.step.emit(1 if key == Qt.Key_Down else -1)
        elif key == Qt.Key_Escape:
            self.escape.emit()
        elif key == Qt.Key_Right and self.branch:
            self.fold.emit(True)
        elif key == Qt.Key_Left and (self.branch or self.depth):
            self.fold.emit(False)
        elif key in (Qt.Key_Return, Qt.Key_Enter):
            self.click()
        else:
            super().keyPressEvent(event)

    def paintEvent(self, _event) -> None:  # noqa: N802 - Qt signature
        painter = QPainter(self)
        rect = self.rect()
        middle = rect.height() // 2
        enabled = self.isEnabled()
        if enabled and (self.underMouse() or self.hasFocus()):
            wash = QColor(self._accent)
            wash.setAlpha(46 if self.underMouse() else 30)
            painter.fillRect(rect.adjusted(self._content_left() - 4, 1, -2, -1), wash)
        spine = QColor(self._accent)
        spine.setAlpha(120)
        painter.setPen(spine)
        x = 10 + self.depth * _INDENT
        painter.drawLine(x, 0, x, middle if self.last else rect.height())
        painter.drawLine(x, middle, x + 8, middle)
        if self.depth and self.guide:
            painter.drawLine(10, 0, 10, rect.height())
        left = self._content_left()
        if not self.entry.icon.isNull():
            self.entry.icon.paint(
                painter, QRect(left, middle - _ICON // 2, _ICON, _ICON), Qt.AlignCenter,
                QIcon.Normal if enabled else QIcon.Disabled)
            left += _ICON + 8
        text = self.palette().color(self.foregroundRole())
        dim = QColor(text)
        dim.setAlpha(150)
        if not enabled:
            text.setAlpha(110)
            dim.setAlpha(80)
        right = rect.width() - 10
        metrics = QFontMetrics(self.font())
        tail = "▾" if self.expanded else "▸" if self.branch else ""
        if tail:
            painter.setPen(self._accent)
            painter.drawText(QRect(right - 14, 0, 14, rect.height()), Qt.AlignCenter, tail)
            right -= 18
        if self.badge:
            font = self.font()
            font.setBold(True)
            font.setPointSizeF(max(6.0, font.pointSizeF() - 1))
            badge_metrics = QFontMetrics(font)
            width = badge_metrics.horizontalAdvance(self.badge) + 12
            pill = QRect(right - width, middle - 9, width, 18)
            painter.setPen(Qt.NoPen)
            painter.setBrush(QColor(ATTENTION))
            painter.setRenderHint(QPainter.Antialiasing)
            painter.drawRoundedRect(pill, 9, 9)
            painter.setRenderHint(QPainter.Antialiasing, False)
            painter.setFont(font)
            painter.setPen(QColor("#111827"))
            painter.drawText(pill, Qt.AlignCenter, self.badge)
            right -= width + 8
        space = max(0, right - left)
        two_lines = bool(self.entry.description) and self.depth == 0
        bold = self.font()
        bold.setBold(self.depth == 0)
        painter.setFont(bold)
        painter.setPen(text)
        label = QFontMetrics(bold).elidedText(self.label, Qt.ElideRight, space)
        if two_lines:
            top = (rect.height() - metrics.height() * 2) // 2
            painter.drawText(QRect(left, top, space, metrics.height()),
                             Qt.AlignVCenter | Qt.AlignLeft, label)
            painter.setFont(self.font())
            painter.setPen(dim)
            painter.drawText(
                QRect(left, top + metrics.height(), space, metrics.height()),
                Qt.AlignVCenter | Qt.AlignLeft,
                metrics.elidedText(self.entry.description, Qt.ElideRight, space))
        else:
            painter.drawText(QRect(left, 0, space, rect.height()),
                             Qt.AlignVCenter | Qt.AlignLeft, label)
        painter.end()


class HeaderTreePanel(QFrame):
    """The open tree for one trigger; a child of the dashboard, not a window."""

    activated = Signal(object)
    dismissed = Signal()

    def __init__(self, host: QWidget, title: str, entries, *, accent: str,
                 clock=time.monotonic) -> None:
        super().__init__(host)
        self.setObjectName("HeaderTreePanel")
        self.setAccessibleName(f"{title} menu")
        self.setFocusPolicy(Qt.NoFocus)
        self._clock = clock
        self._accent = QColor(accent)
        self._opened_at: float | None = None
        self._line = 1.0
        self._rows: list[_Row] = []
        self._children: dict[_Row, list[_Row]] = {}
        layout = QVBoxLayout(self)
        layout.setContentsMargins(4, 8, 4, 6)
        layout.setSpacing(0)
        entries = tuple(entries)
        for index, entry in enumerate(entries):
            last = index == len(entries) - 1
            row = self._add_row(entry, depth=0, last=last, guide=False)
            if isinstance(entry, TreeBranch):
                nested = []
                for position, child in enumerate(entry.children):
                    child_row = self._add_row(
                        child, depth=1, last=position == len(entry.children) - 1,
                        guide=not last)
                    child_row.hide()
                    nested.append(child_row)
                self._children[row] = nested
        self._frames = PresentationTimer(self, cosmetic=True)
        self._frames.timeout.connect(self._advance)
        self._deadline = QTimer(self)
        self._deadline.setSingleShot(True)
        self._deadline.timeout.connect(self._settle)
        self.hide()

    def _add_row(self, entry, *, depth: int, last: bool, guide: bool) -> _Row:
        row = _Row(entry, self, depth=depth, last=last, guide=guide, accent=self._accent)
        row.clicked.connect(lambda _checked=False, row=row: self._row_clicked(row))
        row.step.connect(lambda delta, row=row: self._step(row, delta))
        row.fold.connect(lambda expanded, row=row: self._fold(row, expanded))
        row.escape.connect(self.dismissed)
        self.layout().addWidget(row)
        self._rows.append(row)
        return row

    # ── rows ────────────────────────────────────────────────────────────────
    def rows(self) -> tuple[_Row, ...]:
        return tuple(self._rows)

    def row_for(self, source: QObject) -> _Row | None:
        return next((row for row in self._rows
                     if getattr(row.entry, "source", None) is source), None)

    def _parent_of(self, row: _Row) -> _Row | None:
        return next((parent for parent, nested in self._children.items() if row in nested), None)

    def _row_clicked(self, row: _Row) -> None:
        if row.branch:
            self.set_expanded(row, not row.expanded)
        else:
            self.activated.emit(row.entry)

    def _fold(self, row: _Row, expanded: bool) -> None:
        parent = self._parent_of(row)
        if row.branch:
            self.set_expanded(row, expanded)
        elif parent is not None and not expanded:
            self.set_expanded(parent, False)
            parent.setFocus(Qt.TabFocusReason)

    def set_expanded(self, row: _Row, expanded: bool) -> None:
        if row not in self._children or row.expanded == expanded:
            return
        row.set_expanded(expanded)
        for child in self._children[row]:
            child.setVisible(expanded)
        self._settle()
        self.resize(self.width(), self.layout().sizeHint().height())

    def _step(self, row: _Row, delta: int) -> None:
        visible = [item for item in self._rows if not item.isHidden() and item.isEnabled()]
        if row in visible:
            visible[(visible.index(row) + delta) % len(visible)].setFocus(Qt.TabFocusReason)

    def focus_first(self) -> None:
        for row in self._rows:
            if not row.isHidden() and row.isEnabled():
                row.setFocus(Qt.TabFocusReason)
                return

    def sync(self, attention) -> None:
        """Mirror each source's enablement and pending attention."""
        for row in self._rows:
            source = getattr(row.entry, "source", None)
            if source is not None and isValid(source):
                row.setEnabled(source.isEnabled())
                row.set_badge(attention.get(id(source), ""))
                if isinstance(source, QAction):
                    row.set_label(source.text().replace("&", "").rstrip("…. "))
        for parent, nested in self._children.items():
            pending = sum(bool(child.badge) for child in nested)
            parent.set_badge(str(pending) if pending else "")

    # ── reveal ──────────────────────────────────────────────────────────────
    def open_at(self, origin: QPoint, width: int, *, animate: bool) -> None:
        self._settle()
        self.setGeometry(origin.x(), origin.y(), width, self.layout().sizeHint().height())
        self.show()
        self.raise_()
        if not animate:
            return
        self._opened_at = self._clock()
        self._line = 0.0
        self.setMask(QRegion(0, 0, 1, 1))
        self._frames.start(FRAME_MS)
        if self._frames.isActive():
            self._deadline.start(REVEAL_BUDGET_MS)
        else:
            self._settle()

    def animating(self) -> bool:
        return self._opened_at is not None

    def _advance(self) -> None:
        if self._opened_at is None:
            self._frames.stop()
            return
        elapsed = (self._clock() - self._opened_at) * 1000.0
        if elapsed >= LINE_MS + BOX_MS:
            self._settle()
            return
        self._line = ease_out(elapsed / LINE_MS)
        box = ease_out((elapsed - LINE_MS) / BOX_MS)
        region = QRegion(0, 0, max(1, round(self.width() * self._line)), 3)
        region += QRegion(0, 0, self.width(), round(self.height() * box))
        self.setMask(region)
        self.update(0, 0, self.width(), 3)

    def _settle(self) -> None:
        self._opened_at = None
        self._line = 1.0
        self._frames.stop()
        self._deadline.stop()
        self.clearMask()
        self.update()

    def hideEvent(self, event) -> None:  # noqa: N802 - Qt signature
        self._settle()
        super().hideEvent(event)

    def paintEvent(self, event) -> None:  # noqa: N802 - Qt signature
        super().paintEvent(event)
        width = round(self.width() * self._line)
        if width <= 0:
            return
        painter = QPainter(self)
        glow = QColor(LINE_GLOW)
        glow.setAlpha(46)
        painter.fillRect(QRect(0, 0, width, 4), glow)
        gradient = QLinearGradient(0, 0, width, 0)
        gradient.setColorAt(0.0, QColor(LINE_START))
        gradient.setColorAt(1.0, QColor(LINE_END))
        painter.fillRect(QRect(0, 0, width, 2), gradient)
        painter.end()


class HeaderTreeMenu(QObject):
    """Opens one tree at a time for hover, click and keyboard use."""

    opened = Signal(object)
    closed = Signal(object)

    def __init__(self, host: QWidget, *, config=None, clock=time.monotonic) -> None:
        super().__init__(host)
        self._host = host
        self._config = config
        self._clock = clock
        self._panels: dict[HeaderTreeButton, HeaderTreePanel] = {}
        self._attention: dict[int, str] = {}
        self._groups: dict[int, HeaderTreeButton] = {}
        self._open: HeaderTreeButton | None = None
        self._pinned = False
        self._under: HeaderTreeButton | None = None
        self._watching = False
        self._timer = QTimer(self)
        self._timer.setSingleShot(True)
        self._timer.timeout.connect(self._due)
        self._pending: tuple[str, HeaderTreeButton | None] | None = None

    # ── assembly ────────────────────────────────────────────────────────────
    def add_group(self, trigger: HeaderTreeButton, title: str, entries, *,
                  accent: str = "#67e8f9") -> HeaderTreePanel:
        panel = HeaderTreePanel(self._host, title, entries, accent=accent, clock=self._clock)
        panel.activated.connect(self._activate)
        panel.dismissed.connect(lambda: self.close(focus=True))
        self._panels[trigger] = panel
        for row in panel.rows():
            source = getattr(row.entry, "source", None)
            if source is not None:
                self._groups[id(source)] = trigger
        trigger.clicked.connect(lambda _checked=False, trigger=trigger: self._clicked(trigger))
        trigger.installEventFilter(self)
        panel.installEventFilter(self)
        return panel

    def triggers(self) -> tuple[HeaderTreeButton, ...]:
        return tuple(self._panels)

    def panel(self, trigger: HeaderTreeButton) -> HeaderTreePanel:
        return self._panels[trigger]

    def trigger_for(self, source: QObject) -> HeaderTreeButton | None:
        return self._groups.get(id(source))

    def open_trigger(self) -> HeaderTreeButton | None:
        return self._open

    def is_pinned(self) -> bool:
        return self._open is not None and self._pinned

    # ── attention ───────────────────────────────────────────────────────────
    def set_attention(self, source: QObject, text: str = "") -> None:
        """Mark a folded destination as needing review (empty text clears it)."""
        text = str(text or "")
        key = id(source)
        if self._attention.get(key, "") == text:
            return
        if text:
            self._attention[key] = text
        else:
            self._attention.pop(key, None)
        trigger = self._groups.get(key)
        if trigger is None:
            return
        trigger.set_attention(sum(
            1 for other, group in self._groups.items()
            if group is trigger and other in self._attention))
        if self._open is trigger:
            self._panels[trigger].sync(self._attention)

    # ── opening and closing ─────────────────────────────────────────────────
    def _motion(self) -> bool:
        if get_pacing_controller().chill_active():
            return False
        config = self._config() if callable(self._config) else self._config
        if config is None:
            config = getattr(self._host, "config", None)
        return motion_allowed(config)

    def open(self, trigger: HeaderTreeButton, *, pinned: bool = False,
             focus: bool = False) -> None:
        if trigger not in self._panels or not trigger.isVisible() or not trigger.isEnabled():
            return
        if self._open is trigger:
            self._pinned = self._pinned or pinned
            return
        self.close()
        panel = self._panels[trigger]
        panel.sync(self._attention)
        host = self._host
        width = min(max(400, panel.layout().sizeHint().width()), max(200, host.width() - 16), 460)
        origin = trigger.mapTo(host, QPoint(0, trigger.height() + 4))
        origin.setX(max(8, min(origin.x(), host.width() - width - 8)))
        self._open, self._pinned = trigger, pinned
        panel.open_at(origin, width, animate=self._motion())
        self._mark(trigger, True)
        self._watch(True)
        if focus:
            panel.focus_first()
        self.opened.emit(trigger)

    def close(self, *, focus: bool = False) -> None:
        self._timer.stop()
        self._pending = None
        trigger, self._open = self._open, None
        self._pinned = False
        if trigger is None:
            return
        self._watch(False)
        panel = self._panels[trigger]
        inside = panel.isAncestorOf(QApplication.focusWidget()) if QApplication.focusWidget() else False
        panel.hide()
        if isValid(trigger):
            self._mark(trigger, False)
            if (focus or inside) and trigger.isVisible():
                trigger.setFocus(Qt.TabFocusReason)
        self.closed.emit(trigger)

    @staticmethod
    def _mark(trigger: HeaderTreeButton, opened: bool) -> None:
        trigger.setProperty("treeOpen", opened)
        style = trigger.style()
        style.unpolish(trigger)
        style.polish(trigger)
        trigger.update()

    def _clicked(self, trigger: HeaderTreeButton) -> None:
        self._timer.stop()
        self._pending = None
        if self._open is trigger:
            if self._pinned:
                self.close()
            else:
                self._pinned = True      # opened by hover: the click keeps it open
            return
        self.open(trigger, pinned=True, focus=not trigger.underMouse())

    def _activate(self, entry) -> None:
        trigger = self._open
        source = entry.source
        self.close()
        if not isValid(source) or not source.isEnabled():
            return
        if isinstance(source, QAction):
            source.trigger()
            return
        if trigger is not None and isValid(trigger) and source.parentWidget() is not None:
            # A folded button is hidden; give it the trigger's place so effects
            # that start "from the button" start from what the operator clicked.
            source.setGeometry(QRect(
                trigger.mapTo(source.parentWidget(), QPoint(0, 0)), trigger.size()))
        source.click()

    # ── hover intent ────────────────────────────────────────────────────────
    def _arm(self, action: str, trigger: HeaderTreeButton | None, delay: int) -> None:
        self._pending = (action, trigger)
        self._timer.start(delay)

    def _pointer(self, trigger: HeaderTreeButton | None) -> None:
        """The pointer is over ``trigger`` or its open panel, or over neither."""
        if trigger is self._under:
            return
        self._under = trigger
        self._timer.stop()
        self._pending = None
        if trigger is None:
            if self._open is not None and not self._pinned:
                self._arm("close", None, HOVER_CLOSE_MS)
        elif trigger is not self._open:
            self._arm("open", trigger, SWITCH_MS if self._open is not None else HOVER_OPEN_MS)

    def _due(self) -> None:
        pending, self._pending = self._pending, None
        if pending is None:
            return
        action, trigger = pending
        if action == "close":
            if self._under is None and not self._pinned:
                self.close()
        elif trigger is self._under and trigger is not None and isValid(trigger):
            self.open(trigger)

    # ── events ──────────────────────────────────────────────────────────────
    def _watch(self, watching: bool) -> None:
        app = QApplication.instance()
        if app is None or watching == self._watching:
            return
        self._watching = watching
        if watching:
            app.installEventFilter(self)
        else:
            app.removeEventFilter(self)

    def _owner_of(self, widget) -> HeaderTreeButton | None:
        return next((trigger for trigger, panel in self._panels.items()
                     if widget is trigger or widget is panel), None)

    def eventFilter(self, watched, event) -> bool:  # noqa: N802 - Qt signature
        kind = event.type()
        if kind in (QEvent.Enter, QEvent.Leave):
            owner = self._owner_of(watched)
            if owner is not None:
                if kind == QEvent.Enter:
                    if watched is owner or owner is self._open:
                        self._pointer(owner)
                elif self._under is owner:
                    self._pointer(None)
            return False
        if self._open is None:
            return False
        if kind == QEvent.MouseButtonPress:
            panel = self._panels[self._open]
            if isinstance(watched, QWidget) and not (
                    watched is self._open or watched is panel or panel.isAncestorOf(watched)):
                self.close()
        elif kind == QEvent.KeyPress and event.key() == Qt.Key_Escape:
            if watched is self._open:
                self.close(focus=True)
                return True
        elif watched is self._host and kind in (
                QEvent.Resize, QEvent.WindowDeactivate, QEvent.Hide):
            self.close()
        elif watched is self._open and kind in (QEvent.Hide, QEvent.EnabledChange):
            if not self._open.isVisible() or not self._open.isEnabled():
                self.close()
        return False

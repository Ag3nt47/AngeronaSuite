"""Header tree menus: grouped destinations that open under the pointer.

The dashboard header used to show every destination as its own icon. A tree
menu folds a related set behind one labelled trigger. Resting the pointer on
the trigger opens a connected tree of the destinations, each with its name,
one line of explanation and any pending-attention badge; moving away closes it
again. A click or the keyboard pins it open: a pinned tree stays where it is
until it is closed (its trigger again, Escape, a click elsewhere, or a row
that goes somewhere), whatever the pointer does. Only one tree is open at a
time. Any button can carry a tree of menu actions (``attach_button_menu``).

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
from PySide6.QtGui import (
    QAction, QColor, QFontMetrics, QIcon, QLinearGradient, QPainter, QPalette, QRegion,
)
from PySide6.QtWidgets import (
    QAbstractButton, QApplication, QFrame, QLabel, QSizePolicy, QVBoxLayout, QWidget,
)
from shiboken6 import isValid

from angerona.core.background_pacing import get_pacing_controller
from angerona.gui.header_controls import HeaderActionButton, motion_allowed
from angerona.gui.netrunner_card import LINE_END, LINE_GLOW, LINE_START, ease_out
from angerona.gui.presentation_timer import PresentationTimer


MENU_OPEN_MS = 140         # the pointer rests on a trigger this long before its tree opens
MENU_CLOSE_MS = 320        # a tree opened by hovering closes this long after the pointer left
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
    if not description and action.toolTip().replace("&", "") != action.text().replace("&", ""):
        description = action.toolTip()   # Qt's default tooltip only repeats the label
    return TreeLeaf(label, description, action.icon(), action)


def _checkable(source) -> bool:
    return isinstance(source, QAction) and isValid(source) and source.isCheckable()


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
        self._cut = ""              # the description, when the row cannot show all of it
        self._accent = QColor(accent)
        self.setCursor(Qt.PointingHandCursor)
        self.setFocusPolicy(Qt.StrongFocus)
        self.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Fixed)
        self.setAttribute(Qt.WA_Hover)
        self.setAccessibleName(entry.label)
        self.setAccessibleDescription(entry.description)
        if _checkable(getattr(entry, "source", None)):
            self.setCheckable(True)      # reported to assistive technology
            self.setChecked(entry.source.isChecked())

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
        source = getattr(self.entry, "source", None)
        if _checkable(source):
            # A checkable action shows its state where an icon would be.
            mark = QRect(left + 2, middle - 7, 14, 14)
            radio = source.actionGroup() is not None and source.actionGroup().isExclusive()
            painter.setRenderHint(QPainter.Antialiasing, radio)
            painter.setPen(self._accent if enabled else spine)
            painter.setBrush(Qt.NoBrush)
            if radio:
                painter.drawEllipse(mark.adjusted(0, 0, -1, -1))
            else:
                painter.drawRect(mark.adjusted(0, 0, -1, -1))
            if source.isChecked():
                painter.setPen(Qt.NoPen)
                painter.setBrush(self._accent)
                if radio:
                    painter.drawEllipse(mark.adjusted(4, 4, -4, -4))
                else:
                    painter.drawRect(mark.adjusted(3, 3, -3, -3))
            painter.setRenderHint(QPainter.Antialiasing, False)
            painter.setBrush(Qt.NoBrush)
            left += _ICON + 8
        elif not self.entry.icon.isNull():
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
            shown = metrics.elidedText(self.entry.description, Qt.ElideRight, space)
            painter.drawText(
                QRect(left, top + metrics.height(), space, metrics.height()),
                Qt.AlignVCenter | Qt.AlignLeft, shown)
            # A description that did not fit is still readable by resting on the row.
            cut = self.entry.description if shown != self.entry.description else ""
            if cut != self._cut:
                self._cut = cut
                self.setToolTip(cut)
        else:
            painter.drawText(QRect(left, 0, space, rect.height()),
                             Qt.AlignVCenter | Qt.AlignLeft, label)
        painter.end()


class HeaderTreePanel(QFrame):
    """The open tree for one trigger; a child of the dashboard, not a window."""

    activated = Signal(object)
    dismissed = Signal()

    def __init__(self, host: QWidget, title: str, entries, *, accent: str,
                 caption: str = "", clock=time.monotonic) -> None:
        super().__init__(host)
        self.setObjectName("HeaderTreePanel")
        self.setAccessibleName(f"{title} menu")
        self.setFocusPolicy(Qt.NoFocus)
        # A window without the dashboard theme still gets a readable panel;
        # the theme's own rule for this panel paints over these where it applies.
        palette = self.palette()
        palette.setColor(QPalette.Window, QColor("#0c1826"))
        for role in (QPalette.WindowText, QPalette.ButtonText, QPalette.Text):
            palette.setColor(role, QColor("#e5f5ff"))
        self.setPalette(palette)
        self.setAutoFillBackground(True)
        self._clock = clock
        self._accent = QColor(accent)
        self._opened_at: float | None = None
        self._line = 1.0
        self._rows: list[_Row] = []
        self._children: dict[_Row, list[_Row]] = {}
        layout = QVBoxLayout(self)
        layout.setContentsMargins(4, 8, 4, 6)
        layout.setSpacing(0)
        self._caption: QLabel | None = None
        if caption:
            # What the trigger's own description said, now that the tree replaces it.
            self._caption = QLabel(caption, self)
            self._caption.setObjectName("HeaderTreeCaption")
            self._caption.setTextFormat(Qt.PlainText)
            self._caption.setWordWrap(True)
            self._caption.setContentsMargins(8, 0, 8, 6)
            dim = self._caption.palette()
            dim.setColor(QPalette.WindowText, QColor("#9fb6c9"))
            self._caption.setPalette(dim)
            layout.addWidget(self._caption)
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
        self.resize(self.width(), self.height_for(self.width()))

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
                    if row.isCheckable():
                        row.setChecked(source.isChecked())
                        row.update()
        for parent, nested in self._children.items():
            pending = sum(bool(child.badge) for child in nested)
            parent.set_badge(str(pending) if pending else "")

    # ── reveal ──────────────────────────────────────────────────────────────
    def caption(self) -> str:
        return self._caption.text() if self._caption is not None else ""

    def set_caption(self, text: str) -> None:
        if self._caption is not None:
            self._caption.setText(text)

    def height_for(self, width: int) -> int:
        """The panel's height at ``width``; fixes the wrapped caption to it."""
        if self._caption is not None:
            margins = self.layout().contentsMargins()
            inner = max(40, width - margins.left() - margins.right())
            self._caption.setFixedHeight(self._caption.heightForWidth(inner))
        self.layout().invalidate()
        return self.layout().sizeHint().height()

    def open_at(self, origin: QPoint, width: int, *, animate: bool) -> None:
        self._settle()
        self.setGeometry(origin.x(), origin.y(), width, self.height_for(width))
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
        painter = QPainter(self)
        edge = QColor(self._accent)
        edge.setAlpha(110)
        painter.setPen(edge)
        painter.drawLine(0, 0, 0, self.height() - 1)
        painter.drawLine(self.width() - 1, 0, self.width() - 1, self.height() - 1)
        painter.drawLine(0, self.height() - 1, self.width() - 1, self.height() - 1)
        width = round(self.width() * self._line)
        if width <= 0:
            painter.end()
            return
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
                  accent: str = "#67e8f9", caption: str = "") -> HeaderTreePanel:
        panel = HeaderTreePanel(self._host, title, entries, accent=accent, caption=caption,
                                clock=self._clock)
        # The tree explains its trigger; a hover description would cover it.
        trigger.setProperty("netrunnerTree", True)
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

    def refresh_caption(self, trigger, text: str) -> None:
        """Keep a live status description current even while the tree is pinned."""
        panel = self._panels[trigger]
        panel.set_caption(text)
        if self._open is trigger:
            panel.sync(self._attention)
            width = panel.width()
            panel.resize(width, panel.height_for(width))
            panel.move(self._origin(trigger, panel, width))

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
        self._open, self._pinned = trigger, pinned
        panel.open_at(self._origin(trigger, panel, width), width, animate=self._motion())
        self._mark(trigger, True)
        self._watch(True)
        if focus:
            panel.focus_first()
        self.opened.emit(trigger)

    def _origin(self, trigger, panel: HeaderTreePanel, width: int) -> QPoint:
        """Under the trigger; above it when the window has no room below."""
        host = self._host
        height = panel.height_for(width)
        origin = trigger.mapTo(host, QPoint(0, trigger.height() + 4))
        if origin.y() + height > host.height() - 8:
            above = trigger.mapTo(host, QPoint(0, -4)).y() - height
            origin.setY(above if above >= 8 else max(8, host.height() - height - 8))
        origin.setX(max(8, min(origin.x(), host.width() - width - 8)))
        return origin

    def rehost(self, host: QWidget) -> None:
        """Follow a trigger that now lives in another window."""
        if host is self._host:
            return
        self.close()
        self._host = host
        self.setParent(host)
        for panel in self._panels.values():
            panel.setParent(host)
            panel.hide()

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
        if _checkable(source):
            # A setting, not a destination: toggle it and leave the tree open.
            if source.isEnabled():
                source.trigger()
            if trigger is not None:
                self._panels[trigger].sync(self._attention)
            return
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
                self._arm("close", None, MENU_CLOSE_MS)
        elif trigger is not self._open and not self._pinned:
            # A pinned tree is not replaced by resting on another trigger.
            self._arm("open", trigger, SWITCH_MS if self._open is not None else MENU_OPEN_MS)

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
        elif watched is self._host and kind == QEvent.Hide:
            self.close()
        elif watched is self._host and kind in (QEvent.Resize, QEvent.WindowDeactivate):
            if not self._pinned:
                self.close()
            elif kind == QEvent.Resize:
                # A pinned tree stays open and keeps its place under the trigger.
                panel = self._panels[self._open]
                panel.move(self._origin(self._open, panel, panel.width()))
        elif watched is self._open and kind in (QEvent.Hide, QEvent.EnabledChange):
            if not self._open.isVisible() or not self._open.isEnabled():
                self.close()
        return False


class ButtonTreeMenu(QObject):
    """Gives one ordinary button a tree of menu actions.

    Resting the pointer on the button opens the tree for a quick look; a click
    pins it. Checkable actions toggle in place. The tree is built when the
    button is first shown, in whichever window then holds it.
    """

    def __init__(self, button: QAbstractButton, title: str, actions, *, config=None,
                 accent: str = "#67e8f9") -> None:
        super().__init__(button)
        self._button = button
        self._title = title
        self._actions = tuple(action for action in actions if not action.isSeparator())
        self._config = config
        self._accent = accent
        self._menu: HeaderTreeMenu | None = None
        button.installEventFilter(self)
        if button.isVisible():
            self.menu()

    def actions(self) -> tuple[QAction, ...]:
        return self._actions

    def menu(self) -> HeaderTreeMenu:
        host = self._button.window()
        if self._menu is None:
            from angerona.gui.netrunner_tip import plain_description

            caption = plain_description(self._button.toolTip())
            if caption == plain_description(self._button.text()):
                caption = ""             # the tooltip only repeated the button
            self._menu = HeaderTreeMenu(host, config=self._config)
            self._menu.add_group(
                self._button, self._title,
                [leaf_for_action(action) for action in self._actions],
                accent=self._accent, caption=caption)
        else:
            self._menu.rehost(host)
        return self._menu

    def panel(self) -> HeaderTreePanel:
        return self.menu().panel(self._button)

    def eventFilter(self, watched, event) -> bool:  # noqa: N802 - Qt signature
        if event.type() == QEvent.Show:
            self.menu()
        elif event.type() == QEvent.ToolTipChange and self._menu is not None:
            from angerona.gui.netrunner_tip import plain_description

            self._menu.refresh_caption(self._button, plain_description(self._button.toolTip()))
        return False


def attach_button_menu(button: QAbstractButton, title: str, actions, *,
                       config=None) -> ButtonTreeMenu:
    """Open ``actions`` under ``button`` as a hover-opening, click-pinned tree."""
    button._angerona_tree_menu = ButtonTreeMenu(button, title, actions, config=config)
    return button._angerona_tree_menu

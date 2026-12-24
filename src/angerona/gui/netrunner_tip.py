"""Hover descriptions and popup menus in the Netrunner hint style.

One controller per application replaces the native tooltip with a description
bubble that opens the way Consilium's hints do: a short line, the box, then
the text written into space that is already reserved. It also gives every
popup menu the same line-then-box opening. Window and dialog opening
animations are a separate system and are not touched here.

A description is found the way Qt finds a tooltip (the control under the
pointer, then its parents up to the window) plus the row, tab, header section
or menu action under the pointer. It appears after the pointer has rested and
goes away on a click, a key, the wheel or when the application loses focus.
Keyboard focus can present one at once, without motion.

Cost. The application filter rejects every event that is not one of a dozen
types before doing anything else. Nothing is polled except while the pointer
rests on a row, tab or menu action that has a description, because Qt reports
no enter or leave between those. Motion is a frame timer that exists only
during a reveal; Chill, reduced motion and the motion preference show the
final state at once.
"""
from __future__ import annotations

import re
import time
import weakref

from PySide6.QtCore import QEvent, QObject, QPoint, QRect, QSize, Qt, QTimer
from PySide6.QtGui import (
    QColor, QCursor, QFontMetricsF, QGuiApplication, QLinearGradient, QPainter, QRegion,
    QTextDocumentFragment, QTextLayout, QTextOption,
)
from PySide6.QtWidgets import (
    QAbstractItemView, QApplication, QHeaderView, QLabel, QMenu, QTabBar, QWidget,
)
from shiboken6 import isValid

from angerona.core.background_pacing import get_pacing_controller
from angerona.gui.netrunner_card import (
    LINE_END, LINE_GLOW, LINE_START, RevealFrame, ease_out, writing_ms, written_length,
)
from angerona.gui.presentation_timer import PresentationTimer


HINT_DELAY_MS = 350            # the pointer rests this long before a description opens
HINT_LINE_MS = 65
HINT_BOX_DELAY_MS = 55
HINT_BOX_MS = 115
HINT_WRITING_DELAY_MS = 90
MENU_LINE_MS = 140
MENU_BOX_MS = 200
FRAME_MS = 16
ITEM_POLL_MS = 150             # only while the pointer rests on a described row or tab
MAX_WIDTH = 320
MAX_CHARS = 600

TIP_BACKGROUND = "#0c1826"
TIP_TEXT = "#e5f5ff"
TIP_BORDER = "#1f6f86"

_PAD_X = 10
_PAD_Y = 7
_GAP = 8
_ANCHOR_MAX = QSize(640, 140)  # larger controls are described at the pointer


# Qt's own rich-text guess also fires on prose such as "a < b and c > d".
_MARKUP = re.compile(
    r"</?(?:qt|html|body|p|br|b|i|u|s|em|strong|span|div|font|code|pre|tt|small|big|center|"
    r"ul|ol|li|a|h[1-6]|hr|img|table|tr|td|th|sub|sup|nobr)(?:\s[^<>]*)?/?>", re.IGNORECASE)


def hint_ms(length: int) -> int:
    """How long a description of ``length`` characters takes to open."""
    return max(HINT_BOX_DELAY_MS + HINT_BOX_MS, HINT_WRITING_DELAY_MS + writing_ms(length))


def hint_frame(elapsed_ms: float, length: int) -> RevealFrame:
    """State of a description ``elapsed_ms`` after it started to open."""
    length = max(0, int(length))
    if not elapsed_ms >= 0.0:  # also rejects NaN
        elapsed_ms = 0.0
    if elapsed_ms >= hint_ms(length):
        return RevealFrame(1.0, 1.0, length, True)
    return RevealFrame(
        ease_out(elapsed_ms / HINT_LINE_MS),
        ease_out((elapsed_ms - HINT_BOX_DELAY_MS) / HINT_BOX_MS),
        written_length(length, elapsed_ms - HINT_WRITING_DELAY_MS),
        False,
    )


def menu_frame(elapsed_ms: float) -> tuple[float, float, bool]:
    """Line progress, box progress and completion of a menu opening."""
    if not elapsed_ms >= 0.0:
        elapsed_ms = 0.0
    if elapsed_ms >= MENU_LINE_MS + MENU_BOX_MS:
        return 1.0, 1.0, True
    return (ease_out(elapsed_ms / MENU_LINE_MS),
            ease_out((elapsed_ms - MENU_LINE_MS) / MENU_BOX_MS), False)


def plain_description(value) -> str:
    """Description text as the bubble shows it: plain, bounded, lines kept."""
    text = str(value or "")
    if not text:
        return ""
    if _MARKUP.search(text):
        text = QTextDocumentFragment.fromHtml(text).toPlainText()
    lines = [" ".join(line.split()) for line in text.replace("\u2028", "\n").splitlines()]
    text = "\n".join(line for line in lines if line).strip()
    if len(text) > MAX_CHARS:
        text = text[:MAX_CHARS - 1].rstrip() + "…"
    return text


def menu_qss(accent: str = LINE_START) -> str:
    """Panel styling for a popup menu that the application theme does not reach."""
    return f"""
    QMenu {{ background: {TIP_BACKGROUND}; color: {TIP_TEXT}; border: 1px solid {TIP_BORDER};
             border-top: 0; padding: 7px 0 5px 0; }}
    QMenu::item {{ padding: 6px 22px 6px 14px; border-left: 2px solid transparent; }}
    QMenu::item:selected {{ background: #12324a; border-left: 2px solid {accent}; }}
    QMenu::item:disabled {{ color: #6b8196; }}
    QMenu::separator {{ height: 1px; background: #1d3447; margin: 5px 10px; }}
    """


def _motion_allowed(config) -> bool:
    if get_pacing_controller().chill_active():
        return False
    from angerona.gui.header_controls import motion_allowed

    return motion_allowed(config() if callable(config) else config)


def _paint_line(painter: QPainter, width: int) -> None:
    if width <= 0:
        return
    glow = QColor(LINE_GLOW)
    glow.setAlpha(46)
    painter.fillRect(QRect(0, 0, width, 4), glow)
    gradient = QLinearGradient(0, 0, width, 0)
    gradient.setColorAt(0.0, QColor(LINE_START))
    gradient.setColorAt(1.0, QColor(LINE_END))
    painter.fillRect(QRect(0, 0, width, 2), gradient)


def _reveal_region(width: int, height: int, line: float, box: float) -> QRegion:
    # An empty region would mean "no mask"; the line always keeps a sliver.
    region = QRegion(0, 0, max(1, round(width * line)), 3)
    region += QRegion(0, 0, width, round(height * box))
    return region


class NetrunnerTip(QWidget):
    """The description bubble: a tooltip window that paints its own reveal."""

    def __init__(self, host: QWidget | None = None, *, clock=time.monotonic) -> None:
        # Output only: the pointer passes through it to whatever is underneath.
        super().__init__(host, Qt.ToolTip | Qt.FramelessWindowHint | Qt.WindowTransparentForInput)
        self.setObjectName("NetrunnerTip")
        self.setAttribute(Qt.WA_ShowWithoutActivating)
        self.setAttribute(Qt.WA_TransparentForMouseEvents)
        self.setAttribute(Qt.WA_OpaquePaintEvent)
        self.setFocusPolicy(Qt.NoFocus)
        self._clock = clock
        self._text = ""
        self._lines: list[tuple[int, int]] = []
        self._line_height = 0.0
        self._ascent = 0.0
        self._started: float | None = None
        self._frame = RevealFrame(1.0, 1.0, 0, True)
        self._frames = PresentationTimer(self, cosmetic=True)
        self._frames.timeout.connect(self._advance)
        self._deadline = QTimer(self)
        self._deadline.setSingleShot(True)
        self._deadline.timeout.connect(self.settle)

    # ── content ─────────────────────────────────────────────────────────────
    def text(self) -> str:
        return self._text

    def written(self) -> str:
        """The part of the description that is visible right now."""
        return self._text[:self._frame.written]

    def animating(self) -> bool:
        return self._started is not None

    def _lay_out(self, text: str) -> QSize:
        metrics = QFontMetricsF(self.font())
        self._line_height = metrics.lineSpacing()
        self._ascent = metrics.ascent()
        available = MAX_WIDTH - 2 * _PAD_X
        option = QTextOption()
        option.setWrapMode(QTextOption.WrapAtWordBoundaryOrAnywhere)
        lines: list[tuple[int, int]] = []
        widest = 0.0
        start = 0
        for paragraph in text.split("\n"):
            layout = QTextLayout(paragraph, self.font())
            layout.setTextOption(option)
            layout.beginLayout()
            while True:
                line = layout.createLine()
                if not line.isValid():
                    break
                line.setLineWidth(available)
                lines.append((start + line.textStart(), line.textLength()))
                widest = max(widest, line.naturalTextWidth())
            layout.endLayout()
            start += len(paragraph) + 1
        self._lines = lines
        return QSize(min(MAX_WIDTH, int(widest + 0.999) + 2 * _PAD_X + 2),
                     int(len(lines) * self._line_height + 0.999) + 2 * _PAD_Y + 2)

    # ── showing ─────────────────────────────────────────────────────────────
    def show_text(self, text: str, anchor: QRect, *, centered: bool = True,
                  animate: bool = True) -> None:
        """Open over ``anchor`` (global): below it, or above when there is no room."""
        self.settle()
        self.ensurePolished()
        self._text = text
        size = self._lay_out(text)
        screen = QGuiApplication.screenAt(anchor.center()) or QGuiApplication.primaryScreen()
        area = screen.availableGeometry() if screen is not None else QRect(0, 0, 1 << 14, 1 << 14)
        top = anchor.bottom() + 1 + _GAP
        if top + size.height() > area.bottom() - 3:
            top = anchor.top() - size.height() - _GAP
        left = (anchor.center().x() - size.width() // 2) if centered else anchor.left()
        left = max(area.left() + 6, min(left, area.right() + 1 - size.width() - 6))
        self.setGeometry(left, max(area.top() + 4, top), size.width(), size.height())
        self._frame = RevealFrame(1.0, 1.0, len(text), True)
        if animate:
            self._started = self._clock()
            self._frame = hint_frame(0.0, len(text))
            self.setMask(_reveal_region(self.width(), self.height(), 0.0, 0.0))
        self.show()
        self.update()
        if animate:
            self._frames.start(FRAME_MS)
            if self._frames.isActive():
                self._deadline.start(hint_ms(len(text)) + 250)
            else:
                self.settle()

    def _advance(self) -> None:
        if self._started is None:
            self._frames.stop()
            return
        frame = hint_frame((self._clock() - self._started) * 1000.0, len(self._text))
        if frame.done:
            self.settle()
            return
        self._frame = frame
        self.setMask(_reveal_region(self.width(), self.height(), frame.line, frame.box))
        self.update()

    def settle(self) -> None:
        """Land on the fully open state."""
        self._frames.stop()
        self._deadline.stop()
        if self._started is None and self._frame.done:
            return
        self._started = None
        self._frame = RevealFrame(1.0, 1.0, len(self._text), True)
        self.clearMask()
        self.update()

    def hideEvent(self, event) -> None:  # noqa: N802 - Qt signature
        self.settle()
        super().hideEvent(event)

    def paintEvent(self, _event) -> None:  # noqa: N802 - Qt signature
        painter = QPainter(self)
        rect = self.rect()
        painter.fillRect(rect, QColor(TIP_BACKGROUND))
        painter.setPen(QColor(TIP_BORDER))
        painter.drawRect(rect.adjusted(0, 0, -1, -1))
        _paint_line(painter, round(rect.width() * self._frame.line))
        painter.setPen(QColor(TIP_TEXT))
        written = self._frame.written
        y = _PAD_Y + 1 + self._ascent
        for start, length in self._lines:
            if start >= written:
                break
            painter.drawText(QPoint(_PAD_X + 1, round(y)),
                             self._text[start:min(start + length, written)])
            y += self._line_height
        painter.end()


class _MenuLine(QWidget):
    def __init__(self, menu: QMenu) -> None:
        super().__init__(menu)
        self.setAttribute(Qt.WA_TransparentForMouseEvents)
        self.progress = 1.0

    def paintEvent(self, _event) -> None:  # noqa: N802 - Qt signature
        painter = QPainter(self)
        _paint_line(painter, round(self.width() * self.progress))
        painter.end()


class MenuReveal(QObject):
    """Opens one popup menu with the line, then the box. Owned by the menu."""

    NAME = "NetrunnerMenuReveal"

    def __init__(self, menu: QMenu, *, clock=time.monotonic) -> None:
        super().__init__(menu)
        self.setObjectName(self.NAME)
        self._menu = menu
        self._clock = clock
        self._started: float | None = None
        self._line = _MenuLine(menu)
        self._frames = QTimer(self)
        self._frames.setInterval(FRAME_MS)
        self._frames.timeout.connect(self._advance)

    @classmethod
    def of(cls, menu: QMenu) -> "MenuReveal":
        found = menu.findChild(QObject, cls.NAME, Qt.FindDirectChildrenOnly)
        return found if isinstance(found, cls) else cls(menu)

    def animating(self) -> bool:
        return self._started is not None

    def start(self, animate: bool) -> None:
        menu = self._menu
        self._line.setGeometry(0, 0, menu.width(), 4)
        self._line.show()
        self._line.raise_()
        self.settle()
        if not animate:
            return
        self._started = self._clock()
        self._line.progress = 0.0
        menu.setMask(_reveal_region(menu.width(), menu.height(), 0.0, 0.0))
        self._frames.start()

    def _advance(self) -> None:
        menu = self._menu
        if self._started is None or not menu.isVisible():
            self.settle()
            return
        line, box, done = menu_frame((self._clock() - self._started) * 1000.0)
        if done:
            self.settle()
            return
        self._line.progress = line
        menu.setMask(_reveal_region(menu.width(), menu.height(), line, box))
        self._line.update()

    def settle(self) -> None:
        self._frames.stop()
        if self._started is None:
            return
        self._started = None
        self._line.progress = 1.0
        self._menu.clearMask()
        self._line.update()


def describe_at(widget, point: QPoint, scope=None, labels: bool = False):
    """``(owner, text, part)`` for the description under ``point``, or ``None``.

    ``part`` is true when the text belongs to a row, tab, header section or
    menu action inside ``owner`` and not to the whole control.
    """
    if widget is None:
        return None
    if scope is not None:
        owner = widget
        while owner is not None and owner is not scope:
            owner = owner.parentWidget()
        if owner is None:
            return None
    static_label = None
    current = widget
    while current is not None:
        if isinstance(current, QHeaderView):
            section = current.logicalIndexAt(current.mapFromGlobal(point))
            model = current.model()
            if section >= 0 and model is not None:
                text = plain_description(
                    model.headerData(section, current.orientation(), Qt.ToolTipRole))
                if text:
                    return current, text, True
        elif isinstance(current, QAbstractItemView):
            index = current.indexAt(current.viewport().mapFromGlobal(point))
            if index.isValid():
                text = plain_description(index.data(Qt.ToolTipRole)
                                         or (index.data(Qt.DisplayRole) if labels else ""))
                if text:
                    return current, text, True
        elif isinstance(current, QMenu):
            action = current.actionAt(current.mapFromGlobal(point))
            if action is not None:
                label = action.text().replace("&", "")
                text = plain_description(action.toolTip())
                if text == plain_description(label) and not labels:
                    text = ""            # Qt's default tooltip only repeats the row
                if text:
                    return current, text, True
        elif isinstance(current, QTabBar):
            tab = current.tabAt(current.mapFromGlobal(point))
            if tab >= 0:
                text = plain_description(current.tabToolTip(tab)
                                         or (current.tabText(tab) if labels else ""))
                if text:
                    return current, text, True
        if current.property("netrunnerTree"):
            return None                  # its tree opens here and explains it
        text = plain_description(current.toolTip())
        if text:
            return current, text, False
        if labels and static_label is None and isinstance(current, QLabel) and current.text():
            static_label = (current, plain_description(current.text()), False)
        if current is scope or current.isWindow():
            break
        current = current.parentWidget()
    return static_label if static_label and static_label[1] else None


_WIDGET_EVENTS = frozenset({
    QEvent.Enter, QEvent.Leave, QEvent.ToolTip, QEvent.MouseButtonPress, QEvent.KeyPress,
    QEvent.Wheel, QEvent.WindowDeactivate, QEvent.Show, QEvent.Hide, QEvent.FocusOut,
})
_active: "weakref.ref[HoverTips] | None" = None


def active_tips() -> "HoverTips | None":
    tips = _active() if _active is not None else None
    return tips if tips is not None and isValid(tips) and tips.alive() else None


class HoverTips(QObject):
    """Presents descriptions for ``scope``, or for the whole application."""

    def __init__(self, scope: QWidget, *, everywhere: bool = False, labels: bool = False,
                 config=None, clock=time.monotonic) -> None:
        super().__init__(scope)
        global _active
        self._scope = None if everywhere else scope
        self._owner = scope
        self._labels = labels
        self._config = config if config is not None else (lambda: getattr(scope, "config", None))
        self._clock = clock
        self._tip: NetrunnerTip | None = None
        self._target: tuple | None = None       # (owner, text, part)
        self._point: QPoint | None = None
        self._rest: QPoint | None = None        # where the pointer was when the wait began
        self._dismissed = False
        self._focused: QWidget | None = None
        self._explicit: QWidget | None = None
        self._alive = True
        self._dwell = QTimer(self)
        self._dwell.setSingleShot(True)
        self._dwell.setInterval(HINT_DELAY_MS)
        self._dwell.timeout.connect(self._reveal)
        self._settle = QTimer(self)
        self._settle.setSingleShot(True)
        self._settle.setInterval(0)
        self._settle.timeout.connect(self._retarget)
        self._poll = QTimer(self)
        self._poll.setInterval(ITEM_POLL_MS)
        self._poll.timeout.connect(self._retarget)
        app = QApplication.instance()
        app.installEventFilter(self)
        app.applicationStateChanged.connect(self._application_state)
        # Qt's own menu slide and fade would run under the Netrunner opening.
        app.setEffectEnabled(Qt.UI_AnimateMenu, False)
        app.setEffectEnabled(Qt.UI_FadeMenu, False)
        _active = weakref.ref(self)

    # ── state ───────────────────────────────────────────────────────────────
    def alive(self) -> bool:
        return self._alive

    def tip(self) -> NetrunnerTip | None:
        tip = self._tip
        return tip if tip is not None and isValid(tip) else None

    def visible_text(self) -> str:
        tip = self.tip()
        return tip.text() if tip is not None and tip.isVisible() else ""

    def target_text(self) -> str:
        return self._target[1] if self._target is not None else ""

    def shutdown(self) -> None:
        if not self._alive:
            return
        self._alive = False
        for timer in (self._dwell, self._settle, self._poll):
            timer.stop()
        self._hide_tip()
        app = QApplication.instance()
        if app is not None:
            app.removeEventFilter(self)

    def _motion(self) -> bool:
        return _motion_allowed(self._config)

    def _application_state(self, state) -> None:
        if state != Qt.ApplicationActive:
            self._clear()

    # ── target ──────────────────────────────────────────────────────────────
    def _hide_tip(self) -> None:
        tip = self.tip()
        if tip is not None and tip.isVisible():
            tip.hide()

    def _clear(self) -> None:
        self._focused = None
        self._explicit = None
        self._set_target(None)

    def _set_target(self, target, *, point: QPoint | None = None,
                    immediate: bool = False) -> None:
        key = None if target is None else (target[0], target[1])
        current = None if self._target is None else (self._target[0], self._target[1])
        if key == current and (target is None or self._dismissed or self._dwell.isActive()
                               or self.visible_text()):
            return
        self._target = target
        self._point = point
        self._dismissed = False
        self._dwell.stop()
        self._hide_tip()
        if target is not None and target[2]:
            if not self._poll.isActive():
                self._poll.start()
        else:
            self._poll.stop()
        if target is None:
            return
        if immediate:
            self._rest = None
            self._reveal()
        else:
            self._rest = QCursor.pos()
            self._dwell.start()

    def _retarget(self) -> None:
        if not self._alive or self._focused is not None:
            return
        position = QCursor.pos()
        widget = QApplication.widgetAt(position)
        if widget is not None and isinstance(widget.window(), NetrunnerTip):
            return                       # the bubble itself is never a target
        explicit = self._explicit
        if explicit is not None:
            if isValid(explicit) and widget is not None and (
                    widget is explicit or explicit.isAncestorOf(widget)):
                return
            self._explicit = None
        self._set_target(describe_at(widget, position, self._scope, self._labels))

    def _reveal(self) -> None:
        target = self._target
        if target is None or not self._alive:
            return
        source, text, part = target
        if (not isValid(source) or not source.isVisible()
                or QGuiApplication.applicationState() != Qt.ApplicationActive):
            self._target = None
            self._poll.stop()
            return
        host = source.window()
        tip = self.tip()
        if tip is None or tip.parentWidget() is not host:
            if tip is not None:
                tip.deleteLater()
            tip = self._tip = NetrunnerTip(host, clock=self._clock)
        focused = self._focused is source
        size = source.size()
        large = size.width() > _ANCHOR_MAX.width() or size.height() > _ANCHOR_MAX.height()
        if large and self._rest is not None and self._point is None:
            # Qt reports no movement inside one control, so a large one is
            # described only once the pointer has actually come to rest in it.
            position = QCursor.pos()
            if (position - self._rest).manhattanLength() > 6:
                self._rest = position
                self._dwell.start()
                return
        if self._point is not None or (not focused and (part or large)):
            point = self._point if self._point is not None else QCursor.pos()
            anchor, centered = QRect(point.x() + 12, point.y() - 6, 1, 20), False
        else:
            anchor, centered = QRect(source.mapToGlobal(QPoint(0, 0)), size), True
        tip.show_text(text, anchor, centered=centered, animate=not focused and self._motion())

    # ── explicit presentation ───────────────────────────────────────────────
    def present(self, widget: QWidget, text: str = "", point: QPoint | None = None, *,
                focus: bool = False) -> bool:
        """Describe ``widget`` now. False when it is outside this controller's scope."""
        if not self._alive or not isValid(widget):
            return False
        if self._scope is not None and widget is not self._scope \
                and not self._scope.isAncestorOf(widget):
            return False
        text = plain_description(text or widget.toolTip())
        if not text:
            self.dismiss(widget)
            return True
        if focus:
            self._focused = widget
        else:
            self._explicit = widget
        self._set_target((widget, text, False), point=point, immediate=True)
        return True

    def dismiss(self, widget: QWidget | None = None) -> None:
        if widget is not None and (self._target is None or self._target[0] is not widget):
            return
        self._clear()

    # ── events ──────────────────────────────────────────────────────────────
    def eventFilter(self, watched, event) -> bool:  # noqa: N802 - Qt signature
        # Sees every application event: reject non-widgets and unrelated types
        # before anything else.
        if not isinstance(watched, QWidget):
            return False
        kind = event.type()
        if kind not in _WIDGET_EVENTS:
            return False
        if kind == QEvent.Enter or kind == QEvent.Leave:
            if not self._settle.isActive():
                self._settle.start()
        elif kind == QEvent.ToolTip:
            position = event.globalPos()
            target = describe_at(watched, position, self._scope, self._labels)
            if target is not None:
                if self._focused is None:
                    self._explicit = None
                    self._set_target(target, point=position if target[2] else None,
                                     immediate=True)
                return True          # the native tooltip never opens
        elif kind == QEvent.MouseButtonPress or kind == QEvent.Wheel:
            self._dismiss_shown()
        elif kind == QEvent.KeyPress:
            if self._focused is None or event.key() == Qt.Key_Escape:
                self._dismiss_shown()
        elif kind == QEvent.FocusOut:
            if watched is self._focused:
                self._clear()
        elif kind == QEvent.WindowDeactivate:
            if not isinstance(watched, QMenu):
                self._clear()
        elif kind == QEvent.Show:
            if isinstance(watched, QMenu):
                MenuReveal.of(watched).start(self._motion())
        elif kind == QEvent.Hide:
            if isinstance(watched, QMenu):
                reveal = watched.findChild(QObject, MenuReveal.NAME, Qt.FindDirectChildrenOnly)
                if isinstance(reveal, MenuReveal):
                    reveal.settle()
            elif self._target is not None and watched is self._target[0]:
                self._clear()
        return False

    def _dismiss_shown(self) -> None:
        """A click or key puts the description away until the pointer moves on."""
        if self._target is None:
            return
        self._focused = None
        self._dwell.stop()
        self._hide_tip()
        self._dismissed = True


def install(scope: QWidget, *, everywhere: bool = False, labels: bool = False,
            config=None) -> HoverTips:
    """Give ``scope`` (or the whole application) Netrunner descriptions and menus."""
    existing = getattr(scope, "_angerona_descriptions", None)
    if isinstance(existing, HoverTips) and isValid(existing) and existing.alive():
        return existing
    scope._angerona_descriptions = HoverTips(
        scope, everywhere=everywhere, labels=labels, config=config)
    return scope._angerona_descriptions

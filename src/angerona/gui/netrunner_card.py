"""Netrunner message card: a line extends, a box opens, the message is written.

A message card has a heading and a body. A new message is revealed in three
clock-driven phases: a glowing line extends under the heading, the box
aperture opens downward from that line, and the visible text is written out in
at most eighteen steps. The card can fold to its heading. A folded card opens
when the pointer rests on it and closes again shortly after the pointer
leaves; activating the heading pins it open or folds it.

The reveal is presentation only. The body widget always holds its complete
content and keeps its final geometry, so nothing reflows and assistive
technology, selection and tests read the same text at every frame. The
aperture and the writing are a clip region over that finished widget. Late or
paced frames draw the state the clock says is due, so the reveal takes the
same time on a busy host with fewer repaints. Reduced motion, a disabled
motion preference, Chill mode and a hidden window all skip straight to the
final state.
"""
from __future__ import annotations

import math
import time
import weakref
from dataclasses import dataclass

from PySide6.QtCore import QPoint, QRect, QSize, Qt, QTimer, Signal
from PySide6.QtGui import QColor, QFontMetrics, QLinearGradient, QPainter, QRegion, QTextCursor
from PySide6.QtWidgets import (
    QAbstractButton, QFrame, QPlainTextEdit, QSizePolicy, QVBoxLayout, QWidget,
)

from angerona.core.background_pacing import get_pacing_controller
from angerona.gui.header_controls import motion_allowed
from angerona.gui.presentation_timer import PresentationTimer


WRITING_STEP_MS = 31
MAX_WRITING_FRAMES = 18
LINE_MS = 420
BOX_MS = 380
CONTENT_START_MS = LINE_MS + BOX_MS
REVEAL_ACTIVE_MS = 2400
HOVER_OPEN_MS = 320
HOVER_CLOSE_MS = 420
EXPAND_MS = 280
FRAME_MS = 16

LINE_START = "#00c4d2"
LINE_END = "#92f8ff"
LINE_GLOW = "#00f0ff"
SIGNALS = {"agent": "#2dd4bf", "human": "#4ade80", "system": "#fbbf24"}

_LINE_SLOT = 4
_TICK = 7
_WIDGET_MAX = 16_777_215


def ease_out(progress: float) -> float:
    """Fast start, soft landing; clamps a late or early clock to the ends."""
    if not progress > 0.0:  # also rejects NaN
        return 0.0
    if progress >= 1.0:
        return 1.0
    return 1.0 - (1.0 - progress) ** 3


def writing_step(length: int) -> int:
    """Characters per frame so any message finishes within the frame budget."""
    return max(1, math.ceil(max(0, int(length)) / MAX_WRITING_FRAMES))


def writing_ms(length: int) -> int:
    length = max(0, int(length))
    return math.ceil(length / writing_step(length)) * WRITING_STEP_MS if length else 0


def written_length(length: int, elapsed_ms: float) -> int:
    """Characters due by the clock; a late frame writes everything it missed."""
    length = max(0, int(length))
    if not length or not elapsed_ms >= 0.0:
        return 0
    frames = int(elapsed_ms // WRITING_STEP_MS) + 1
    return min(length, frames * writing_step(length))


@dataclass(frozen=True)
class RevealFrame:
    line: float
    box: float
    written: int
    done: bool


def reveal_frame(elapsed_ms: float, length: int) -> RevealFrame:
    """State of a new-message reveal ``elapsed_ms`` after it started."""
    length = max(0, int(length))
    if not elapsed_ms >= 0.0:
        elapsed_ms = 0.0
    if elapsed_ms >= min(REVEAL_ACTIVE_MS, CONTENT_START_MS + writing_ms(length)):
        return RevealFrame(1.0, 1.0, length, True)
    line = ease_out(elapsed_ms / LINE_MS)
    box = ease_out((elapsed_ms - LINE_MS) / BOX_MS)
    written = written_length(length, elapsed_ms - CONTENT_START_MS)
    return RevealFrame(line, box, written, False)


class HoverIntent:
    """Open after the pointer rests, close after it leaves, pin on activation.

    The owner supplies the clock and runs one timer for the delay each call
    returns (``None`` cancels it), then calls :meth:`due` when it fires.
    """

    def __init__(self) -> None:
        self.pinned = False
        self.hovered = False
        self._pending: tuple[str, float] | None = None

    @property
    def is_open(self) -> bool:
        return self.pinned or self.hovered

    def enter(self, now: float) -> int | None:
        if self.is_open:
            self._pending = None
            return None
        self._pending = ("open", now + HOVER_OPEN_MS / 1000.0)
        return HOVER_OPEN_MS

    def leave(self, now: float) -> int | None:
        if self.hovered and not self.pinned:
            self._pending = ("close", now + HOVER_CLOSE_MS / 1000.0)
            return HOVER_CLOSE_MS
        self._pending = None
        return None

    def due(self, now: float) -> bool:
        """Apply the pending change once its time has come; report a change."""
        pending, self._pending = self._pending, None
        if pending is None or self.pinned:
            return False
        action, when = pending
        if now + 0.005 < when:
            self._pending = pending
            return False
        opened = action == "open"
        changed = self.hovered != opened
        self.hovered = opened
        return changed

    def release(self) -> bool:
        """Another card took the hover slot."""
        self._pending = None
        changed = self.hovered and not self.pinned
        self.hovered = False
        return changed

    def activate(self) -> bool:
        """Heading click: keep a hover-opened card open, otherwise toggle."""
        self._pending = None
        before = self.is_open
        self.pinned = True if self.hovered and not self.pinned else not self.pinned
        self.hovered = False
        return self.is_open != before


class _Heading(QAbstractButton):
    """Fold marker and one elided line of title text."""

    def __init__(self, parent: QWidget) -> None:
        super().__init__(parent)
        self._title = ""
        self._open = True
        self._signal = QColor(SIGNALS["agent"])
        self.setCursor(Qt.PointingHandCursor)
        self.setFocusPolicy(Qt.TabFocus)
        self.setSizePolicy(QSizePolicy.Ignored, QSizePolicy.Fixed)

    def set_title(self, title: str) -> None:
        title = " ".join(str(title).split())
        if title != self._title:
            self._title = title
            self.update()

    def title(self) -> str:
        return self._title

    def set_open(self, opened: bool) -> None:
        if opened != self._open:
            self._open = opened
            self.update()

    def set_signal(self, color: QColor) -> None:
        self._signal = QColor(color)
        self.update()

    def sizeHint(self) -> QSize:  # noqa: N802 - Qt signature
        metrics = QFontMetrics(self.font())
        return QSize(160, metrics.height() + 12)

    minimumSizeHint = sizeHint

    def paintEvent(self, _event) -> None:  # noqa: N802 - Qt signature
        painter = QPainter(self)
        rect = self.rect()
        if self.underMouse() or self.hasFocus():
            wash = QColor(self._signal)
            wash.setAlpha(34 if self.underMouse() else 22)
            painter.fillRect(rect, wash)
        painter.setPen(self._signal)
        painter.drawText(QRect(6, 0, 16, rect.height()), Qt.AlignVCenter | Qt.AlignLeft,
                         "▾" if self._open else "▸")
        painter.setPen(self.palette().color(self.foregroundRole()))
        font = self.font()
        font.setBold(True)
        painter.setFont(font)
        space = QRect(24, 0, max(0, rect.width() - 30), rect.height())
        text = QFontMetrics(font).elidedText(self._title, Qt.ElideRight, space.width())
        painter.drawText(space, Qt.AlignVCenter | Qt.AlignLeft, text)
        painter.end()


class _Box(QWidget):
    """Holds the body; its corner ticks are clipped with it during a reveal."""

    def __init__(self, parent: QWidget) -> None:
        super().__init__(parent)
        self.signal = QColor(SIGNALS["agent"])

    def paintEvent(self, _event) -> None:  # noqa: N802 - Qt signature
        if self.height() <= _TICK * 2:
            return
        painter = QPainter(self)
        painter.setPen(self.signal)
        right, bottom = self.width() - 1, self.height() - 1
        painter.drawLine(0, bottom, _TICK, bottom)
        painter.drawLine(0, bottom, 0, bottom - _TICK)
        painter.drawLine(right, bottom, right - _TICK, bottom)
        painter.drawLine(right, bottom, right, bottom - _TICK)
        painter.end()


def _clip(region: QRegion) -> QRegion:
    """An empty mask means "no mask" to Qt; keep a one-pixel sliver instead."""
    return region if not region.isEmpty() else QRegion(0, 0, 1, 1)


class NetrunnerCard(QFrame):
    """A foldable message box with the line, aperture and writing reveal."""

    open_changed = Signal(bool)
    _hover_owner: weakref.ReferenceType | None = None

    def __init__(self, parent: QWidget | None = None, *, title: str = "",
                 signal: str = "agent", config=None, clock=time.monotonic) -> None:
        super().__init__(parent)
        self.setObjectName("NetrunnerCard")
        self._clock = clock
        self._config = config
        self._signal = QColor(SIGNALS.get(signal, signal))
        self._intent = HoverIntent()
        self._intent.pinned = True
        self._body: QWidget | None = None
        self._line = 1.0
        self._reveal_at: float | None = None
        self._reveal_length = 0
        self._reveal_start = 0
        self._fold_at: float | None = None
        self._fold_from = 0
        self._fold_to = 0
        self._open_height = 0

        layout = QVBoxLayout(self)
        layout.setContentsMargins(1, 1, 1, 1)
        layout.setSpacing(0)
        self._heading = _Heading(self)
        self._heading.set_signal(self._signal)
        self._heading.set_title(title)
        self._heading.clicked.connect(self._activate)
        layout.addWidget(self._heading)
        layout.addSpacing(_LINE_SLOT)
        self._holder = _Box(self)
        self._holder.signal = QColor(self._signal)
        self._holder_layout = QVBoxLayout(self._holder)
        self._holder_layout.setContentsMargins(_TICK - 2, 2, _TICK - 2, _TICK - 2)
        self._holder_layout.setSizeConstraint(QVBoxLayout.SetNoConstraint)
        self._holder.setMinimumHeight(0)
        layout.addWidget(self._holder, 1)
        self.setSizePolicy(QSizePolicy.Preferred, QSizePolicy.Expanding)
        self.setAttribute(Qt.WA_Hover)
        self._describe()

        # One paced timer draws every animation; it sleeps with the window and
        # never runs in Chill mode. The deadline is an ordinary one-shot so a
        # reveal still ends if the paced frames stop arriving part-way.
        self._frames = PresentationTimer(self, cosmetic=True)
        self._frames.timeout.connect(self._advance)
        self._deadline = QTimer(self)
        self._deadline.setSingleShot(True)
        self._deadline.timeout.connect(self._finish)
        self._hover = QTimer(self)
        self._hover.setSingleShot(True)
        self._hover.timeout.connect(self._hover_due)

    # ── content ─────────────────────────────────────────────────────────────
    def set_title(self, title: str) -> None:
        self._heading.set_title(title)
        self._describe()

    def set_body(self, widget: QWidget) -> None:
        """Place ``widget`` in the box; the card never edits its content."""
        self._body = widget
        self._holder_layout.addWidget(widget, 1)

    def set_signal(self, signal: str) -> None:
        self._signal = QColor(SIGNALS.get(signal, signal))
        self._heading.set_signal(self._signal)
        self._holder.signal = QColor(self._signal)
        self._holder.update()

    def set_motion_config(self, config) -> None:
        """A configuration object, or a callable returning the current one."""
        self._config = config

    def is_open(self) -> bool:
        return self._intent.is_open

    def is_pinned(self) -> bool:
        return self._intent.pinned

    def animating(self) -> bool:
        return self._reveal_at is not None or self._fold_at is not None

    def _describe(self) -> None:
        state = "open" if self._intent.is_open else "folded"
        title = self._heading.title() or "Message"
        self._heading.setAccessibleName(f"{title}, message {state}")
        self._heading.setAccessibleDescription(
            "Activate to fold this message to its heading or pin it open. "
            "A folded message opens while the pointer rests on it.")
        self._heading.setToolTip(
            "Fold this message to its heading." if self._intent.pinned
            else "Pin this message open.")

    # ── motion policy ───────────────────────────────────────────────────────
    def _motion(self) -> bool:
        if not self.isVisible() or self.window().isMinimized():
            return False
        if get_pacing_controller().chill_active():
            return False
        config = self._config() if callable(self._config) else self._config
        if config is None:
            config = getattr(self.window(), "config", None)
        return motion_allowed(config)

    def _run(self, budget_ms: int) -> bool:
        self._frames.start(FRAME_MS)
        if not self._frames.isActive():
            return False
        self._deadline.start(budget_ms)
        return True

    # ── new-message reveal ──────────────────────────────────────────────────
    def reveal(self) -> None:
        """Replay line, aperture and writing for a newly shown message."""
        self._end_reveal()
        if (not self._intent.is_open or self._fold_at is not None
                or self._holder.width() <= 0 or self._holder.height() <= 0
                or not self._motion()):
            return
        self._reveal_start, self._reveal_length = self._visible_text()
        self._reveal_at = self._clock()
        self._line = 0.0
        self._holder.setMask(_clip(QRegion()))
        self._update_line()
        if not self._run(REVEAL_ACTIVE_MS):
            self._end_reveal()

    def _visible_text(self) -> tuple[int, int]:
        body = self._body
        if not isinstance(body, QPlainTextEdit):
            return 0, 0
        viewport = body.viewport()
        first = body.cursorForPosition(QPoint(0, 0)).position()
        last = body.cursorForPosition(
            QPoint(max(0, viewport.width() - 1), max(0, viewport.height() - 1))).position()
        return first, max(0, last - first)

    def _reveal_region(self, frame: RevealFrame) -> QRegion:
        holder = self._holder
        region = QRegion(0, 0, holder.width(), round(holder.height() * frame.box))
        body = self._body
        if isinstance(body, QPlainTextEdit) and self._reveal_length:
            viewport = body.viewport()
            cursor = QTextCursor(body.document())
            cursor.setPosition(min(self._reveal_start + frame.written,
                                   max(0, body.document().characterCount() - 1)))
            caret = body.cursorRect(cursor)
            unwritten = QRegion(0, caret.bottom() + 1, viewport.width(), viewport.height())
            unwritten += QRegion(caret.right(), caret.top(),
                                 viewport.width(), caret.height() + 1)
            unwritten &= QRegion(viewport.rect())
            unwritten.translate(viewport.mapTo(holder, QPoint(0, 0)))
            region -= unwritten
        return _clip(region)

    def _end_reveal(self) -> None:
        if self._reveal_at is None:
            return
        self._reveal_at = None
        self._holder.clearMask()
        self._line = 1.0 if self._intent.is_open else 0.0
        self._update_line()

    # ── fold and open ───────────────────────────────────────────────────────
    def _folded_height(self) -> int:
        margins = self.layout().contentsMargins()
        return self._heading.sizeHint().height() + _LINE_SLOT + margins.top() + margins.bottom()

    def set_open(self, opened: bool, *, animate: bool = True) -> None:
        """Pin the card open or fold it to its heading."""
        if opened == self._intent.is_open and opened == self._intent.pinned:
            return
        before = self._intent.is_open
        self._intent.pinned = opened
        self._intent.hovered = False
        self._hover.stop()
        self._apply_open(before, animate)

    def _activate(self) -> None:
        before = self._intent.is_open
        self._hover.stop()
        self._intent.activate()
        self._apply_open(before, True)

    def _apply_open(self, before: bool, animate: bool) -> None:
        opened = self._intent.is_open
        self._heading.set_open(opened)
        self._describe()
        if opened == before:
            return
        self._end_reveal()
        folded = self._folded_height()
        if not opened and self._fold_at is None and self.height() > folded:
            self._open_height = self.height()
        current = self.height()
        target = (max(folded + 1, self._open_height or self.sizeHint().height())
                  if opened else folded)
        # The box keeps its open size while the card's edge moves over it, so
        # the body is uncovered or covered without being resized or rewrapped.
        self._holder.setMinimumHeight(max(0, max(current, target) - folded))
        if opened:
            self._holder.show()
            self.setSizePolicy(QSizePolicy.Preferred, QSizePolicy.Expanding)
        self._fold_from, self._fold_to = current, target
        self._fold_at = self._clock()
        self.setMaximumHeight(max(current, folded))
        if not (animate and self._motion() and self._run(EXPAND_MS * 3)):
            self._end_fold()
        self.open_changed.emit(opened)

    def _end_fold(self) -> None:
        if self._fold_at is None:
            return
        self._fold_at = None
        opened = self._intent.is_open
        self._line = 1.0 if opened else 0.0
        if opened:
            self.setMaximumHeight(_WIDGET_MAX)
            self._holder.setMinimumHeight(0)
        else:
            # Hidden at its open size, so reopening shows it without a resize.
            self._holder.hide()
            self.setMaximumHeight(self._folded_height())
            self.setSizePolicy(QSizePolicy.Preferred, QSizePolicy.Fixed)
        self.update()

    # ── frames ──────────────────────────────────────────────────────────────
    def _advance(self) -> None:
        now = self._clock()
        if self._reveal_at is not None:
            frame = reveal_frame((now - self._reveal_at) * 1000.0, self._reveal_length)
            if frame.done:
                self._end_reveal()
            else:
                if frame.line != self._line:
                    self._line = frame.line
                    self._update_line()
                self._holder.setMask(self._reveal_region(frame))
        if self._fold_at is not None:
            progress = (now - self._fold_at) * 1000.0 / EXPAND_MS
            if progress >= 1.0:
                self._end_fold()
            else:
                eased = ease_out(progress)
                self.setMaximumHeight(
                    round(self._fold_from + (self._fold_to - self._fold_from) * eased))
                self._line = eased if self._intent.is_open else 1.0 - eased
                self._update_line()
        if not self.animating():
            self._frames.stop()
            self._deadline.stop()

    def settle(self) -> None:
        """Land every animation on its final state at once."""
        self._finish()

    def _finish(self) -> None:
        self._end_reveal()
        self._end_fold()
        self._frames.stop()
        self._deadline.stop()

    # ── hover ───────────────────────────────────────────────────────────────
    def _arm_hover(self, delay: int | None) -> None:
        if delay is None:
            self._hover.stop()
        else:
            self._hover.start(delay)

    def enterEvent(self, event) -> None:  # noqa: N802 - Qt signature
        self._arm_hover(self._intent.enter(self._clock()))
        super().enterEvent(event)

    def leaveEvent(self, event) -> None:  # noqa: N802 - Qt signature
        self._arm_hover(self._intent.leave(self._clock()))
        super().leaveEvent(event)

    def _hover_due(self) -> None:
        before = self._intent.is_open
        if not self._intent.due(self._clock()):
            return
        if self._intent.hovered:
            previous = NetrunnerCard._hover_owner() if NetrunnerCard._hover_owner else None
            if previous is not None and previous is not self:
                try:
                    previous._release_hover()
                except RuntimeError:
                    pass
            NetrunnerCard._hover_owner = weakref.ref(self)
        self._apply_open(before, True)

    def _release_hover(self) -> None:
        before = self._intent.is_open
        self._hover.stop()
        if self._intent.release():
            self._apply_open(before, True)

    # ── painting ────────────────────────────────────────────────────────────
    def _line_rect(self) -> QRect:
        top = self._heading.geometry().bottom() + 1
        return QRect(0, top, self.width(), _LINE_SLOT)

    def _update_line(self) -> None:
        self.update(self._line_rect())

    def paintEvent(self, event) -> None:  # noqa: N802 - Qt signature
        super().paintEvent(event)
        painter = QPainter(self)
        slot = self._line_rect()
        width = round((self.width() - 2) * self._line)
        if width > 0:
            glow = QColor(LINE_GLOW)
            glow.setAlpha(46)
            painter.fillRect(QRect(1, slot.top(), width, _LINE_SLOT), glow)
            gradient = QLinearGradient(1, 0, 1 + width, 0)
            gradient.setColorAt(0.0, QColor(LINE_START))
            gradient.setColorAt(1.0, QColor(LINE_END))
            painter.fillRect(QRect(1, slot.top() + 1, width, 2), gradient)
        painter.end()

    def hideEvent(self, event) -> None:  # noqa: N802 - Qt signature
        self._hover.stop()
        self._finish()
        super().hideEvent(event)

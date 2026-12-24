"""One small emblem for background updates.

Hidden while nothing is happening, so it costs nothing at rest. It pulses
while GitHub is being asked, shows a moving download arrow while an update is
downloaded and verified, and rests as a steady mark once an update is ready.
Its tooltip and accessible text always say the same thing in words.
"""
from __future__ import annotations

import math

from PySide6.QtCore import QPointF, QRectF, Qt, Signal
from PySide6.QtGui import QColor, QPainter, QPen
from PySide6.QtWidgets import QWidget

from angerona.gui.presentation_timer import PresentationTimer

_MOVING = frozenset({"checking", "downloading", "reviewing", "installing"})
_TEXT = {
    "checking": "Checking GitHub for a new Angerona version",
    "downloading": "Downloading the Angerona update from GitHub",
    "reviewing": "Verifying the downloaded Angerona update",
    "ready": "An Angerona update is ready. Click to update now.",
    "waiting": "An Angerona update is ready and installs when running work finishes. Click to update now.",
    "unsupervised": "An Angerona update is prepared; applying it needs the canonical launcher. Click for details.",
    "queued": "An Angerona update is queued for confirmation on the next canonical launch.",
    "installing": "Installing the Angerona update and restarting",
    "retry": "The Angerona update is retried later. Click to update now.",
    "held": "The Angerona update needs your review. Open Notifications for details.",
}
_COLOR = {
    "checking": "#94a3b8", "downloading": "#38bdf8", "reviewing": "#38bdf8",
    "ready": "#4ade80", "waiting": "#4ade80", "installing": "#4ade80",
    "unsupervised": "#fbbf24", "queued": "#fbbf24", "retry": "#fbbf24", "held": "#fb7185",
}


def update_emblem_label(phase: str, detail: str = "") -> str:
    """What the emblem says, for its tooltip and for screen readers."""
    text = _TEXT.get(phase, "")
    return f"{text}\n{detail}" if text and detail else text


class UpdateEmblem(QWidget):
    clicked = Signal()

    def __init__(self, parent: QWidget | None = None, size: int = 18) -> None:
        super().__init__(parent)
        self.setFixedSize(size, size)
        self.setObjectName("UpdateEmblem")
        self.setCursor(Qt.PointingHandCursor)
        self.setFocusPolicy(Qt.NoFocus)
        self._phase = "idle"
        self._frame = 0
        # Cosmetic: sleeps while hidden, minimized or in chill mode.
        self._timer = PresentationTimer(self, cosmetic=True)
        self._timer.timeout.connect(self._tick)
        self.hide()

    @property
    def phase(self) -> str:
        return self._phase

    def set_phase(self, phase: str, detail: str = "") -> None:
        phase = phase if phase in _TEXT else "idle"
        label = update_emblem_label(phase, detail)
        if label != self.toolTip():
            self.setToolTip(label)
            self.setAccessibleName(label.split("\n", 1)[0])
        if phase == self._phase:
            return
        self._phase = phase
        self._frame = 0
        if phase in _MOVING:
            self._timer.start(120)
        else:
            self._timer.stop()
        self.setVisible(phase != "idle")
        self.update()

    def _tick(self) -> None:
        self._frame = (self._frame + 1) % 24
        self.update()

    def mouseReleaseEvent(self, event) -> None:  # noqa: N802 (Qt signature)
        if event.button() == Qt.LeftButton and self.rect().contains(event.position().toPoint()):
            self.clicked.emit()
        super().mouseReleaseEvent(event)

    def paintEvent(self, _event) -> None:  # noqa: N802 (Qt signature)
        phase = self._phase
        if phase == "idle":
            return
        painter = QPainter(self)
        painter.setRenderHint(QPainter.Antialiasing)
        side = float(min(self.width(), self.height()))
        color = QColor(_COLOR[phase])
        swing = 0.5 + 0.5 * math.sin(self._frame / 24.0 * 2.0 * math.pi)
        ring = QColor(color)
        ring.setAlphaF(0.35 + 0.65 * swing if phase == "checking" else 0.9)
        pen = QPen(ring, 1.6)
        pen.setCapStyle(Qt.RoundCap)
        pen.setJoinStyle(Qt.RoundJoin)
        painter.setPen(pen)
        painter.setBrush(Qt.NoBrush)
        inset = 2.0
        painter.drawEllipse(QRectF(inset, inset, side - 2 * inset, side - 2 * inset))
        mid = side / 2.0
        painter.setPen(QPen(color, 1.6, Qt.SolidLine, Qt.RoundCap, Qt.RoundJoin))
        if phase in {"downloading", "reviewing"}:
            # The arrow travels down into its tray while bytes arrive.
            drop = (self._frame % 12) / 12.0 * 2.0 - 1.0
            top, tip = mid - 3.6 + drop, mid + 1.6 + drop
            painter.drawLine(QPointF(mid, top), QPointF(mid, tip))
            painter.drawLine(QPointF(mid - 2.2, tip - 2.2), QPointF(mid, tip))
            painter.drawLine(QPointF(mid + 2.2, tip - 2.2), QPointF(mid, tip))
            painter.drawLine(QPointF(mid - 3.0, mid + 4.2), QPointF(mid + 3.0, mid + 4.2))
        elif phase in {"ready", "waiting", "installing"}:
            painter.drawLine(QPointF(mid, mid + 3.4), QPointF(mid, mid - 3.2))
            painter.drawLine(QPointF(mid - 2.6, mid - 0.6), QPointF(mid, mid - 3.2))
            painter.drawLine(QPointF(mid + 2.6, mid - 0.6), QPointF(mid, mid - 3.2))
        elif phase in {"held", "retry", "unsupervised", "queued"}:
            painter.drawLine(QPointF(mid, mid - 3.4), QPointF(mid, mid + 0.8))
            painter.drawPoint(QPointF(mid, mid + 3.2))
        else:  # checking
            painter.setBrush(color)
            painter.setPen(Qt.NoPen)
            painter.drawEllipse(QPointF(mid, mid), 1.4 + swing, 1.4 + swing)
        painter.end()

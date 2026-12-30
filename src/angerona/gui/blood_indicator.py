"""Session control for the optional Blood telemetry engine."""
from __future__ import annotations

from PySide6.QtCore import QEvent, QPointF, QRectF, Qt, QTimer, Signal, Slot
from PySide6.QtGui import QAction, QColor, QPainter, QPainterPath, QPen
from PySide6.QtWidgets import QAbstractButton, QWidget

from angerona.core import blood_telemetry
from angerona.gui.action_worker import start_finite_action
from angerona.gui.header_tree import attach_button_menu


def _start_blood(worker) -> None:
    """Import, validate and initialize the optional guest away from Qt."""
    blood_telemetry.set_enabled(True)
    if worker.isInterruptionRequested():
        blood_telemetry.set_enabled(False)


class BloodIndicator(QAbstractButton):
    """Hover previews the current backend. Clicking pins the session switch."""

    status_changed = Signal(str)

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("BloodIndicator")
        self.setFixedSize(26, 26)
        self.setCursor(Qt.PointingHandCursor)
        self.setFocusPolicy(Qt.StrongFocus)
        self._toggle = QAction("Use experimental Blood", self)
        self._toggle.setCheckable(True)
        self._toggle.setToolTip("For this session only. Turn off to use Python.")
        self._toggle.triggered.connect(self._toggle_engine)
        self._worker = None
        self._held = False
        self._cancelled = False
        self._state = None
        self._poll = QTimer(self)
        self._poll.setInterval(1000)
        self._poll.timeout.connect(self.refresh)
        self.refresh()
        self._tree = attach_button_menu(self, "Blood telemetry", [self._toggle])

    def showEvent(self, event) -> None:  # noqa: N802 - Qt signature
        super().showEvent(event)
        self.refresh()
        self._poll.start()

    def hideEvent(self, event) -> None:  # noqa: N802 - Qt signature
        self._poll.stop()
        super().hideEvent(event)

    def _toggle_engine(self, enabled: bool) -> None:
        if self._worker is not None or not self.isEnabled():
            return
        self._held = self._cancelled = False
        if enabled:
            # Retained by the existing STOP barrier until native retirement.
            self._worker = start_finite_action(
                _start_blood, name="FlowBloodStartup", finished=self._retired)
            if self._worker is None:
                self._held = True
            else:
                self.destroyed.connect(self._worker.requestInterruption)
                if self._tree.panel().row_for(self._toggle).hasFocus():
                    self.setFocus(Qt.TabFocusReason)
                self._toggle.setEnabled(False)
        else:
            blood_telemetry.set_enabled(False)
        self.refresh(force=True)

    def changeEvent(self, event) -> None:  # noqa: N802 - Qt signature
        super().changeEvent(event)
        if (event.type() == QEvent.EnabledChange and not self.isEnabled()
                and self._worker is not None):
            self._cancelled = True
            self._worker.requestInterruption()

    @Slot()
    def _retired(self) -> None:
        if self.sender() is not self._worker:
            return
        self._held = bool(self._worker.outcome[1]) and not self._cancelled
        self._worker = None
        if self._cancelled and blood_telemetry.status().enabled:
            # A lock can arrive after initialization but before Qt receives retirement.
            blood_telemetry.set_enabled(False)
        self._toggle.setEnabled(True)
        self.refresh(force=True)
        if self.hasFocus() and self._tree.menu().is_pinned():
            self._tree.panel().focus_first()

    def refresh(self, *, force: bool = False) -> None:
        """Reflect runtime fallback while Settings is visible."""
        state = blood_telemetry.status()
        if self._state == state and not force:
            return
        self._state = state
        self._toggle.setChecked(state.enabled or self._worker is not None)
        if self._worker is not None:
            name = "Blood telemetry starting"
            text = "Starting experimental Blood and checking the Flow module…"
        elif state.active:
            name = "Blood telemetry running"
            text = "Experimental Blood code is running for Flow telemetry."
        elif state.enabled:
            name = "Blood unavailable, Python fallback"
            text = f"Experimental Blood is unavailable. Python handles Flow telemetry.\n{state.reason}"
        elif self._held:
            name = "Blood startup unavailable"
            text = "Blood could not start. Python handles Flow telemetry. Try again later."
        else:
            name = "Blood telemetry off"
            text = "Experimental Blood is off. Python handles Flow telemetry."
        text += "\nProtection decisions stay in Python."
        self.setAccessibleName(name)
        self.status_changed.emit(name)
        self.setAccessibleDescription(text)
        self.setToolTip(text)
        self.update()

    def keyPressEvent(self, event) -> None:  # noqa: N802 - Qt signature
        if event.key() in (Qt.Key_Return, Qt.Key_Enter, Qt.Key_Down):
            self._tree.menu().open(self, pinned=True)
            self._tree.panel().focus_first()
            event.accept()
            return
        super().keyPressEvent(event)

    def paintEvent(self, _event) -> None:  # noqa: N802 - Qt signature
        painter = QPainter(self)
        painter.setRenderHint(QPainter.Antialiasing)
        if not self.isEnabled():
            painter.setOpacity(0.45)
        if self.hasFocus() or self.underMouse() or self.property("treeOpen"):
            painter.setPen(QPen(self.palette().highlight().color(), 1.5))
            painter.drawRoundedRect(QRectF(1, 1, 24, 24), 6, 6)
        # Outline when off, solid with a glint when active, warning mark on fallback.
        pending = self._worker is not None
        active = self._state.active and not pending
        fallback = (self._state.enabled or self._held) and not active and not pending
        color = QColor("#7dd3fc" if pending else "#fbbf24" if fallback else "#fb7185")
        painter.setPen(QPen(color, 1.7, Qt.SolidLine, Qt.RoundCap, Qt.RoundJoin))
        if active:
            painter.setBrush(QColor("#e11d48"))
        drop = QPainterPath(QPointF(13, 4))
        drop.cubicTo(11, 8, 6.5, 11.5, 6.5, 15.5)
        drop.cubicTo(6.5, 24, 19.5, 24, 19.5, 15.5)
        drop.cubicTo(19.5, 11.5, 15, 8, 13, 4)
        painter.drawPath(drop)
        if active:
            painter.setPen(QPen(QColor("#fff1f2"), 1.7, Qt.SolidLine, Qt.RoundCap))
            glint = QPainterPath(QPointF(9.5, 15))
            glint.quadTo(9.5, 17.5, 11.5, 18.5)
            painter.drawPath(glint)
        elif fallback:
            painter.drawLine(QPointF(13, 11), QPointF(13, 15))
            painter.drawPoint(QPointF(13, 18))
        painter.end()

"""Version and progress for Angerona's updater. This button grants no authority."""
from __future__ import annotations

from PySide6.QtCore import QEvent, QPointF, QRectF, QSize, Qt
from PySide6.QtGui import QColor, QFont, QFontInfo, QFontMetrics, QLinearGradient, QPainter, QPalette, QPen
from PySide6.QtWidgets import QAbstractButton, QWidget

from angerona import __version__
from angerona.gui.header_controls import motion_allowed
from angerona.gui.presentation_timer import PresentationTimer
from angerona.gui.theme_interaction import describe

_MOVING = frozenset({
    "checking", "downloading", "reviewing", "queueing", "approving", "installing", "restarting",
})
# Only local captions enter the painted button. Details go to the escaped
# tooltip, never to the layout, even when GitHub returns a long error.
_STATES = {
    "idle": ("", "Check GitHub for updates."),
    "checking": ("Checking…", "Checking GitHub for a new Angerona version."),
    "current": ("Up to date", "Click to check GitHub again."),
    "available": ("New Update", "Click to review the available update."),
    "downloading": ("Downloading…", "Downloading the Angerona update from GitHub."),
    "reviewing": ("Verifying…", "Verifying the downloaded update."),
    "ready": ("Update ready", "Click to review and apply the verified update."),
    "waiting": ("Waiting", "Waiting for a safe time to restart. Click to review."),
    "unsupervised": ("Prepared", "Applying this update needs the canonical launcher. Click for details."),
    "queueing": ("Queueing…", "Recording the request for the next canonical launch."),
    "queued": ("Queued", "Awaiting confirmation on the next canonical launch. Click for details."),
    "approving": ("Approving…", "Recording approval for the verified update."),
    "installing": ("Installing…", "Installing the Angerona update."),
    "restarting": ("Restarting…", "Angerona is stopping for an update and restart."),
    "retry": ("Retry pending", "The update needs another attempt. Click for details."),
    "held": ("Review needed", "The update is on hold. Click for details."),
    "unavailable": ("Unavailable", "The check could not finish. Click for details."),
}


def update_emblem_label(phase: str, detail: str = "") -> str:
    """Plain language for screen readers and the standard hover description."""
    caption, explanation = _STATES.get(phase, _STATES["idle"])
    version = f"Angerona v{__version__}"
    title = f"{version} · {caption}" if caption else version
    return "\n".join(part for part in (title, explanation, detail[:2048]) if part)


class UpdateEmblem(QAbstractButton):
    """An always-visible header badge or a transient progress indicator."""

    def __init__(self, parent: QWidget | None = None, size: int = 18, *,
                 always_visible: bool = False) -> None:
        super().__init__(parent)
        self._permanent = always_visible
        self._minimum_height = max(size, 26)
        self.setObjectName("UpdateEmblem")
        self.setCursor(Qt.PointingHandCursor)
        self.setFocusPolicy(Qt.StrongFocus)
        self.setAttribute(Qt.WA_Hover)
        self._phase = "idle"
        self._frame = 0
        self._timer = PresentationTimer(self, cosmetic=True)
        self._timer.timeout.connect(self._tick)
        self.set_phase("idle")
        if not always_visible:
            self.hide()

    @property
    def phase(self) -> str:
        return self._phase

    def set_phase(self, phase: str, detail: str = "") -> None:
        phase = phase if phase in _STATES else "idle"
        description = update_emblem_label(phase, detail)
        if description != self.accessibleDescription():
            self.setAccessibleName(update_emblem_label(phase))
            describe(self, description)
        if phase == self._phase and self.text():
            return
        self._phase = phase
        self._frame = 0
        caption = _STATES[phase][0]
        self.setText(f"v{__version__}" + (f"  {caption}" if caption else ""))
        self._measure()
        if not self._permanent:
            self.setVisible(phase != "idle")
        if phase in _MOVING and motion_allowed(getattr(self.window(), "config", None)):
            self._timer.start(120)
        else:
            self._timer.stop()
        self.update()

    def _measure(self) -> None:
        font = self.font()
        font.setPixelSize(max(11, min(16, QFontInfo(font).pixelSize() - 1)))
        font.setWeight(QFont.DemiBold)
        self._label_font = font
        metrics = QFontMetrics(font)
        self._version_width = metrics.horizontalAdvance(f"v{__version__}")
        self._caption_width = metrics.horizontalAdvance(_STATES[self._phase][0])
        # Keep 30px for the glyph and 11px of right padding. Windows
        # fallback fonts can give the two spaces in the button text more
        # width than the minimum 17px gap around the divider.
        labels = self._version_width + self._caption_width
        self._gap = 0
        if self._caption_width:
            self._gap = max(17, metrics.horizontalAdvance(self.text()) - labels)
        self.setFixedSize(41 + labels + self._gap, max(self._minimum_height, metrics.height() + 8))

    def sizeHint(self) -> QSize:  # noqa: N802 - Qt signature
        return self.minimumSize()

    def changeEvent(self, event) -> None:  # noqa: N802 - Qt signature
        super().changeEvent(event)
        if event.type() == QEvent.FontChange and hasattr(self, "_phase"):
            self._measure()

    def _tick(self) -> None:
        self._frame = (self._frame + 1) % 16
        self.update()

    def keyPressEvent(self, event) -> None:  # noqa: N802 - Qt signature
        if event.key() in (Qt.Key_Return, Qt.Key_Enter):
            if not event.isAutoRepeat():
                self.click()
            event.accept()
            return
        super().keyPressEvent(event)

    def _ink(self, light: bool) -> QColor:
        if self._phase in {"current", "available", "ready"}:
            return QColor("#006444" if light else "#68f5be")
        if self._phase in {"retry", "unsupervised", "queued", "waiting"}:
            return QColor("#854500" if light else "#ffd68a")
        if self._phase in {"held", "unavailable"}:
            return QColor("#a4153b" if light else "#ffa5b7")
        return QColor("#00568a" if light else "#82dcff")

    def paintEvent(self, _event) -> None:  # noqa: N802 - Qt signature
        painter = QPainter(self)
        painter.setRenderHint(QPainter.Antialiasing)
        light = self.palette().color(QPalette.Window).lightness() > 145
        ink = self._ink(light)
        if not self.isEnabled():
            painter.setOpacity(0.58)
        rect = QRectF(self.rect()).adjusted(1, 1, -1, -1)
        radius = rect.height() / 2
        # A tinted translucent surface with a narrow specular rim. No blur
        # effect or backing pixmap is needed on the dashboard's refresh path.
        glass = QLinearGradient(0, rect.top(), 0, rect.bottom())
        glass.setColorAt(0, QColor("#faffffff" if light else "#cb425b72"))
        glass.setColorAt(.46, QColor("#d9f1f8ff" if light else "#e51d3045"))
        glass.setColorAt(1, QColor("#c6c9deec" if light else "#da102237"))
        edge = QColor(ink)
        edge.setAlpha(255 if self.hasFocus() else 190 if self.underMouse() else 108)
        painter.setPen(QPen(edge, 2 if self.hasFocus() else 1))
        painter.setBrush(glass)
        painter.drawRoundedRect(rect, radius, radius)
        painter.setPen(Qt.NoPen)
        tint = QColor(ink)
        tint.setAlpha(39 if self.isDown() else 22 if self.underMouse() else 9)
        painter.setBrush(tint)
        painter.drawRoundedRect(rect, radius, radius)
        painter.setFont(self._label_font)
        mid = self.height() / 2
        painter.setPen(QColor("#102b45" if light else "#f0f8ff"))
        painter.drawText(QRectF(30, 0, self._version_width, self.height()), Qt.AlignCenter, f"v{__version__}")
        if self._caption_width:
            start = 30 + self._version_width
            x = start + self._gap // 2
            painter.setPen(QPen(edge, 1))
            painter.drawLine(QPointF(x, mid - 6), QPointF(x, mid + 6))
            painter.setPen(ink)
            painter.drawText(QRectF(start + self._gap, 0, self._caption_width, self.height()),
                             Qt.AlignCenter, _STATES[self._phase][0])
        painter.translate(16, mid)
        painter.setPen(QPen(ink, 1.6, Qt.SolidLine, Qt.RoundCap, Qt.RoundJoin))
        painter.setBrush(Qt.NoBrush)
        self._draw_glyph(painter)
        painter.end()

    def _draw_glyph(self, painter: QPainter) -> None:
        if self._phase == "current":
            painter.drawLine(-5, 0, -2, 3)
            painter.drawLine(-2, 3, 5, -4)
        elif self._phase == "checking":
            painter.drawEllipse(QPointF(-1, -1), 4.5, 4.5)
            painter.drawLine(2, 2, 6, 6)
            painter.rotate(self._frame * 22.5)
            painter.drawPoint(0, -2)
        elif self._phase in {"reviewing", "ready"}:
            if self._phase == "ready":
                painter.drawRoundedRect(QRectF(-6, -6, 12, 12), 2, 2)
            else:
                painter.drawArc(QRectF(-6, -6, 12, 12), self._frame * 360, 270 * 16)
            painter.drawLine(-3, 0, -1, 2)
            painter.drawLine(-1, 2, 3, -2)
        elif self._phase in {"downloading", "available", "installing"}:
            if self._phase == "installing":
                painter.rotate(180)
            painter.drawLine(-5, 5, 5, 5)
            if self._phase == "available":
                painter.drawLine(-5, 5, -5, 2)
                painter.drawLine(5, 5, 5, 2)
            if self._phase in _MOVING:
                painter.translate(0, (self._frame % 8) * .35 - 1.2)
            painter.drawLine(0, -6, 0, 2)
            painter.drawLine(-3, -1, 0, 2)
            painter.drawLine(3, -1, 0, 2)
        elif self._phase == "held":
            painter.drawEllipse(QPointF(), 6, 6)
            painter.drawLine(0, -3, 0, 0)
            painter.drawPoint(0, 3)
        elif self._phase == "unavailable":
            painter.drawEllipse(QPointF(), 6, 6)
            painter.drawLine(-4, 4, 4, -4)
        elif self._phase == "unsupervised":
            painter.drawRoundedRect(QRectF(-6, -5, 12, 10), 1, 1)
            painter.drawLine(-6, -2, 6, -2)
            painter.drawLine(-1, 1, 1, 1)
        elif self._phase == "retry":
            painter.drawArc(QRectF(-5, -5, 10, 10), 45 * 16, 290 * 16)
            painter.drawLine(4, -6, 4, -3)
            painter.drawLine(4, -3, 1, -3)
        elif self._phase == "waiting":
            painter.drawEllipse(QPointF(), 6, 6)
            painter.drawLine(0, -3, 0, 0)
            painter.drawLine(0, 0, 3, 1)
        elif self._phase == "queued":
            for y in (-5, 5):
                painter.drawLine(-4, y, 4, y)
                painter.drawLine(-4, y, 4, -y)
        elif self._phase == "queueing":
            for y in (-4, 0, 4):
                painter.drawPoint(-5, y)
                painter.drawLine(-2, y, 5 if y != 4 else 1 + self._frame % 5, y)
        elif self._phase == "approving":
            painter.drawRoundedRect(QRectF(-5, -1, 10, 7), 1.5, 1.5)
            painter.drawArc(QRectF(-3, -6, 6, 9), 0, 180 * 16)
            painter.drawLine(0, 2, 0, 3 + self._frame % 2)
        elif self._phase == "restarting":
            painter.drawArc(QRectF(-5.5, -5, 11, 11), 135 * 16, 270 * 16)
            painter.drawLine(0, -6, 0, 0)
            painter.rotate(self._frame * 22.5)
            painter.drawPoint(0, 5)
        else:
            for _ in range(2):
                painter.drawArc(QRectF(-5.5, -5.5, 11, 11), 21 * 16, 136 * 16)
                painter.drawLine(5, -5, 5, -2)
                painter.drawLine(5, -2, 2, -2)
                painter.rotate(180)

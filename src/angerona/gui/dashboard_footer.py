"""Persistent dashboard summary, fed only by existing GUI snapshots."""
from __future__ import annotations

import math
import html

from PySide6.QtCore import QEvent, QRect, QSize, Qt, Signal, Slot
from PySide6.QtGui import QColor, QPainter, QPalette
from PySide6.QtWidgets import QAbstractButton, QSizePolicy, QStyle, QStyleOptionFocusRect


def _number(value, *, percentage: bool = False) -> float | None:
    try:
        value = float(value)
    except (TypeError, ValueError, OverflowError):
        return None
    if not math.isfinite(value) or value < 0 or (percentage and value > 100):
        return None
    return value


def _rate(value: float | None) -> str:
    if value is None:
        return "—"
    for unit in ("B/s", "KB/s", "MB/s", "GB/s"):
        if value < 1024 or unit == "GB/s":
            return f"{value:.0f} {unit}" if value >= 10 else f"{value:.1f} {unit}"
        value /= 1024
    return "—"


_PACE_CAUSES = {
    "Host CPU pressure": "CPU",
    "Host memory pressure": "RAM",
    "UI responsiveness": "UI lag",
    "UI feedback unavailable": "UI stale",
    "Recovering": "Recovering",
}


def _pace_display(
    pacing: dict, *, active: bool, ready: bool,
) -> tuple[str, float | None, str, str]:
    """Only the feedback controller can supply the bar's requested pace."""
    if pacing.get("enabled") is False:
        return "Angerona pace off", None, "", "Adaptive routine-scan pacing is off."
    if not active and pacing.get("enabled") is True:
        return "Pace view paused", None, "", "Pace display paused. Background work can continue."
    multiplier = pacing.get("multiplier")
    reason = pacing.get("reason")
    if (pacing.get("enabled") is not True or type(multiplier) not in (int, float)
            or multiplier not in (1, 2, 4, 8) or reason == "No recent pressure"
            or (multiplier == 1 and not ready)):
        return "Angerona pace —", None, "", "Waiting for current pacing feedback."
    percent = 100.0 / multiplier
    pace = f"Angerona pace {percent:g}%"
    cause = _PACE_CAUSES.get(reason, "") if isinstance(reason, str) else ""
    detail = f" {reason}." if cause or reason == "Normal responsiveness" else ""
    return pace, percent, cause, f"{pace}.{detail} Routine interval multiplier {multiplier:g}×."


class DashboardFooter(QAbstractButton):
    """Compact, keyboard-accessible CPU/RAM/network/posture summary.

    This view never samples the host, reads files, or schedules refresh work.
    The main window forwards SystemPulseCard samples and posture dictionaries.
    Full text remains available to assistive technology when a cell is elided.
    """

    details_requested = Signal()
    heartbeat_painted = Signal()

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self.setObjectName("DashboardFooter")
        self.setCursor(Qt.PointingHandCursor)
        self.setFocusPolicy(Qt.StrongFocus)
        self.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Fixed)
        self.setMinimumWidth(0)
        self._metrics = ("CPU —", "RAM —", "↓ —   ↑ —")
        self._sample_description = "Host metrics have not been sampled yet."
        self._posture = "Posture —"
        self._posture_description = "Posture has not been evaluated yet."
        self._posture_color = QColor()
        self._normal_posture = (self._posture, self._posture_description, self._posture_color)
        self._breach_projection = None
        self._response = "Auto —"
        self._response_description = "Automatic response status has not been checked yet."
        self._fps = "FPS —"
        self._fps_description = "Waiting for dashboard paint and pacing feedback."
        self._pace = "Angerona pace —"
        self._pace_percent = None
        self._pace_cause = ""
        self._heartbeat_requested = False
        self._rendered_accessibility = None
        self._rendered_cells = None
        self._rows = 1
        self.clicked.connect(self.details_requested.emit)
        self._sync_presentation()

    def heartbeat_rect(self) -> QRect:
        return QRect(3, max(0, (self.height() - 8) // 2), 8, 8)

    def request_heartbeat(self) -> None:
        """Invalidate only the small probe, leaving dashboard surfaces alone."""
        self._heartbeat_requested = True
        self.update(self.heartbeat_rect())

    @Slot(object)
    def update_responsiveness(self, sample) -> None:
        sample = sample if isinstance(sample, dict) else {}
        fps = _number(sample.get("fps"))
        percent = _number(sample.get("percent"), percentage=True)
        active = sample.get("active") is True
        ready = sample.get("ready") is True and fps is not None and percent is not None
        if not active:
            text = "FPS paused"
            state = ("Measurement paused while the dashboard is hidden, minimized, "
                     "in Chill, or behind another application.")
        elif not ready:
            text = "FPS measuring…"
            state = "Collecting the first second of visible paint deliveries."
        else:
            text = f"FPS {fps:.0f} ({percent:.0f}%)"
            lag = _number(sample.get("worst_lag_ms")) or 0.0
            state = f"Observed {fps:.1f} paints/s; worst scheduling/paint delay {lag:.0f} ms."
        pacing = sample.get("pacing")
        if not isinstance(pacing, dict):
            pacing = {}
        pace, pace_percent, cause, pacing_text = _pace_display(pacing, active=active, ready=ready)
        if pacing.get("priority_focus"):
            pacing_text += " A priority scan separately slows routine work."
        if pacing.get("chill_active"):
            pacing_text += " Chill separately slows optional work."
        description = (
            f"{pacing_text} The bar shows adaptive routine pacing. It is not a CPU "
            "quota, measured throughput, or security coverage percentage. "
            "FPS measures a small Qt footer paint targeting 30 paints/s, "
            f"not GPU or display frame rate. {state}"
        )
        if (text, description, pace) == (self._fps, self._fps_description, self._pace):
            return
        self._fps, self._fps_description = text, description
        self._pace, self._pace_percent = pace, pace_percent
        self._pace_cause = cause
        self._sync_presentation()

    @Slot(object)
    def update_sample(self, data) -> None:
        if not isinstance(data, dict) or data.get("error"):
            metrics = ("CPU —", "RAM —", "↓ —   ↑ —")
            description = "Host metrics unavailable; waiting for the next sample."
        else:
            cpu = _number(data.get("cpu"), percentage=True)
            ram = _number(data.get("ram"), percentage=True)
            down = _number(data.get("down"))
            up = _number(data.get("up"))
            metrics = (
                "CPU —" if cpu is None else f"CPU {cpu:.0f}%",
                "RAM —" if ram is None else f"RAM {ram:.0f}%",
                f"↓ {_rate(down)}   ↑ {_rate(up)}",
            )
            description = (
                f"CPU: {'unavailable' if cpu is None else f'{cpu:g}%'}. "
                f"RAM: {'unavailable' if ram is None else f'{ram:g}%'}. "
                f"Network receive: {'unavailable' if down is None else f'{down:g} bytes/s'}. "
                f"Network send: {'unavailable' if up is None else f'{up:g} bytes/s'}."
            )
        if (metrics, description) == (self._metrics, self._sample_description):
            return
        self._metrics, self._sample_description = metrics, description
        self._sync_presentation()

    @Slot(object)
    def update_posture(self, snapshot) -> None:
        snapshot = snapshot if isinstance(snapshot, dict) else {}
        score = _number(snapshot.get("score"), percentage=True)
        label = " ".join(str(snapshot.get("label") or "Unknown").split())[:96]
        text = "Posture —" if score is None else f"Posture {score:g} · {label}"
        description = ("Posture unavailable." if score is None else
                       f"Posture score: {score:g}/100. State: {label}.")
        color = QColor(str(snapshot.get("color") or ""))
        self._normal_posture = (text, description, color)
        if self._breach_projection is not None:
            return
        self._apply_posture_presentation(text, description, color)

    def set_breach_override(self, snapshot) -> None:
        """A typed case advisory overrides display, never the posture score."""
        from angerona.core.breach_state import BreachDisplaySnapshot
        if type(snapshot) is not BreachDisplaySnapshot:
            return
        self._breach_projection = snapshot if snapshot.active else None
        if snapshot.active:
            self._apply_posture_presentation(
                f"COMPROMISED · {snapshot.case_id[:8]} · {snapshot.containment_state}",
                f"Confirmed breach case {snapshot.case_id}. Containment: {snapshot.containment_state}. "
                f"{snapshot.summary} The underlying engine posture score is preserved; review the live case.",
                QColor("#ef4444"))
        else:
            self._apply_posture_presentation(*self._normal_posture)

    def _apply_posture_presentation(self, text, description, color) -> None:
        if (text, description, color) == (self._posture, self._posture_description, self._posture_color):
            return
        self._posture, self._posture_description, self._posture_color = text, description, color
        self._sync_presentation()

    def _sync_presentation(self) -> None:
        summary = (f"{self._sample_description} {self._posture_description} "
                   f"{self._response_description} {self._fps_description}")
        if summary != self._rendered_accessibility:
            self._rendered_accessibility = summary
            self.setAccessibleName(f"System pulse. {summary}")
            self.setAccessibleDescription("Open system pulse details. Press Enter or Space.")
            self.setToolTip(f"<p>{html.escape(summary)}</p><p>Open system pulse details.</p>")
        # Exact CPU samples and paint lag can change the tooltip without
        # changing any visible text. Leave the status bar layout alone then.
        cells = (self._display_cells(), self._posture_color, self._pace_percent)
        if cells != self._rendered_cells:
            self._rendered_cells = cells
            self._fit_rows()
            self.updateGeometry()
            self.update()

    def _preferred_widths(self) -> tuple[int, ...]:
        metrics = self.fontMetrics()
        return tuple(metrics.horizontalAdvance(text) + 16
                     for text in self._display_cells())

    def _display_cells(self) -> tuple[str, ...]:
        pace = f"{self._pace} · {self._pace_cause}" if self._pace_cause else self._pace
        return self._metrics[:2] + (
            self._fps, pace, self._metrics[2], f"{self._response} · {self._posture}",
        )

    @Slot(object)
    def update_response(self, snapshot) -> None:
        """Expose standing-response holds using the existing memory snapshot."""
        snapshot = snapshot if isinstance(snapshot, dict) else {}
        state = snapshot.get("state")
        if not isinstance(state, str):
            state = None
        if state == "ARMED" and snapshot.get("ready") is True:
            text = ("Auto ARMED" if snapshot.get("policy_armed") is True
                    and snapshot.get("host_authority_verified") is True else "Auto HELD")
        elif state == "DISABLED":
            text = "Auto OFF"
        elif state == "STARTING":
            text = "Auto STARTING"
        elif state in {"AUTHORITY HELD", "RECOVERY REQUIRED", "JOURNAL FULL", "QUEUE FULL"}:
            text = "Auto HELD"
        else:
            text = "Auto UNAVAILABLE"
        reason = " ".join(str(snapshot.get("reason") or "Status unavailable.").split())[:500]
        description = (
            f"Automatic response: {text.removeprefix('Auto ')}. {reason} "
            "Policy and effective privileges are checked separately. "
            "View effective rules and action history in Settings > Adversary Combat."
        )
        if (text, description) == (self._response, self._response_description):
            return
        self._response, self._response_description = text, description
        self._sync_presentation()

    def _row_height(self) -> int:
        return self.fontMetrics().height() + 5

    def _fit_rows(self) -> None:
        self._rows = 3 if self.width() < sum(self._preferred_widths()) + 20 else 1
        height = self._row_height() * self._rows + 12
        if self.minimumHeight() != height or self.maximumHeight() != height:
            self.setFixedHeight(height)

    def sizeHint(self) -> QSize:  # noqa: N802 - Qt signature
        if not hasattr(self, "_metrics"):
            return QSize(480, 28)
        return QSize(sum(self._preferred_widths()) + 20,
                     self._row_height() * self._rows + 12)

    def minimumSizeHint(self) -> QSize:  # noqa: N802 - Qt signature
        return QSize(0, self.sizeHint().height())

    def resizeEvent(self, event) -> None:  # noqa: N802 - Qt signature
        super().resizeEvent(event)
        if hasattr(self, "_metrics"):
            self._fit_rows()

    def changeEvent(self, event) -> None:  # noqa: N802 - Qt signature
        super().changeEvent(event)
        if (event.type() in (QEvent.FontChange, QEvent.StyleChange)
                and hasattr(self, "_metrics")):
            self._fit_rows()
            self.updateGeometry()

    def keyPressEvent(self, event) -> None:  # noqa: N802 - Qt signature
        if event.key() in (Qt.Key_Return, Qt.Key_Enter):
            self.click()
            event.accept()
            return
        super().keyPressEvent(event)

    def paintEvent(self, event) -> None:  # noqa: N802 - Qt signature
        painter = QPainter(self)
        heartbeat = self.heartbeat_rect()
        completed = self._heartbeat_requested and event.region().intersects(heartbeat)
        if event.region().intersects(heartbeat):
            painter.setPen(Qt.NoPen)
            painter.setBrush(self.palette().color(QPalette.Mid))
            painter.drawEllipse(heartbeat.adjusted(2, 2, -2, -2))
        # A heartbeat normally costs only this tiny paint. Qt's clip region
        # excludes every other footer cell and all dashboard panels.
        if heartbeat.contains(event.rect()):
            painter.end()
            if completed:
                self._heartbeat_requested = False
                self.heartbeat_painted.emit()
            return
        area = self.contentsRect().adjusted(16, 6, -4, -6)
        font_metrics = self.fontMetrics()
        preferred = self._preferred_widths()
        x = area.x()
        for index, text in enumerate(self._display_cells()):
            row = 0
            if self._rows > 1:
                row, column = divmod(index, 2)
                width = area.width() // 2
                x = area.x() + column * width
            elif index < 4:
                width = preferred[index]
            else:
                width = max(0, (area.width() - sum(preferred[:4])) // 2)
            rect = QRect(x, area.y() + row * self._row_height(),
                         max(0, width - 8), font_metrics.height())
            painter.setPen(self._posture_color if index == 5 and self._posture_color.isValid()
                           else self.palette().color(QPalette.WindowText))
            if index == 3 and font_metrics.horizontalAdvance(text) > rect.width():
                text = text.removeprefix("Angerona ")
            painter.drawText(rect, Qt.AlignLeft | Qt.AlignVCenter,
                             font_metrics.elidedText(text, Qt.ElideRight, rect.width()))
            if index == 3 and self._pace_percent is not None:
                bar = QRect(rect.left(), rect.bottom() + 2, rect.width(), 3)
                painter.fillRect(bar, self.palette().color(QPalette.Mid))
                fill = QRect(bar)
                fill.setWidth(round(bar.width() * self._pace_percent / 100.0))
                painter.fillRect(fill, self.palette().color(QPalette.Highlight))
            if self._rows == 1:
                x += width
        if self.hasFocus():
            option = QStyleOptionFocusRect()
            option.initFrom(self)
            option.rect = self.rect().adjusted(1, 1, -1, -1)
            self.style().drawPrimitive(QStyle.PE_FrameFocusRect, option, painter, self)
        painter.end()
        if completed:
            self._heartbeat_requested = False
            self.heartbeat_painted.emit()

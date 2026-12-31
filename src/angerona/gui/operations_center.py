"""Interactive, local-only operations workspace for Angerona.

The Flow Dashboard is intentionally a presentation and orchestration layer over
the existing bounded stores.  It does not duplicate collection, accept SQL, or
add a remote shell.  Potentially slow hunts and inventory collection execute in
short-lived worker threads and return to the Qt thread through a signal.
"""
from __future__ import annotations

from angerona.gui.presentation_timer import PresentationTimer

import json
import platform
from datetime import datetime
from pathlib import Path
from typing import Any, Callable

from PySide6.QtCore import (
    Property,
    QEasingCurve,
    QPointF,
    QPropertyAnimation,
    QRectF,
    QSignalBlocker,
    Qt,
    Signal,
)
from PySide6.QtGui import QColor, QPainter, QPainterPath, QPen
from PySide6.QtWidgets import (
    QAbstractItemView,
    QCheckBox,
    QComboBox,
    QDialog,
    QDoubleSpinBox,
    QFileDialog,
    QFormLayout,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPlainTextEdit,
    QPushButton,
    QSpinBox,
    QSplitter,
    QTabWidget,
    QTableWidget,
    QTableWidgetItem,
    QTextEdit,
    QVBoxLayout,
    QWidget,
)

from angerona.core.operations_center import LocalOperationsCenter
from angerona.core.security_interop import OSQUERY_TEMPLATES, discover_osquery
from angerona.gui.aegis_path import AegisPathWidget
from angerona.gui.animations import begin_loading, finish_loading
from angerona.gui.async_snapshot import AsyncSnapshot
from angerona.gui.detection_forge import DetectionForgeService, DetectionForgeWidget
from angerona.gui.fleet_center import FleetCenterWidget
from angerona.gui.header_controls import motion_allowed

_CASE_STATUSES = ("open", "investigating", "contained", "resolved", "closed")
_SEVERITY = ("Info", "Low", "Medium", "High", "Critical")


def _stamp(value: float) -> str:
    if not value:
        return "—"
    try:
        return datetime.fromtimestamp(float(value)).strftime("%Y-%m-%d %H:%M:%S")
    except (OSError, OverflowError, TypeError, ValueError):
        return "—"


def _plain(value: Any, limit: int = 500) -> str:
    if isinstance(value, (dict, list, tuple)):
        rendered = json.dumps(value, ensure_ascii=False, sort_keys=True, default=str)
    else:
        rendered = str(value)
    return rendered[:limit]


def _transfer_summary(report: dict, *, zeek: bool) -> str:
    """Show only counts and bounded references into the operator's own file."""
    status = {
        "review": "Review required",
        "within_policy": "Within policy for the reviewed flows only",
        "unmeasured": "Unmeasured — no eligible flows reviewed",
    }[report["status"]]
    violations = report["violations"]
    lines = [
        f"{status}  ·  Policy violations {len(violations)}",
        f"Total flows {report['total']}  ·  Reviewed {report['reviewed']}  ·  "
        f"Ineligible {report['ineligible']}  ·  Out of scope {report['out_of_scope']}",
    ]
    if zeek:
        lines.append(
            f"Without an eligible TLS pair  ·  conn.log {report['unmatched']}  ·  "
            f"ssl.log {report['unmatched_tls']}"
        )
        native = {
            "unavailable": "matching unavailable",
            "unmatched": "no exact match",
            "matched": "exact matches only",
            "ambiguous": "ambiguous matches excluded",
        }[report["native_status"]]
        lines.append(
            f"Matches to signed local process observations {report['native_matches']}  ·  {native}"
        )
    else:
        lines.append("Process matching unavailable for normalized flows.")
    if violations:
        preview = violations[:20]
        source = "conn.log" if zeek else "Flow file"
        lines.extend(("", f"{source} lines  ·  showing {len(preview)} of {len(violations)}"))
        reasons = {
            "outside_grant": "Destination or port outside the grant",
            "over_budget": "Rolling byte limit exceeded",
        }
        for row in preview:
            lines.append(f"Line {row['line']}  ·  {reasons[row['reason']]}")
    return "\n".join(lines)


class _TransferReviewDialog(QDialog):
    """Modeless, local file selection for a single completed-flow review."""

    def __init__(self, parent: QWidget, on_review: Callable[[], None]) -> None:
        super().__init__(parent)
        self.setWindowTitle("Review encrypted transfers")
        self.resize(610, 450)
        root = QVBoxLayout(self)
        self.inputs = QWidget()
        form = QFormLayout(self.inputs)
        form.setContentsMargins(0, 0, 0, 0)
        self.source = QComboBox()
        self.source.addItem("Zeek JSON logs", "zeek")
        self.source.addItem("Normalized completed flows (JSONL)", "normalized")
        form.addRow("Input format", self.source)
        self.instructions = QLabel()
        self.instructions.setWordWrap(True)
        form.addRow(self.instructions)
        self.policy = QLineEdit()
        self.policy.setPlaceholderText("angerona.transfer-policy.v1 (JSON)")
        self.flows = QLineEdit()
        self.tls = QLineEdit()
        self.flow_button = QPushButton()
        for button, field in (
            (QPushButton("Choose policy…"), self.policy),
            (self.flow_button, self.flows),
            (QPushButton("Choose ssl.log…"), self.tls),
        ):
            field.setReadOnly(True)
            button.clicked.connect(lambda _checked=False, target=field: self._choose(target))
            form.addRow(button, field)
        root.addWidget(self.inputs)
        note = QLabel(
            "Read-only local review. Angerona records an audit summary. "
            "Policy violations do not establish intent or authorize a response."
        )
        note.setWordWrap(True)
        root.addWidget(note)
        self.result = QPlainTextEdit()
        self.result.setReadOnly(True)
        self.result.setPlaceholderText("Choose the required files, then select Review.")
        root.addWidget(self.result, 1)
        actions = QHBoxLayout()
        actions.addStretch()
        self.run = QPushButton("Review")
        self.run.clicked.connect(on_review)
        actions.addWidget(self.run)
        close = QPushButton("Close")
        close.clicked.connect(self.close)
        actions.addWidget(close)
        root.addLayout(actions)
        self.source.currentIndexChanged.connect(self._source_changed)
        self.finished.connect(self._reset)
        self._source_changed()

    def _source_changed(self) -> None:
        zeek = self.source.currentData() == "zeek"
        self.inputs.layout().setRowVisible(self.tls, zeek)
        self.flow_button.setText("Choose conn.log…" if zeek else "Choose flows…")
        self.instructions.setText(
            "Choose a local policy and Zeek conn.log and ssl.log from the same capture. "
            "Use one JSON object per line."
            if zeek else
            "Choose a local policy and time-ordered completed flows with explicit "
            "encryption and sent-byte counts. Use one JSON object per line."
        )
        self.flows.clear()
        self.tls.clear()
        self._selection_changed()

    def _reset(self) -> None:
        self.policy.clear()
        self._source_changed()

    def _choose(self, field: QLineEdit) -> None:
        if field is self.policy:
            title, filters = "Choose transfer policy", "JSON (*.json)"
        elif self.source.currentData() == "zeek":
            title = "Choose Zeek " + ("ssl.log" if field is self.tls else "conn.log")
            filters = "Zeek JSON logs (*.log *.jsonl *.json)"
        else:
            title, filters = "Choose completed flows", "JSON Lines (*.jsonl)"
        path, _ = QFileDialog.getOpenFileName(
            self, title, "", filters + ";;All files (*)", "",
            QFileDialog.Option.ReadOnly | QFileDialog.Option.DontResolveSymlinks,
        )
        if path:
            field.setText(path)
            self._selection_changed()

    def _selection_changed(self) -> None:
        self.result.clear()
        self.run.setEnabled(bool(
            self.policy.text() and self.flows.text()
            and (self.source.currentData() != "zeek" or self.tls.text())
        ))

    def begin_review(self) -> tuple[Path, Path, Path | None]:
        self.inputs.setEnabled(False)
        self.run.setEnabled(False)
        self.result.setPlainText("Reviewing local files…")
        tls = Path(self.tls.text()) if self.source.currentData() == "zeek" else None
        return Path(self.policy.text()), Path(self.flows.text()), tls

    def finish_review(self, summary: str | None, error: str) -> None:
        self.inputs.setEnabled(True)
        self._selection_changed()
        if self.isVisible():
            # File and parser exceptions can contain private paths or capture content.
            self.result.setPlainText(
                "Review incomplete. Check the policy, file format, order and size limits. "
                "Retry with stable local copies when local actions are available."
                if error else summary
            )


class RadialMetricCard(QWidget):
    """Compact radial infographic with a restrained hover expansion."""

    clicked = Signal(str)

    def __init__(
        self,
        key: str,
        title: str,
        color: str,
        config: Any | None = None,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self.key = key
        self.title = title
        self.color = QColor(color)
        self._config = config
        self.value = "—"
        self.detail = "Waiting for local data"
        self.ratio = 0.0
        self._hover = 0.0
        self.setMinimumSize(150, 156)
        self.setCursor(Qt.PointingHandCursor)
        self.setAccessibleName(title)
        self._animation = QPropertyAnimation(self, b"hoverAmount", self)
        self._animation.setDuration(180)
        self._animation.setEasingCurve(QEasingCurve.OutCubic)

    def set_metric(self, value: Any, ratio: float, detail: str) -> None:
        self.value = str(value)
        self.ratio = max(0.0, min(float(ratio), 1.0))
        self.detail = str(detail)
        self.setToolTip(f"<b>{self.title}</b><br>{self.detail}")
        self.setAccessibleDescription(self.detail)
        self.update()

    def _get_hover(self) -> float:
        return self._hover

    def _set_hover(self, value: float) -> None:
        self._hover = max(0.0, min(float(value), 1.0))
        self.update()

    hoverAmount = Property(float, _get_hover, _set_hover)

    def _animate(self, end: float) -> None:
        self._animation.stop()
        if not motion_allowed(self._config):
            self._set_hover(end)
            return
        self._animation.setStartValue(self._hover)
        self._animation.setEndValue(end)
        self._animation.start()

    def enterEvent(self, event) -> None:
        self._animate(1.0)
        super().enterEvent(event)

    def leaveEvent(self, event) -> None:
        self._animate(0.0)
        super().leaveEvent(event)

    def mouseReleaseEvent(self, event) -> None:
        if event.button() == Qt.LeftButton and self.rect().contains(event.position().toPoint()):
            self.clicked.emit(self.key)
        super().mouseReleaseEvent(event)

    def paintEvent(self, event) -> None:
        painter = QPainter(self)
        painter.setRenderHint(QPainter.Antialiasing)
        rect = QRectF(self.rect()).adjusted(2.0, 2.0, -2.0, -2.0)
        background = QColor("#0b1320")
        background.setAlpha(245)
        border = QColor(self.color)
        border.setAlpha(70 + int(120 * self._hover))
        painter.setBrush(background)
        painter.setPen(QPen(border, 1.0 + self._hover))
        painter.drawRoundedRect(rect, 14.0 + 4.0 * self._hover, 14.0 + 4.0 * self._hover)

        ring_size = 78.0 + 7.0 * self._hover
        ring = QRectF(
            (self.width() - ring_size) / 2.0,
            15.0 - 2.0 * self._hover,
            ring_size,
            ring_size,
        )
        painter.setBrush(Qt.NoBrush)
        painter.setPen(QPen(QColor("#17283b"), 8.0, Qt.SolidLine, Qt.RoundCap))
        painter.drawArc(ring, 0, 360 * 16)
        painter.setPen(QPen(self.color, 8.0, Qt.SolidLine, Qt.RoundCap))
        painter.drawArc(ring, 90 * 16, -int(360 * 16 * self.ratio))

        painter.setPen(QColor("#f8fafc"))
        value_font = painter.font()
        value_font.setBold(True)
        value_font.setPointSizeF(15.0 + self._hover)
        painter.setFont(value_font)
        painter.drawText(ring, Qt.AlignCenter, self.value)

        painter.setPen(self.color)
        title_font = painter.font()
        title_font.setPointSizeF(9.0)
        title_font.setBold(True)
        painter.setFont(title_font)
        painter.drawText(QRectF(6, 102, self.width() - 12, 20), Qt.AlignCenter, self.title)

        painter.setPen(QColor("#8ea5bf"))
        detail_font = painter.font()
        detail_font.setPointSizeF(7.3 + 0.4 * self._hover)
        detail_font.setBold(False)
        painter.setFont(detail_font)
        painter.drawText(
            QRectF(12, 123, self.width() - 24, 29),
            Qt.AlignHCenter | Qt.AlignTop | Qt.TextWordWrap,
            self.detail,
        )


class FlowMetricDeck(QWidget):
    """Radial cards connected by a lightweight animated evidence flow."""

    metric_clicked = Signal(str)

    def __init__(self, config: Any | None = None, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._config = config
        self.setMinimumHeight(166)
        self.cards: dict[str, RadialMetricCard] = {}
        layout = QHBoxLayout(self)
        layout.setContentsMargins(8, 4, 8, 4)
        layout.setSpacing(12)
        for key, title, color in (
            ("cases", "CASE FLOW", "#38bdf8"),
            ("evidence", "EVIDENCE", "#c084fc"),
            ("audit", "AUDIT TRUST", "#34d399"),
            ("assets", "ASSET MAP", "#fbbf24"),
            ("detections", "DETECTIONS", "#fb7185"),
        ):
            card = RadialMetricCard(key, title, color, config, self)
            card.clicked.connect(self.metric_clicked)
            layout.addWidget(card, 1)
            self.cards[key] = card
        self._phase = 0.0
        self._timer = PresentationTimer(self, cosmetic=True)
        self._timer.setInterval(90)
        self._timer.timeout.connect(self._advance)
        if motion_allowed(self._config):
            self._timer.start()

    def _advance(self) -> None:
        if not self.isVisible():
            return
        self._phase = (self._phase + 0.035) % 1.0
        self.update()

    def stop(self) -> None:
        self._timer.stop()

    def paintEvent(self, event) -> None:
        super().paintEvent(event)
        if len(self.cards) < 2:
            return
        painter = QPainter(self)
        painter.setRenderHint(QPainter.Antialiasing)
        ordered = list(self.cards.values())
        for left, right in zip(ordered, ordered[1:]):
            start = left.geometry().center()
            end = right.geometry().center()
            path = QPainterPath(QPointF(start))
            midpoint = (start.x() + end.x()) / 2.0
            path.cubicTo(midpoint, start.y() - 28, midpoint, end.y() + 28, end.x(), end.y())
            painter.setPen(QPen(QColor(34, 211, 238, 45), 2.0))
            painter.drawPath(path)
            if self._timer.isActive():
                dot = path.pointAtPercent(self._phase)
                painter.setPen(Qt.NoPen)
                painter.setBrush(QColor("#67e8f9"))
                painter.drawEllipse(dot, 2.6, 2.6)


class OperationsCenterDialog(QDialog):
    """Resizable Flow Dashboard backed by the Local Operations Center."""

    task_done = Signal(str, object, str)

    def __init__(
        self,
        service: LocalOperationsCenter,
        *,
        callbacks: dict[str, Callable[[], None]] | None = None,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self.service = service
        self.callbacks = dict(callbacks or {})
        self._tasks: set[str] = set()
        self._task_loading: dict[str, str] = {}
        self._task_workers = {}
        self._local_task_handles = {}
        self._refresh_activity = None
        self._hunt_rows: tuple[Any, ...] = ()
        self._has_refreshed = False
        self._refresh_paused = False
        self._case_loaded_id = ""
        self._audit_render_rows: tuple[tuple[str, ...], ...] = ()
        self.setWindowTitle("Angerona Flow Dashboard — Local SOC")
        self.setMinimumSize(820, 590)
        self.resize(1320, 860)
        self.setModal(False)
        self.task_done.connect(self._finish_task)

        root = QVBoxLayout(self)
        from angerona.gui.action_progress import ActionActivities, ActionProgressView
        self._activities = ActionActivities(self, publish_global=False)
        self.progress_view = ActionProgressView(self._activities, self, config=getattr(service, "config", None))
        root.addWidget(self.progress_view)
        root.setContentsMargins(16, 14, 16, 14)
        root.setSpacing(10)
        heading = QHBoxLayout()
        title = QLabel("ANGERONA  /  FLOW DASHBOARD")
        title.setStyleSheet("color:#38bdf8;font-size:20px;font-weight:700;letter-spacing:2px")
        heading.addWidget(title)
        self.boundary = QLabel("● LOCAL ONLY  ·  NO REMOTE SHELL  ·  SIGNED DETECTIONS")
        self.boundary.setStyleSheet(
            "color:#34d399;background:#0b201b;border:1px solid #14532d;"
            "border-radius:10px;padding:5px 10px")
        heading.addWidget(self.boundary)
        heading.addStretch()
        self.busy = QLabel("")
        self.busy.setStyleSheet("color:#fbbf24")
        heading.addWidget(self.busy)
        refresh = QPushButton("↻ Refresh")
        refresh.clicked.connect(lambda: self.refresh_all(user_requested=True))
        heading.addWidget(refresh)
        root.addLayout(heading)

        self.deck = FlowMetricDeck(getattr(service, "config", None), self)
        self.deck.metric_clicked.connect(self._open_metric)
        root.addWidget(self.deck)

        self.tabs = QTabWidget()
        self.tabs.addTab(self._build_overview(), "Overview")
        self.tabs.addTab(self._build_cases(), "Cases")
        self.tabs.addTab(self._build_hunt(), "Hunt")
        self.tabs.addTab(self._build_assets(), "Assets")
        self.tabs.addTab(self._build_detections(), "Detection Content")
        self.fleet_center = FleetCenterWidget(
            service.fleet_fabric, self, auto_refresh=False,
            refresh_request=lambda: self.refresh_all(user_requested=True),
        )
        fleet_error = service.program_errors.get("fleet_fabric")
        if fleet_error:
            self.fleet_center.status.setText(f"FAIL CLOSED · {fleet_error}")
        self.tabs.addTab(self.fleet_center, "Fleet Center")

        self.detection_forge_service = DetectionForgeService(
            registry=service.detections,
            runtime=service.detection_runtime,
            quality_store=service.detection_quality,
            promotion=service.detection_promotion,
        )
        self.detection_forge = DetectionForgeWidget(
            self.detection_forge_service, self, auto_refresh=False,
            refresh_request=lambda: self.refresh_all(user_requested=True),
        )
        governance_error = service.program_errors.get("detection_governance")
        if governance_error:
            self.detection_forge.details.setPlainText(
                "DETECTION GOVERNANCE FAIL-CLOSED\n\n" + governance_error
            )
        self.tabs.addTab(self.detection_forge, "DetectionForge")

        self.aegis_path = AegisPathWidget(service.exposure_snapshot, self)
        self._aegis_digest = (
            service.exposure_snapshot.digest if service.exposure_snapshot else ""
        )
        self.tabs.addTab(self.aegis_path, "AegisPath")
        self.tabs.addTab(self._build_interoperability(), "Parity & Interop")
        self.tabs.addTab(self._build_audit(), "Audit")
        from angerona.gui.context_info import attach_context_info
        self._context_info = attach_context_info(self.tabs, "operations")
        root.addWidget(self.tabs, 1)

        actions = QHBoxLayout()
        actions.addWidget(QLabel("Jump to:"))
        for label, key in (
            ("Drive / Network Scan", "scan"),
            ("Forensics", "forensics"),
            ("Red Team", "simulation"),
            ("Classic Dashboard", "classic"),
        ):
            button = QPushButton(label)
            button.clicked.connect(lambda _checked=False, name=key: self._callback(name))
            actions.addWidget(button)
        actions.addStretch()
        close = QPushButton("Close")
        close.clicked.connect(self.close)
        actions.addWidget(close)
        root.addLayout(actions)

        self._flow_reader = AsyncSnapshot(
            self, self._prepare_flow_snapshot, self._apply_flow_snapshot,
            name="AngeronaFlowSnapshot", status=self._flow_snapshot_status,
        )
        self._case_reader = AsyncSnapshot(
            self, self._prepare_case_snapshot, self._apply_case_snapshot,
            name="AngeronaFlowCaseSnapshot", status=self._case_snapshot_status,
        )
        self.refresh_all()

    def _panel(self, title: str, subtitle: str = "") -> tuple[QFrame, QVBoxLayout]:
        frame = QFrame()
        frame.setObjectName("Panel")
        layout = QVBoxLayout(frame)
        label = QLabel(title)
        label.setStyleSheet("color:#38bdf8;font-weight:700;font-size:14px")
        layout.addWidget(label)
        if subtitle:
            note = QLabel(subtitle)
            note.setWordWrap(True)
            note.setStyleSheet("color:#8ea5bf")
            layout.addWidget(note)
        return frame, layout

    @staticmethod
    def _table(columns: tuple[str, ...]) -> QTableWidget:
        table = QTableWidget(0, len(columns))
        table.setHorizontalHeaderLabels(columns)
        table.setSelectionBehavior(QAbstractItemView.SelectRows)
        table.setSelectionMode(QAbstractItemView.SingleSelection)
        table.setEditTriggers(QAbstractItemView.NoEditTriggers)
        table.setAlternatingRowColors(True)
        table.verticalHeader().setVisible(False)
        table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeToContents)
        table.horizontalHeader().setStretchLastSection(True)
        table.setSortingEnabled(True)
        return table

    @staticmethod
    def _begin_table_refresh(table: QTableWidget) -> tuple[bool, int, Qt.SortOrder]:
        header = table.horizontalHeader()
        state = (
            table.isSortingEnabled(),
            header.sortIndicatorSection(),
            header.sortIndicatorOrder(),
        )
        table.setUpdatesEnabled(False)
        table.setSortingEnabled(False)
        return state

    @staticmethod
    def _finish_table_refresh(
        table: QTableWidget, state: tuple[bool, int, Qt.SortOrder]
    ) -> None:
        enabled, column, order = state
        table.setSortingEnabled(enabled)
        if enabled and column >= 0:
            table.sortItems(column, order)
        table.setUpdatesEnabled(True)

    def _build_overview(self) -> QWidget:
        page = QWidget()
        layout = QGridLayout(page)
        layout.setColumnStretch(0, 1)
        layout.setColumnStretch(1, 1)
        cards = (
            (
                "INVESTIGATE",
                "Run bounded hunts across normalized evidence, turn results into a case, "
                "and keep only integrity metadata in the case database.",
            ),
            (
                "CONTAIN",
                "Track investigation, containment, resolution, assignee, notes, legal "
                "hold, and sanitized exports without enabling autonomous destructive action.",
            ),
            (
                "UNDERSTAND",
                "Build a privacy-minimized local asset and software inventory, including "
                "module health and a runtime SBOM—never usernames, hostnames, or home paths.",
            ),
            (
                "IMPROVE",
                "Stage detection content in quarantine and activate it only when a trusted "
                "Ed25519 publisher signature passes the local policy gate.",
            ),
        )
        for index, (title, body) in enumerate(cards):
            panel, box = self._panel(title)
            text = QLabel(body)
            text.setWordWrap(True)
            text.setStyleSheet("font-size:13px;padding:8px")
            box.addWidget(text)
            layout.addWidget(panel, index // 2, index % 2)
        self.overview_note = QLabel("")
        self.overview_note.setWordWrap(True)
        self.overview_note.setStyleSheet(
            "color:#cbd5e1;background:#08111e;border:1px solid #1e3a55;"
            "border-radius:8px;padding:10px")
        layout.addWidget(self.overview_note, 2, 0, 1, 2)
        return page

    def _build_cases(self) -> QWidget:
        page = QWidget()
        root = QVBoxLayout(page)
        create, form_box = self._panel("New case", "Create an attributed local investigation.")
        form = QHBoxLayout()
        self.case_title = QLineEdit()
        self.case_title.setPlaceholderText("Case title")
        self.case_assignee = QLineEdit()
        self.case_assignee.setPlaceholderText("Assignee (optional)")
        self.case_tags = QLineEdit()
        self.case_tags.setPlaceholderText("Tags, comma separated")
        add = QPushButton("+ Create")
        add.clicked.connect(self._create_case)
        for widget, stretch in (
            (self.case_title, 3), (self.case_assignee, 2),
            (self.case_tags, 2), (add, 0),
        ):
            form.addWidget(widget, stretch)
        form_box.addLayout(form)
        root.addWidget(create)

        split = QSplitter(Qt.Horizontal)
        left, left_box = self._panel("Case queue")
        filter_row = QHBoxLayout()
        self.case_filter = QComboBox()
        self.case_filter.addItem("All states", "")
        for status in _CASE_STATUSES:
            self.case_filter.addItem(status.title(), status)
        self.case_filter.currentIndexChanged.connect(self.refresh_all)
        filter_row.addWidget(QLabel("Status:"))
        filter_row.addWidget(self.case_filter)
        filter_row.addStretch()
        left_box.addLayout(filter_row)
        self.case_table = self._table(
            ("ID", "Title", "Status", "Assignee", "Updated", "Evidence"))
        self.case_table.itemSelectionChanged.connect(self._show_case_detail)
        left_box.addWidget(self.case_table)
        split.addWidget(left)

        right, right_box = self._panel("Case detail", "Timeline and authenticated custody metadata.")
        self.case_detail = QTextEdit()
        self.case_detail.setReadOnly(True)
        right_box.addWidget(self.case_detail, 1)
        update_row = QHBoxLayout()
        self.case_status = QComboBox()
        self.case_status.addItems([item.title() for item in _CASE_STATUSES])
        self.case_update_assignee = QLineEdit()
        self.case_update_assignee.setPlaceholderText("Assignee")
        self.case_legal_hold = QCheckBox("Legal hold")
        update = self.case_update_button = QPushButton("Update")
        update.setEnabled(False)
        update.clicked.connect(self._update_case)
        update_row.addWidget(self.case_status)
        update_row.addWidget(self.case_update_assignee, 1)
        update_row.addWidget(self.case_legal_hold)
        update_row.addWidget(update)
        right_box.addLayout(update_row)
        note_row = QHBoxLayout()
        self.case_note = QLineEdit()
        self.case_note.setPlaceholderText("Add attributed investigation note")
        note = QPushButton("Add note")
        note.clicked.connect(self._add_case_note)
        export = QPushButton("Export sanitized")
        export.clicked.connect(self._export_case)
        note_row.addWidget(self.case_note, 1)
        note_row.addWidget(note)
        note_row.addWidget(export)
        right_box.addLayout(note_row)
        split.addWidget(right)
        split.setSizes([720, 480])
        root.addWidget(split, 1)
        return page

    def _build_hunt(self) -> QWidget:
        page = QWidget()
        root = QVBoxLayout(page)
        query, box = self._panel(
            "Structured hunt",
            "No SQL or script input: one supported field, one operator, and a hard result bound.",
        )
        row = QHBoxLayout()
        self.hunt_field = QComboBox()
        for label, value in (
            ("All evidence", ""), ("Module", "module"), ("Severity", "severity"),
            ("Category", "category"), ("Activity", "activity"), ("Message", "message"),
        ):
            self.hunt_field.addItem(label, value)
        self.hunt_operator = QComboBox()
        for operator in ("contains", "eq", "prefix"):
            self.hunt_operator.addItem(operator, operator)
        self.hunt_value = QLineEdit()
        self.hunt_value.setPlaceholderText("Value (blank for all evidence)")
        self.hunt_hours = QDoubleSpinBox()
        self.hunt_hours.setRange(0.05, 8760.0)
        self.hunt_hours.setValue(24.0)
        self.hunt_hours.setSuffix(" h")
        self.hunt_limit = QSpinBox()
        self.hunt_limit.setRange(1, 1000)
        self.hunt_limit.setValue(200)
        self.hunt_run = QPushButton("Run hunt")
        self.hunt_run.clicked.connect(self._run_hunt)
        for widget in (
            self.hunt_field, self.hunt_operator, self.hunt_value,
            self.hunt_hours, self.hunt_limit, self.hunt_run,
        ):
            row.addWidget(widget, 1 if widget is self.hunt_value else 0)
        box.addLayout(row)
        root.addWidget(query)
        self.hunt_table = self._table(
            ("Time", "Severity", "Module", "Category", "Activity", "Message", "Event ID"))
        root.addWidget(self.hunt_table, 1)
        attach = QHBoxLayout()
        attach.addWidget(QLabel("Attach selected result to:"))
        self.hunt_case = QComboBox()
        attach.addWidget(self.hunt_case, 1)
        attach_button = QPushButton("Attach evidence metadata")
        attach_button.clicked.connect(self._attach_hunt_evidence)
        attach.addWidget(attach_button)
        self.hunt_status = QLabel("Ready")
        self.hunt_status.setStyleSheet("color:#8ea5bf")
        attach.addWidget(self.hunt_status)
        root.addLayout(attach)
        return page

    def _build_assets(self) -> QWidget:
        page = QWidget()
        root = QVBoxLayout(page)
        header, box = self._panel(
            "Local asset map",
            "Privacy-minimized OS, Angerona module, and Python runtime SBOM inventory.",
        )
        row = QHBoxLayout()
        self.inventory_stamp = QLabel("No snapshot yet")
        row.addWidget(self.inventory_stamp)
        row.addStretch()
        collect = QPushButton("Collect inventory")
        collect.clicked.connect(self._collect_inventory)
        row.addWidget(collect)
        box.addLayout(row)
        root.addWidget(header)
        self.asset_table = self._table(
            ("Category", "Name", "Value", "Status", "Source", "Freshness", "Privacy"))
        root.addWidget(self.asset_table, 1)
        return page

    def _build_detections(self) -> QWidget:
        page = QWidget()
        root = QVBoxLayout(page)
        info, box = self._panel(
            "Detection content lifecycle",
            "Packages are immutable and staged here. Active transitions require "
            "DetectionForge quality gates plus an exact fresh one-use receipt.",
        )
        controls = QHBoxLayout()
        stage = QPushButton("Stage package…")
        stage.clicked.connect(self._stage_detection)
        activate = QPushButton("Activate selected")
        activate.clicked.connect(self._activate_detection)
        activate.setEnabled(False)
        activate.setToolTip("Use DetectionForge with a quality-gated promotion receipt")
        rollback = QPushButton("Rollback selected package")
        rollback.clicked.connect(self._rollback_detection)
        rollback.setEnabled(False)
        rollback.setToolTip("Use DetectionForge with a fresh one-use rollback receipt")
        controls.addWidget(stage)
        controls.addWidget(activate)
        controls.addWidget(rollback)
        controls.addStretch()
        self.detection_policy = QLabel("POLICY: DETECTIONFORGE RECEIPT REQUIRED")
        self.detection_policy.setStyleSheet("color:#34d399;font-weight:700")
        controls.addWidget(self.detection_policy)
        box.addLayout(controls)
        root.addWidget(info)
        self.detection_table = self._table(
            ("Package", "Digest", "State", "Trusted", "Signer", "Previous"))
        root.addWidget(self.detection_table, 1)
        return page

    def _build_audit(self) -> QWidget:
        page = QWidget()
        root = QVBoxLayout(page)
        header, box = self._panel(
            "Administrative audit",
            "Append-only local ledger with per-record HMAC chaining and write-once export.",
        )
        row = QHBoxLayout()
        self.audit_health = QLabel("Integrity: checking…")
        row.addWidget(self.audit_health)
        row.addStretch()
        export = QPushButton("Export append-only audit…")
        export.clicked.connect(self._export_audit)
        row.addWidget(export)
        box.addLayout(row)
        root.addWidget(header)
        self.audit_table = self._table(
            ("Sequence", "Time", "Action", "Target", "Result", "Actor", "Record ID"))
        root.addWidget(self.audit_table, 1)
        return page

    def _build_interoperability(self) -> QWidget:
        page = QWidget()
        root = QVBoxLayout(page)
        heading, box = self._panel(
            "Capability coverage",
            "Evidence-backed comparison with major open defensive platforms. "
            "A shipped local foundation is never presented as a production-scale service.",
        )
        row = QHBoxLayout()
        self.parity_status = QLabel("Loading capability evidence…")
        self.parity_status.setWordWrap(True)
        row.addWidget(self.parity_status, 1)
        box.addLayout(row)
        root.addWidget(heading)
        self.parity_table = self._table(
            ("Domain", "Level", "Angerona coverage", "Reference projects", "Boundary / next gate")
        )
        root.addWidget(self.parity_table, 2)

        split = QSplitter(Qt.Horizontal)
        ingest, ingest_box = self._panel(
            "Network evidence import",
            "Import a selected local JSON/JSONL export. Files are bounded, normalized, "
            "field-minimized and never sent over the network.",
        )
        self.interop_format = QComboBox()
        for label, value in (
            ("Suricata EVE JSON", "suricata-eve"),
            ("Zeek JSON logs", "zeek-json"),
            ("OCSF JSON", "ocsf-json"),
            ("Generic defensive JSON", "generic-json"),
        ):
            self.interop_format.addItem(label, value)
        import_button = QPushButton("Import local evidence…")
        import_button.clicked.connect(self._import_security_evidence)
        ingest_box.addWidget(self.interop_format)
        ingest_box.addWidget(import_button)
        self.interop_result = QLabel("No import run in this session.")
        self.interop_result.setWordWrap(True)
        self.interop_result.setStyleSheet("color:#8ea5bf")
        ingest_box.addWidget(self.interop_result)
        self.transfer_review = _TransferReviewDialog(self, self._review_encrypted_flows)
        self.finished.connect(self.transfer_review.close)
        self.transfer_button = QPushButton("Review encrypted transfers…")
        self.transfer_button.clicked.connect(self.transfer_review.show)
        self.transfer_button.clicked.connect(self.transfer_review.raise_)
        self.transfer_button.clicked.connect(self.transfer_review.activateWindow)
        ingest_box.addWidget(self.transfer_button)
        ingest_box.addStretch()
        split.addWidget(ingest)

        query, query_box = self._panel(
            "Read-only endpoint snapshot",
            "Uses a known system osquery installation and fixed SELECT templates. "
            "There is no command box, arbitrary SQL, remote session or extension loading.",
        )
        self.osquery_template = QComboBox()
        for template in OSQUERY_TEMPLATES.values():
            if platform.system() in template.platforms:
                self.osquery_template.addItem(template.name, template.template_id)
        self.osquery_state = QLabel("")
        self.osquery_state.setWordWrap(True)
        self.osquery_result = QLabel("No snapshot run in this session.")
        self.osquery_result.setWordWrap(True)
        self.osquery_result.setStyleSheet("color:#8ea5bf")
        query_button = QPushButton("Run guarded snapshot")
        query_button.clicked.connect(self._run_osquery_snapshot)
        query_box.addWidget(self.osquery_template)
        query_box.addWidget(query_button)
        query_box.addWidget(self.osquery_state)
        query_box.addWidget(self.osquery_result)
        query_box.addStretch()
        split.addWidget(query)
        split.setSizes([650, 650])
        root.addWidget(split, 1)
        return page

    def _callback(self, name: str) -> None:
        callback = self.callbacks.get(name)
        if callback is not None:
            callback()

    def _open_metric(self, key: str) -> None:
        destination = {
            "cases": 1, "evidence": 2, "audit": 9, "assets": 3, "detections": 4,
        }.get(key, 0)
        self.tabs.setCurrentIndex(destination)

    def _run_task(self, name: str, function: Callable[[], Any]) -> None:
        if name in self._tasks:
            return
        self._tasks.add(name)
        self._task_loading[name] = begin_loading(
            f"Retrieving {name.replace('-', ' ')} information…"
        )
        self._local_task_handles[name] = self._activities.begin(name, "Working locally: " + name.replace("-", " ") + "…", replace=True)
        self.busy.setText("Working locally: " + ", ".join(sorted(self._tasks)))

        from angerona.gui.action_worker import start_finite_action
        try:
            worker = start_finite_action(lambda _owner: function(), name=f"angerona-soc-{name}", finished=self._task_retired)
        except Exception as error:
            self._finish_task(name, None, "Worker could not start: " + type(error).__name__)
            return
        if worker is None:
            self._finish_task(name, None, "Finite action admission is held while Angerona stops or eight owned actions are active.")
            return
        self._task_workers[worker] = name
        if getattr(worker, "admission_error", ""):
            self._activities.finish(self._local_task_handles.pop(name, None))
            finish_loading(self._task_loading.pop(name, None))
            self.busy.setText("Action launch failed; its exact native owner is retained because retirement is unproved.")
            if name == "transfer-review":
                self.transfer_review.result.setPlainText(self.busy.text())

    def _task_retired(self):
        worker = self.sender()
        name = self._task_workers.pop(worker, None)
        if name is not None:
            self._finish_task(name, *worker.outcome)
            if name == "transfer-review":
                # Both completed and rejected files produce audit records.
                # A request held before worker admission does not.
                self.refresh_all()

    def _finish_task(self, name: str, result: object, error: str) -> None:
        self._activities.finish(self._local_task_handles.pop(name, None))
        self._tasks.discard(name)
        finish_loading(self._task_loading.pop(name, None))
        self.busy.setText(
            "Working locally: " + ", ".join(sorted(self._tasks)) if self._tasks else "")
        if name == "transfer-review":
            self.transfer_button.setEnabled(True)
            self.transfer_review.finish_review(result, error)
            return
        if error:
            notice = getattr(self, "_task_notice", None)
            if notice is None:
                notice = self._task_notice = QMessageBox(self)
                notice.setStandardButtons(QMessageBox.StandardButton.Close)
                notice.setWindowModality(Qt.WindowModality.NonModal)
                notice.setTextFormat(Qt.TextFormat.PlainText)
            notice.setWindowTitle("Local SOC action needs review")
            notice.setText(str(error)[:1600])
            notice.show()
            return
        if name == "hunt":
            self._show_hunt_result(result)
        elif name == "inventory":
            self._refresh_assets(result)
        elif name == "interop-import":
            self.interop_result.setText(
                f"Imported {result.imported} · duplicates {result.duplicates} · "
                f"skipped {result.skipped} · scanned {result.scanned}" +
                (" · bounded at the import limit" if result.truncated else "")
            )
        elif name == "osquery-snapshot":
            self.osquery_result.setText(
                f"Snapshot retained: {result['imported']} new row(s), "
                f"{result['duplicates']} duplicate(s)."
            )
        self.refresh_all()

    def refresh_all(self, *, user_requested=False) -> None:
        """Coalesce refreshes; audit verification and store reads never run on Qt."""
        if not self._refresh_paused:
            if user_requested:
                self._refresh_activity = self._activities.begin("manual-refresh", "Refreshing local SOC evidence and integrity views…")
            self._flow_reader.request(invalidate=True)

    def _prepare_flow_snapshot(self):
        service = self.service
        forge = self.detection_forge_service
        status = self.case_filter.currentData() or None
        fabric = self.fleet_center.fabric
        tenant = str(self.fleet_center.tenant_box.currentData() or "")

        def read():
            # summary performs the authoritative full audit-chain verification.
            # These detached presentation values never authorize an action.
            summary = service.summary()
            fleet, fleet_error = None, ""
            if fabric is not None and tenant:
                try:
                    fleet = fabric.dashboard_snapshot(tenant)
                except Exception as exc:
                    fleet_error = f"Local evidence unavailable: {type(exc).__name__}: {str(exc)[:160]}"
            return {
                "summary": summary,
                "cases": service.cases.list_cases(status=status),
                "evidence_counts": service.cases.evidence_counts(),
                "inventory": service.inventory_store.load(),
                "detections": service.detection_inventory(),
                "fleet": fleet, "fleet_error": fleet_error,
                "fabric": fabric, "tenant": tenant,
                "forge": forge.gate_rows(),
                "exposure": service.exposure_snapshot,
                "parity": service.capability_parity(),
                "osquery": discover_osquery(),
                "audit_records": service.audit_records(limit=500),
            }

        return read

    def _flow_snapshot_status(self, state: str) -> None:
        if state in {"current", "unavailable"}:
            self._activities.finish(self._refresh_activity)
            self._refresh_activity = None
        if state == "current":
            self.boundary.setText("● LOCAL ONLY  ·  NO REMOTE SHELL  ·  SIGNED DETECTIONS")
            self.boundary.setStyleSheet("color:#34d399")
        else:
            unavailable = state == "unavailable"
            self.boundary.setText(
                "LOCAL SOC UNAVAILABLE · Refresh to retry" if unavailable
                else "● LOCAL ONLY · UPDATING LOCAL EVIDENCE")
            self.boundary.setStyleSheet("color:#fb7185" if unavailable else "color:#fbbf24")
            self.audit_health.setText("Integrity: UNAVAILABLE" if unavailable else "Integrity: UPDATING")
            self.audit_health.setStyleSheet("color:#fbbf24;font-weight:700")
            self.deck.cards["audit"].set_metric(
                "CHECK" if unavailable else "…", 0.0,
                "verification unavailable" if unavailable else "verifying full audit chain")

    def _apply_flow_snapshot(self, result) -> None:
        if self._refresh_paused:
            return
        if (result["fabric"] is not self.fleet_center.fabric or
                result["tenant"] != str(self.fleet_center.tenant_box.currentData() or "")):
            self.refresh_all()
            return
        try:
            summary = result["summary"]
            statuses = summary["case_status"]
            total = int(summary["cases"])
            open_cases = int(statuses["open"] + statuses["investigating"])
            closed = int(statuses["resolved"] + statuses["closed"])
            self.deck.cards["cases"].set_metric(
                open_cases, closed / max(total, 1), f"{closed} completed · {total} total")
            evidence = int(summary["evidence_records"])
            self.deck.cards["evidence"].set_metric(
                evidence, min(evidence / 1000.0, 1.0), "bounded normalized records")
            audit = summary["audit"]
            audit_ok = bool(audit.get("ok", False))
            self.deck.cards["audit"].set_metric(
                "PASS" if audit_ok else "CHECK", 1.0 if audit_ok else 0.1,
                f"{audit.get('records', 0)} chained actions")
            assets = int(summary["inventory_records"])
            self.deck.cards["assets"].set_metric(
                assets, min(assets / 500.0, 1.0),
                "privacy-minimized local fields")
            detections = result["detections"]
            active = sum(item["state"] == "active" and item["trusted"] for item in detections)
            self.deck.cards["detections"].set_metric(
                active, active / max(len(detections), 1),
                f"{len(detections)} retained · signed-only active")
            self.overview_note.setText(
                f"Current local operations picture: {open_cases} active case(s), "
                f"{evidence} normalized evidence record(s), {assets} inventory record(s), "
                f"and {active} active trusted detection package(s). Audit chain: "
                f"{'verified' if audit_ok else 'requires attention'}.")
            self.audit_health.setText(
                "Integrity: VERIFIED" if audit_ok else "Integrity: CHECK REQUIRED")
            self.audit_health.setStyleSheet(
                "color:#34d399;font-weight:700" if audit_ok
                else "color:#fb7185;font-weight:700")
            self._refresh_cases(result["cases"], result["evidence_counts"])
            self._refresh_assets(result["inventory"])
            self._refresh_detections(detections)
            self.fleet_center.apply_snapshot(result["fleet"], error=result["fleet_error"])
            self.detection_forge.apply_rows(result["forge"])
            snapshot = result["exposure"]
            digest = snapshot.digest if snapshot is not None else ""
            if digest != self._aegis_digest:
                if snapshot is None:
                    self.aegis_path.clear_snapshot(
                        "no trusted local exposure provider has bound a snapshot"
                    )
                else:
                    self.aegis_path.set_snapshot(snapshot, user_requested=self._refresh_activity is not None)
                self._aegis_digest = digest
            self._refresh_parity(result["parity"], result["osquery"])
            self._refresh_audit(result["audit_records"])
            self._has_refreshed = True
        except Exception:
            self._flow_snapshot_status("unavailable")
            raise

    def _refresh_parity(self, report, osquery) -> None:
        rows = tuple(report["rows"])
        table_state = self._begin_table_refresh(self.parity_table)
        self.parity_table.setRowCount(len(rows))
        for row_index, record in enumerate(rows):
            values = (
                record["domain"], str(record["level"]).replace("-", " ").title(),
                record["angerona"], ", ".join(record["reference_projects"]),
                record["boundary"],
            )
            for column, value in enumerate(values):
                self.parity_table.setItem(
                    row_index, column, QTableWidgetItem(str(value)))
        self._finish_table_refresh(self.parity_table, table_state)
        counts = report["counts"]
        covered = counts["operational"] + counts["integrated"]
        self.parity_status.setText(
            f"{covered} of {report['domains']} domains are directly operational or "
            f"integrated locally; {counts['preview']} preview, {counts['foundation']} "
            f"foundation, {counts['external-gate']} infrastructure gate. "
            "No unqualified enterprise-parity claim is made."
        )
        self.osquery_state.setText(
            f"Ready: {osquery.name} from a known system installation."
            if osquery else
            "Optional osqueryi was not found in a known system installation. "
            "Angerona's native structured hunts remain available."
        )

    def _import_security_evidence(self) -> None:
        name, _ = QFileDialog.getOpenFileName(
            self, "Import local defensive evidence", "",
            "JSON / JSON Lines (*.json *.jsonl);;All files (*)",
        )
        if not name:
            return
        format_name = str(self.interop_format.currentData())
        self._run_task(
            "interop-import",
            lambda: self.service.import_security_evidence(Path(name), format_name),
        )

    def _review_encrypted_flows(self) -> None:
        # Capture values on Qt. Only the service and immutable paths cross to the worker.
        service = self.service
        policy, flows, tls = self.transfer_review.begin_review()
        self.transfer_button.setEnabled(False)

        def review() -> str:
            report = service.review_encrypted_flows(policy, flows, tls_path=tls)
            return _transfer_summary(report, zeek=tls is not None)

        self._run_task("transfer-review", review)

    def _run_osquery_snapshot(self) -> None:
        template_id = str(self.osquery_template.currentData() or "")
        if not template_id:
            QMessageBox.information(
                self, "osquery integration", "No template is available on this platform.")
            return
        self._run_task(
            "osquery-snapshot",
            lambda: self.service.run_osquery_snapshot(template_id),
        )

    def _selected_case_id(self) -> str:
        row = self.case_table.currentRow()
        if row < 0:
            return ""
        item = self.case_table.item(row, 0)
        return item.data(Qt.UserRole) if item else ""

    def _refresh_cases(self, cases, evidence_counts) -> None:
        selected = self._selected_case_id()
        selection_blocker = QSignalBlocker(self.case_table)
        table_state = self._begin_table_refresh(self.case_table)
        self.case_table.setRowCount(len(cases))
        self.hunt_case.clear()
        for row, case in enumerate(cases):
            evidence_count = evidence_counts.get(case.case_id, 0)
            values = (
                case.case_id[-10:], case.title, case.status, case.assignee or "—",
                _stamp(case.updated_at), str(evidence_count),
            )
            for column, value in enumerate(values):
                item = QTableWidgetItem(value)
                if column == 0:
                    item.setData(Qt.UserRole, case.case_id)
                self.case_table.setItem(row, column, item)
            self.hunt_case.addItem(f"{case.title}  [{case.status}]", case.case_id)
            if case.case_id == selected:
                self.case_table.selectRow(row)
        if cases and self.case_table.currentRow() < 0:
            self.case_table.selectRow(0)
        self._finish_table_refresh(self.case_table, table_state)
        selection_blocker.unblock()
        self._show_case_detail()

    def _create_case(self) -> None:
        title = self.case_title.text().strip()
        if not title:
            QMessageBox.information(self, "New case", "Enter a case title.")
            return
        tags = tuple(tag.strip() for tag in self.case_tags.text().split(",") if tag.strip())
        try:
            self.service.create_case(
                title, assignee=self.case_assignee.text().strip(), tags=tags)
            self.case_title.clear()
            self.case_tags.clear()
            self.refresh_all()
        except Exception as exc:
            QMessageBox.warning(self, "New case", str(exc))

    def _show_case_detail(self) -> None:
        if not self._refresh_paused:
            self._case_snapshot_status("updating")
            self._case_reader.request(invalidate=True)

    def _case_snapshot_status(self, state: str) -> None:
        if state in {"updating", "unavailable"}:
            self._case_loaded_id = ""
            for widget in (self.case_status, self.case_update_assignee,
                           self.case_legal_hold, self.case_update_button):
                widget.setEnabled(False)
        if state == "updating":
            self.case_detail.setPlainText("Updating selected case and verifying evidence custody…")
        elif state == "unavailable":
            self.case_detail.setPlainText("Selected case evidence unavailable. Refresh to retry.")

    def _prepare_case_snapshot(self):
        case_id = self._selected_case_id()
        cases = self.service.cases

        def read():
            if not case_id:
                return None
            case = cases.get_case(case_id)
            timeline = cases.timeline(case_id)
            evidence = cases.evidence(case_id)
            custody_ok = all(cases.verify_custody(item.evidence_id) for item in evidence)
            return case_id, case, timeline, evidence, custody_ok

        return read

    def _apply_case_snapshot(self, result) -> None:
        if self._refresh_paused:
            return
        if result is None:
            self.case_detail.clear()
            return
        case_id, case, timeline, evidence, custody_ok = result
        if case_id != self._selected_case_id():
            return
        try:
            lines = [
                f"{case.title}",
                f"ID: {case.case_id}",
                f"Status: {case.status}  ·  Assignee: {case.assignee or 'unassigned'}",
                f"Tags: {', '.join(case.tags) or 'none'}  ·  Legal hold: {'yes' if case.legal_hold else 'no'}",
                f"Evidence custody: {'VERIFIED' if custody_ok else 'CHECK REQUIRED'}",
                "",
                "TIMELINE",
            ]
            lines.extend(
                f"{_stamp(item.timestamp)}  [{item.kind}] {item.actor}: {item.text}"
                for item in timeline
            )
            lines.append("")
            lines.append("EVIDENCE METADATA")
            lines.extend(
                f"{item.display_name} · {item.sha256[:16]}… · {item.size} bytes · {item.privacy_class}"
                for item in evidence
            )
            self.case_detail.setPlainText("\n".join(lines))
            self.case_status.setCurrentText(case.status.title())
            self.case_update_assignee.setText(case.assignee)
            self.case_legal_hold.setChecked(case.legal_hold)
            self._case_loaded_id = case_id
            for widget in (self.case_status, self.case_update_assignee,
                           self.case_legal_hold, self.case_update_button):
                widget.setEnabled(True)
        except Exception as exc:
            self.case_detail.setPlainText(str(exc))

    def _update_case(self) -> None:
        case_id = self._selected_case_id()
        if not case_id or case_id != self._case_loaded_id:
            return
        try:
            self.service.update_case(
                case_id,
                status=self.case_status.currentText().lower(),
                assignee=self.case_update_assignee.text().strip(),
                legal_hold=self.case_legal_hold.isChecked(),
            )
            self.refresh_all()
        except Exception as exc:
            QMessageBox.warning(self, "Update case", str(exc))

    def _add_case_note(self) -> None:
        case_id = self._selected_case_id()
        note = self.case_note.text().strip()
        if not case_id or not note:
            return
        try:
            self.service.add_case_comment(case_id, note)
            self.case_note.clear()
            self.refresh_all()
        except Exception as exc:
            QMessageBox.warning(self, "Case note", str(exc))

    def _export_case(self) -> None:
        case_id = self._selected_case_id()
        if not case_id:
            return
        name, _ = QFileDialog.getSaveFileName(
            self, "Export sanitized case", f"{case_id}.json", "JSON (*.json)")
        if not name:
            return
        try:
            path = self.service.export_case(case_id, Path(name))
            QMessageBox.information(self, "Case exported", f"Saved sanitized case to:\n{path}")
        except Exception as exc:
            QMessageBox.warning(self, "Case export", str(exc))

    def _run_hunt(self) -> None:
        field = str(self.hunt_field.currentData() or "")
        value: Any = self.hunt_value.text().strip()
        if field == "severity" and value:
            try:
                value = int(value)
            except ValueError:
                QMessageBox.information(self, "Hunt", "Severity must be a number from 0 to 4.")
                return
        self._run_task(
            "hunt",
            lambda: self.service.hunt(
                field=field or None,
                operator=str(self.hunt_operator.currentData()),
                value=value,
                hours=self.hunt_hours.value(),
                limit=self.hunt_limit.value(),
            ),
        )

    def _show_hunt_result(self, result: Any) -> None:
        self._hunt_rows = tuple(result.evidence)
        table_state = self._begin_table_refresh(self.hunt_table)
        self.hunt_table.setRowCount(len(self._hunt_rows))
        for row, evidence in enumerate(self._hunt_rows):
            values = (
                _stamp(evidence.observed_at),
                _SEVERITY[int(evidence.severity)],
                evidence.module,
                evidence.category,
                evidence.activity,
                evidence.message,
                evidence.event_id,
            )
            for column, value in enumerate(values):
                item = QTableWidgetItem(str(value))
                if column == 0:
                    item.setData(Qt.UserRole, evidence)
                self.hunt_table.setItem(row, column, item)
        self._finish_table_refresh(self.hunt_table, table_state)
        self.hunt_status.setText(
            f"{len(self._hunt_rows)} match(es) · scanned {result.scanned} · "
            f"{result.elapsed_ms:.1f} ms" + (" · bounded" if result.truncated else ""))

    def _attach_hunt_evidence(self) -> None:
        row = self.hunt_table.currentRow()
        case_id = str(self.hunt_case.currentData() or "")
        item = self.hunt_table.item(row, 0) if row >= 0 else None
        evidence = item.data(Qt.UserRole) if item is not None else None
        if evidence is None or not case_id:
            QMessageBox.information(self, "Attach evidence", "Select a result and a case.")
            return
        try:
            self.service.attach_evidence(case_id, evidence)
            self.refresh_all()
        except Exception as exc:
            QMessageBox.warning(self, "Attach evidence", str(exc))

    def _collect_inventory(self) -> None:
        self._run_task("inventory", self.service.collect_inventory)

    def _refresh_assets(self, snapshot: Any | None) -> None:
        records = tuple(snapshot.records) if snapshot else ()
        table_state = self._begin_table_refresh(self.asset_table)
        self.asset_table.setRowCount(len(records))
        now = datetime.now().timestamp()
        for row, record in enumerate(records):
            values = (
                record.category.value,
                record.name,
                _plain(record.value),
                record.status.value,
                record.source,
                "fresh" if record.is_fresh(now=now) else "stale",
                record.privacy.value,
            )
            for column, value in enumerate(values):
                self.asset_table.setItem(row, column, QTableWidgetItem(value))
        self._finish_table_refresh(self.asset_table, table_state)
        self.inventory_stamp.setText(
            f"Snapshot: {_stamp(snapshot.created_at)} · {len(records)} record(s)"
            if snapshot else "No snapshot yet")

    def _stage_detection(self) -> None:
        name, _ = QFileDialog.getOpenFileName(
            self, "Stage detection package", "", "JSON (*.json)")
        if not name:
            return
        package = Path(name)
        candidates = (
            package.with_suffix(package.suffix + ".sig.json"),
            package.with_name(package.stem + ".sig.json"),
        )
        signature = next((candidate for candidate in candidates if candidate.is_file()), None)
        report = self.service.stage_detection(package, signature=signature)
        message = report.state if report.ok else "\n".join(report.errors)
        QMessageBox.information(self, "Detection stage", message)
        self.refresh_all()

    def _selected_detection(self) -> tuple[str, str]:
        row = self.detection_table.currentRow()
        if row < 0:
            return "", ""
        package = self.detection_table.item(row, 0)
        digest = self.detection_table.item(row, 1)
        return (package.text() if package else "", digest.text() if digest else "")

    def _activate_detection(self) -> None:
        package, digest = self._selected_detection()
        if not package or not digest:
            return
        answer = QMessageBox.question(
            self, "Activate detection",
            "Activate this immutable detection version? The trusted publisher "
            "signature will be checked again.",
            QMessageBox.Yes | QMessageBox.No, QMessageBox.No)
        if answer != QMessageBox.Yes:
            return
        report = self.service.activate_detection(package, digest)
        QMessageBox.information(
            self, "Detection activation",
            report.state if report.ok else "\n".join(report.errors))
        self.refresh_all()

    def _rollback_detection(self) -> None:
        package, _ = self._selected_detection()
        if not package:
            return
        report = self.service.rollback_detection(package)
        QMessageBox.information(
            self, "Detection rollback",
            report.state if report.ok else "\n".join(report.errors))
        self.refresh_all()

    def _refresh_detections(self, records) -> None:
        table_state = self._begin_table_refresh(self.detection_table)
        self.detection_table.setRowCount(len(records))
        for row, record in enumerate(records):
            values = (
                record["package_id"], record["digest"], record["state"],
                "yes" if record["trusted"] else "no",
                record["signer"] or "—", record["previous_digest"] or "—",
            )
            for column, value in enumerate(values):
                self.detection_table.setItem(row, column, QTableWidgetItem(str(value)))
        self._finish_table_refresh(self.detection_table, table_state)

    def _refresh_audit(self, records) -> None:
        # Equality is only a paint optimization over every displayed field.
        # Each snapshot above still verifies the complete authoritative ledger.
        rows = tuple(
            tuple(str(value) for value in (
                record.sequence, _stamp(record.entry.timestamp), record.entry.action,
                record.entry.target, record.entry.result, record.entry.actor_id,
                record.entry.record_id,
            ))
            for record in records
        )
        if rows == self._audit_render_rows:
            return
        table_state = self._begin_table_refresh(self.audit_table)
        self.audit_table.setRowCount(len(rows))
        for row, values in enumerate(rows):
            for column, value in enumerate(values):
                item = self.audit_table.item(row, column)
                if item is None:
                    self.audit_table.setItem(row, column, QTableWidgetItem(value))
                elif item.text() != value:
                    item.setText(value)
        self._finish_table_refresh(self.audit_table, table_state)
        self._audit_render_rows = rows

    def _export_audit(self) -> None:
        name, _ = QFileDialog.getSaveFileName(
            self, "Export append-only audit", "angerona-local-soc-audit.jsonl",
            "JSON Lines (*.jsonl)")
        if not name:
            return
        try:
            path = self.service.export_audit(Path(name))
            QMessageBox.information(self, "Audit exported", f"Saved to:\n{path}")
        except Exception as exc:
            QMessageBox.warning(self, "Audit export", str(exc))

    def showEvent(self, event) -> None:
        super().showEvent(event)
        was_paused = self._refresh_paused
        self._refresh_paused = False
        self._flow_reader.resume()
        self._case_reader.resume()
        if motion_allowed(getattr(self.service, "config", None)) and not self.deck._timer.isActive():
            self.deck._timer.start()
        if was_paused or (not self._has_refreshed and not self._flow_reader.busy):
            self.refresh_all()

    def closeEvent(self, event) -> None:
        self._activities.close()
        self.deck.stop()
        self._refresh_paused = True
        self._flow_reader.pause()
        self._case_reader.pause()
        super().closeEvent(event)


__all__ = ["FlowMetricDeck", "OperationsCenterDialog", "RadialMetricCard"]

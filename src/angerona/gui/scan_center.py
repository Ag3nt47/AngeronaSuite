"""Interactive, local-only malware and exposure scanning for Live Alerts."""
from __future__ import annotations

import json
import re
import threading
import time
from pathlib import Path
from typing import Callable

from PySide6.QtCore import QSignalBlocker, QTimer, Qt, Signal
from PySide6.QtWidgets import (
    QAbstractItemView,
    QCheckBox,
    QFileDialog,
    QFrame,
    QGridLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPlainTextEdit,
    QProgressBar,
    QPushButton,
    QScrollArea,
    QSizePolicy,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from angerona.core.automatic_scan import (
    COMPONENT_SECONDS, COOLDOWN_SECONDS, MAX_CANDIDATES, eligible_alert,
)
from angerona.gui.animations import begin_loading, finish_loading, update_loading


_AUTO_PATH_LIMITS = {
    "max_files": 64, "max_total_bytes": 16 * 1024 * 1024,
    "max_file_bytes": 4 * 1024 * 1024, "max_directory_entries": 512,
    "max_directories": 64,
}


def _auto_path_candidate(raw: str) -> Path | None:
    """Check selection syntax without touching a drive on the UI thread."""
    if (not raw or raw != raw.strip() or len(raw) > 4096 or "\x00" in raw
            or raw.replace("\\", "/").startswith("//")):
        return None
    path = Path(raw)
    if (not path.is_absolute() or path == Path(path.anchor)
            or ".." in path.parts or any(":" in part for part in path.parts[1:])):
        return None
    return path


def _emit_if_accepting(owner, signal_name: str, *args) -> bool:
    """Drop late Python-worker results after the owning Qt panel closes."""
    try:
        if not bool(getattr(owner, "_accept_async_results", False)):
            return False
        getattr(owner, signal_name).emit(*args)
        return True
    except RuntimeError:
        # Shiboken raises when the C++ QObject was already deleted. A completed
        # scan has no UI consumer at that point, so this is normal cancellation.
        return False


def _case_scan_summary(data) -> tuple[str, int]:
    """Reduce this attempt to a bounded outcome without carrying evidence or paths."""
    if type(data) is not dict:
        return "unknown", 0
    raw = data.get("status")
    status = raw.casefold() if type(raw) is str and len(raw) <= 24 else "unknown"
    if status not in {"completed", "limited", "partial", "unsupported", "rejected",
                      "error", "cancelled", "failed", "unknown"}:
        status = "unknown"
    findings = data.get("findings", [])
    count = len(findings) if type(findings) in (list, tuple) else 0
    if status == "completed":
        components = data.get("components", ())
        if (type(components) not in (list, tuple) or len(components) > 2
                or type(findings) not in (list, tuple) or count > 1_000_000):
            return "partial", min(count, 1_000_000)
        for component in (data, *components):
            if (type(component) is not dict or component.get("errors")
                    or component.get("coverage_incomplete") or component.get("coverage_gaps")
                    or component.get("supported") is False or component.get("executed") is False
                    or component is not data and component.get("status") != "completed"):
                status = "partial"
                break
            metrics = component.get("metrics", {})
            if type(metrics) is not dict or any(metrics.get(key) for key in (
                "signature_files_incomplete", "unreadable_files", "oversize_files_skipped",
                "budget_skips", "unsafe_scope_skips", "unreadable_traversal_entries",
                "traversal_limit_reason", "signature_failures",
            )):
                status = "partial"
                break
    return status, min(count, 1_000_000)


def _manual_scan_report(data, *, cancelled: bool) -> tuple[dict, int]:
    """Settle one outcome for the screen, export and any linked case."""
    status, count = _case_scan_summary(data)
    if cancelled:
        status = "cancelled"
    report = dict(data) if type(data) is dict else {}
    if "status" in report and report["status"] != status:
        # Preserve provider evidence, including each component's own outcome.
        report["scanner_status"] = report["status"]
        summary = report.get("summary")
        if type(summary) is dict and "aggregate_status" in summary:
            report["summary"] = {**summary, "aggregate_status": status}
    report["status"] = status
    if type(report.get("findings")) is tuple:
        report["findings"] = list(report["findings"])
    return report, count


class ScanCenterPanel(QFrame):
    """Run bounded scans off the GUI thread and render redacted findings."""

    result_ready = Signal(object)
    progress_ready = Signal(object)
    error_ready = Signal(str, str)
    auto_started = Signal(object)
    auto_finished = Signal(object, object)
    _case_scan_finished = Signal(object, bool)

    def __init__(self, *, bus=None, config=None, manager=None, parent=None) -> None:
        super().__init__(parent)
        self.setObjectName("Panel")
        self.bus = bus
        self._config = config
        self._manager = manager
        self._pending_case_scan = None
        self._active_case_scan = None
        self._case_scan_finished.connect(self._case_scan_notice)
        self._busy = False
        self._cancellation = None
        self._result: dict[str, object] | None = None
        self.last_attempt_state = "unavailable"
        self._last_progress_message = ""
        self._accept_async_results = True
        self._worker_thread: threading.Thread | None = None
        self._loading_token: str | None = None
        self.result_ready.connect(self._apply_result)
        self.progress_ready.connect(self._apply_progress)
        self.error_ready.connect(self._apply_error)

        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.setSpacing(0)
        self._scroll = QScrollArea()
        self._scroll.setObjectName("ScanCenterScroll")
        self._scroll.setFrameShape(QFrame.Shape.NoFrame)
        self._scroll.setWidgetResizable(True)
        self._scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self._content = QWidget()
        self._content.setObjectName("ScanCenterContent")
        self._content.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Preferred)
        self._scroll.setWidget(self._content)
        outer.addWidget(self._scroll)

        root = QVBoxLayout(self._content)
        root.setContentsMargins(14, 12, 14, 14)
        root.setSpacing(8)
        self._title = QLabel("🛡  Angerona Scan Center")
        self._title.setStyleSheet("font-size:15px; font-weight:800; color:#e0f2fe;")
        root.addWidget(self._title)
        self._scope = QLabel(
            "Scan this computer for malware indicators and risky exposure. Angerona "
            "uses bounded local checks and can ask Microsoft Defender to scan on Windows. "
            "It never scans arbitrary remote devices from this panel."
        )
        self._scope.setWordWrap(True)
        self._scope.setSizePolicy(QSizePolicy.Policy.Preferred, QSizePolicy.Policy.Minimum)
        self._scope.setStyleSheet("color:#9fb3c8;")
        root.addWidget(self._scope)

        self._case_card = QFrame()
        self._case_card.setObjectName("Card")
        case_layout = QVBoxLayout(self._case_card)
        self._case_notice = QLabel()
        self._case_notice.setWordWrap(True)
        self._case_notice.setTextFormat(Qt.TextFormat.PlainText)
        case_layout.addWidget(self._case_notice)
        self._cancel_case_link = QPushButton("Cancel case link")
        self._cancel_case_link.clicked.connect(self._dismiss_case_scan)
        case_layout.addWidget(self._cancel_case_link, 0, Qt.AlignLeft)
        self._case_card.hide()
        root.addWidget(self._case_card)

        target = QFrame()
        target.setObjectName("Card")
        self._target_layout = QGridLayout(target)
        self._target_layout.setHorizontalSpacing(8)
        self._target_layout.setVerticalSpacing(6)
        self._target_label = QLabel("Folder or drive")
        self.path_edit = QLineEdit(str(Path.home() / "Downloads"))
        self.path_edit.setMinimumHeight(36)
        self.path_edit.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)
        self._browse_button = QPushButton("Browse…")
        self._browse_button.setMinimumHeight(36)
        self._browse_button.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)
        self._browse_button.clicked.connect(self._browse)
        self.include_defender = QCheckBox(
            "Also request a Microsoft Defender custom scan (Windows only)"
        )
        self.include_defender.setMinimumHeight(30)
        self.include_defender.setToolTip(
            "Optionally ask Microsoft Defender to scan the selected local folder or drive."
        )
        self._setup_auto_scan(root)
        root.addWidget(target)

        self._actions_layout = QGridLayout()
        self._actions_layout.setHorizontalSpacing(8)
        self._actions_layout.setVerticalSpacing(7)
        self.path_scan_button = QPushButton("📁  Scan selected folder / drive")
        self.path_scan_button.clicked.connect(self._scan_selected_path)
        self.quick_scan_button = QPushButton("⚡  Microsoft Defender quick scan")
        self.quick_scan_button.clicked.connect(self._defender_quick_scan)
        self.ports_button = QPushButton("🎐  Audit local listening ports")
        self.ports_button.clicked.connect(self._audit_ports)
        self.network_button = QPushButton("📡  Review local network posture")
        self.network_button.clicked.connect(self._audit_network)
        self.stop_button = QPushButton("■  Stop scan")
        self.stop_button.setEnabled(False)
        self.stop_button.clicked.connect(self._cancel)
        self._action_buttons = (
            self.path_scan_button,
            self.quick_scan_button,
            self.ports_button,
            self.network_button,
            self.stop_button,
        )
        self._full_button_text = (
            "📁  Scan selected folder / drive",
            "⚡  Microsoft Defender quick scan",
            "🎐  Audit local listening ports",
            "📡  Review local network posture",
            "■  Stop scan",
        )
        self._compact_button_text = (
            "📁  Scan folder / drive",
            "⚡  Defender quick scan",
            "🎐  Listening ports",
            "📡  Network posture",
            "■  Stop scan",
        )
        for button, full_text in zip(self._action_buttons, self._full_button_text):
            button.setMinimumHeight(40)
            button.setMinimumWidth(0)
            button.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)
            button.setToolTip(full_text)
        root.addLayout(self._actions_layout)

        self._status_layout = QGridLayout()
        self._status_layout.setHorizontalSpacing(10)
        self._status_layout.setVerticalSpacing(5)
        self.status = QLabel("Ready · no scan is running")
        self.status.setWordWrap(True)
        self.status.setMinimumHeight(28)
        self.status.setStyleSheet("color:#94a3b8;")
        self.progress = QProgressBar()
        self.progress.setMinimumHeight(30)
        self.progress.setRange(0, 100)
        self.progress.setValue(0)
        self.progress.setFormat("Ready")
        root.addLayout(self._status_layout)

        self.findings = QTableWidget(0, 5)
        self.findings.setHorizontalHeaderLabels(
            ["Severity", "Finding", "Redacted evidence", "Solution", "Patch guidance"]
        )
        self.findings.setEditTriggers(QTableWidget.NoEditTriggers)
        self.findings.setSelectionBehavior(QTableWidget.SelectRows)
        self.findings.setWordWrap(True)
        self.findings.setMinimumHeight(150)
        self.findings.setHorizontalScrollMode(QAbstractItemView.ScrollMode.ScrollPerPixel)
        self.findings.setSortingEnabled(True)
        self.findings.cellDoubleClicked.connect(self._show_finding_detail)
        header = self.findings.horizontalHeader()
        header.setMinimumSectionSize(78)
        header.setSectionResizeMode(0, QHeaderView.ResizeToContents)
        for column in range(1, 5):
            header.setSectionResizeMode(column, QHeaderView.Stretch)
        root.addWidget(self.findings, 1)

        self._footer_layout = QGridLayout()
        self._footer_layout.setHorizontalSpacing(8)
        self._footer_layout.setVerticalSpacing(6)
        self.log = QPlainTextEdit()
        self.log.setReadOnly(True)
        self.log.document().setMaximumBlockCount(1000)
        self.log.setMinimumHeight(64)
        self.log.setMaximumHeight(110)
        self.export_button = QPushButton("📤  Export report")
        self.export_button.setMinimumHeight(40)
        self.export_button.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)
        self.export_button.clicked.connect(self._export)
        root.addLayout(self._footer_layout)

        self._responsive_mode: tuple[bool, str, bool, bool] | None = None
        self._apply_responsive_layout(self.width())

    @staticmethod
    def _remove_widgets(layout: QGridLayout, widgets: tuple[QWidget, ...]) -> None:
        for widget in widgets:
            layout.removeWidget(widget)

    def _apply_responsive_layout(self, width: int) -> None:
        """Reflow controls instead of compressing text below its useful size."""
        compact_text = width < 430
        action_mode = "wide" if width >= 1080 else "two" if width >= 620 else "one"
        status_inline = width >= 700
        footer_inline = width >= 650
        mode = (compact_text, action_mode, status_inline, footer_inline)
        if mode == self._responsive_mode:
            return
        self._responsive_mode = mode

        labels = self._compact_button_text if compact_text else self._full_button_text
        for button, label in zip(self._action_buttons, labels):
            button.setText(label)
        self.include_defender.setText(
            "Also run Microsoft Defender (Windows)"
            if compact_text
            else "Also request a Microsoft Defender custom scan (Windows only)"
        )

        target_widgets = (
            self._target_label,
            self.path_edit,
            self._browse_button,
            self.include_defender,
        )
        self._remove_widgets(self._target_layout, target_widgets)
        for column in range(3):
            self._target_layout.setColumnStretch(column, 0)
        if width >= 860:
            self._target_layout.addWidget(self._target_label, 0, 0)
            self._target_layout.addWidget(self.path_edit, 0, 1)
            self._target_layout.addWidget(self._browse_button, 0, 2)
            self._target_layout.addWidget(self.include_defender, 1, 1, 1, 2)
            self._target_layout.setColumnStretch(1, 1)
        elif width >= 520:
            self._target_layout.addWidget(self._target_label, 0, 0, 1, 2)
            self._target_layout.addWidget(self.path_edit, 1, 0)
            self._target_layout.addWidget(self._browse_button, 1, 1)
            self._target_layout.addWidget(self.include_defender, 2, 0, 1, 2)
            self._target_layout.setColumnStretch(0, 1)
        else:
            self._target_layout.addWidget(self._target_label, 0, 0)
            self._target_layout.addWidget(self.path_edit, 1, 0)
            self._target_layout.addWidget(self._browse_button, 2, 0)
            self._target_layout.addWidget(self.include_defender, 3, 0)
            self._target_layout.setColumnStretch(0, 1)

        self._remove_widgets(self._actions_layout, self._action_buttons)
        self.stop_button.setMinimumHeight(87 if action_mode == "wide" else 40)
        for column in range(3):
            self._actions_layout.setColumnStretch(column, 0)
        if action_mode == "wide":
            self._actions_layout.addWidget(self.path_scan_button, 0, 0)
            self._actions_layout.addWidget(self.quick_scan_button, 0, 1)
            self._actions_layout.addWidget(self.ports_button, 1, 0)
            self._actions_layout.addWidget(self.network_button, 1, 1)
            self._actions_layout.addWidget(self.stop_button, 0, 2, 2, 1)
            for column in range(3):
                self._actions_layout.setColumnStretch(column, 1)
        elif action_mode == "two":
            self._actions_layout.addWidget(self.path_scan_button, 0, 0)
            self._actions_layout.addWidget(self.quick_scan_button, 0, 1)
            self._actions_layout.addWidget(self.ports_button, 1, 0)
            self._actions_layout.addWidget(self.network_button, 1, 1)
            self._actions_layout.addWidget(self.stop_button, 2, 0, 1, 2)
            self._actions_layout.setColumnStretch(0, 1)
            self._actions_layout.setColumnStretch(1, 1)
        else:
            for row, button in enumerate(self._action_buttons):
                self._actions_layout.addWidget(button, row, 0)
            self._actions_layout.setColumnStretch(0, 1)

        self._remove_widgets(self._status_layout, (self.status, self.progress))
        if status_inline:
            self._status_layout.addWidget(self.status, 0, 0)
            self._status_layout.addWidget(self.progress, 0, 1)
            self._status_layout.setColumnStretch(0, 1)
            self._status_layout.setColumnStretch(1, 1)
        else:
            self._status_layout.addWidget(self.status, 0, 0)
            self._status_layout.addWidget(self.progress, 1, 0)
            self._status_layout.setColumnStretch(0, 1)
            self._status_layout.setColumnStretch(1, 0)

        self._remove_widgets(self._footer_layout, (self.log, self.export_button))
        if footer_inline:
            self._footer_layout.addWidget(self.log, 0, 0)
            self._footer_layout.addWidget(self.export_button, 0, 1)
            self._footer_layout.setColumnStretch(0, 1)
            self._footer_layout.setColumnStretch(1, 0)
        else:
            self._footer_layout.addWidget(self.log, 0, 0)
            self._footer_layout.addWidget(self.export_button, 1, 0)
            self._footer_layout.setColumnStretch(0, 1)
            self._footer_layout.setColumnStretch(1, 0)

        header = self.findings.horizontalHeader()
        if width >= 900:
            header.setSectionResizeMode(0, QHeaderView.ResizeToContents)
            for column in range(1, 5):
                header.setSectionResizeMode(column, QHeaderView.Stretch)
        else:
            widths = (88, 190, 220, 210, 210)
            for column, column_width in enumerate(widths):
                header.setSectionResizeMode(column, QHeaderView.Interactive)
                self.findings.setColumnWidth(column, column_width)

        min_height = 540 if action_mode == "wide" else 660 if action_mode == "two" else 820
        self._content.setMinimumHeight(min_height + 210)
        self._content.updateGeometry()

    def resizeEvent(self, event) -> None:
        super().resizeEvent(event)
        self._apply_responsive_layout(event.size().width())

    def _setup_auto_scan(self, root: QVBoxLayout) -> None:
        self._auto_result: dict | None = None
        self._auto_target: Path | None = None
        self._auto_cancellation = None
        self._auto_worker_thread: threading.Thread | None = None
        self._auto_next_time = 0.0
        self._auto_closed = False
        self._auto_revision = 0
        self._auto_timer = QTimer(self)
        self._auto_timer.setInterval(3000)
        self._auto_timer.timeout.connect(self._poll_auto_scan)
        self.auto_started.connect(self._on_auto_started)
        self.auto_finished.connect(self._on_auto_finished)

        card = QFrame()
        card.setObjectName("Card")
        layout = QVBoxLayout(card)
        self.auto_scan_checkbox = QCheckBox("Auto-scan on verified alerts")
        layout.addWidget(self.auto_scan_checkbox)
        scope = QLabel(
            "After a local High or Critical active alert, review listeners and network "
            "settings at most once every five minutes. No Defender, probes or "
            "changes. Turn off to cancel. Manual scans take priority."
        )
        scope.setWordWrap(True)
        layout.addWidget(scope)
        self.auto_path_checkbox = QCheckBox("Include selected path this session")
        self.auto_path_checkbox.setToolTip(
            "Enable auto-scan and choose an absolute local path below. Drive roots are excluded."
        )
        self.auto_path_checkbox.toggled.connect(self._toggle_auto_path)
        self.path_edit.textChanged.connect(self._auto_path_changed)
        layout.addWidget(self.auto_path_checkbox)
        file_scope = QLabel(
            "Optional signature check of the local path below. Up to 64 files, "
            "4 MiB each, 16 MiB total. Changing the path clears this choice."
        )
        file_scope.setWordWrap(True)
        layout.addWidget(file_scope)
        self.auto_scan_status = QLabel()
        self.auto_scan_status.setWordWrap(True)
        self.auto_scan_status.setTextFormat(Qt.TextFormat.PlainText)
        layout.addWidget(self.auto_scan_status)
        self.auto_report_button = QPushButton("View latest auto-scan")
        self.auto_report_button.setEnabled(False)
        self.auto_report_button.clicked.connect(self._show_automatic_report)
        layout.addWidget(self.auto_report_button)
        root.addWidget(card)

        self.auto_scan_checkbox.toggled.connect(self._toggle_auto_scan)
        self.refresh_auto_scan_setting()

    def refresh_auto_scan_setting(self) -> None:
        """Apply consent saved by the separate full setup wizard."""
        if self._auto_closed:
            return
        available = bool(
            self._config is not None and self._manager is not None
            and not getattr(self._config, "settings_degraded", False)
            and getattr(self.bus, "integrity_enabled", False) is True
        )
        self.auto_scan_checkbox.setEnabled(available)
        enabled = available and getattr(self._config, "auto_scan_on_alert", False) is True
        with QSignalBlocker(self.auto_scan_checkbox):
            self.auto_scan_checkbox.setChecked(enabled)
        if enabled:
            if not self._auto_timer.isActive():
                # Ignore alerts that arrived before the operator opted in.
                self._auto_revision = self.bus.priority_revision()
                self._auto_timer.start()
                self._refresh_auto_status()
        else:
            self._auto_timer.stop()
            self.auto_path_checkbox.setChecked(False)
            if self.auto_scan_busy:
                self._auto_cancellation.cancel()
            self.auto_scan_status.setText("Off" if available else "Unavailable in this session")
        self._update_auto_path_availability()

    def _update_auto_path_availability(self) -> None:
        valid = _auto_path_candidate(self.path_edit.text()) is not None
        self.auto_path_checkbox.setEnabled(self._auto_timer.isActive() and valid)

    def _auto_path_changed(self) -> None:
        self.auto_path_checkbox.setChecked(False)
        self._update_auto_path_availability()

    def _toggle_auto_path(self, enabled: bool) -> None:
        if enabled and self._auto_timer.isActive():
            self._auto_target = _auto_path_candidate(self.path_edit.text())
            if self._auto_target is not None:
                # Do not add files to work triggered before this specific opt-in.
                self._auto_revision = self.bus.priority_revision()
                return
        if self._auto_target is not None and self.auto_scan_busy:
            self._auto_cancellation.cancel()
        self._auto_target = None
        self.auto_path_checkbox.setChecked(False)

    @property
    def auto_scan_busy(self) -> bool:
        return self._auto_cancellation is not None

    def _toggle_auto_scan(self, enabled: bool) -> None:
        if self._auto_closed or self._config is None:
            return
        self._config.auto_scan_on_alert = enabled
        if not enabled:
            self.refresh_auto_scan_setting()
        try:
            self._config.save()
        except Exception:
            self._config.auto_scan_on_alert = False
            self.refresh_auto_scan_setting()
            self.auto_scan_status.setText("Off for this session. Could not save the setting.")
            return
        if enabled:
            self.refresh_auto_scan_setting()

    def _refresh_auto_status(self) -> None:
        remaining = int(self._auto_next_time - time.monotonic())
        state = f"Cooldown · {remaining}s left" if remaining > 0 else "Waiting for a verified alert"
        if self._auto_result is not None:
            count = len(self._auto_result.get("findings", []))
            state += f" · Latest review {self._auto_result['status']} · {count} findings"
            components = self._auto_result["components"]
            if len(components) == 3:
                state += f" · File check {components[2]['status']}"
        if self.auto_scan_status.text() != state:
            self.auto_scan_status.setText(state)

    def _poll_auto_scan(self) -> None:
        if self._auto_closed or not self._auto_timer.isActive():
            return
        previous, self._auto_revision = self._auto_revision, self.bus.priority_revision()
        if (self._config.auto_scan_on_alert is not True
                or getattr(self._config, "settings_degraded", False)):
            self.refresh_auto_scan_setting()
            return
        if self._manager.ugcap_paused:
            if self.auto_scan_busy:
                self._auto_cancellation.cancel()
            self.auto_scan_status.setText("Automatic review paused")
            return
        if self.auto_scan_busy:
            return
        self._refresh_auto_status()
        if (self._busy or previous == self._auto_revision
                or time.monotonic() < self._auto_next_time
                or getattr(getattr(self._manager, "_curated_tools_controller", None), "_busy", False)):
            return

        from angerona.core.security_scan_center import ScanCancellationToken

        token = self._auto_cancellation = ScanCancellationToken()
        cursor = max(previous, self._auto_revision - MAX_CANDIDATES)
        self._auto_worker_thread = threading.Thread(
            target=self._run_auto_scan, args=(cursor, token, self._auto_target),
            name="AngeronaAutomaticReview", daemon=True,
        )
        try:
            self._auto_worker_thread.start()
        except RuntimeError:
            self._auto_worker_thread = None
            self._auto_cancellation = None
            self.auto_scan_status.setText("Could not start the automatic review worker.")

    def _run_auto_scan(self, cursor, token, target: Path | None) -> None:
        from angerona.core.security_scan_center import SecurityScanCenter

        report = None
        started = False
        try:
            _, records, _ = self.bus.priority_records_since(cursor)
            for revision, event in records[:MAX_CANDIDATES]:
                if token.cancelled:
                    return
                if eligible_alert(self.bus, self._manager, revision, event):
                    break
            else:
                return
            if token.cancelled or self._manager.ugcap_paused:
                return
            started = _emit_if_accepting(self, "auto_started", token)
            if not started:
                return
            service = SecurityScanCenter(
                max_duration_seconds=COMPONENT_SECONDS,
                **(_AUTO_PATH_LIMITS if target is not None else {}),
            )
            listeners = service.audit_listening_exposure(cancellation=token)
            if token.cancelled or self._manager.ugcap_paused:
                token.cancel()
                return
            posture = service.summarize_network_posture(cancellation=token)
            if token.cancelled or self._manager.ugcap_paused:
                token.cancel()
                return
            if target is None:
                report = self._merge_scan_results(listeners, posture)
            else:
                files = self._scan_auto_path(service, target, token)
                report = self._merge_scan_results(listeners, posture, files)
            report["operation"] = "automatic_local_review"
        except Exception:
            if not started:
                return
            report = {
                "operation": "automatic_local_review", "status": "error",
                "errors": ["Automatic review failed."], "summary": {},
                "findings": [], "components": [],
            }
        finally:
            _emit_if_accepting(self, "auto_finished", token, report)

    @staticmethod
    def _scan_auto_path(service, target: Path, token):
        """Use only the operator's session selection and the read-only scanner."""
        try:
            from angerona.core.spyware_artifact_scan import _is_local_root

            # Reject mapped Windows drives before target I/O. scan_path also
            # enforces live USB approval, canonical mount checks and link guards.
            if not _is_local_root(target) or service._remote_mount(target):
                return {
                    "operation": "local_path_scan", "status": "rejected",
                    "supported": True, "executed": False,
                    "summary": "The selected path must be on a local drive.",
                    "errors": ["invalid-local-scope"], "findings": [],
                }
            if not token.cancelled:
                return service.scan_path(target, cancellation=token)
        except Exception:
            return {
                "operation": "local_path_scan", "status": "error",
                "summary": "The local signature check could not finish.",
                "errors": ["local-file-review-failed"], "findings": [],
            }
        return {"operation": "local_path_scan", "status": "cancelled", "findings": []}

    def _on_auto_started(self, token) -> None:
        if token is self._auto_cancellation and not self._auto_closed:
            self._auto_next_time = time.monotonic() + COOLDOWN_SECONDS
            self._auto_result = None
            self.auto_report_button.setEnabled(False)
            if not token.cancelled:
                scope = "listeners and network settings"
                if self._auto_target is not None:
                    scope += " and checking file signatures"
                self.auto_scan_status.setText(f"Reviewing local {scope}…")

    def _on_auto_finished(self, token, report) -> None:
        if token is not self._auto_cancellation:
            return
        self._auto_cancellation = self._auto_worker_thread = None
        if self._auto_closed or not self._auto_timer.isActive():
            return
        if token.cancelled:
            self.auto_scan_status.setText("Automatic review cancelled")
            return
        if report is not None:
            self._auto_result = report
            self.auto_report_button.setEnabled(True)
        self._refresh_auto_status()

    def _show_automatic_report(self) -> None:
        if self._auto_result is None:
            return
        dialog = QMessageBox(self)
        dialog.setWindowTitle("Latest automatic review")
        dialog.setTextFormat(Qt.TextFormat.PlainText)
        dialog.setText(f"Automatic review · {self._auto_result['status']}")
        labels = ("Listeners", "Network settings", "File signatures")
        summaries = [f"{label} · {item['status']} · {item.get('summary', '')}"
                     for label, item in zip(labels, self._auto_result["components"])]
        dialog.setInformativeText("\n".join(summaries + self._auto_result["errors"]))
        lines = []
        for item in self._auto_result["findings"]:
            lines.append(f"{item.get('severity', '').upper()} · {item.get('title', '')}")
            lines.extend(item.get("evidence", []))
            lines.extend(item.get("remediation", []))
            lines.append("")
        if lines:
            dialog.setDetailedText("\n".join(lines))
        dialog.exec()

    def shutdown_auto_scan(self) -> None:
        self._auto_closed = True
        self._auto_timer.stop()
        self.auto_path_checkbox.setChecked(False)
        if self.auto_scan_busy:
            self._auto_cancellation.cancel()

    def _service(self):
        from angerona.core.security_scan_center import SecurityScanCenter

        return SecurityScanCenter()

    def _browse(self) -> None:
        selected = QFileDialog.getExistingDirectory(
            self, "Select a local folder or drive", self.path_edit.text()
        )
        if selected:
            self.path_edit.setText(selected)

    def _confirm_defender(self, target: str, *, custom: bool) -> bool:
        action_note = (
            "This custom scan disables automatic remediation; review findings before "
            "any separate containment action."
            if custom
            else "Microsoft Defender may apply the threat actions configured in Windows "
            "Security during a quick scan."
        )
        return QMessageBox.question(
            self,
            "Run Microsoft Defender",
            "Angerona will ask the installed Microsoft Defender engine to scan "
            f"{target}. {action_note} Continue?",
            QMessageBox.Yes | QMessageBox.No,
            QMessageBox.No,
        ) == QMessageBox.Yes

    def _current_case_controller(self, case_id):
        if type(case_id) is not str or not re.fullmatch(r"[0-9a-f]{32}", case_id):
            return None
        try:
            controller = getattr(self._manager, "_breach_state_controller", None)
            snapshot = controller.snapshot()
            if (snapshot.active is True and snapshot.case_id == case_id
                    and "Case" in dict(snapshot.details)
                    and callable(getattr(controller, "record_case_scan", None))):
                return controller
        except Exception:
            pass
        return None

    def _show_case_notice(self, message, *, button="Dismiss"):
        self._case_notice.setText(message)
        self._cancel_case_link.setText(button)
        self._cancel_case_link.setVisible(bool(button))
        self._case_card.show()

    def prepare_case_rescan(self, case_id: str) -> bool:
        """Reserve only the next operator-started folder scan, never an existing report."""
        if not self._accept_async_results:
            return False
        self._scroll.verticalScrollBar().setValue(0)
        if self._active_case_scan is not None:
            self._show_case_notice("A case scan is running. Wait for its result before linking another.", button="")
            return False
        controller = self._current_case_controller(case_id)
        if controller is None:
            self._pending_case_scan = None
            self._show_case_notice("Case unavailable. No scan was started or linked.")
            return False
        self._pending_case_scan = (controller, case_id)
        self._show_case_notice(
            f"Case {case_id[:8]} · Choose a local folder and start a fresh folder scan. "
            "Only its status and finding count will be queued for the case.",
            button="Cancel case link",
        )
        return True

    def _dismiss_case_scan(self):
        self._pending_case_scan = None
        self._case_card.hide()

    def _record_case_scan(self, request, status, count):
        controller, case_id = request
        try:
            queued = controller.record_case_scan(case_id, status, count) is True
        except Exception:
            queued = False
        _emit_if_accepting(self, "_case_scan_finished", request, queued)

    def _case_scan_notice(self, request, queued):
        if not self._accept_async_results or request is not self._active_case_scan:
            return
        self._active_case_scan = None
        self._show_case_notice(
            "Scan summary queued. Review the case timeline to confirm it was recorded."
            if queued else "Scan summary not recorded. Reopen the current case to retry."
        )

    def _scan_selected_path(self) -> None:
        request = self._pending_case_scan
        raw = self.path_edit.text().strip()
        target = Path(raw).expanduser()
        if request is not None and (not raw or not target.is_absolute()
                                    or raw.replace("\\", "/").startswith("//")
                                    or not target.is_dir()):
            QMessageBox.information(self, "Scan Center", "Choose an existing local folder for the case.")
            return
        if not target.exists():
            QMessageBox.information(self, "Scan Center", "Choose an existing local folder.")
            return
        use_defender = self.include_defender.isChecked()
        if use_defender and not self._confirm_defender(str(target), custom=True):
            return

        def run(service, cancellation, progress):
            local_result = service.scan_path(
                target, cancellation=cancellation, progress=progress
            )
            if use_defender and not cancellation.cancelled:
                defender_result = service.run_microsoft_defender_scan(
                    target,
                    execute=True,
                    cancellation=cancellation,
                    progress=progress,
                )
                return self._merge_scan_results(local_result, defender_result)
            return local_result

        # The Defender confirmation can run a nested event loop. Do not
        # transfer a decision to a replacement request or a cancelled link.
        if request is self._pending_case_scan:
            self._start("Scanning selected folder / drive", run, case_request=request)

    def _defender_quick_scan(self) -> None:
        if not self._confirm_defender("this computer (quick scan)", custom=False):
            return
        self._start(
            "Microsoft Defender quick scan",
            lambda service, cancellation, progress: service.run_microsoft_defender_scan(
                execute=True,
                quick=True,
                cancellation=cancellation,
                progress=progress,
            ),
        )

    def _audit_ports(self) -> None:
        self._start(
            "Auditing local listening ports",
            lambda service, cancellation, progress: service.audit_listening_exposure(
                cancellation=cancellation, progress=progress
            ),
        )

    def _audit_network(self) -> None:
        self._start(
            "Reviewing local network posture",
            lambda service, cancellation, progress: service.summarize_network_posture(
                cancellation=cancellation, progress=progress
            ),
        )

    @staticmethod
    def _merge_scan_results(first, second, *additional) -> dict[str, object]:
        components = [
            result.to_dict() if hasattr(result, "to_dict") else dict(result)
            for result in (first, second, *additional)
        ]
        findings = [
            finding for item in components for finding in item.get("findings", [])
        ][:256 * len(components)]
        statuses = [str(item.get("status", "error")).casefold() for item in components]
        if all(status == "completed" for status in statuses):
            aggregate_status = "completed"
        elif "cancelled" in statuses:
            aggregate_status = "cancelled"
        elif any(status in {"error", "timeout"} for status in statuses):
            aggregate_status = "error"
        elif all(status == "unsupported" for status in statuses):
            aggregate_status = "unsupported"
        elif all(status == "rejected" for status in statuses):
            aggregate_status = "rejected"
        elif all(status in {"completed", "limited"} for status in statuses):
            aggregate_status = "limited"
        else:
            aggregate_status = "partial"
        component_errors: list[str] = []
        component_statuses: list[dict[str, object]] = []
        for position, item in enumerate(components, start=1):
            operation = str(item.get("operation") or f"scanner-{position}")[:80]
            status = str(item.get("status") or "error").casefold()[:24]
            raw_errors = item.get("errors", [])
            errors = raw_errors if isinstance(raw_errors, list) else []
            bounded_errors = [str(error)[:200] for error in errors[:16]]
            if status != "completed" and not bounded_errors:
                bounded_errors.append(f"component-status:{status}")
            component_errors.extend(
                f"{operation}:{error}"[:300] for error in bounded_errors
            )
            component_statuses.append(
                {
                    "operation": operation,
                    "status": status,
                    "supported": bool(item.get("supported", False)),
                    "executed": bool(item.get("executed", False)),
                    "errors": bounded_errors,
                }
            )
        merged = {
            "operation": "combined_scan",
            "status": aggregate_status,
            "supported": all(bool(item.get("supported", False)) for item in components),
            "executed": any(bool(item.get("executed", False)) for item in components),
            "errors": component_errors[:32],
        }
        merged["findings"] = findings
        merged["components"] = components
        merged["summary"] = {
            "finding_count": len(findings),
            "requested_components": len(components),
            "completed_components": statuses.count("completed"),
            "aggregate_status": aggregate_status,
            "component_statuses": component_statuses,
        }
        return merged

    def _start(self, label: str, operation: Callable, *, case_request=None) -> None:
        if self._busy:
            QMessageBox.information(self, "Scan Center", "A scan is already running.")
            return
        if case_request is not None:
            if case_request is not self._pending_case_scan:
                return
            self._pending_case_scan = None
            controller, case_id = case_request
            if self._current_case_controller(case_id) is not controller:
                self._show_case_notice("Case changed or unavailable. No scan was started or linked.")
                return
            self._active_case_scan = case_request
            self._show_case_notice(f"Case {case_id[:8]} · Waiting for this folder scan to finish.", button="")
        # Keep the previous report exportable only until the next accepted attempt.
        self._result = None
        self.findings.setRowCount(0)
        self.last_attempt_state = "running"
        try:
            from angerona.core.security_scan_center import ScanCancellationToken

            cancellation = ScanCancellationToken()
        except Exception as exc:
            if case_request is not None:
                self._record_case_scan(case_request, "failed", 0)
            self._apply_error(str(exc))
            return
        if self.auto_scan_busy:
            self._auto_cancellation.cancel()
        self._busy = True
        self._cancellation = cancellation
        self.stop_button.setEnabled(True)
        self.status.setText(label + "…")
        self.progress.setRange(0, 0)
        self.progress.setFormat("Working…")
        self._last_progress_message = ""
        self.log.setPlainText(label + " started.")
        self._loading_token = begin_loading(label + "…")

        def progress(payload) -> None:
            data = payload.to_dict() if hasattr(payload, "to_dict") else payload
            _emit_if_accepting(self, "progress_ready", data)

        def worker() -> None:
            # This closure alone owns its case link. Generic UI results, past
            # reports and automatic reviews cannot contribute a case summary.
            status, count = "failed", 0
            try:
                result = operation(self._service(), cancellation, progress)
                data = result.to_dict() if hasattr(result, "to_dict") else result
                report, count = _manual_scan_report(data, cancelled=cancellation.cancelled)
                status = report["status"]
            except Exception as exc:
                status = "cancelled" if cancellation.cancelled else "failed"
                _emit_if_accepting(
                    self, "error_ready", f"{type(exc).__name__}: {exc}", status
                )
            else:
                _emit_if_accepting(self, "result_ready", report)
            finally:
                if case_request is not None:
                    self._record_case_scan(case_request, status, count)

        try:
            self._worker_thread = threading.Thread(
                target=worker, name="AngeronaScanCenter", daemon=True
            )
            self._worker_thread.start()
        except Exception as exc:
            self._worker_thread = None
            if case_request is not None:
                self._record_case_scan(case_request, "failed", 0)
            self._apply_error(f"Could not start scan worker: {type(exc).__name__}: {exc}")

    def _cancel(self) -> None:
        cancellation = self._cancellation
        if cancellation is not None:
            cancellation.cancel()
            self.status.setText("Cancellation requested…")

    def _apply_progress(self, payload) -> None:
        if not self._accept_async_results:
            return
        data = payload if isinstance(payload, dict) else {}
        message = str(
            data.get("message")
            or data.get("detail")
            or data.get("phase")
            or "Scanning"
        )
        completed = int(data.get("completed", 0) or 0)
        total = int(data.get("total", data.get("total_limit", 0)) or 0)
        if total > 0:
            self.progress.setRange(0, total)
            self.progress.setValue(min(completed, total))
            self.progress.setFormat("%p%")
        else:
            # Defender's command-line scanner does not expose an honest percent.
            # Keep the activity animation indeterminate and show elapsed liveness
            # messages rather than pinning a misleading bar at 0%.
            self.progress.setRange(0, 0)
            self.progress.setFormat("Active")
        self.status.setText(message)
        update_loading(
            self._loading_token or "",
            message,
            done=completed,
            total=total,
        )
        if message != self._last_progress_message:
            self._last_progress_message = message
            self.log.appendPlainText(message)

    def _apply_result(self, payload) -> None:
        if not self._accept_async_results:
            return
        data = payload if isinstance(payload, dict) else {}
        self._result = data
        raw_findings = data.get("findings", [])
        findings = raw_findings if isinstance(raw_findings, list) else []
        header = self.findings.horizontalHeader()
        sort_column = header.sortIndicatorSection()
        sort_order = header.sortIndicatorOrder()
        self.findings.setSortingEnabled(False)
        self.findings.setUpdatesEnabled(False)
        self.findings.setRowCount(len(findings))
        for row, finding in enumerate(findings):
            item = finding if isinstance(finding, dict) else {}
            values = (
                item.get("severity", "Info"),
                item.get("title", item.get("finding", "Posture observation")),
                item.get("evidence", "Details available in export"),
                item.get("remediation", item.get("solution", "Review configuration")),
                item.get("patch_guidance", item.get("patch", "Follow vendor guidance")),
            )
            for column, value in enumerate(values):
                text = json.dumps(value, sort_keys=True) if isinstance(
                    value, (dict, list)
                ) else str(value)
                cell = QTableWidgetItem(text)
                cell.setData(Qt.UserRole, item)
                self.findings.setItem(row, column, cell)
        self.findings.setSortingEnabled(True)
        if sort_column >= 0:
            self.findings.sortItems(sort_column, sort_order)
        self.findings.setUpdatesEnabled(True)
        self.findings.resizeRowsToContents()
        self._busy = False
        finish_loading(self._loading_token)
        self._loading_token = None
        self._cancellation = None
        self.stop_button.setEnabled(False)
        self.progress.setRange(0, 100)
        self.progress.setValue(100)
        result_status = str(data.get("status", "unknown")).casefold()
        self.last_attempt_state = result_status
        if result_status == "cancelled":
            self.status.setText("Cancelled · coverage incomplete")
            self.progress.setFormat("Cancelled")
        elif result_status in {
            "error", "failed", "limited", "partial", "rejected", "unsupported"
        }:
            self.status.setText(
                "Coverage incomplete · review scan details"
                if result_status in {"limited", "partial"}
                else f"Finished with {result_status} status"
            )
            self.progress.setFormat(result_status.title())
        elif result_status == "completed":
            self.status.setText(f"Complete · {len(findings)} finding(s)")
            self.progress.setFormat("Complete")
        else:
            self.status.setText("Finished with an unrecognized result status")
            self.progress.setFormat("Review")
        summary = data.get("summary", {})
        if isinstance(summary, str):
            self.log.setPlainText(summary)
        else:
            self.log.setPlainText(json.dumps(summary, indent=2, sort_keys=True))
        errors = data.get("errors", [])
        if isinstance(errors, (list, tuple)) and errors:
            details = "\n".join(str(item)[:300] for item in errors[:32])
            self.log.appendPlainText("\nCoverage errors:\n" + details)

    def _show_finding_detail(self, row: int, _column: int) -> None:
        cell = self.findings.item(row, 0)
        finding = cell.data(Qt.UserRole) if cell is not None else None
        if not isinstance(finding, dict):
            return
        detail = json.dumps(
            finding, indent=2, sort_keys=True, ensure_ascii=False, default=str
        )[:16_384]
        QMessageBox.information(
            self,
            str(finding.get("title") or finding.get("finding") or "Finding details")[:200],
            detail,
        )

    def _apply_error(self, message: str, status: str = "failed") -> None:
        if not self._accept_async_results:
            return
        self._busy = False
        self._result = None
        self.findings.setRowCount(0)
        self.last_attempt_state = status
        finish_loading(self._loading_token)
        self._loading_token = None
        self._cancellation = None
        self.stop_button.setEnabled(False)
        self.progress.setRange(0, 100)
        self.progress.setValue(0)
        self.progress.setFormat(status.title())
        self.status.setText("Cancelled · coverage incomplete" if status == "cancelled"
                            else "Scan failed or was refused")
        self.log.setPlainText(message)

    def closeEvent(self, event) -> None:  # noqa: N802 - Qt signature
        self._accept_async_results = False
        self.shutdown_auto_scan()
        finish_loading(self._loading_token)
        self._loading_token = None
        cancellation = self._cancellation
        if cancellation is not None:
            try:
                cancellation.cancel()
            except Exception:
                pass
        super().closeEvent(event)

    def _export(self) -> None:
        if self._result is None:
            QMessageBox.information(self, "Scan Center", "Run a scan first.")
            return
        path, _selected_filter = QFileDialog.getSaveFileName(
            self,
            "Export Scan Center report",
            str(Path.home() / "angerona-scan-report.json"),
            "JSON report (*.json)",
        )
        if not path:
            return
        try:
            Path(path).write_text(
                json.dumps(self._result, indent=2, sort_keys=True),
                encoding="utf-8",
            )
            self.log.appendPlainText("Exported redacted scan report.")
        except Exception as exc:
            QMessageBox.warning(self, "Export failed", str(exc))

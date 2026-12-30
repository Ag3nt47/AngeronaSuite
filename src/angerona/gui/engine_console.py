"""Detachable desktop view; all sensing and response stay in the engine."""
from __future__ import annotations

from collections import deque
import queue
import threading
import time
import os
import uuid

from PySide6.QtCore import QTimer, Qt
from PySide6.QtWidgets import (
    QCheckBox, QHBoxLayout, QLabel, QMainWindow, QPlainTextEdit,
    QPushButton, QSpinBox, QTableWidget, QTableWidgetItem, QVBoxLayout, QWidget,
)

from angerona.core.engine_transport import EngineError
from angerona.core.persistent_engine import EngineClient, ensure_engine


class ConsoleWorker:
    """One network worker; bounded queues and no blocking calls on the GUI."""

    def __init__(self, *, force_chill: bool = False):
        self.commands: queue.Queue = queue.Queue(maxsize=8)
        self.frames: queue.Queue = queue.Queue(maxsize=4)
        self.stop = threading.Event()
        self.thread = threading.Thread(target=self.run, name="EngineConsoleClient", daemon=True)
        self.client = None
        self.cursor = -1
        self.instance = ""
        self._connection_request = None
        self._stop_epoch = 0
        self.pending: deque[str] = deque(maxlen=16)
        self.dropped_frames = 0
        self.force_chill = bool(force_chill)
        self._progress_lock = threading.Lock()
        self._requests = {}
        self._operation_requests = {}

    def start(self):
        self.commands.put_nowait(("connect", None))
        self.thread.start()

    def submit(self, operation, value=None, *, request_id=None):
        if request_id is not None:
            if type(request_id) is not str or len(request_id) != 32 or any(c not in "0123456789abcdef" for c in request_id):
                return False
            with self._progress_lock:
                if request_id in self._requests or len(self._requests) >= 16:
                    return False
                self._requests[request_id] = dict(operation=operation, state="queued", reason="Waiting for the admitted console command")
        try:
            self.commands.put_nowait((operation, value) if request_id is None else (operation, value, request_id))
            return True
        except queue.Full:
            with self._progress_lock:
                self._requests.pop(request_id, None)
            return False

    def operation_progress(self):
        with self._progress_lock:
            return {key: dict(value) for key, value in self._requests.items()}

    def acknowledge(self, request_id):
        with self._progress_lock:
            value = self._requests.get(request_id)
            if value is not None and value["state"] not in {"queued", "running"}:
                self._requests.pop(request_id)

    def _progress(self, request_id, state, reason=""):
        with self._progress_lock:
            if request_id in self._requests:
                self._requests[request_id].update(state=state, reason=str(reason)[:500])

    def _hold_pending_progress(self, reason):
        for requests in self._operation_requests.values():
            for request_id in requests:
                self._progress(request_id, "unavailable", reason)
        self._operation_requests.clear()
        self.pending.clear()

    def _post(self, frame):
        # Preserve discontinuities even if the bounded display queue drops
        # the error frame before the GUI can revoke its confirmation.
        if "error" in frame or frame["status"].get("state") != "ready":
            self._stop_epoch += 1
        frame["stop_epoch"] = self._stop_epoch
        frame["connection_request"] = self._connection_request
        if self.frames.full():
            try:
                self.frames.get_nowait()
            except queue.Empty:
                pass
            self.dropped_frames += 1
        frame["dropped_frames"] = self.dropped_frames
        self.frames.put_nowait(frame)

    def _command(self, operation, value):
        if operation == "connect":
            self.client = ensure_engine(**({"force_chill": True} if self.force_chill else {}))
            return None
        if self.client is None:
            raise EngineError("Protection engine is disconnected")
        if operation == "chill":
            return self.client.set_chill(value)
        if operation == "enable":
            return self.client.set_module(value[0], value[1])
        if operation == "restart":
            return self.client.restart_module(value)
        if operation == "selftest":
            return self.client.self_test(value)
        if operation == "retention":
            return self.client.patch_settings(value)
        if operation == "stop":
            # Commands may wait behind other operations. Recheck on this
            # worker immediately before using the existing authenticated API.
            if not self.instance or value != (self.instance, self._stop_epoch):
                raise EngineError("Engine connection changed. Confirm STOP again.")
            status = self.client.status()
            if (self.stop.is_set() or status["instance"] != self.instance
                    or status["state"] != "ready"):
                raise EngineError("Engine no longer ready or changed. Confirm STOP again.")
            return self.client.stop_engine(confirmation="stop-protection")
        raise EngineError("Unknown console command")

    def run(self):
        while not self.stop.is_set():
            message = ""
            request_id = None
            try:
                try:
                    command = self.commands.get_nowait()
                    operation, value = command[:2]
                    request_id = command[2] if len(command) == 3 else None
                    if operation == "connect":
                        self._connection_request = request_id
                        self._stop_epoch += 1
                    if operation != "connect" and len(self.pending) >= 16:
                        raise EngineError("Operation progress admission is full; the command was not dispatched")
                    self._progress(request_id, "running", "Dispatching the requested command")
                    result = self._command(operation, value)
                    if result is not None:
                        identity = result["id"]
                        if identity not in self.pending:
                            self.pending.append(identity)
                        if request_id is not None:
                            self._operation_requests.setdefault(identity, set()).add(request_id)
                            self._progress(request_id, "queued", "Engine accepted the operation; waiting for its result")
                        message = "Operation queued"
                    else:
                        self._progress(request_id, "completed", "Connect command returned; inspect the actual engine status")
                except queue.Empty:
                    pass
                if self.client is None:
                    self.stop.wait(1.0)
                    continue
                status = self.client.status()
                if status["instance"] != self.instance:
                    self.cursor = -1
                    self.instance = status["instance"]
                    self._hold_pending_progress("Engine instance changed; the previous action outcome is unknown")
                events = self.client.events(self.cursor)
                self.cursor = events["cursor"]
                if self.pending:
                    identity = self.pending.popleft()
                    progress = self.client.operation_status(identity)
                    if progress["state"] in {"queued", "running"}:
                        self.pending.append(identity)
                    for intent in self._operation_requests.get(identity, ()):
                        self._progress(intent, progress["state"], "Observed engine operation state; inspect its response evidence")
                    if progress["state"] not in {"queued", "running"}:
                        self._operation_requests.pop(identity, None)
                    message = f"{progress['operation']}: {progress['state']}"
                    if "result" in progress:
                        message += " — " + str(progress["result"])[:500]
                self._post({"status": status, "events": events, "message": message})
            except (EngineError, OSError) as exc:
                self._progress(request_id, "unavailable", "Command outcome is unknown after a connection or dispatch error")
                self._hold_pending_progress("Engine operation progress is unavailable; no completion is verified")
                self._post({"error": str(exc), "message": message})
            except Exception as exc:
                self._progress(request_id, "unavailable", "Console command progress could not be verified")
                self._hold_pending_progress("Engine operation progress could not be verified")
                self._post({"error": "Console connection failed: " + type(exc).__name__})
            self.stop.wait(2.0)

    def detach(self):
        # No authenticated stop request and no process termination. The
        # bounded in-flight socket exchange may finish after the window closes.
        self.stop.set()


class EngineConsole(QMainWindow):
    def __init__(self, *, start_worker: bool = True, force_chill: bool = False):
        super().__init__()
        self.setWindowTitle("Angerona — Protection Console")
        self.resize(1160, 820)
        self.worker = ConsoleWorker(force_chill=force_chill)
        self._rows = {}
        self._ready = False
        self._settings_instance = ""
        self._stop_confirmation_dialog = None
        self._connection_request = None
        self._stop_target = None
        self.runtime_metrics = None
        self.metrics_publisher = None
        if os.environ.get("ANGERONA_RUNTIME_METRICS") == "1":
            from angerona.core.runtime_metrics import RuntimeMetrics, optional_publisher
            from angerona.core.data_paths import data_dir
            self.runtime_metrics = RuntimeMetrics(gui=True, extra_queues={
                "console_display": lambda: {"depth": self.worker.frames.qsize(), "capacity": 4,
                                           "dropped": self.worker.dropped_frames},
                "console_commands": lambda: {"depth": self.worker.commands.qsize(), "capacity": 8,
                                            "dropped": 0},
            })
            self.metrics_publisher = optional_publisher(self.runtime_metrics, data_dir())
        container = QWidget()
        self.setCentralWidget(container)
        layout = QVBoxLayout(container)
        from angerona.gui.action_progress import ActionActivities, ActionProgressView
        self._activities = ActionActivities(self)
        self._command_activities = {}
        self.progress_view = ActionProgressView(self._activities, self)
        layout.addWidget(self.progress_view)
        title = QLabel("Angerona protection engine")
        title.setStyleSheet("font-size: 24px; font-weight: 600; margin-bottom: 8px")
        layout.addWidget(title)
        layout.addWidget(QLabel("Protection runs in its own process. Closing this window leaves it running."))
        self.banner = QLabel("Connecting to protection…")
        self.banner.setWordWrap(True)
        layout.addWidget(self.banner)
        self.response = QLabel()
        self.response.setWordWrap(True)
        layout.addWidget(self.response)
        self.operator_auth = QLabel("Independent operator approvals: unavailable until an authenticated protected backend is provisioned.")
        self.operator_auth.setWordWrap(True)
        layout.addWidget(self.operator_auth)
        controls = QHBoxLayout()
        self.connect_button = QPushButton("Start / reconnect")
        self.connect_button.clicked.connect(lambda: self._submit("connect"))
        controls.addWidget(self.connect_button)
        self.chill = QCheckBox("Chill mode")
        self.chill.clicked.connect(lambda checked: self._submit("chill", checked))
        controls.addWidget(self.chill)
        controls.addStretch()
        self.stop_button = QPushButton("Stop protection…")
        self.stop_button.setEnabled(False)
        self.stop_button.clicked.connect(self._stop_protection)
        controls.addWidget(self.stop_button)
        layout.addLayout(controls)
        retention_controls = QHBoxLayout()
        self.retention_enabled = QCheckBox("Clean old alert files")
        self.retention_enabled.setChecked(True)
        self.retention_days = QSpinBox()
        self.retention_days.setRange(1, 3650)
        self.retention_days.setSuffix(" days")
        self.retention_days.setValue(30)
        self.retention_limit = QSpinBox()
        self.retention_limit.setRange(8, 16384)
        self.retention_limit.setSuffix(" MiB")
        self.retention_limit.setValue(256)
        retention_controls.addWidget(self.retention_enabled)
        retention_controls.addWidget(self.retention_days)
        retention_controls.addWidget(self.retention_limit)
        retention_save = QPushButton("Save alert limits")
        retention_save.clicked.connect(lambda: self._submit("retention", {
            "alert_retention_enabled": self.retention_enabled.isChecked(),
            "alert_retention_days": self.retention_days.value(),
            "alert_retention_max_mib": self.retention_limit.value(),
        }))
        retention_controls.addWidget(retention_save)
        retention_controls.addStretch()
        layout.addLayout(retention_controls)
        self.modules = QTableWidget(0, 6)
        self.modules.setHorizontalHeaderLabels(["Module", "State", "Health", "Mode", "Availability", "Reason"])
        self.modules.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.modules.setSelectionMode(QTableWidget.SelectionMode.SingleSelection)
        self.modules.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.modules.horizontalHeader().setStretchLastSection(True)
        self.modules.setColumnWidth(0, 250)
        self.modules.setColumnWidth(4, 130)
        layout.addWidget(self.modules, 3)
        module_controls = QHBoxLayout()
        self.buttons = []
        for label, operation in (("Enable", "enable"), ("Disable", "disable"),
                                 ("Restart", "restart"), ("Self-test", "selftest")):
            button = QPushButton(label)
            button.clicked.connect(lambda _checked=False, op=operation: self._module_command(op))
            module_controls.addWidget(button)
            self.buttons.append(button)
        module_controls.addStretch()
        layout.addLayout(module_controls)
        self.progress = QLabel("Live events")
        self.progress.setWordWrap(True)
        layout.addWidget(self.progress)
        self.events = QPlainTextEdit()
        self.events.setReadOnly(True)
        self.events.setMaximumBlockCount(1000)
        layout.addWidget(self.events, 2)
        footer = QLabel("Source installs provide ordinary-user coverage. Unavailable or unconfigured modules are excluded from the active count. "
                        "For advanced configuration, stop this engine before reopening the full Angerona interface.")
        footer.setWordWrap(True)
        layout.addWidget(footer)
        self.timer = QTimer(self)
        self.timer.setInterval(500)
        self.timer.timeout.connect(self._drain)
        self.timer.start()
        self._set_controls(False)
        if start_worker:
            self.worker.start()

    def _set_controls(self, ready):
        self._ready = ready
        self.chill.setEnabled(ready)
        for button in self.buttons:
            button.setEnabled(ready)

    def _submit(self, operation, value=None):
        request_id = uuid.uuid4().hex
        if not self.worker.submit(operation, value, request_id=request_id):
            self.progress.setText("Control queue is busy. Wait for the current operation.")
        else:
            if operation == "connect":
                self._connection_request = request_id
                self._set_stop_target(None)
            self._command_activities[request_id] = self._activities.begin(request_id, "Engine: " + operation + " queued…")
            self.progress.setText("Request queued…")

    def _module_command(self, operation):
        row = self.modules.currentRow()
        if row < 0:
            self.progress.setText("Select a module first.")
            return
        name = self.modules.item(row, 0).text()
        if operation in {"enable", "disable"}:
            self._submit("enable", (name, operation == "enable"))
        else:
            self._submit(operation, name)

    def _set_stop_target(self, target):
        if target != self._stop_target:
            self._stop_target = target
            if self._stop_confirmation_dialog is not None:
                self._stop_confirmation_dialog.reject()
        self.stop_button.setEnabled(target is not None)

    def _stop_protection(self):
        from angerona.gui.stop_controls import StopControlsDialog
        if self._stop_target is None or self.worker.stop.is_set():
            return
        if self._stop_confirmation_dialog is None:
            question = self._stop_confirmation_dialog = StopControlsDialog(self, engine_only=True)
            question.stop_requested.connect(self._confirm_stop_protection)
        self._stop_confirmation_dialog.present()

    def _confirm_stop_protection(self):
        question = self._stop_confirmation_dialog
        target = self._stop_target
        if (target is None or question is None or not question.stop_confirmed()
                or self.worker.stop.is_set()):
            return
        question.accept()
        self._submit("stop", target)

    def _drain(self):
        started = time.perf_counter()
        if self.runtime_metrics is not None:
            self.runtime_metrics.heartbeat(expected_seconds=0.5)
        while True:
            try:
                frame = self.worker.frames.get_nowait()
            except queue.Empty:
                break
            self.render_frame(frame)
        for request_id, progress in self.worker.operation_progress().items():
            handle = self._command_activities.get(request_id)
            if handle is None:
                continue
            state, operation = progress["state"], progress["operation"]
            if state in {"queued", "running"}:
                self._activities.update(handle, label=f"Engine: {operation} · {state}…")
            else:
                self._activities.finish(handle)
                self._command_activities.pop(request_id, None)
                self.worker.acknowledge(request_id)
                self.progress.setText(f"{operation}: {state} — {progress['reason']}")
        if self.runtime_metrics is not None:
            self.runtime_metrics.record_tick((time.perf_counter() - started) * 1000)

    def render_frame(self, frame):
        # A frame queued before Start / reconnect cannot re-enable STOP.
        status = frame.get("status", {})
        target = None
        if ("error" not in frame and status.get("state") == "ready" and status.get("instance")
                and frame.get("connection_request") == self._connection_request):
            target = (status["instance"], frame.get("stop_epoch", 0))
        self._set_stop_target(target)
        if "error" in frame:
            self.banner.setText("Protection status unknown — " + frame["error"])
            self.banner.setStyleSheet("color: #d97d22; font-weight: 600")
            self._set_controls(False)
            self.operator_auth.setText("Independent operator approvals: status unknown while the engine is disconnected.")
            return
        self.banner.setText(f"Engine: {status['state']} · {status['mode']} · {status['enabled_count']} enabled modules · "
                            f"PID {status['pid']}\n{status['reason']}")
        self.banner.setStyleSheet("font-weight: 600")
        self._set_controls(status["state"] == "ready")
        if self._settings_instance != status["instance"] and status.get("settings"):
            settings = status["settings"]
            self.retention_enabled.setChecked(settings.get("alert_retention_enabled", True))
            self.retention_days.setValue(settings.get("alert_retention_days", 30))
            self.retention_limit.setValue(settings.get("alert_retention_max_mib", 256))
            self._settings_instance = status["instance"]
        self.chill.blockSignals(True)
        self.chill.setChecked(status["mode"] == "Chill")
        self.chill.blockSignals(False)
        response = status.get("response", {})
        self.response.setText("Automatic defense: " + str(response.get("state", "unknown")) +
                              " — " + str(response.get("reason", "")) +
                              ". Ollama is optional.")
        authentication = status.get("operator_auth", {})
        self.operator_auth.setText("Independent operator approvals: " + str(authentication.get("state", "unavailable")) +
            " — " + str(authentication.get("reason", "Authenticated operator backend is not provisioned")) +
            ". Same-user engine connection credentials are not proof of a separate human operator.")
        selected = None
        if self.modules.currentRow() >= 0:
            selected = self.modules.item(self.modules.currentRow(), 0).text()
        rows = status["modules"]
        self.modules.setRowCount(len(rows))
        for index, row in enumerate(rows):
            values = [row["name"], "Chill paused" if row["paused"] else row["status"],
                      f"{row['health']}%", row["mode"], row["usage"], row["health_note"] or row["reason"]]
            for column, value in enumerate(values):
                item = self.modules.item(index, column)
                if item is None:
                    item = QTableWidgetItem()
                    self.modules.setItem(index, column, item)
                item.setText(value)
                item.setToolTip(value)
            if row["name"] == selected:
                self.modules.selectRow(index)
        events = frame.get("events", {})
        if events.get("overflow"):
            self.events.appendPlainText("[Console] Event cursor exceeded retained history; a gap was reported by the engine.")
        for event in events.get("events", []):
            suffix = " [message shortened]" if event.get("message_truncated") else ""
            self.events.appendPlainText(f"[{event['severity']}] {event['module']}: {event['message']}" + suffix)
        if frame.get("message"):
            self.progress.setText(frame["message"])
        if frame.get("dropped_frames"):
            self.progress.setText((frame.get("message", "") + " " +
                f"Console skipped {frame['dropped_frames']} display batches; some events are omitted here. "
                "Engine protection continues.").strip())

    def closeEvent(self, event):
        if self._stop_confirmation_dialog is not None:
            self._stop_confirmation_dialog.reject()
        self._activities.close()
        self.timer.stop()
        self.worker.detach()
        if self.metrics_publisher is not None:
            self.metrics_publisher.stop()
        super().closeEvent(event)

"""Opt-in local Consilium pairing for an administrator's source dashboard."""
from __future__ import annotations

from collections import Counter, deque
import hmac
import json
import logging
from pathlib import Path
import re
import secrets
import sys
import time

from PySide6.QtCore import QTimer, Qt
from PySide6.QtNetwork import QLocalServer, QLocalSocket
from PySide6.QtWidgets import (
    QDialog, QHBoxLayout, QLabel, QMessageBox, QPlainTextEdit, QPushButton, QVBoxLayout,
)

from angerona.core import consilium_mcp as mcp
from angerona.core.eventbus import Event, Severity, is_remote_observe_only
from angerona.core.threat import event_disposition

log = logging.getLogger(__name__)
_WINDOW = 32
_ANALYSIS_SECONDS = 600
_DISPOSITIONS = frozenset({"active", "exposure", "health", "practice", "observation", "informational"})
_STATES = {
    "completed", "complete", "limited", "cancelled", "failed", "error", "unsupported",
    "partial", "incomplete", "timed-out", "held", "preview", "rejected", "findings",
    "references", "withdrawn",
}


def _administrator_account():
    """Check account eligibility for an in-app prompt only. Grants no OS authority.

    The development console refuses elevation. Require a UAC-filtered login
    with Administrators membership. Never acquire or use a linked token.
    """
    if sys.platform != "win32":
        return False
    try:
        import win32api
        import win32con
        import win32security as security
        token = security.OpenProcessToken(win32api.GetCurrentProcess(), win32con.TOKEN_QUERY)
        try:
            info = security.GetTokenInformation
            if (info(token, security.TokenElevation)
                    or info(token, security.TokenElevationType) != security.TokenElevationTypeLimited):
                return False
            return any(security.ConvertSidToStringSid(sid) == "S-1-5-32-544"
                       for sid, _ in info(token, security.TokenGroups))
        finally:
            token.Close()
    except Exception:
        return False


def _summary(report, *, include_components=True):
    if type(report) is not dict:
        return {"state": "unavailable"}
    state = report.get("status", report.get("state"))
    summary = {"state": state if type(state) is str and state in _STATES else "unknown"}
    if type(report.get("coverage_incomplete")) is bool:
        summary["coverage_incomplete"] = report["coverage_incomplete"]
    for field in ("findings", "errors"):
        if type(report.get(field)) is list:
            summary[field + "_shown"] = len(report[field])
    operation = report.get("operation")
    if type(operation) is str and operation in {
        "listening_exposure_audit", "network_posture_summary", "local_path_scan",
        "combined_scan", "automatic_local_review", "microsoft_defender_scan",
    }:
        summary["operation"] = operation
    finished = report.get("finished_at")
    if type(finished) in (int, float) and 0 < finished <= time.time() + 60:
        summary["finished_unix_time"] = int(finished)
    if include_components:
        details = report.get("details")
        toolkit = details.get("zero_breach") if type(details) is dict else None
        if type(toolkit) is not dict:
            toolkit = report.get("partial_result")
        if type(toolkit) is dict:
            summary["zero_breach"] = _summary(toolkit, include_components=False)
        components = report.get("components")
        if type(components) is list:
            summary["components"] = [_summary(item, include_components=False) for item in components[:3]]
    counts = report.get("match_counts")
    if type(counts) is dict:
        summary["matches"] = {k: counts[k] for k in ("total", "tool_findings", "references", "withdrawn")
                              if type(counts.get(k)) is int and 0 <= counts[k] <= 2**53}
    return summary


def _module_code(module):
    """Display labels only. Never derive a code from an event or plugin name."""
    if (getattr(module, "_angerona_origin", None) == "builtin"
            and type(module).__module__.startswith("angerona.modules.")):
        code = getattr(type(module), "CODE", None)
        if code is None:
            # Reuse only the dashboard's explicit aliases, never its generated initials.
            from angerona.gui.pages import _FALLBACK_CODES
            name = getattr(type(module), "name", None)
            if type(name) is str:
                code = _FALLBACK_CODES.get(name)
        if type(code) is str and re.fullmatch("[A-Z0-9_]{2,12}", code):
            return code
    return None


def _revision(bus):
    """Use a process-local count only to describe the general ring tail."""
    try:
        value = bus.revision()
    except Exception:
        return None
    return value if type(value) is int and 0 <= value < 2**53 else None


def _analysis(events: list[Event], coverage: dict, now: float) -> dict:
    """Reduce verified events to fixed labels. No policy, storage or model calls."""
    severities, dispositions = Counter(), Counter()
    outside_interval = unclassified = 0
    for event in events:
        if not 0 <= now - event.ts <= _ANALYSIS_SECONDS:
            outside_interval += 1
            continue
        # Practice provenance can resolve artifact paths. Leave such evidence
        # for local review instead of touching the filesystem in a read prompt.
        label = None
        if "observed_file_identity" not in event.details:
            try:
                label = event_disposition(event)
            except Exception:
                pass
        if type(label) is not str or label not in _DISPOSITIONS:
            unclassified += 1
            continue
        dispositions[label] += 1
        severities[event.severity.name] += 1

    incomplete = coverage["incomplete"] or bool(unclassified) or not dispositions
    if dispositions["active"]:
        verdict = "review_active_signals"
    elif dispositions["exposure"]:
        verdict = "review_exposure"
    elif dispositions["health"]:
        verdict = "review_health"
    elif incomplete:
        verdict = "insufficient_evidence"
    else:
        verdict = "no_active_label_in_sample"
    return {"verdict": verdict, "advisory_only": True, "window": _WINDOW,
            "interval_seconds": _ANALYSIS_SECONDS, "by_disposition": dict(dispositions),
            "by_severity": dict(severities),
            "coverage": {**coverage, "outside_interval": outside_interval,
                         "unclassified": unclassified, "incomplete": incomplete}}


def _events(bus, manager, *, analysis=False):
    if bus.integrity_enabled is not True:
        return {"error": "Signed events unavailable"}
    before = _revision(bus)
    sample = bus.recent(_WINDOW)[:_WINDOW]  # newest first, no backfill from older records
    after = _revision(bus)
    outside = before - len(sample) if before is not None and before == after and before >= len(sample) else None
    now = time.time()
    verified = []
    invalid = unverified = observe_only = 0
    for event in sample:
        if (type(event) is not Event or type(event.severity) is not Severity
                or type(event.ts) not in (int, float) or not 0 < event.ts <= now + 60
                or type(event.module) is not str or type(event.message) is not str
                or type(event.details) is not dict):
            invalid += 1
            continue
        try:
            if bus.verify(event) is not True:
                unverified += 1
                continue
            if is_remote_observe_only(event):
                observe_only += 1
                continue
        except Exception:
            unverified += 1
            continue
        verified.append(event)
    coverage = {"scope": "current_bus_tail", "examined": len(sample), "verified": len(verified),
                "invalid": invalid, "unverified": unverified, "observe_only": observe_only,
                "outside_window": outside, "incomplete": outside != 0 or not verified or len(verified) != len(sample)}
    if analysis:
        return _analysis(verified, coverage, now)
    rows = [{"unix_time": int(event.ts), "severity": event.severity.name,
             "reported_module_code": _module_code(manager.modules.get(event.module))}
            for event in verified]
    return {"verified_recent_events": rows, "window": _WINDOW, "coverage": coverage}


def _run(owner, name, *, selected=None):
    panel = owner.scan_center
    manager = owner.manager
    controller = getattr(manager, "_curated_tools_controller", None)
    activity = {"scan_center": bool(panel._busy), "automatic": bool(panel.auto_scan_busy),
                "curated_tools": bool(getattr(controller, "_busy", False)),
                "self_test": owner._selftest_active.is_set()}
    if name == "health":
        counts = Counter()
        codes = []
        for module in tuple(manager.modules.values()):
            try:
                state = module.health_summary()[2]
                if type(state) is not str or state not in ("ok", "degraded", "critical", "failed", "off"):
                    state = "unknown"
            except Exception:
                state = "unknown"
            counts[state] += 1
            code = _module_code(module)
            if code and len(codes) < 128:
                codes.append({"code": code, "state": state})
        result = {"module_health": dict(counts), "builtins": codes, "busy": activity,
                  "auto_scan_enabled": getattr(owner.config, "auto_scan_on_alert", False) is True}
        # Discovery records can contain local paths and exception text.
        errors = getattr(manager, "discovery_errors", None)
        if type(errors) in (list, tuple) and errors:
            result["coverage"] = {"registered": counts.total(),
                                  "discovery_error_records": len(errors), "incomplete": True}
        return result
    if name in ("events", "analysis"):
        return _events(owner.bus, manager, analysis=name == "analysis")
    if name == "results":
        manual = _summary(panel._result)
        if panel._result is None and panel.last_attempt_state in ("failed", "running"):
            manual["state"] = panel.last_attempt_state
        return {"busy": activity, "last_returned": {
            "scan_center": manual, "automatic": _summary(panel._auto_result),
            "curated_scans": _summary(getattr(controller, "_last_scan_report", None))}}
    if name.startswith("open_"):
        route = {
            "open_scans": "_open_scan_center", "open_alerts": "_show_live_alerts_workspace",
            "open_coverage": "_open_attack_heatmap", "open_incidents": "_open_incident_timeline",
            "open_rules": "_open_rules_playbooks", "open_settings": "_open_settings",
            "open_spyware_guard": "_open_spyware_guard", "open_operations": "_open_operations_center",
        }[name]
        # A workspace request cannot submit a form or answer a second prompt.
        if name == "open_alerts":
            owner.showNormal() if owner.isMinimized() else owner.show()
            owner.raise_()
            owner.activateWindow()
        getattr(owner, route)()
        return {"state": "requested_local_view"}
    if any(activity.values()):
        return {"error": "Busy. No operation queued."}
    if name == "selected_folder":
        if (not panel.isEnabled() or not selected or not Path(selected).is_absolute()
                or len(selected) > 512 or selected.startswith(("//", "\\\\"))
                or panel.path_edit.text().strip() != selected):
            return {"error": "Reselect the local path in Scan Center and request approval again."}
        panel._start("Scanning approved local selection", lambda service, cancellation, progress:
                     service.scan_path(selected, cancellation=cancellation, progress=progress))
        started = panel._busy
    elif name == "enable_auto_scan":
        control = panel.auto_scan_checkbox
        if control.isEnabled() and not control.isChecked():
            control.click()
        if control.isEnabled() and control.isChecked() and panel._auto_timer.isActive():
            return {"state": "enabled"}
        return {"error": "Automatic review unavailable"}
    elif name in ("local_listeners", "local_network"):
        if not panel.isEnabled():
            return {"error": "Scan Center unavailable"}
        (panel._audit_ports if name == "local_listeners" else panel._audit_network)()
        started = panel._busy
    elif name == "self_test":
        started = owner._run_self_test()
    elif name == "zero_breach":
        from angerona.gui.curated_tools import get_curated_tools_controller
        controller = get_curated_tools_controller(manager)
        # Never consume a local operator's one-off storage override.
        if controller._next_report_count_limit is not None:
            return {"error": "A local storage decision is pending"}
        started = controller.scan(mode="full", include_feeds=False,
                                  max_cpu_percent=owner.config.spyware_scan_cpu_percent,
                                  max_memory_mib=owner.config.spyware_scan_memory_mib)
    else:
        return {"error": "Unknown operation"}
    return {"state": "started"} if started else {"error": "Not started. Review the local controls."}


def _protect(widget):
    widget.setProperty("_angerona_no_reveal", True)
    widget.setProperty("_angerona_security_prompt", True)


class ConsiliumDialog(QDialog):
    """The local administrator account confirms each request without elevation."""

    def __init__(self, owner, indicator):
        super().__init__(owner)
        _protect(self)
        self.owner = owner
        self.indicator = indicator
        self.setWindowTitle("Consilium · Local administrator approval")
        self.resize(560, 430)
        self.server = QLocalServer(self)
        self.server.setSocketOptions(QLocalServer.UserAccessOption)
        self.server.setMaxPendingConnections(2)
        self.server.newConnection.connect(self._accept)
        self.expiry = QTimer(self, singleShot=True)
        self.expiry.timeout.connect(self.revoke)
        self.timer = QTimer(self, singleShot=True)
        self.timer.timeout.connect(self._timeout)
        self._key = None
        self._connection = self._prompt = self._operation = None
        self._history = deque(maxlen=32)
        self._expires = self._deadline = self._retry = 0.0
        layout = QVBoxLayout(self)
        intro = QLabel(
            "Pair for up to 30 minutes. Each request needs your approval here. This prompt does not elevate Angerona. "
            "Approved summaries can reach the council's cloud providers. "
            "Anyone with the pairing block can request approval. Keep it private.")
        intro.setWordWrap(True)
        layout.addWidget(intro)
        self.status = QLabel()
        self.status.setWordWrap(True)
        layout.addWidget(self.status)
        row = QHBoxLayout()
        self.start = QPushButton("Start pairing")
        self.stop = QPushButton("Disconnect")
        self.start.clicked.connect(self.pair)
        self.stop.clicked.connect(self.revoke)
        row.addWidget(self.start)
        row.addWidget(self.stop)
        layout.addLayout(row)
        self.settings = QPlainTextEdit()
        self.settings.setReadOnly(True)
        self.settings.setUndoRedoEnabled(False)
        how = QLabel(
            "In Consilium, add the entry under Settings → Tools and terminal → MCP servers. "
            "Refresh and enable it. Remove it when finished.")
        how.setWordWrap(True)
        layout.addWidget(how)
        layout.addWidget(self.settings)
        self.activity = QLabel()
        self.activity.setWordWrap(True)
        layout.addWidget(self.activity)
        self.revoke()

    def _eligible(self):
        return (not getattr(sys, "frozen", False) and _administrator_account()
                and not any(getattr(self.owner, key, False) for key in (
                    "_termination_started", "_termination_preparing", "_operator_stop_locked",
                    "_ugcap_workspace_locked"))
                and not getattr(self.owner.manager, "ugcap_paused", False))

    def _active(self):
        return self._key is not None and time.monotonic() < self._expires and self._eligible()

    def _record(self, operation, outcome):
        row = {"unix_time": int(time.time()), "operation": operation, "decision": outcome}
        self._history.append(row)
        delay = " · Wait 10 seconds before retrying" if outcome in {"denied", "expired"} else ""
        self.activity.setText(f"Last activity   {operation} · {outcome}{delay}")
        log.info("Consilium administrator session %s %s", operation, outcome)

    def pair(self):
        if self._key is not None:
            return
        if not self._eligible():
            self.status.setText("Requires an unlocked Windows source session under an administrator account with UAC enabled. Run Angerona normally.")
            return
        executable = Path(sys.executable)
        if executable.name.lower() == "pythonw.exe":
            executable = executable.with_name("python.exe")
        script = Path(mcp.__file__).resolve()
        key = secrets.token_bytes(32)
        if not (executable.is_file() and script.is_file() and self.server.listen(mcp.server_name(key))):
            self.status.setText("Local pairing unavailable. Check the Python environment.")
            return
        self._key = key
        self._history.clear()
        self._retry = 0.0
        self._expires = time.monotonic() + 1800
        self.expiry.start(1800000)
        self.start.setEnabled(False)
        self.stop.setEnabled(True)
        self.status.setText("Ready for local requests. Closing this window hides the block. Disconnect revokes access.")
        self.indicator.setText("Consilium · Paired — manage")
        self.settings.setPlaceholderText("Block hidden. Disconnect and start pairing again to generate a new entry.")
        self.settings.setPlainText(json.dumps({"mcpServers": {"angerona": {
            "command": str(executable), "args": ["-I", str(script)], "env": {mcp.SESSION: key.hex()}
        }}}, indent=2))
        self._record("pairing", "started")

    def hideEvent(self, event):  # noqa: N802
        self.settings.clear()
        super().hideEvent(event)

    def revoke(self):
        if self._key is not None:
            self._record("pairing", "revoked")
        self._key = None
        self.expiry.stop()
        self.server.close()
        self._drop()
        self.settings.clear()
        self.settings.setPlaceholderText("Start pairing to generate a private settings block.")
        self.start.setEnabled(True)
        self.stop.setEnabled(False)
        self.status.setText("Disconnected. No incoming requests.")
        self.indicator.setText("Consilium · Pair council")

    def _drop(self):
        self.timer.stop()
        sock, self._connection = self._connection, None
        box, self._prompt = self._prompt, None
        self._operation = None
        if box is not None:
            box.reject()
            box.deleteLater()
        if sock is not None:
            sock.abort()
            sock.deleteLater()

    def _timeout(self):
        if self._operation:
            self._record(self._operation, "expired")
            self._retry = time.monotonic() + 10
        self._drop()

    def _accept(self):
        while self.server.hasPendingConnections():
            sock = self.server.nextPendingConnection()
            if not self._active() or self._connection is not None or time.monotonic() < self._retry:
                sock.abort()
                sock.deleteLater()
                continue
            self._connection = sock
            sock.setReadBufferSize(161)
            sock.disconnected.connect(lambda s=sock: self._disconnected(s))
            sock.readyRead.connect(lambda s=sock: self._read(s))
            self._challenge = secrets.token_hex(32).encode("ascii")
            self.timer.start(2000)
            sock.write(self._challenge + b"\n")
            self._read(sock)

    def _disconnected(self, sock):
        if sock is self._connection:
            if self._operation:
                self._record(self._operation, "disconnected")
            self._drop()

    def _read(self, sock):
        if sock is not self._connection:
            return
        if not self._active() or sock.bytesAvailable() > 160 or self._operation:
            self._drop()
            return
        if not sock.canReadLine():
            return
        raw, _, tag = bytes(sock.readLine())[:-1].partition(b" ")
        name = raw.decode("ascii", "replace")
        if (name not in mcp.OPERATIONS or sock.bytesAvailable()
                or not hmac.compare_digest(tag, mcp.mac(self._key, b"request", self._challenge, raw))):
            self._drop()
            return
        self._operation = name
        self._deadline = time.monotonic() + 18
        box = self._prompt = QMessageBox(self.owner)
        _protect(box)
        box.setWindowTitle("Angerona · Administrator approval")
        box.setTextFormat(Qt.PlainText)
        box.setText("Allow this Consilium request once?")
        selected = self.owner.scan_center.path_edit.text().strip() if name == "selected_folder" else None
        scope = ""
        if selected is not None:
            if not selected or len(selected) > 512:
                self._record(name, "invalid-selection")
                self._drop()
                return
            scope = "\n" + json.dumps(selected, ensure_ascii=True)
        box.setInformativeText(mcp.OPERATIONS[name] + scope + "\n\n"
            "Data may reach cloud providers. Denied automatically after 18 seconds.")
        box.setStandardButtons(QMessageBox.Yes | QMessageBox.No)
        box.setDefaultButton(QMessageBox.No)
        box.setEscapeButton(QMessageBox.No)
        box.finished.connect(lambda result: self._finish(sock, box, result, selected))
        self.timer.start(18000)
        box.open()

    def _finish(self, sock, box, decision, selected):
        if box is not self._prompt or sock is not self._connection:
            return
        self._prompt = None
        box.deleteLater()
        self.timer.stop()
        name = self._operation
        if (not self._active() or time.monotonic() >= self._deadline
                or sock.state() != QLocalSocket.ConnectedState or sock.bytesAvailable()):
            self._timeout()
            return
        if decision != QMessageBox.Yes:
            reply = {"error": "Denied by the local administrator"}
            self._record(name, "denied")
            self._retry = time.monotonic() + 10
        else:
            self._record(name, "approved")
            try:
                reply = {"history": list(self._history)} if name == "history" else _run(self.owner, name, selected=selected)
            except Exception:
                reply = {"error": "Operation unavailable. Review the local dashboard."}
            self._record(name, "unavailable" if "error" in reply else reply.get("state", "shared"))
        if sock is not self._connection:
            return
        if not self._active():
            self.revoke()
            return
        self._connection = self._operation = None
        body = json.dumps(reply, allow_nan=False).encode("ascii")
        tag = mcp.mac(self._key, b"reply", self._challenge, name.encode("ascii") + b":" + body)
        sock.write(tag + b" " + body + b"\n")
        sock.disconnected.connect(sock.deleteLater)
        sock.disconnectFromServer()

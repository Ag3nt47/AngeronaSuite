"""Local MCP stdio and UI approvals, with no scanner or privileged action."""
import errno
import io
import json
import os
import socket
import subprocess
import threading
import time
from types import SimpleNamespace

import pytest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
from PySide6.QtWidgets import QApplication, QMessageBox, QPushButton, QWidget

from angerona.core import consilium_mcp as mcp
from angerona.core.eventbus import Event, Severity
from angerona.gui import consilium_bridge as bridge


def _lines(operation, tool="angerona_read", **kwargs):
    init = {"method": "initialize", "id": 1, "params": {"protocolVersion": "2025-06-18"}}
    call = {"method": "tools/call", "id": 3, "params": {
        "name": tool, "arguments": dict(operation=operation, **kwargs)}}
    return b"".join((json.dumps(dict(x, jsonrpc="2.0"))+"\n").encode() for x in [
        init, {"method": "notifications/initialized"}, {"method": "tools/list", "id": 2}, call])


@pytest.mark.parametrize("operation,tool,fields", [
    ("stop", "angerona_request", {}), ("local_listeners", "angerona_read", {}),
    ("health", "angerona_read", {"target": "ignored"}), ([], "angerona_request", {}),
])
def test_only_declared_operations_and_no_extra_arguments(monkeypatch, operation, tool, fields):
    monkeypatch.setattr(mcp, "request", lambda _: pytest.fail("unexpected IPC"))
    out = io.BytesIO()
    mcp.serve(io.BytesIO(_lines(operation, tool, **fields)), out)
    init, tools, call = map(json.loads, out.getvalue().splitlines())
    assert init["result"]["protocolVersion"] == "2025-06-18"
    assert {t["name"] for t in tools["result"]["tools"]} == set(mcp.TOOLS)
    assert all(len(t["description"]) <= 120 for t in tools["result"]["tools"])
    assert {op for options in mcp.TOOLS.values() for op in options} == set(mcp.OPERATIONS)
    assert call["error"]["code"] == -32602


@pytest.fixture
def paired(monkeypatch):
    app = QApplication.instance() or QApplication([])
    owner = QWidget()
    owner.config = SimpleNamespace()
    owner.manager = SimpleNamespace(ugcap_paused=False, modules={})
    owner._selftest_active = threading.Event()
    calls = []
    owner.scan_center = SimpleNamespace(
        _busy=False, auto_scan_busy=False, isEnabled=lambda: True,
        _auto_result=None, _result={"status": "limited", "errors": ["PRIVATE"],
                                   "findings": [{"message": "PRIVATE"}]})
    def start():
        calls.append("network")
        owner.scan_center._busy = True
    owner.scan_center._audit_network = start
    owner.bus = SimpleNamespace(integrity_enabled=True, verify=lambda event: event.severity == Severity.HIGH,
        recent=lambda limit: [Event("PRIVATE", "PRIVATE", Severity.HIGH), Event("PRIVATE", "PRIVATE")])
    indicator = QPushButton(owner)
    monkeypatch.setattr(bridge, "_administrator_account", lambda: True)
    dialog = bridge.ConsiliumDialog(owner, indicator)
    try:
        yield app, dialog, calls
    finally:
        dialog.revoke()
        owner.close()
        owner.deleteLater()
        app.processEvents()


def test_reject_unprivileged_sessions_and_hostile_text(paired, monkeypatch):
    _, dialog, _ = paired
    monkeypatch.setattr(bridge, "_administrator_account", lambda: False)
    dialog.pair()
    assert not dialog.server.isListening() and not dialog.settings.toPlainText()
    for name in ("health", "events", "results"):
        result = bridge._run(dialog.owner, name)
        assert "PRIVATE" not in json.dumps(result)
    assert len(bridge._run(dialog.owner, "events")["verified_recent_events"]) == 1
    assert result["last_returned"]["scan_center"] == dict(state="limited", errors_shown=1, findings_shown=1)


@pytest.mark.parametrize("decision", ["approved", "denied", "expired", "locked", "revoked", "no_admin"])
def test_prompt_requires_current_one_time_approval_without_transport(paired, monkeypatch, decision):
    """Drive the real Qt prompt and completion handler using one in-memory request."""
    _, dialog, calls = paired
    dialog._key = os.urandom(32)
    dialog._challenge = os.urandom(32).hex().encode("ascii")
    dialog._expires = time.monotonic() + 60
    name = b"local_network"
    tag = mcp.mac(dialog._key, b"request", dialog._challenge, name)
    request = io.BytesIO(name + b" " + tag + b"\n")
    replies, closed = [], []
    # This is only a Qt callback fixture. No local server or CLI is started.
    sock = dialog._connection = SimpleNamespace(
        state=lambda: bridge.QLocalSocket.ConnectedState,
        bytesAvailable=lambda: len(request.getvalue()) - request.tell(),
        canReadLine=lambda: True, readLine=request.readline, write=replies.append,
        disconnected=SimpleNamespace(connect=lambda _: None), deleteLater=lambda: None,
        abort=lambda: closed.append("aborted"), disconnectFromServer=lambda: closed.append("done"),
    )
    dialog._read(sock)
    prompt = dialog._prompt
    assert prompt is not None and not calls and not replies
    assert prompt.defaultButton() is prompt.button(QMessageBox.No)
    if decision == "revoked":
        dialog.revoke()
    else:
        if decision == "locked":
            dialog.owner._operator_stop_locked = True
        elif decision == "expired":
            dialog._deadline = time.monotonic() - 1
        elif decision == "no_admin":
            monkeypatch.setattr(bridge, "_administrator_account", lambda: False)
        prompt.button(QMessageBox.No if decision == "denied" else QMessageBox.Yes).click()

    # A stale queued confirmation must not act or reply again.
    dialog._finish(sock, prompt, QMessageBox.Yes, None)
    assert dialog._connection is dialog._prompt is None and not dialog.timer.isActive()
    assert calls == (["network"] if decision == "approved" else [])
    if decision in {"approved", "denied"}:
        assert closed == ["done"] and len(replies) == 1
        result = json.loads(replies[0].partition(b" ")[2])
        if decision == "approved":
            assert result == {"state": "started"}
        else:
            assert "error" in result and dialog._retry > time.monotonic()
    else:
        assert closed == ["aborted"] and not replies


def _unix_socket_restriction():
    """Check only OS support for creating a local socket, without binding it."""
    if os.name != "posix":
        return None
    if not hasattr(socket, "AF_UNIX"):
        return "AF_UNIX is unavailable"
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM):
            return None
    except OSError as exc:
        if exc.errno not in {errno.EPERM, errno.EACCES, errno.EAFNOSUPPORT}:
            raise
        return f"AF_UNIX socket creation refused ({errno.errorcode[exc.errno]})"


def test_unavailable_local_server_leaves_pairing_disconnected(paired, monkeypatch):
    _, dialog, calls = paired
    # Exercise actual refusal on restricted runners and inject only the
    # listen failure on systems where IPC would normally succeed.
    if not _unix_socket_restriction():
        monkeypatch.setattr(dialog.server, "listen", lambda _name: False)
    dialog.pair()
    assert "Local pairing unavailable" in dialog.status.text()
    assert not dialog.server.isListening() and not dialog._active()
    assert dialog._key is None and not dialog.settings.toPlainText()
    assert not dialog.expiry.isActive() and dialog._prompt is None
    assert dialog.start.isEnabled() and not dialog.stop.isEnabled()
    assert not calls


def _start_exchange(dialog):
    dialog.pair()
    if not dialog.server.isListening():
        restriction = _unix_socket_restriction()
        if restriction:
            pytest.skip(f"Real Consilium IPC exchange requires local sockets. {restriction}")
    assert dialog.server.isListening(), dialog.status.text()


def _exchange(paired, operation, act):
    app, dialog, calls = paired
    dialog.show()
    _start_exchange(dialog)
    config = json.loads(dialog.settings.toPlainText())["mcpServers"]["angerona"]
    dialog.hide()
    assert not dialog.settings.toPlainText()
    tool = next(name for name, options in mcp.TOOLS.items() if operation in options)
    proc = subprocess.Popen([config["command"], *config["args"]], env={**os.environ, **config["env"]},
                            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        proc.stdin.write(_lines(operation, tool))
        proc.stdin.close()
        deadline = time.monotonic() + 10
        shown = False
        while proc.poll() is None and time.monotonic() < deadline:
            app.processEvents()
            if not shown and dialog._prompt is not None:
                shown = True
                assert not calls
                assert dialog._prompt.defaultButton() is dialog._prompt.button(QMessageBox.No)
                act(dialog)
            time.sleep(.005)
        assert proc.poll() == 0
        output = proc.stdout.read()
        assert shown, output
        assert b"PRIVATE" not in output and config["env"][mcp.SESSION].encode() not in output
        return json.loads(json.loads(output.splitlines()[-1])["result"]["content"][0]["text"])
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=5)


def test_approved_uses_existing_action_once(paired):
    result = _exchange(paired, "local_network", lambda d: d._prompt.button(QMessageBox.Yes).click())
    assert result == {"state": "started"}
    assert paired[2] == ["network"]
    assert bridge._run(paired[1].owner, "local_network").get("error")
    assert paired[2] == ["network"]


def test_approved_read_is_redacted(paired):
    result = _exchange(paired, "events", lambda d: d._prompt.button(QMessageBox.Yes).click())
    assert result["verified_recent_events"][0]["severity"] == "HIGH"


@pytest.mark.parametrize("reason", ["denied", "locked", "revoked", "expired", "no_admin"])
def test_failed_approval_executes_nothing(paired, monkeypatch, reason):
    def act(d):
        if reason == "revoked":
            d.revoke()
            return
        if reason == "locked":
            d.owner._operator_stop_locked = True
        if reason == "expired":
            d._deadline = time.monotonic() - 1
        if reason == "no_admin":
            monkeypatch.setattr(bridge, "_administrator_account", lambda: False)
        d._prompt.button(QMessageBox.No if reason == "denied" else QMessageBox.Yes).click()
    assert "error" in _exchange(paired, "local_network", act)
    assert paired[2] == []


@pytest.mark.parametrize("elevated,kind,groups,allowed", [
    (0, 3, ["S-1-5-32-544"], True), (1, 2, ["S-1-5-32-544"], False),
    (0, 1, ["S-1-5-32-544"], False), (0, 3, ["S-1-5-32-545"], False),
])
def test_requires_administrator_account_with_filtered_login(monkeypatch, elevated, kind, groups, allowed):
    import sys
    closed = []
    token = SimpleNamespace(Close=lambda: closed.append(True))
    api = SimpleNamespace(GetCurrentProcess=lambda: 1)
    security = SimpleNamespace(
        TokenElevation=20, TokenElevationType=18, TokenElevationTypeLimited=3, TokenGroups=2,
        OpenProcessToken=lambda process, access: token,
        GetTokenInformation=lambda _token, cls: {20: elevated, 18: kind, 2: [(s, 0) for s in groups]}[cls],
        ConvertSidToStringSid=str,
    )
    monkeypatch.setattr(bridge, "sys", SimpleNamespace(platform="win32"))
    for name, fake in (("win32api", api), ("win32con", SimpleNamespace(TOKEN_QUERY=8)),
                       ("win32security", security)):
        monkeypatch.setitem(sys.modules, name, fake)
    assert bridge._administrator_account() is allowed
    assert closed == [True]


def test_local_folder_is_bound_to_approval_and_never_shared(paired, tmp_path):
    _, dialog, calls = paired
    panel = dialog.owner.scan_center
    target = str(tmp_path / "PRIVATE")
    panel.path_edit = SimpleNamespace(text=lambda: target)
    def start(_label, worker):
        panel._busy = True
        worker(SimpleNamespace(scan_path=lambda value, **kwargs: calls.append(value)), None, None)
    panel._start = start
    assert "error" in bridge._run(dialog.owner, "selected_folder", selected=str(tmp_path))
    assert not calls
    def approve(d):
        assert "PRIVATE" in d._prompt.informativeText()
        d._prompt.button(QMessageBox.Yes).click()
    result = _exchange(paired, "selected_folder", approve)
    assert result == {"state": "started"} and calls == [target]
    assert "PRIVATE" not in str(dialog._history)


def test_zero_breach_uses_controller_limits_and_no_external_input(paired, monkeypatch):
    from angerona.gui import curated_tools
    _, dialog, calls = paired
    owner = dialog.owner
    owner.config.spyware_scan_cpu_percent = 40
    owner.config.spyware_scan_memory_mib = 512
    controller = owner.manager._curated_tools_controller = SimpleNamespace(
        _closed=False, _busy=False, _next_report_count_limit=3,
        scan=lambda **params: calls.append(params) or True)
    monkeypatch.setattr(curated_tools, "get_curated_tools_controller", lambda _: controller)
    assert "error" in bridge._run(owner, "zero_breach") and not calls
    controller._next_report_count_limit = None
    assert bridge._run(owner, "zero_breach") == {"state": "started"}
    assert calls == [dict(mode="full", include_feeds=False, max_cpu_percent=40, max_memory_mib=512)]


def test_results_keep_partial_counts_and_cannot_imply_success_for_a_failed_attempt(paired):
    _, dialog, _ = paired
    owner = dialog.owner
    owner.scan_center._result = None
    owner.scan_center.last_attempt_state = "failed"
    inner = {"state": "findings", "coverage_incomplete": True,
             "match_counts": {"tool_findings": 4, "references": 12, "PRIVATE": 1},
             "details": "PRIVATE"}
    controller = owner.manager._curated_tools_controller = SimpleNamespace()
    for data in ({"details": {"zero_breach": inner}}, {"partial_result": inner}):
        controller._last_scan_report = dict(data, state="incomplete")
        result = bridge._run(owner, "results")["last_returned"]
        assert result["scan_center"] == {"state": "failed"}
        assert result["curated_scans"]["zero_breach"] == {
            "state": "findings", "coverage_incomplete": True,
            "matches": {"tool_findings": 4, "references": 12}}
        assert "PRIVATE" not in str(result)


def test_automatic_review_uses_existing_checkbox_and_does_not_toggle_off(paired):
    _, dialog, calls = paired
    panel = dialog.owner.scan_center
    panel.auto_scan_checkbox = SimpleNamespace(
        isEnabled=lambda: True, isChecked=lambda: bool(calls), click=lambda: calls.append(True))
    panel._auto_timer = SimpleNamespace(isActive=lambda: bool(calls))
    for _ in range(2):
        assert bridge._run(dialog.owner, "enable_auto_scan") == {"state": "enabled"}
    assert calls == [True]


def test_session_lock_revokes_existing_connection_and_pending_prompt(paired):
    from angerona.gui.main_window import MainWindow
    _, dialog, calls = paired
    dialog.owner._consilium_dialog = dialog
    def lock(d):
        MainWindow._set_operator_stop_locked(d.owner, True)
    assert "error" in _exchange(paired, "local_network", lock)
    assert not dialog.server.isListening() and dialog._key is None and calls == []


def test_one_persistent_mcp_process_requires_fresh_approval_each_time(paired):
    app, dialog, calls = paired
    _start_exchange(dialog)
    config = json.loads(dialog.settings.toPlainText())["mcpServers"]["angerona"]
    proc = subprocess.Popen([config["command"], *config["args"]], env={**os.environ, **config["env"]},
                            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        line = _lines("events").splitlines()[-1]
        follow = dict(json.loads(line), id=4)
        proc.stdin.write(_lines("health") + json.dumps(follow).encode() + b"\n")
        proc.stdin.close()
        deadline = time.monotonic() + 10
        seen = []
        while proc.poll() is None and time.monotonic() < deadline:
            app.processEvents()
            if dialog._prompt is not None:
                seen.append(dialog._operation)
                dialog._prompt.button(QMessageBox.Yes).click()
            time.sleep(.005)
        assert proc.poll() == 0
        responses = [json.loads(raw) for raw in proc.stdout.read().splitlines()]
        assert seen == ["health", "events"] and not calls
        assert [row["id"] for row in responses] == [1, 2, 3, 4]
        assert all(not msg["result"]["isError"] for msg in responses[2:])
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=5)

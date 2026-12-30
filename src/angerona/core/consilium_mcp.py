"""Local stdio MCP adapter. Run with an isolated Python and PySide6.

No model-provided strings, command lines, paths or configuration reach the
dashboard. The pipe carries one authenticated operation per connection.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import sys
import time

SESSION = "ANGERONA_CONSILIUM_SESSION"
PROTOCOLS = ("2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05")
READS = {
    "health": "Share module health counts, reported built-in codes and states, scan activity and automatic review status.",
    "events": "Share up to 32 verified event times, severities, reported built-in codes and counts "
              "of earlier or excluded events. Codes are labels only. Omit messages and details.",
    "analysis": "Share an advisory verdict, severity and disposition counts, and counts of earlier "
                "or excluded events. Review the last 10 minutes within the newest 32 events. "
                "No event rows or action.",
    "results": "Share the last local scan summaries, finding counts and coverage status.",
    "history": "Share this pairing's recent operation names, times and decisions.",
}
ACTIONS = {
    "selected_folder": "Scan the path selected locally in Scan Center. Local signatures only. "
                       "No Defender action. The council will not receive this path.",
    "enable_auto_scan": "Save automatic passive reviews for future verified high or critical alerts.",
    "local_network": "Start a local network posture review in Scan Center.",
    "local_listeners": "Start a review of local listening ports in Scan Center.",
    "zero_breach": "Request a full desktop Zero Breach check with the configured local limits. "
                   "May use significant resources. No new feeds or supplied paths.",
    "self_test": "Start the Suite module self-test with the active profile.",
    "open_scans": "Show Scan Center for local scan selection and confirmation.",
    "open_alerts": "Show live alerts on this desktop.",
    "open_incidents": "Show the incident timeline on this desktop.",
    "open_coverage": "Show the coverage map on this desktop.",
    "open_rules": "Show rules and playbooks for local review.",
    "open_spyware_guard": "Show SpywareGuard on this desktop.",
    "open_operations": "Show Operations Center for local review.",
    "open_settings": "Show settings for local review. No settings will be changed.",
}
OPERATIONS = {**READS, **ACTIONS}
# Consilium renders argument names but truncates descriptions to 120 characters.
# Keep each complete list of accepted values visible to the council.
TOOLS = {
    "angerona_read": tuple(READS),
    "angerona_request": ("local_network", "local_listeners", "zero_breach", "self_test"),
    "angerona_scan": ("selected_folder", "enable_auto_scan"),
    "angerona_review": ("open_scans", "open_alerts", "open_incidents", "open_coverage"),
    "angerona_manage": ("open_rules", "open_spyware_guard", "open_operations", "open_settings"),
}
MAX_LINE = 65536


def server_name(key: bytes) -> str:
    return "angerona-consilium-" + hashlib.sha256(key).hexdigest()[:32]


def mac(key: bytes, role: bytes, challenge: bytes, body: bytes) -> bytes:
    return hmac.digest(key, role + b":" + challenge + b":" + body, "sha256").hex().encode("ascii")


def _read_line(socket, timeout_ms, limit):
    deadline = time.monotonic() + timeout_ms / 1000
    while not socket.canReadLine():
        remaining = int((deadline - time.monotonic()) * 1000)
        if remaining <= 0 or socket.bytesAvailable() > limit or not socket.waitForReadyRead(remaining):
            raise TimeoutError
    if socket.bytesAvailable() > limit:
        raise ValueError
    return bytes(socket.readLine()).rstrip(b"\n")


def request(operation: str) -> dict:
    from PySide6.QtCore import QCoreApplication
    from PySide6.QtNetwork import QLocalSocket
    value = os.environ.get(SESSION, "")
    if operation not in OPERATIONS or not re.fullmatch("[0-9a-f]{64}", value):
        raise ValueError
    key = bytes.fromhex(value)
    app = QCoreApplication.instance() or QCoreApplication(["angerona-consilium"])
    socket = QLocalSocket(app)
    try:
        socket.setReadBufferSize(MAX_LINE + 1)
        socket.connectToServer(server_name(key))
        if not socket.waitForConnected(1500):
            raise ConnectionError
        challenge = _read_line(socket, 1500, 80)
        if not re.fullmatch(b"[0-9a-f]{64}", challenge):
            raise ValueError
        name = operation.encode("ascii")
        frame = name + b" " + mac(key, b"request", challenge, name) + b"\n"
        if socket.write(frame) != len(frame):
            raise ConnectionError
        socket.flush()
        tag, body = _read_line(socket, 22000, MAX_LINE).split(b" ", 1)
        if not hmac.compare_digest(tag, mac(key, b"reply", challenge, name + b":" + body)):
            raise ValueError
        return json.loads(body)
    finally:
        socket.abort()
        socket.deleteLater()
        app.processEvents()


def tool_list():
    return [
        {"name": name, "description": "Local admin approval required. Choose " + ", ".join(choices) + ".",
         "inputSchema": {"type": "object", "additionalProperties": False,
                         "properties": {"operation": {"type": "string", "enum": list(choices)}},
                         "required": ["operation"]}}
        for name, choices in TOOLS.items()
    ]


def serve(stdin, stdout):
    initialized = ready = False
    while line := stdin.readline(MAX_LINE + 1):
        if len(line) > MAX_LINE:
            return
        try:
            msg = json.loads(line)
        except (ValueError, RecursionError):
            msg = None
        valid = isinstance(msg, dict) and msg.get("jsonrpc") == "2.0"
        if valid and "id" not in msg:
            if msg.get("method") == "notifications/initialized" and initialized:
                ready = True
            continue
        ident = msg.get("id") if valid else None
        method = msg.get("method") if valid else None
        params = msg.get("params", {}) if valid else None
        reply = {"jsonrpc": "2.0", "id": ident if type(ident) in (int, str) else None}
        if reply["id"] is None or not isinstance(params, dict) or not isinstance(method, str):
            reply["error"] = {"code": -32600, "message": "Invalid request"}
        elif method == "initialize" and not initialized:
            version = params.get("protocolVersion")
            initialized = True
            reply["result"] = {"protocolVersion": version if version in PROTOCOLS else PROTOCOLS[0],
                               "serverInfo": {"name": "angerona", "version": "1.0"},
                               "capabilities": {"tools": {}}}
        elif method == "ping":
            reply["result"] = {}
        elif not ready:
            reply["error"] = {"code": -32002, "message": "Initialize first"}
        elif method == "tools/list":
            reply["result"] = {"tools": tool_list()}
        elif method == "tools/call":
            args, tool = params.get("arguments"), params.get("name")
            if (not isinstance(tool, str) or tool not in TOOLS or not isinstance(args, dict)
                    or set(args) != {"operation"} or not isinstance(args["operation"], str)
                    or args["operation"] not in TOOLS[tool]):
                reply["error"] = {"code": -32602, "message": "Unknown tool or invalid operation"}
            else:
                try:
                    result = request(args["operation"])
                except Exception:
                    result = {"error": "Unavailable. Check the local pairing and administrator prompt."}
                reply["result"] = {"content": [{"type": "text", "text": json.dumps(result)}],
                                   "isError": "error" in result}
        else:
            reply["error"] = {"code": -32601, "message": "Method not found"}
        stdout.write(json.dumps(reply).encode("ascii") + b"\n")
        stdout.flush()


if __name__ == "__main__":
    serve(sys.stdin.buffer, sys.stdout.buffer)

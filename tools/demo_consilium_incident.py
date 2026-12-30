"""Replay two fixed Consilium requests against an isolated synthetic Angerona bus.

Run as a standalone script. Never pair, open a listener, use an operator session
or accept arbitrary calls. Optional --consilium loads only the pinned UI parser.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import io
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile
import threading
import time
from types import SimpleNamespace
from unittest.mock import Mock, patch


# Consilium 0.5.11, fd31d8a4eb9bd1fd9f0103f0ef2708247b7bb7c3.
PARSER_SHA256 = "69ff925a7a5a434e75bcb25a9f94f56b1e4640ba3ee0ce9fbd814d202ba1eba1"
PROTOCOL = "2025-11-25"
CANARY = "LOCAL_ONLY_SYNTHETIC"
CALLS = [
    {"server": "angerona", "tool": "angerona_read", "arguments": {"operation": "analysis"}},
    {"server": "angerona", "tool": "angerona_request", "arguments": {"operation": "local_network"}},
]

# These are display helpers, not the Rust authority for executing a tool.
PARSE = """
import {readFileSync} from 'node:fs';
const input = JSON.parse(readFileSync(0, 'utf8'));
const ui = await import('data:text/javascript;base64,' + input.source);
const parsed = input.boxes.map(code => {
    const event = {kind: 'message', sender: 'fixture'};
    const fence = {lang: 'mcp', closed: true, code};
    if (!ui.isLocalMcpRequest(event) || !ui.isMcpCall(fence)) throw Error('unexpected box');
    const box = ui.parseMcpCall(fence.code);
    return {...box, arguments: JSON.parse(box.arguments)};
});
process.stdout.write(JSON.stringify(parsed));
"""


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def requests(checkout):
    if checkout is None:
        return CALLS, "contract only"
    source = (checkout / "src/mcp.mjs").read_bytes().replace(b"\r\n", b"\n")
    require(hashlib.sha256(source).hexdigest() == PARSER_SHA256,
            "Expected the reviewed Consilium 0.5.11 src/mcp.mjs")
    payload = {"source": base64.b64encode(source).decode(), "boxes": list(map(json.dumps, CALLS))}
    result = subprocess.run(
        ["node", "--input-type=module", "--eval", PARSE], input=json.dumps(payload),
        capture_output=True, text=True, check=True, timeout=10,
        env={k: os.environ[k] for k in ("PATH", "SYSTEMROOT") if k in os.environ},
    )
    calls = json.loads(result.stdout)
    require(calls == CALLS, "Unexpected call from the display parser")
    return calls, "Consilium 0.5.11 src/mcp.mjs"


def rpc_lines(calls):
    # Match greet, list_tools and call_tool in Consilium's src-tauri/src/mcp_client.rs.
    messages = [
        {"id": 1, "method": "initialize", "params": {
            "protocolVersion": PROTOCOL, "capabilities": {},
            "clientInfo": {"name": "consilium", "version": "0.5.11"}}},
        {"method": "notifications/initialized"},
        {"id": 2, "method": "tools/list", "params": {}},
    ]
    for index, call in enumerate(calls, start=3):
        messages.append({"id": index, "method": "tools/call", "params": {
            "name": call["tool"], "arguments": call["arguments"]}})
    return io.BytesIO(b"".join(json.dumps(dict(row, jsonrpc="2.0")).encode() + b"\n"
                                for row in messages))


def incident():
    from angerona.core.eventbus import BusAuthority, Event, EventBus, Severity

    bus = EventBus()
    bus.arm(BusAuthority(secrets.token_bytes(32)))
    for row in (
        Event(CANARY, CANARY + " older signal", Severity.HIGH, ts=time.time() - 900),
        Event(CANARY, CANARY + " peer report", Severity.HIGH, details={"node_origin": CANARY}),
        Event("Watchdog Monitor", CANARY + " collector warning", Severity.HIGH),
        Event(CANARY, CANARY + " posture gap", Severity.CRITICAL, details={"disposition": "exposure"}),
        Event(CANARY, CANARY + " active signal", Severity.HIGH,
              details={"active_attack": True, "path": CANARY}),
    ):
        bus.publish(row)
    return bus


def replay(calls):
    from PySide6 import QtNetwork
    from PySide6.QtWidgets import QApplication, QMessageBox, QPushButton, QWidget

    from angerona.core import consilium_mcp as mcp
    from angerona.gui import consilium_bridge as bridge

    require(QApplication.instance() is None, "Use a fresh standalone process")
    app = QApplication([])
    owner = QWidget()
    owner.bus = incident()
    owner.manager = SimpleNamespace(ugcap_paused=False, modules={})
    owner._selftest_active = threading.Event()
    audit = Mock()
    owner.scan_center = SimpleNamespace(_busy=False, auto_scan_busy=False,
                                        isEnabled=lambda: True, _audit_network=audit)
    dialog = bridge.ConsiliumDialog(owner, QPushButton(owner))
    # No pair(), listen() or live session. Both endpoints exist in this process only.
    dialog._key = secrets.token_bytes(32)
    dialog._expires = time.monotonic() + 60
    key = dialog._key.hex()
    choices = []

    def client(_app):
        dialog._challenge = secrets.token_hex(32).encode()
        incoming = [dialog._challenge + b"\n"]

        def send(frame):
            buffer = io.BytesIO(frame)
            sock = dialog._connection = SimpleNamespace(
                state=lambda: bridge.QLocalSocket.ConnectedState,
                bytesAvailable=lambda: len(frame) - buffer.tell(),
                canReadLine=lambda: True, readLine=buffer.readline, write=incoming.append,
                disconnected=SimpleNamespace(connect=lambda _: None), deleteLater=lambda: None,
                abort=lambda: None, disconnectFromServer=lambda: None,
            )
            dialog._read(sock)
            box = dialog._prompt
            require(box is not None and box.defaultButton() is box.button(QMessageBox.No),
                    "Expected a fresh default-No approval prompt")
            require(dispatch.call_count == len(choices) and not audit.called,
                    "An operation ran before its approval")
            operation = dialog._operation
            require(operation == calls[len(choices)]["arguments"]["operation"]
                    and mcp.OPERATIONS[operation] in box.informativeText(),
                    "Prompt did not match the expected operation")
            # Only the first, fixed aggregate read receives a simulated Yes.
            yes = not choices and operation == "analysis"
            choices.append("Yes" if yes else "No")
            box.button(QMessageBox.Yes if yes else QMessageBox.No).click()
            return len(frame)

        return SimpleNamespace(
            setReadBufferSize=lambda _: None, connectToServer=lambda _: None,
            waitForConnected=lambda _: True, canReadLine=lambda: bool(incoming),
            bytesAvailable=lambda: len(incoming[0]), readLine=lambda: incoming.pop(0),
            write=send, flush=lambda: None, abort=lambda: None, deleteLater=lambda: None,
        )

    output = io.BytesIO()
    try:
        with (patch.object(bridge, "_administrator_account", return_value=True),
              patch.object(mcp, "os", SimpleNamespace(environ={mcp.SESSION: key})),
              patch.object(QtNetwork, "QLocalSocket", client),
              patch.object(bridge, "_run", wraps=bridge._run) as dispatch):
            mcp.serve(rpc_lines(calls), output)
        dispatched = [call.args[1] for call in dispatch.call_args_list]
        history = [[row["operation"], row["decision"]] for row in dialog._history]
        require(not dialog.server.isListening() and not dialog._prompt, "Unexpected live session")
    finally:
        dialog.revoke()
        owner.close()
        owner.deleteLater()
        app.processEvents()

    data = output.getvalue()
    require(CANARY.encode() not in data and key.encode() not in data, "Sensitive output withheld")
    replies = list(map(json.loads, data.splitlines()))
    require([row["id"] for row in replies] == [1, 2, 3, 4], "Incomplete RPC exchange")
    hello, listing, first, second = [row["result"] for row in replies]
    require(hello["protocolVersion"] == PROTOCOL and hello["serverInfo"]["name"] == "angerona",
            "Unexpected handshake")
    tools = {tool["name"]: tool["inputSchema"] for tool in listing["tools"]}
    for call in calls:
        require(call["arguments"]["operation"] in tools[call["tool"]]["properties"]["operation"]["enum"],
                "Requested operation missing from discovery")
    aggregate, denial = [json.loads(reply["content"][0]["text"]) for reply in (first, second)]
    require(not first["isError"] and aggregate["verdict"] == "review_active_signals"
            and aggregate["advisory_only"] is True and aggregate["coverage"]["incomplete"] is True,
            "Expected an advisory verdict with a coverage gap")
    require(second["isError"] and denial == {"error": "Denied by the local administrator"}
            and choices == ["Yes", "No"] and dispatched == ["analysis"] and not audit.called,
            "Approval boundary failed")
    return {
        "protocol": hello["protocolVersion"], "tools_listed": list(tools),
        "requests": calls, "scripted_qt_choices": choices, "bridge_history": history,
        "analysis": aggregate, "declined": denial, "dispatched": dispatched,
        "network_review_starts": audit.call_count,
        "canary_and_session_absent_from_rpc": True,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--consilium", type=Path, help="Consilium 0.5.11 source checkout")
    calls, frontend = requests(parser.parse_args().consilium)
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
    with tempfile.TemporaryDirectory() as root:
        os.environ.update(ANGERONA_DATA=root, ANGERONA_DIAG_DIR=root, QT_QPA_PLATFORM="offscreen")
        report = {
            "scenario": "Synthetic incident, no model or live pairing",
            "request_parser": frontend, "rpc_client": "scripted Consilium contract",
            "transport": "in-memory stdio and Qt socket fixtures",
            "administrator_eligibility": "simulated",
            **replay(calls),
        }
        print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()

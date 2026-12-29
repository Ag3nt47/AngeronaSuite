from __future__ import annotations

import json
import os
from pathlib import Path
import socket
import struct
import threading
import time
from types import SimpleNamespace

import pytest

from angerona.core.engine_control import EngineControl
from angerona.core import engine_transport as transport
from angerona.core.engine_transport import EngineError, EngineServer, exchange, read_discovery
from angerona.core.eventbus import Event, EventBus, Severity
from angerona.core.module_base import BaseModule
from angerona.core.persistent_engine import EngineClient


class SampleModule(BaseModule):
    name = "Sample sensor"

    def self_test(self):
        return True, "sample check passed"


class Manager:
    def __init__(self):
        self.module = SampleModule()
        self.modules = {self.module.name: self.module}
        self.enabled = True
        self.restarts = []

    def module_usage(self, name):
        return SimpleNamespace(enabled=self.enabled, eligible=True, state="enabled", reason="Test sensor")

    def is_enabled(self, name):
        return self.enabled

    def set_enabled(self, name, enabled):
        self.enabled = enabled

    def restart_module_generation(self, name, module, generation):
        self.restarts.append((name, module, generation))
        return True


@pytest.fixture
def running(tmp_path):
    control = EngineControl(threading.Event())
    manager = Manager()
    config = SimpleNamespace(eco_mode=False, alert_retention_enabled=True,
                             alert_retention_days=30, alert_retention_max_mib=256,
                             save=lambda: None)
    control.attach(manager, EventBus(), config, None)
    server = EngineServer(tmp_path / "engine", control.dispatch)
    control.instance = server.instance
    server.start()
    control.ready()
    client = EngineClient(tmp_path / "engine")
    try:
        yield control, manager, server, client
    finally:
        control.close()
        server.close()


def wait_operation(client, receipt):
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        status = client.operation_status(receipt["id"])
        if status["state"] in {"completed", "failed"}:
            return status
        time.sleep(0.01)
    pytest.fail("operation did not finish")


def test_real_loopback_reconnect_and_gui_detach_leave_engine_alive(running):
    control, manager, server, client = running
    first = client.status()
    del client  # Desktop client lifetime has no authority to stop protection.
    second = EngineClient(server.directory).status()
    assert first["instance"] == second["instance"] == server.instance
    assert second["state"] == "ready"
    assert not control.stop.is_set()
    assert second["enabled_count"] == 1


def test_discovery_is_private_and_never_exposed_in_status(running):
    _control, _manager, server, client = running
    transport.verify_private(server.directory, directory=True)
    transport.verify_private(server.directory / "endpoint.json")
    record = read_discovery(server.directory)
    assert record["key"] not in json.dumps(client.status())
    assert record["key"] not in repr(client)


def raw_server_hello(sock, record, nonce):
    transport.send(sock, {"protocol": transport.PROTOCOL, "instance": record["instance"],
                          "nonce": nonce}, transport.MAX_HELLO)
    return transport._verify(transport.receive(sock, transport.MAX_REQUEST),
                             bytes.fromhex(record["key"]), transport._HELLO_DOMAIN)


def test_actual_challenge_authentication_rejects_wrong_key_without_dispatch(running):
    _control, _manager, server, client = running
    record = read_discovery(server.directory)
    with socket.create_connection(("127.0.0.1", record["port"]), timeout=2) as sock:
        hello = raw_server_hello(sock, record, "a" * 32)
        body = {"instance": hello["instance"], "challenge": hello["challenge"],
                "nonce": "a" * 32, "request": {"operation": "stop_engine", "confirmation": "stop-protection"}}
        transport.send(sock, transport._wrap(body, b"x" * 32, transport._REQUEST_DOMAIN), 8192)
        assert sock.recv(1) == b""
    assert client.status()["state"] == "ready"


def test_replay_is_rejected_on_a_new_connection(running):
    _control, _manager, server, client = running
    record = read_discovery(server.directory)
    key = bytes.fromhex(record["key"])
    with socket.create_connection(("127.0.0.1", record["port"]), timeout=2) as sock:
        hello = raw_server_hello(sock, record, "b" * 32)
        request = transport._wrap({"instance": server.instance, "challenge": hello["challenge"],
                                   "nonce": "b" * 32, "request": {"operation": "status"}}, key, transport._REQUEST_DOMAIN)
        transport.send(sock, request, 8192)
        assert transport._verify(transport.receive(sock, transport.MAX_RESPONSE), key, transport._RESPONSE_DOMAIN)["ok"] is True
    with socket.create_connection(("127.0.0.1", record["port"]), timeout=2) as sock:
        fresh = raw_server_hello(sock, record, "b" * 32)
        assert fresh["challenge"] != hello["challenge"]
        transport.send(sock, request, 8192)
        assert sock.recv(1) == b""
    assert client.status()["state"] == "ready"


def test_frame_bounds_fail_before_body_allocation(running):
    _control, _manager, server, client = running
    record = read_discovery(server.directory)
    with socket.create_connection(("127.0.0.1", record["port"]), timeout=2) as sock:
        raw_server_hello(sock, record, "c" * 32)
        sock.sendall(struct.pack("!I", 2**31))
        assert sock.recv(1) == b""
    assert client.status()["state"] == "ready"


@pytest.mark.parametrize("raw", [b'{"a":1,"a":2}', b'{"a":NaN}', b'[]', b'null'])
def test_strict_json(raw):
    with pytest.raises(EngineError):
        transport.decode(raw)


@pytest.mark.parametrize("payload", [
    {"operation": "shell", "command": "anything"},
    {"operation": "status", "path": "secret"},
    {"operation": "events", "cursor": True},
    {"operation": "settings_patch", "settings": {"ollama_host": "https://bad"}},
    {"operation": "settings_patch", "settings": {"alert_retention_days": True}},
    {"operation": "settings_patch", "settings": {"alert_retention_days": 0}},
    {"operation": "settings_patch", "settings": {"alert_retention_max_mib": 16385}},
    {"operation": "module_restart", "name": "Missing"},
    {"operation": "module_enable", "name": "Sample sensor", "enabled": "false"},
    {"operation": "stop_engine", "confirmation": True},
])
def test_closed_catalog_rejects_unknown_or_malformed_controls(running, payload):
    _control, _manager, server, _client = running
    with pytest.raises(EngineError, match="Request rejected"):
        exchange(server.directory, payload)


def test_typed_controls_and_generation_bound_restart(running):
    control, manager, _server, client = running
    receipt = client.restart_module("Sample sensor")
    assert wait_operation(client, receipt)["result"] == {"restarted": True}
    assert manager.restarts == [("Sample sensor", manager.module, manager.module.lifecycle_generation)]
    result = wait_operation(client, client.self_test("Sample sensor"))
    assert result["result"]["passed"] is True
    assert wait_operation(client, client.set_module("Sample sensor", False))["result"]["enabled"] is False
    with pytest.raises(EngineError):
        client.restart_module("Sample sensor")
    result = wait_operation(client, client.patch_settings({"alert_retention_days": 7}))
    assert result["result"]["settings"]["alert_retention_days"] == 7
    assert control.config.alert_retention_days == 7


def test_events_are_paginated_without_skips_and_exclude_raw_details(running):
    control, _manager, _server, client = running
    for index in range(450):
        control.bus.publish(Event(module="source", message=str(index), severity=Severity.MEDIUM,
                                  details={"token": "DO_NOT_EXPORT"}))
    cursor = 0
    seen = []
    for _ in range(3):
        result = client.events(cursor)
        cursor = result["cursor"]
        seen.extend(item["revision"] for item in result["events"])
        assert "DO_NOT_EXPORT" not in json.dumps(result)
    assert seen == list(range(1, 451))
    assert cursor == 450


def test_escaped_unicode_event_pages_fit_transport_and_drain_every_revision(running):
    control, _manager, _server, client = running
    for _ in range(200):
        control.bus.publish(Event(module="source", message="\U0001f680" * 1000, severity=Severity.HIGH))
    cursor = 0
    observed = []
    while cursor < 200:
        result = client.events(cursor)
        assert len(transport.canonical(result)) < transport.MAX_RESPONSE - 1024
        assert result["cursor"] > cursor
        cursor = result["cursor"]
        observed.extend(item["revision"] for item in result["events"])
    assert observed == list(range(1, 201))


def test_smallest_retention_quota_matches_core_policy(running):
    control, _manager, _server, client = running
    result = wait_operation(client, client.patch_settings({"alert_retention_max_mib": 8}))
    assert result["state"] == "completed"
    assert control.config.alert_retention_max_mib == 8


def test_failed_setting_save_rolls_back_live_config(running):
    control, _manager, _server, client = running
    def fail():
        raise OSError("disk full")
    control.config.save = fail
    status = wait_operation(client, client.patch_settings({"alert_retention_days": 10}))
    assert status["state"] == "failed"
    assert control.config.alert_retention_days == 30


def test_queue_and_receipts_are_bounded():
    control = EngineControl(threading.Event())
    manager = Manager()
    control.attach(manager, EventBus(), SimpleNamespace(eco_mode=False), None)
    control.state = "ready"  # Leave worker stopped to fill its finite queue.
    for _ in range(16):
        control.dispatch({"operation": "module_restart", "name": "Sample sensor"})
    with pytest.raises(EngineError, match="queue is full"):
        control.dispatch({"operation": "module_restart", "name": "Sample sensor"})
    assert len(control._operations) == 16


def test_explicit_stop_confirmation_sets_shared_stop_event(running):
    control, _manager, _server, client = running
    receipt = client.stop_engine(confirmation="stop-protection")
    assert wait_operation(client, receipt)["state"] == "completed"
    assert control.stop.is_set()


def test_discovery_rejects_hardlinks(tmp_path):
    directory = transport.private_directory(tmp_path / "engine")
    path = directory / "endpoint.json"
    path.write_text("{}", encoding="utf-8")
    if os.name != "nt":
        path.chmod(0o600)
    os.link(path, directory / "other")
    with pytest.raises(EngineError, match="Unsafe"):
        read_discovery(directory)


@pytest.mark.parametrize("linked", [False, True])
def test_private_file_creation_never_overwrites_existing_paths(tmp_path, linked):
    directory = transport.private_directory(tmp_path / "engine")
    original = directory / "original"
    original.write_bytes(b"existing bytes")
    path = directory / "candidate" if linked else original
    if linked:
        os.link(original, path)
    with pytest.raises(FileExistsError):
        transport.create_private_file(path)
    assert original.read_bytes() == path.read_bytes() == b"existing bytes"


def test_private_file_verification_failure_closes_empty_file(tmp_path, monkeypatch):
    directory = transport.private_directory(tmp_path / "engine")
    path = directory / "candidate"
    verify = transport.verify_private

    def reject_file(candidate, *, directory=False):
        verify(candidate, directory=directory)
        if not directory:
            raise EngineError("Creation verification failed")

    monkeypatch.setattr(transport, "verify_private", reject_file)
    with pytest.raises(EngineError, match="Creation verification failed"):
        transport.create_private_file(path)
    assert path.read_bytes() == b""
    path.unlink()  # Windows also proves the non-delete-sharing handle was closed.


@pytest.mark.skipif(os.name != "nt", reason="native Windows owner and DACL regression")
def test_windows_private_creation_uses_user_instead_of_default_token_owner(tmp_path):
    import win32api
    import win32security

    directory = transport.private_directory(tmp_path / "engine")
    user = transport._windows_identity()
    token = win32security.OpenProcessToken(win32api.GetCurrentProcess(), win32security.TOKEN_QUERY)
    try:
        default_owner = win32security.GetTokenInformation(token, win32security.TokenOwner)
    finally:
        token.Close()
    security_flags = win32security.OWNER_SECURITY_INFORMATION | win32security.DACL_SECURITY_INFORMATION
    baseline = directory / "default-owner"
    descriptor = os.open(baseline, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    os.close(descriptor)
    assert win32security.GetFileSecurity(str(baseline), security_flags).GetSecurityDescriptorOwner() == default_owner
    if default_owner != user:
        # Elevated CI tokens default to Administrators: the old os.open path
        # really creates a file that the unchanged user boundary must reject.
        with pytest.raises(EngineError, match="owner does not match"):
            transport.verify_private(baseline)

    path = directory / "explicit-owner"
    descriptor = transport.create_private_file(path)
    with os.fdopen(descriptor, "wb") as stream:
        assert not os.get_inheritable(stream.fileno())
        stream.write(b"binary\ncontents")
    assert path.read_bytes() == b"binary\ncontents"
    for candidate, is_directory in ((directory, True), (path, False)):
        transport.verify_private(candidate, directory=is_directory)
        security = win32security.GetFileSecurity(str(candidate), security_flags)
        assert security.GetSecurityDescriptorOwner() == user
        assert security.GetSecurityDescriptorControl()[0] & win32security.SE_DACL_PROTECTED
        acl = security.GetSecurityDescriptorDacl()
        principals = set()
        for index in range(acl.GetAceCount()):
            ace = acl.GetAce(index)
            assert ace[0][0] == win32security.ACCESS_ALLOWED_ACE_TYPE
            principals.add(win32security.ConvertSidToStringSid(ace[2]))
        assert principals == {win32security.ConvertSidToStringSid(user), "S-1-5-18", "S-1-5-32-544"}


@pytest.mark.skipif(os.name != "nt", reason="native Windows owner boundary")
@pytest.mark.parametrize("directory", [False, True])
def test_windows_existing_foreign_owner_is_rejected_without_repair(tmp_path, monkeypatch, directory):
    import win32security

    root = transport.private_directory(tmp_path / "engine")
    path = root if directory else root / "state"
    if not directory:
        os.close(transport.create_private_file(path))
    security_flags = win32security.OWNER_SECURITY_INFORMATION | win32security.DACL_SECURITY_INFORMATION
    before = win32security.GetFileSecurity(str(path), security_flags)
    user = before.GetSecurityDescriptorOwner()
    other = win32security.ConvertStringSidToSid(
        "S-1-5-18" if win32security.ConvertSidToStringSid(user) != "S-1-5-18" else "S-1-5-32-545")
    assert other != user
    monkeypatch.setattr(transport, "_windows_identity", lambda: other)
    with pytest.raises(EngineError, match="owner does not match"):
        if directory:
            transport.private_directory(path)
        else:
            transport.verify_private(path)
    after = win32security.GetFileSecurity(str(path), security_flags)
    assert after.GetSecurityDescriptorOwner() == user
    assert win32security.ConvertSecurityDescriptorToStringSecurityDescriptor(after, 1, security_flags) == (
        win32security.ConvertSecurityDescriptorToStringSecurityDescriptor(before, 1, security_flags))


@pytest.mark.skipif(os.name != "nt", reason="native Windows handle transfer")
def test_windows_private_file_closes_handle_when_fd_conversion_fails(tmp_path, monkeypatch):
    import msvcrt

    directory = transport.private_directory(tmp_path / "engine")
    path = directory / "candidate"

    def fail(*args):
        raise OSError("CRT descriptor table is full")

    monkeypatch.setattr(msvcrt, "open_osfhandle", fail)
    with pytest.raises(OSError, match="descriptor table is full"):
        transport.create_private_file(path)
    path.unlink()


def test_service_templates_use_exact_argv_and_bounded_restart():
    from angerona.core.engine_service import launchd_plist, systemd_unit
    import plistlib
    command = ["/opt/with spaces/python", "-I", "-c", "print('$HOME %U')"]
    unit = systemd_unit(command, Path("/private/state"))
    assert "Restart=on-failure" in unit and "StartLimitBurst=3" in unit
    assert "$$HOME %%U" in unit and "NoNewPrivileges=yes" in unit
    document = plistlib.loads(launchd_plist(command, Path("/private/state")))
    assert document["ProgramArguments"] == command
    assert document["KeepAlive"] == {"SuccessfulExit": False}


def test_source_scm_host_fails_before_native_dispatch():
    from angerona.core.engine_windows_service import require_package_service
    with pytest.raises(PermissionError, match="signed frozen"):
        require_package_service()


def test_spawn_environment_excludes_credentials_and_python_path(monkeypatch):
    from angerona.core.persistent_engine import _child_environment
    monkeypatch.setenv("OPENAI_API_KEY", "do-not-inherit")
    monkeypatch.setenv("PYTHONPATH", "untrusted")
    monkeypatch.setenv("ANGERONA_EXTERNAL_MODULES", "1")
    monkeypatch.setenv("SYSTEMROOT", "C:\\Windows")
    environment = _child_environment()
    assert "OPENAI_API_KEY" not in environment
    assert "PYTHONPATH" not in environment
    assert "ANGERONA_EXTERNAL_MODULES" not in environment
    assert environment["SYSTEMROOT"] == "C:\\Windows"


@pytest.fixture
def inert_control(monkeypatch):
    from angerona.core import approval_identity
    monkeypatch.setattr(approval_identity, "current_os_identity", lambda: SimpleNamespace(
        issuer="inert-test", subject="inert-test",
    ))
    control = EngineControl(threading.Event())
    control.attach(Manager(), EventBus(), SimpleNamespace(eco_mode=False), None)
    yield control
    control.close()
    if control._worker is not None:
        assert not control._worker.is_alive()


def test_control_shutdown_wakes_idle_queue_without_poll_or_receipt_change(inert_control):
    import queue
    from angerona.core.engine_control import _STOP_CONTROL_WORKER

    entered = threading.Event()
    timeouts, markers, executed = [], [], []

    class ObservedQueue(queue.Queue):
        def get(self, block=True, timeout=None):
            timeouts.append(timeout)
            entered.set()
            return super().get(block=block, timeout=3.0)

        def put_nowait(self, item):
            markers.append(item)
            return super().put_nowait(item)

    control = inert_control
    control._queue = ObservedQueue(maxsize=16)
    control._execute = lambda request: executed.append(request)
    control.ready()
    assert entered.wait(2.0)
    control.close()
    control.close()
    assert not control._worker.is_alive()
    assert timeouts == [0.5]  # Product polling and join deadlines are unchanged.
    assert markers == [_STOP_CONTROL_WORKER]
    assert executed == [] and control._operations == {}
    assert control._queue.unfinished_tasks == 0


@pytest.mark.parametrize("queued_count", [1, 16])
def test_control_shutdown_preserves_inflight_and_accepted_queued_receipts(
    inert_control, queued_count,
):
    control = inert_control
    entered, release = threading.Event(), threading.Event()
    executed = []

    def execute(request):
        executed.append(dict(request))
        entered.set()
        assert release.wait(4.0)
        return {"actual_inert_result": True}

    control._execute = execute
    control.ready()
    first = control.dispatch({"operation": "module_restart", "name": "Sample sensor"})
    assert entered.wait(2.0)
    pending = [control.dispatch({"operation": "module_restart", "name": "Sample sensor"})
               for _ in range(queued_count)]
    closer = threading.Thread(target=control.close)
    closer.start()
    try:
        assert control.stop.wait(2.0)
        # close must release the receipt lock before joining its worker.
        assert control._lock.acquire(timeout=0.5)
        try:
            assert control._operations[first["id"]]["state"] == "running"
            assert all(control._operations[item["id"]]["state"] == "queued"
                       for item in pending)
        finally:
            control._lock.release()
    finally:
        release.set()
        closer.join(3.0)
    assert not closer.is_alive() and not control._worker.is_alive()
    assert len(executed) == 1
    assert control._operations[first["id"]]["state"] == "completed"
    assert control._operations[first["id"]]["result"] == {"actual_inert_result": True}
    assert all(control._operations[item["id"]]["state"] == "queued" for item in pending)
    assert len(control._operations) == queued_count + 1
    assert control._queue.qsize() == queued_count + (queued_count < 16)
    assert control._stop_wake_enqueued is (queued_count < 16)
    before = control._queue.qsize()
    control.close()
    assert control._queue.qsize() == before
    with pytest.raises(EngineError, match="not ready"):
        control.dispatch({"operation": "module_restart", "name": "Sample sensor"})


def test_control_shutdown_rechecks_admission_after_validation_race(inert_control):
    control = inert_control
    validated, release = threading.Event(), threading.Event()
    original_module = control._module
    executed, errors, receipts = [], [], []

    def paused_module(name):
        module = original_module(name)
        validated.set()
        assert release.wait(4.0)
        return module

    control._module = paused_module
    control._execute = lambda request: executed.append(request)
    control.ready()

    def dispatch():
        try:
            receipts.append(control.dispatch({"operation": "module_restart", "name": "Sample sensor"}))
        except EngineError as error:
            errors.append(str(error))

    caller = threading.Thread(target=dispatch)
    caller.start()
    try:
        assert validated.wait(2.0)
        control.close()
    finally:
        release.set()
        caller.join(3.0)
    assert not caller.is_alive() and not control._worker.is_alive()
    assert errors == ["Engine is not ready for control operations"]
    assert receipts == [] and executed == [] and control._operations == {}


def test_control_shutdown_before_ready_does_not_enqueue_marker(inert_control):
    control = inert_control
    control.close()
    control.close()
    assert control._worker is None
    assert control._queue.empty() and not control._stop_wake_enqueued


def test_control_shutdown_wins_after_dequeue_before_running_transition(inert_control):
    import queue

    dequeued, release = threading.Event(), threading.Event()

    class PausedReturnQueue(queue.Queue):
        def get(self, block=True, timeout=None):
            item = super().get(block=block, timeout=timeout)
            dequeued.set()
            assert release.wait(4.0)
            return item

    control = inert_control
    control._queue = PausedReturnQueue(maxsize=16)
    executed = []
    control._execute = lambda request: executed.append(request)
    control.ready()
    receipt = control.dispatch({"operation": "module_restart", "name": "Sample sensor"})
    assert dequeued.wait(2.0)
    closer = threading.Thread(target=control.close)
    closer.start()
    try:
        assert control.stop.wait(2.0)
        with control._lock:
            assert control._operations[receipt["id"]]["state"] == "queued"
    finally:
        release.set()
        closer.join(3.0)
    assert not closer.is_alive() and not control._worker.is_alive()
    assert executed == []
    assert control._operations[receipt["id"]] == {
        "id": receipt["id"], "operation": "module_restart", "state": "queued",
    }
    # The real dequeued item is balanced; only the unconsumed stop marker
    # remains in this closed queue, with no operation receipt of its own.
    assert control._queue.unfinished_tasks == 1 and control._queue.qsize() == 1


@pytest.mark.parametrize("already_closed", [False, True])
def test_control_shutdown_late_ready_never_reports_ready_or_starts_worker(inert_control, already_closed):
    control = inert_control
    if already_closed:
        control.close()
    else:
        control.stop.set()
    control.ready()
    control.ready()
    assert control.state == "stopping" and control._worker is None
    assert control._queue.empty()
    with pytest.raises(EngineError, match="not ready"):
        control.dispatch({"operation": "module_restart", "name": "Sample sensor"})


def test_control_shutdown_repeated_ready_retains_one_owned_worker(inert_control):
    control = inert_control
    control.ready()
    worker = control._worker
    control.ready()
    control.ready()
    assert control._worker is worker and worker.is_alive()
    assert control.state == "ready" and not control.stop.is_set()
    control.close()
    control.ready()
    assert control._worker is worker and not worker.is_alive()
    assert control.state == "stopping"


def test_control_shutdown_serializes_ready_start_and_close(inert_control, monkeypatch):
    control = inert_control
    starting, release, close_lock_attempt = threading.Event(), threading.Event(), threading.Event()
    original_thread = threading.Thread
    errors = []

    class PausedWorkerStart(original_thread):
        def start(self):
            if self.name == "EngineControl":
                starting.set()
                assert release.wait(4.0)
            return super().start()

    class ObservedLock:
        def __init__(self):
            self.inner = threading.RLock()

        def __enter__(self):
            if threading.current_thread().name == "close-caller":
                close_lock_attempt.set()
            self.inner.acquire()
            return self

        def __exit__(self, *_args):
            self.inner.release()

    control._lock = ObservedLock()
    monkeypatch.setattr(threading, "Thread", PausedWorkerStart)

    def invoke(callback):
        try:
            callback()
        except BaseException as error:
            errors.append(error)

    starter = original_thread(target=lambda: invoke(control.ready), name="ready-caller")
    closer = original_thread(target=lambda: invoke(control.close), name="close-caller")
    starter.start()
    try:
        assert starting.wait(2.0)
        closer.start()
        assert close_lock_attempt.wait(2.0)
        assert control._worker is None and not control.stop.is_set()
    finally:
        release.set()
        starter.join(3.0)
        if closer.ident is not None:
            closer.join(3.0)
    assert not starter.is_alive() and not closer.is_alive() and errors == []
    assert control.state == "stopping" and not control._worker.is_alive()
    assert control._operations == {}


@pytest.mark.parametrize("fault", ["usage", "snapshot", "value"])
def test_engine_reports_one_unavailable_module_without_losing_the_others(monkeypatch, fault):
    control = EngineControl(threading.Event())
    manager = Manager()
    bad = SampleModule()
    bad.name = "Unhealthy sensor"
    manager.modules = {bad.name: bad, manager.module.name: manager.module}
    control.attach(manager, EventBus(), SimpleNamespace(eco_mode=False), None)

    def unavailable():
        raise RuntimeError("private diagnostic")

    if fault == "usage":
        original = manager.module_usage
        monkeypatch.setattr(manager, "module_usage",
                            lambda name: unavailable() if name == bad.name else original(name))
    elif fault == "snapshot":
        monkeypatch.setattr(bad, "operational_snapshot", unavailable)
    else:
        monkeypatch.setattr(bad, "operational_snapshot", lambda: {"health": float("nan")})

    status = control.status()
    broken, healthy = status["modules"]
    assert broken["status"] == "unavailable" and broken["health"] == 0
    assert "private diagnostic" not in json.dumps(status)
    assert healthy["name"] == manager.module.name and healthy["enabled"]
    assert status["enabled_count"] == (1 if fault == "usage" else 2)


@pytest.mark.parametrize("failure", ["refused", "raised"])
def test_full_retries_only_unsuccessful_admissions_and_applies_saved_retention(failure):
    control = EngineControl(threading.Event())
    first = SimpleNamespace(name="File Integrity Monitor", _chill_paused=True)
    later = SimpleNamespace(name="YARA Scanner", _chill_paused=True)
    calls, policies = [], []

    def start(module):
        calls.append(module.name)
        if len(calls) == 1:
            if failure == "raised":
                raise RuntimeError("failed worker")
            return False
        return True

    # Only the first scanner was selected at entry. The second was selected
    # during Chill, when the manager deferred it without launching its worker.
    manager = SimpleNamespace(modules={mod.name: mod for mod in (first, later)},
                              start_if_enabled=start, is_enabled=lambda name: True)
    controller = SimpleNamespace(paused_names=frozenset({first.name}), stop=lambda: None,
                                 _apply_throttles=lambda _: None, _set_runtime_quiet=lambda _: None)
    config = SimpleNamespace(eco_mode=True, alert_retention_days=30, save=lambda: None)
    control.attach(manager, EventBus(), config, controller)
    control.retention = SimpleNamespace(update_policy=policies.append)
    with pytest.raises(EngineError, match="1 selected module"):
        control._execute({"operation": "settings_patch",
                          "settings": {"eco_mode": False, "alert_retention_days": 7}})
    assert calls == [first.name, later.name]
    assert len(policies) == 1 and policies[0].days == 7
    control._set_chill(False)
    control._set_chill(False)
    assert calls == [first.name, later.name, first.name]
    assert not first._chill_paused and not later._chill_paused


def test_engine_response_probe_failure_never_claims_ready_or_hides_sensors(monkeypatch):
    from angerona.modules.adversary_combat import AdversaryCombat

    control = EngineControl(threading.Event())
    manager = Manager()
    combat = AdversaryCombat()
    manager.modules["Adversary Combat"] = combat
    control.attach(manager, EventBus(), SimpleNamespace(eco_mode=False), None)
    monkeypatch.setattr(combat, "response_snapshot", lambda: {"ready": True, "queue_depth": None})
    status = control.status()
    assert status["response"]["ready"] is False
    assert status["response"]["state"] == "UNAVAILABLE"
    assert status["modules"][0]["name"] == manager.module.name

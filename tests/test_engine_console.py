from __future__ import annotations

from types import SimpleNamespace
import sys

import pytest


def _ready_status(instance="fixture-engine"):
    return {"instance": instance, "state": "ready", "mode": "Chill", "enabled_count": 1,
            "pid": 42, "reason": "Running", "modules": []}


def test_console_close_detaches_without_a_stop_command():
    pytest.importorskip("PySide6")
    from angerona.gui.engine_console import EngineConsole
    window = EngineConsole(start_worker=False)
    window.show()
    window.render_frame({"status": _ready_status()})
    window._stop_protection()
    question = window._stop_confirmation_dialog
    question.confirm_stop.click()
    question.unlock_button.click()
    assert question.stop_button.isEnabled()
    window.close()
    assert not question.isVisible() and not question.stop_button.isEnabled()
    assert window.worker.stop.is_set()
    assert window.worker.commands.empty()


def test_engine_stop_requires_local_confirmation_unlock_and_separate_final_press():
    pytest.importorskip("PySide6")
    from angerona.gui.engine_console import EngineConsole
    window = EngineConsole(start_worker=False)
    window.show()
    try:
        window._stop_protection()
        assert not window.stop_button.isEnabled() and window._stop_confirmation_dialog is None
        window.render_frame({"status": _ready_status(), "stop_epoch": 5})
        window._stop_protection()
        question = window._stop_confirmation_dialog
        assert not question.isModal() and question.stop_button.text() == "Stop protection"
        assert "monitoring" in question.detail_label.text()
        assert not question.lock_button.isVisible() and not question.unlock_button.isEnabled()
        assert question.unlock_button.accessibleName() == "Unlock STOP"
        question.confirm_stop.click()
        question.stop_button.click()
        assert window.worker.commands.empty()
        question.unlock_button.click()
        assert question.unlock_button.accessibleName() == "STOP unlocked"
        question.stop_requested.emit()
        assert question.stop_button.isEnabled() and window.worker.commands.empty()
        window._stop_protection()
        assert question is window._stop_confirmation_dialog and not question.confirm_stop.isChecked()
        question.confirm_stop.click()
        question.unlock_button.click()
        question.stop_button.click()
        assert not question.isVisible() and not question.stop_button.isEnabled()
        operation, value, request_id = window.worker.commands.get_nowait()
        assert operation == "stop" and value == ("fixture-engine", 5) and request_id
        assert window.worker.commands.empty() and not window.worker.stop.is_set()
    finally:
        window.close()


def test_console_reports_disconnect_and_bounds_event_history():
    pytest.importorskip("PySide6")
    from angerona.gui.engine_console import EngineConsole
    window = EngineConsole(start_worker=False)
    try:
        status = {**_ready_status("x"),
                  "settings": {"alert_retention_days": 14, "alert_retention_max_mib": 128},
                  "response": {"state": "DISABLED", "reason": "Operator policy disables response"}}
        window.render_frame({"status": status, "events": {"events": []}})
        assert window.chill.isEnabled()
        assert window.retention_days.value() == 14
        assert "Operator policy" in window.response.text()
        assert "unavailable" in window.operator_auth.text()
        assert "not proof" in window.operator_auth.text()
        for index in range(1100):
            window.events.appendPlainText(str(index))
        assert window.events.document().blockCount() <= 1000
        window._stop_protection()
        question = window._stop_confirmation_dialog
        question.confirm_stop.click()
        question.unlock_button.click()
        window.render_frame({"status": status})
        assert question.stop_button.isEnabled()
        window.render_frame({"status": dict(status, instance="replacement")})
        assert not question.stop_button.isEnabled() and not question.confirm_stop.isChecked()
        assert not question.isVisible()
        window._stop_protection()
        question.confirm_stop.click()
        question.unlock_button.click()
        window.render_frame({"error": "Connection lost"})
        assert not question.stop_button.isEnabled() and window.worker.commands.empty()
        assert not window.stop_button.isEnabled() and not question.isVisible()
        assert "unknown" in window.banner.text()
        assert not window.chill.isEnabled()
        assert "unknown" in window.operator_auth.text()
    finally:
        window.close()


def test_reconnect_revokes_stop_until_matching_ready_frame():
    pytest.importorskip("PySide6")
    from angerona.gui.engine_console import EngineConsole
    window = EngineConsole(start_worker=False)
    try:
        status = _ready_status()
        window.render_frame({"status": status})
        window.stop_button.click()
        question = window._stop_confirmation_dialog
        question.confirm_stop.click()
        question.unlock_button.click()
        window.connect_button.click()
        operation, _, request = window.worker.commands.get_nowait()
        assert operation == "connect" and not question.isVisible()
        assert not question.stop_button.isEnabled() and not window.stop_button.isEnabled()
        window.render_frame({"status": status})
        assert not window.stop_button.isEnabled()
        window.render_frame({"status": dict(status, state="starting"), "connection_request": request})
        assert not window.stop_button.isEnabled()
        window.render_frame({"status": status, "connection_request": request})
        window.stop_button.click()
        assert question.isVisible() and not question.confirm_stop.isChecked()
        assert window.worker.commands.empty()
    finally:
        window.close()


def test_worker_rechecks_engine_before_dispatching_queued_stop():
    pytest.importorskip("PySide6")
    from angerona.gui.engine_console import ConsoleWorker, EngineError
    worker = ConsoleWorker()
    worker.instance = "observed"
    status = _ready_status("replacement")
    calls = []
    worker.client = SimpleNamespace(status=lambda: status, stop_engine=lambda **args: calls.append(args))
    target = ("observed", 0)
    with pytest.raises(EngineError, match="Confirm STOP again"):
        worker._command("stop", target)
    status.update(instance="observed", state="starting")
    with pytest.raises(EngineError, match="Confirm STOP again"):
        worker._command("stop", target)
    status.update(state="ready")
    worker._post({"error": "Connection lost"})
    for _ in range(4):
        worker._post({"status": status})
    # Even a connection loss already evicted from the display queue revokes STOP.
    with pytest.raises(EngineError, match="Confirm STOP again"):
        worker._command("stop", target)
    assert not calls
    worker._command("stop", ("observed", worker.frames.get_nowait()["stop_epoch"]))
    assert calls == [{"confirmation": "stop-protection"}]


def test_console_worker_queues_are_bounded_and_detach_never_stops_engine():
    pytest.importorskip("PySide6")
    from angerona.gui.engine_console import ConsoleWorker
    worker = ConsoleWorker()
    for _ in range(8):
        assert worker.submit("connect")
    assert not worker.submit("connect")
    for value in range(8):
        worker._post({"error": str(value)})
    assert worker.frames.qsize() == 4
    assert worker.dropped_frames == 4
    worker.detach()
    assert worker.commands.qsize() == 8


@pytest.mark.parametrize("flag", ["--engine-console", "--engine-serve"])
def test_user_engine_route_precedes_embedded_singleton(monkeypatch, flag):
    from angerona import __main__ as entry
    from angerona.core import privilege, singleton
    monkeypatch.setattr(sys, "argv", ["angerona", flag])
    monkeypatch.setattr(sys, "frozen", False, raising=False)
    monkeypatch.setattr(privilege, "is_admin", lambda: False)
    def forbidden():
        raise AssertionError("client must not own embedded singleton or elevate")
    monkeypatch.setattr(privilege, "ensure_admin", forbidden)
    monkeypatch.setattr(singleton, "acquire_single_instance", forbidden)
    monkeypatch.setattr(entry, "_run_engine_mode", lambda selected: 123 if selected == flag else 0)
    assert entry.main() == 123


def test_packaged_console_still_requires_exact_identity_without_uac(monkeypatch):
    from angerona import __main__ as entry
    from angerona.core import privilege, windows_package_identity
    monkeypatch.setattr(sys, "argv", ["angerona", "--engine-console"])
    monkeypatch.setattr(sys, "platform", "win32")
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setattr(privilege, "is_admin", lambda: False)
    monkeypatch.setattr(privilege, "ensure_admin", lambda: pytest.fail("console must not request UAC"))
    monkeypatch.setattr(windows_package_identity, "verify_current_msix_authority",
                        lambda: SimpleNamespace(trusted=False, reason="unprovisioned pin"))
    monkeypatch.setattr(entry, "_run_engine_mode", lambda mode: pytest.fail("untrusted package ran"))
    assert entry.main() == 2


@pytest.mark.parametrize(("pending", "exit_code"), [(False, 2), (True, 85)])
def test_source_elevated_console_remains_refused(monkeypatch, pending, exit_code):
    from angerona import __main__ as entry
    from angerona.core import privilege
    monkeypatch.setattr(sys, "argv", ["angerona", "--engine-console"])
    monkeypatch.setattr(sys, "platform", "win32")
    monkeypatch.setattr(sys, "frozen", False, raising=False)
    monkeypatch.setattr(privilege, "is_admin", lambda: True)
    # Simulating Windows does not provide its Known Folder API. Exercise
    # both guard results without touching a real user's activation store.
    monkeypatch.setattr(entry, "_source_activation_pending_guard", lambda: pending)
    monkeypatch.setattr(entry, "_run_engine_mode", lambda mode: pytest.fail("elevated source ran"))
    assert entry.main() == exit_code

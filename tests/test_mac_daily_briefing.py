"""Exercise synthetic macOS briefing windows without a live model or sensor."""
from __future__ import annotations

from io import BytesIO
import json
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from angerona.core.eventbus import Event, EventBus, Severity
from angerona.core.module_manager import ModuleManager
from angerona.core.platforms import availability_for, declared_platforms_from_source
from angerona.engines import ai_guardrail
from angerona.modules import ai_model_integrity, daily_briefing as briefing


@pytest.fixture
def mac(tmp_path, monkeypatch):
    for name in ("ANGERONA_CHILL_AI_BLOCKED", "ANGERONA_MODEL", "OLLAMA_MODEL"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(briefing, "_shared_logs", lambda: tmp_path)
    monkeypatch.setattr(briefing, "ollama_blocked", lambda: False)
    monkeypatch.setattr(briefing, "current_platform", lambda: "macos")
    config = SimpleNamespace(
        module_states={}, eco_mode=False, save=Mock(),
        ollama_host="http://127.0.0.1:11434", ollama_model="local:latest",
    )
    manager = ModuleManager(EventBus(), config, target_platform="darwin")
    monkeypatch.setattr(manager, "_builtin_classes", lambda: [briefing.DailyBriefingModule])
    monkeypatch.setattr(manager, "_external_classes", lambda: [])
    manager.discover()
    assert manager.discovery_errors == []
    module = manager.modules[briefing.DailyBriefingModule.name]
    module._cursor_key_override = b"P" * 32
    module.bind_recorder(SimpleNamespace(bounded_events_in_window=Mock(return_value=(
        [Event("Private sensor", "sensitive path", Severity.CRITICAL)], 12,
    ))))
    response = BytesIO(b'{"message": {"content": "Local summary."}}')
    response.headers = {}
    monkeypatch.setattr(briefing, "safe_urlopen", Mock(return_value=response))
    monkeypatch.setattr(briefing, "attest_ollama_service", Mock())
    monkeypatch.setattr(ai_model_integrity, "require_fresh_model_attestation", Mock())
    return module, manager


def test_macos_briefing_requires_selection_and_full_mode(mac):
    module, manager = mac
    assert declared_platforms_from_source(Path(briefing.__file__)) == {"windows", "macos"}
    assert availability_for(module, "darwin").mode == "observe"
    assert not availability_for(module, "linux").available
    assert not manager.is_enabled(module.name)
    assert module._ask_ollama("inert") is None
    briefing.safe_urlopen.assert_not_called()
    assert module.self_test()[0]
    module.start = Mock()
    manager.config.eco_mode = True
    manager.set_enabled(module.name, True)
    assert manager.is_enabled(module.name)
    module.start.assert_not_called()
    assert module._ask_ollama("test") is None
    briefing.safe_urlopen.assert_not_called()
    module._chill_paused = False
    manager.config.eco_mode = False
    manager.set_enabled(module.name, True)
    module.start.assert_called_once()
    manager.set_enabled(module.name, False)
    assert not manager.is_enabled(module.name)


def test_local_macos_model_only_receives_guarded_counts(mac, tmp_path):
    module, manager = mac
    manager.config.module_states[module.name] = True
    module._make_briefing()
    request = briefing.safe_urlopen.call_args.args[0]
    assert request.full_url == "http://127.0.0.1:11434/api/chat"
    assert briefing.safe_urlopen.call_args.kwargs["policy"] is briefing.OLLAMA_SERVICE_POLICY
    briefing.attest_ollama_service.assert_called_once_with(manager.config.ollama_host)
    ai_model_integrity.require_fresh_model_attestation.assert_called_once_with(
        "local:latest", stop_event=module.generation_stop_event(),
    )
    payload = json.loads(request.data)
    system, user = (m["content"] for m in payload["messages"])
    assert "macOS" in system and "Windows" not in system
    assert "BEGIN_TELEMETRY" in user and "active_by_severity" in user
    assert "Private sensor" not in user and "sensitive path" not in user
    report = json.loads((tmp_path / "daily_briefing.json").read_text())
    assert report["summary"]["platform"] == "macos"
    assert report["summary"]["window"]["events_omitted"] == 11
    assert report["narrative_authority"] == "advisory-only"
    assert report["source"] == "AI"
    assert "macOS Observe" in (tmp_path / "daily_briefing.txt").read_text(encoding="utf-8")


@pytest.mark.parametrize("hold", [
    "blocked", "remote", "unverified", "unapproved", "changed", "sanitizer", "stopped",
])
def test_macos_briefing_uses_offline_rules_on_hold(mac, tmp_path, monkeypatch, hold):
    module, manager = mac
    manager.config.module_states[module.name] = True
    if hold == "blocked":
        monkeypatch.setattr(briefing, "ollama_blocked", lambda: True)
    elif hold == "remote":
        manager.config.ollama_host = "https://192.0.2.1:11434"
    elif hold == "unverified":
        briefing.attest_ollama_service.side_effect = RuntimeError("unverified")
    elif hold == "unapproved":
        ai_model_integrity.require_fresh_model_attestation.side_effect = RuntimeError("unapproved")
    elif hold == "changed":
        ai_model_integrity.require_fresh_model_attestation.side_effect = (
            lambda *a, **kw: setattr(manager.config, "ollama_model", "other")
        )
    elif hold == "sanitizer":
        monkeypatch.setattr(ai_guardrail, "neutralize_telemetry", Mock(side_effect=ValueError))
    elif hold == "stopped":
        module.stop()
    module._make_briefing()
    briefing.safe_urlopen.assert_not_called()
    report = json.loads((tmp_path / "daily_briefing.json").read_text())
    assert report["source"] == "rules"
    assert "macOS Observe" in report["text"]
    assert "incomplete coverage" in report["text"]
    assert "No automated containment was required" not in report["text"]
    assert report["remediation"] == {}
    assert module._load_cursor()[1] == 1


def test_windows_briefing_keeps_selection_and_endpoint(mac, monkeypatch):
    monkeypatch.setattr(briefing, "current_platform", lambda: "windows")
    monkeypatch.setenv("OLLAMA_HOST", "http://127.0.0.1:11434")
    module = briefing.register()
    assert module.enabled_by_default
    assert module._ask_ollama("inert") == "Local summary."
    payload = json.loads(briefing.safe_urlopen.call_args.args[0].data)
    assert "Windows" in payload["messages"][0]["content"]
    assert module.self_test()[0]


def test_macos_scheduler_preserves_interval_and_stops_during_wait(mac, monkeypatch):
    module, manager = mac
    manager.config.module_states[module.name] = True
    module._interval_s = 10.0
    waits = []

    def wait(seconds):
        waits.append(seconds)
        if len(waits) == 3:
            module.stop()

    monkeypatch.setattr(module, "sleep", wait)
    module.run()
    assert waits == [10.0, 5.0, 5.0]
    assert module._count == 1
    assert module._load_cursor()[1] == 1
    briefing.safe_urlopen.assert_called_once()


@pytest.mark.parametrize("hours", ["0", "-1", "nan", "inf"])
def test_invalid_schedule_cannot_busy_loop(monkeypatch, hours):
    monkeypatch.setenv("ANGERONA_BRIEFING_INTERVAL_H", hours)
    assert briefing.register()._interval_s == 86400

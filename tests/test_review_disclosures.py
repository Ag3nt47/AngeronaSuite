"""Exercise discovery gaps and ARIA consent using inert modules and mock providers."""
import json
from threading import Event
from types import SimpleNamespace

import pytest
from PySide6.QtWidgets import QDialog, QLabel

from angerona.core.defense_memory import DEFENSE_MEMORY_SOURCE
from angerona.core.eventbus import EventBus
from angerona.core.module_base import BaseModule
from angerona.core.module_manager import ModuleManager
from angerona.core.runbook_rag import Hit
from angerona.gui import consilium_bridge, setup_wizard
from angerona.gui.main_window import MainWindow
from angerona.gui.pages import SettingsDialog


def _health(manager):
    owner = SimpleNamespace(
        manager=manager, config=SimpleNamespace(), _selftest_active=Event(),
        scan_center=SimpleNamespace(_busy=False, auto_scan_busy=False),
    )
    return consilium_bridge._run(owner, "health")


@pytest.mark.parametrize("stage", ["bind", "bind_manager", "bind_recorder"])
def test_health_counts_discovery_errors_without_exporting_details(monkeypatch, stage):
    class Broken(BaseModule):
        name = "PRIVATE fixture"

    def fail(*args):
        raise ValueError("PRIVATE binding error")

    class Peer(BaseModule):
        name = "peer"

    monkeypatch.setattr(Broken, stage, fail, raising=False)
    manager = ModuleManager(EventBus(), SimpleNamespace(module_states={}),
                            target_platform="windows", recorder=object())
    monkeypatch.setattr(manager, "_builtin_classes", lambda: [Broken, Peer])
    monkeypatch.setattr(manager, "_external_classes", lambda: [])
    manager.discover()
    assert len(manager.discovery_errors) == 1
    manager.discovery_errors.append("PRIVATE path and exception")
    health = _health(manager)
    assert health["module_health"] == {"off": 1}
    assert health["coverage"] == {"registered": 1, "discovery_error_records": 2, "incomplete": True}
    assert "PRIVATE" not in json.dumps(health)
    assert "Broken" not in json.dumps(health)


def test_health_preserves_existing_response_without_discovery_errors():
    for manager in (SimpleNamespace(modules={}), SimpleNamespace(modules={}, discovery_errors=[])):
        assert _health(manager) == {
            "module_health": {}, "builtins": [], "auto_scan_enabled": False,
            "busy": {"scan_center": False, "automatic": False, "curated_tools": False, "self_test": False},
        }


def test_setup_and_settings_display_the_same_aria_notice(monkeypatch, tmp_path):
    notice = next(field.note for step in setup_wizard.STEPS for field in step.fields
                  if field.key == "aria_cloud_fallback")
    for term in ("redacted question", "posture label", "score", "one redacted excerpt",
                 "Defense Memory", "1,200 characters"):
        assert term in notice
    monkeypatch.setattr("angerona.connectors.voice.Voice.list_input_devices", lambda: [])
    monkeypatch.setattr("angerona.connectors.voice.offline_model_status", lambda: (False, ""))
    monkeypatch.setattr("angerona.connectors.hand_controls.HandControls.status", lambda self: "")
    monkeypatch.setattr("angerona.core.secure_store.read_secret_values", lambda *_: {})
    dialog = SettingsDialog.__new__(SettingsDialog)
    QDialog.__init__(dialog)
    dialog._cfg = SimpleNamespace(data_dir=tmp_path)
    page = dialog._tab_aria()
    try:
        assert not dialog._aria_cloud_fallback_chk.isChecked()
        assert dialog._aria_cloud_fallback_chk.toolTip() == notice
        assert notice in [label.text() for label in page.findChildren(QLabel)]
    finally:
        page.deleteLater()
        dialog.deleteLater()


@pytest.mark.parametrize("match", [True, False])
def test_aria_cloud_payload_includes_score_and_only_bounded_matching_memory(monkeypatch, match):
    hits = [Hit(9, "operator.md", "Notes", "PRIVATE operator notes")]
    if match:
        hits.append(Hit(8, DEFENSE_MEMORY_SOURCE, "Heading", "private@example.org " + "x" * 1300))
    owner = SimpleNamespace(
        _aria_rag=SimpleNamespace(query=lambda question, k: hits),
        _last_posture={"score": 83, "label": "Guarded"},
        _ARIA_ARCH="", _ARIA_COACH="", _aria_context=lambda: "PRIVATE telemetry",
        config=SimpleNamespace(aria_cloud_fallback=True),
    )
    calls = []
    monkeypatch.setattr("angerona.engines.ollama_client.call", lambda *a, **kw: {"error": "offline"})
    monkeypatch.setattr("angerona.engines.ai_consult.consult_ai",
                        lambda prompt: calls.append(prompt) or {"text": "reply"})
    assert "reply" in MainWindow._aria_converse(owner, "Review private@example.org")
    prompt, = calls
    assert "Posture: Guarded (83)" in prompt and "Review [EMAIL]" in prompt
    assert "private@example.org" not in prompt and "PRIVATE" not in prompt
    _, separator, excerpt = prompt.partition("Relevant Angerona reference excerpt:\n")
    assert bool(separator) is match
    if match:
        assert len(excerpt) == 1200 and "[EMAIL]" in excerpt


@pytest.mark.parametrize(("enabled", "response"), [
    (False, {"error": "offline"}),
    (True, {"error": "blocked by AI guardrail"}),
    (True, {"error_type": "OutputHeld"}),
])
def test_aria_never_retries_disabled_or_held_requests(monkeypatch, enabled, response):
    owner = SimpleNamespace(
        _ARIA_ARCH="", _ARIA_COACH="", _aria_context=lambda: "",
        _looks_like_lookup=lambda question: False, config=SimpleNamespace(aria_cloud_fallback=enabled),
    )
    monkeypatch.setattr("angerona.engines.ollama_client.call", lambda *a, **kw: response)
    monkeypatch.setattr("angerona.engines.ai_consult.consult_ai",
                        lambda *a, **kw: pytest.fail("unexpected cloud request"))
    reply = MainWindow._aria_converse(owner, "Review posture")
    assert ("No cloud retry" if enabled else "Local AI unavailable") in reply

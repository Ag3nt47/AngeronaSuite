"""Everything here runs against in-memory, inert inputs."""
from types import SimpleNamespace
import json
import pytest
from angerona.core.eventbus import EventBus, Event, Severity
from angerona.core.module_base import BaseModule
from angerona.core.module_manager import ModuleManager
from angerona.core.security_rulebook import guide, signal_facts, _RULES
from angerona.modules.ai_triage import AITriageModule


@pytest.mark.parametrize("stage", ["bus", "manager", "recorder"])
def test_binding_failure_holds_only_failed_capability(stage, monkeypatch):
    class Bad(BaseModule):
        name = "failed fixture"

        def bind(self, bus):
            if stage == "bus":
                raise ValueError("private exception text")
            super().bind(bus)

        def bind_manager(self, manager):
            if stage == "manager":
                raise ValueError("private exception text")

        def bind_recorder(self, recorder):
            if stage == "recorder":
                raise ValueError("private exception text")

    class Good(BaseModule):
        name = "successful fixture"

    m = ModuleManager(EventBus(), SimpleNamespace(module_states={}), recorder=object())
    monkeypatch.setattr(m, "_builtin_classes", lambda: [Bad, Good])
    monkeypatch.setattr(m, "_external_classes", lambda: [])
    m.discover()
    assert list(m.modules) == list(m.module_trust) == [Good.name]
    assert len(m.discovery_errors) == 1
    assert m.discovery_errors[0].endswith(f"{stage} binding: ValueError")


def test_shadow_legacy_profile_cannot_activate_storage():
    from angerona.modules.shadow_shield import ShadowShield
    shield = ShadowShield()
    shield.bind_manager(SimpleNamespace(config=SimpleNamespace()))
    assert shield._storage_policy_pending == (False, False, 2048, 2048, True)
    with pytest.raises(AttributeError):
        shield.bind_manager(SimpleNamespace(config=SimpleNamespace(shadow_vss_enabled=True)))


def test_all_guides_skip_tools_models_and_retrieval():
    from angerona.gui.main_window import MainWindow
    owner = SimpleNamespace(_aria_action=lambda *_a, **_k: pytest.fail("unexpected tool route"),
                            _aria_converse=lambda *_a, **_k: pytest.fail("unexpected inference"))
    for names, answer in _RULES:
        for name in names:
            assert answer in MainWindow._aria_ask_core(owner, name.upper() + "?")
            assert answer in MainWindow._aria_converse(owner, name)
    for other in ("confirm a", "security guide then run something", "hi", "a" * 140):
        assert guide(other) is None


def test_aria_protects_question_context_and_refusals(monkeypatch):
    from angerona.gui.main_window import MainWindow
    from angerona.engines import ollama_client
    calls = []
    owner = SimpleNamespace(config=SimpleNamespace(aria_cloud_fallback=True),
                            _ARIA_ARCH="arch", _ARIA_COACH="coach",
                            _aria_context=lambda: "x" * 50000)
    monkeypatch.setattr(ollama_client, "call", lambda payload, *_a, **_kw:
                        calls.append(payload) or {"error": "blocked by AI guardrail"})
    monkeypatch.setattr("angerona.engines.ai_consult.consult_ai",
                        lambda *_a, **_kw: pytest.fail("guard refusal must not escalate"))
    assert "shorten" in MainWindow._aria_converse(owner, "y" * 4097)
    assert "No cloud" in MainWindow._aria_converse(owner, "inspect my signal")
    assert len(calls) == 1
    body = calls[0]
    assert "inspect my signal" in body["prompt"] and "UNTRUSTED" in body["prompt"]
    assert "x" * 1101 not in body["prompt"]
    assert "inspect my signal" not in body["system"]
    monkeypatch.setattr(ollama_client, "call", lambda *_a, **_kw: {"error_type": "OutputHeld"})
    assert "No cloud" in MainWindow._aria_converse(owner, "inspect my signal")


def test_only_fixed_signal_facts_survive():
    original = Event("private", "private", Severity.CRITICAL, details={
        "path": "private", "technique": "T1000.001", "pid": 9,
        "interface_type": "VPN", "unrelated": "private",
    })
    facts = json.loads(signal_facts(original))
    assert facts["reported_family"] == "other" and facts["interface"] == "vpn"
    assert facts["reported_technique"] == "T1000.001"
    assert "private" not in str(facts)
    assert original.details["path"] == "private"


@pytest.mark.parametrize("reply", [None, "unknown"])
def test_priority_budget_is_narrative_only(monkeypatch, reply):
    m = AITriageModule()
    events = [Event("fixture", "sensitive", Severity.HIGH) for _ in range(7)]
    events.append(Event("fixture", "important", Severity.CRITICAL))
    m._bus = object()
    attempts, outputs, sleeps = [], [], []

    def sleep(*_a, **_k):
        if sleeps:
            m.stop()
        sleeps.append(1)

    monkeypatch.setattr(m, "sleep", sleep)
    monkeypatch.setattr(m, "poll_bus_events", lambda **_kw: (events, True))
    monkeypatch.setattr(m, "_bind_speculative_consumer", lambda: None)
    monkeypatch.setattr(m, "_consume_speculative_frame", lambda _ev: False)
    monkeypatch.setattr(m, "_ask", lambda text: attempts.append(json.loads(text)) or reply)
    monkeypatch.setattr(m, "emit", lambda *args, **kw: outputs.append(kw))
    monkeypatch.setattr("angerona.core.threat.is_active_threat", lambda _ev: True)
    monkeypatch.setattr("angerona.modules.behavioral_tuner.get_tuner", lambda: None)
    m._run_generation()
    assert len(attempts) == 4 and attempts[0]["severity"] == "CRITICAL"
    assert outputs[-1]["narrative_unavailable"] == (0 if reply else 4)
    assert outputs[-1]["narrative_budget_omitted"] == 4 and outputs[-1]["priority_history_gap"]
    assert all(row["response_authorized"] is False for row in outputs)
    assert events[0].message == "sensitive" and len(events) == 8


def test_ollama_phase_metrics_are_bounded_and_text_free(monkeypatch):
    from angerona.engines import ollama_client as client
    monkeypatch.setattr(client, "_METRICS", {})
    client._record_metrics({"prompt_eval_duration": 10, "load_duration": 2, "total_duration": 15,
                            "prompt": "private", "eval_count": False,
                            "eval_duration": float("inf"), "prompt_eval_count": 10 ** 500}, 0.5)
    row = client.diagnostics_snapshot()
    assert row["load_duration"] == 2 and row["total_duration"] == 15 and row["prompt_eval_duration"] == 10
    assert not set(row).intersection({"prompt", "eval_duration", "eval_count", "prompt_eval_count"})


def test_real_signal_shapes_and_guide_voice():
    from angerona.gui.main_window import MainWindow
    spoken = []
    owner = SimpleNamespace(aria_voice=SimpleNamespace(enabled=True, speak_async=spoken.append))
    MainWindow._aria_speak(owner, guide("ollama offline"))
    assert "Chill" in spoken[0] and "Settings" in spoken[0]
    for key, value in (("mitre", "T1071.001"), ("mitre_tags", ["T1071.001"])):
        event = Event("Network Monitor", "not forwarded", Severity.HIGH, details={
            "raddr": "private address", "interface_type": "Virtual_VPN", key: value})
        facts = json.loads(signal_facts(event))
        assert facts["network_reference"] and facts["interface"] == "vpn"
        assert facts["reported_technique"] == "T1071.001" and "private" not in str(facts)


def test_rejected_owner_loses_only_its_retained_callbacks(monkeypatch):
    deliveries = []

    class Broken(BaseModule):
        name = "Broken fixture"

        def receive(self, event):
            deliveries.append(self)

        def bind(self, bus):
            super().bind(bus)
            bus.subscribe(self.receive)

        def bind_manager(self, manager):
            raise RuntimeError("inert")

    bus = EventBus()
    peer = Broken()
    peer.bind(bus)
    manager = ModuleManager(bus, SimpleNamespace(module_states={}))
    monkeypatch.setattr(manager, "_builtin_classes", lambda: [Broken])
    monkeypatch.setattr(manager, "_external_classes", lambda: [])
    manager.discover()
    assert manager.discovery_errors and not manager.modules
    bus.publish(Event("local", "inert"))
    assert deliveries == [peer]

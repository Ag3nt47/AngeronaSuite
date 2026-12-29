"""Inert local fixtures for the opt-in macOS Ollama inventory observer."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

import angerona.modules
from angerona.core import ollama_lifecycle
from angerona.core.eventbus import BusAuthority, EventBus, Severity
from angerona.core.module_manager import ModuleManager
from angerona.core.platforms import declared_platforms_from_source
from angerona.core.threat import is_active_threat
from angerona.modules import ai_model_integrity as guard


@pytest.fixture
def mac(monkeypatch, tmp_path):
    root = tmp_path.resolve()
    data, home = root / "data", root / "account"
    data.mkdir()
    (data / "bus.key").write_text((b"q" * 32).hex(), encoding="ascii")
    monkeypatch.setattr(guard, "_repo_root", lambda: data)
    monkeypatch.setattr(guard, "current_platform", lambda: "macos")
    monkeypatch.setattr(guard, "_ATTESTATION_CACHE", {})
    monkeypatch.setattr(ollama_lifecycle, "_account_model_home", lambda: str(home))
    for variable in ("ANGERONA_OLLAMA_MODELS", "OLLAMA_MODELS"):
        monkeypatch.delenv(variable, raising=False)
    inherited = root / "inherited"
    (inherited / ".ollama" / "models").mkdir(parents=True)
    for variable in ("HOME", "USERPROFILE"):
        monkeypatch.setenv(variable, str(inherited))
    models = home / ".ollama" / "models"
    models.mkdir(parents=True)
    return SimpleNamespace(home=home, inherited=inherited, models=models, data=data)


def test_mac_discovery_and_opt_in_without_support_pack(monkeypatch, mac):
    source = Path(guard.__file__)
    assert declared_platforms_from_source(source) == {"windows", "macos"}
    # Exercise real AST preflight and construction for this one bundled module.
    package = mac.data / "fixtures"
    package.mkdir()
    (package / source.name).write_bytes(source.read_bytes())
    monkeypatch.setattr(angerona.modules, "__path__", [str(package)])
    monkeypatch.setattr(angerona.modules, "__file__", str(package / "__init__.py"))
    config = SimpleNamespace(module_states={})
    manager = ModuleManager(EventBus(), config, target_platform="darwin")
    monkeypatch.setattr(manager, "_external_classes", lambda: [])
    manager.discover()
    assert manager.discovery_errors == []
    row, = manager.capability_inventory()
    assert row["capability_id"] == "angerona.builtin.ai_model_integrity"
    assert row["available"] and not row["enabled"]
    assert row["capability_mode"] == "observe" and row["response_authority"] == "none"
    assert row["name"] == "AI Model Integrity Guard"
    config.module_states[row["name"]] = True
    assert manager.is_enabled(row["name"])
    observer = manager.modules[row["name"]]
    with pytest.raises(PermissionError, match="read-only"):
        observer.rebaseline(approved=True)
    assert not observer._baseline_path.exists()


def test_mac_uses_account_home_and_never_falls_back_from_invalid_override(monkeypatch, mac):
    locate = guard.AIModelIntegrityGuardModule._models_root
    assert locate() == mac.models
    custom = mac.home / "custom"
    custom.mkdir()
    monkeypatch.setenv("OLLAMA_MODELS", str(custom))
    assert locate() == custom
    monkeypatch.setenv("ANGERONA_OLLAMA_MODELS", str(mac.models))
    assert locate() == mac.models
    for bad in ("relative", str(mac.home / "missing"), str(mac.data / "bus.key")):
        monkeypatch.setenv("ANGERONA_OLLAMA_MODELS", bad)
        assert locate() is None
    assert not (mac.home / "missing").exists()


def test_mac_rejects_redirected_model_ancestor(monkeypatch, mac):
    alias = mac.home / "alias"
    try:
        alias.symlink_to(mac.home / ".ollama", target_is_directory=True)
    except (NotImplementedError, OSError):
        pytest.skip("Directory symlinks unavailable")
    monkeypatch.setenv("OLLAMA_MODELS", str(alias / "models"))
    assert guard.AIModelIntegrityGuardModule._models_root() is None


def test_windows_selection_and_profile_discovery_are_unchanged(monkeypatch, mac):
    monkeypatch.setattr(guard, "current_platform", lambda: "windows")
    monkeypatch.setenv("ANGERONA_OLLAMA_MODELS", str(mac.home / "missing"))
    module = guard.register()
    module.bind_manager(SimpleNamespace(platform="windows"))
    assert module.enabled_by_default and module.capability_mode == "detect"
    assert module._models_root() == mac.inherited / ".ollama" / "models"
    assert module._read_only_root is None


def _one_pass(monkeypatch):
    observer = guard.register()
    observer.bind_manager(SimpleNamespace(platform="macos"))
    bus = EventBus()
    bus.arm(BusAuthority(b"q" * 32))
    observer.bind(bus)
    monkeypatch.setattr(observer, "_wait_for_next_scan", lambda stop: stop.set())
    observer.run()
    assert all(bus.verify(event) for event in bus.recent())
    return observer, bus.recent()[0]


def test_mac_observer_never_enrolls_live_bytes_and_reports_drift_without_response(monkeypatch, mac):
    content = b"inert bytes"
    digest = hashlib.sha256(content).hexdigest()
    blob = mac.models / "blobs" / f"sha256-{digest}"
    blob.parent.mkdir()
    blob.write_bytes(content)
    manifest = mac.models / "manifests" / "registry.ollama.ai" / "library" / "fixture" / "latest"
    manifest.parent.mkdir(parents=True)
    manifest.write_text(json.dumps({
        "config": {"digest": f"sha256:{digest}", "size": len(content)}, "layers": [],
    }), encoding="utf-8")
    observer, event = _one_pass(monkeypatch)
    assert event.details["baseline_status"] == "approval-required"
    assert event.details["response_authorized"] is False
    assert not observer._baseline_path.exists()
    assert guard._ATTESTATION_CACHE == {}

    # Explicit approval is independent of the managed read-only observer.
    approver = guard.register()
    with pytest.raises(PermissionError, match="explicit"):
        approver.rebaseline()
    assert approver.rebaseline(approved=True) == 2
    original = approver._baseline_path.read_bytes()
    observer, _ = _one_pass(monkeypatch)
    assert observer.health == 100 and observer._verified == 2
    addition = blob.parent / "new-asset"
    addition.write_bytes(b"unapproved")
    observer, event = _one_pass(monkeypatch)
    assert observer._mismatches == 1 and event.severity == Severity.CRITICAL
    assert event.details["response_authorized"] is False and not is_active_threat(event)
    assert "blocked" not in event.message
    addition.unlink()
    blob.write_bytes(b"changed fixture")
    observer, event = _one_pass(monkeypatch)
    assert observer.health == 0 and event.severity == Severity.CRITICAL
    assert event.details["response_authorized"] is False and not is_active_threat(event)
    assert "content address" in event.details["error"]
    monkeypatch.setenv("ANGERONA_OLLAMA_MODELS", str(mac.home / "gone"))
    observer, event = _one_pass(monkeypatch)
    assert observer.health == 0 and "directory is unavailable" in event.details["error"]
    assert event.details["response_authorized"] is False and not is_active_threat(event)
    assert approver._baseline_path.read_bytes() == original
    assert guard._ATTESTATION_CACHE == {}

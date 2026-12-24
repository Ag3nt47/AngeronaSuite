"""Memoized live-table assurance must equal a fresh assessment for every input."""
import os
from types import SimpleNamespace

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

import pytest

from angerona.core.capability_assurance import SourceAnchor, assess_capability
from angerona.gui import pages


class _Module:
    name = "memo"
    enabled_by_default = True
    supported_platforms = ("windows",)
    capability_mode = "detect"
    platform_requirements = ()


def _operational(**changes):
    value = {
        "status": "running", "health": 100, "health_state": "ok", "thread_alive": True,
        "first_cycle_complete": True, "event_overflow_count": 0, "crash_count": 0,
    }
    value.update(changes)
    return value


@pytest.fixture
def harness(monkeypatch):
    pages._ASSURANCE_MEMO.clear()
    anchor = [SourceAnchor()]
    monkeypatch.setattr(pages, "cached_declaration_anchor", lambda _module: anchor[0])
    calls = []

    def counted(*args, **kwargs):
        calls.append(1)
        return assess_capability(*args, **kwargs)

    monkeypatch.setattr(pages, "assess_capability", counted)
    module = _Module()
    module._angerona_contract = SimpleNamespace(metadata_gaps=("a",), self_test="module-specific")
    yield module, anchor, calls
    pages._ASSURANCE_MEMO.clear()


def test_unchanged_inputs_are_assessed_once(harness):
    module, _anchor, calls = harness
    manager = SimpleNamespace(platform="windows")
    first = pages._module_assurance(manager, module, _operational(), enabled=True)
    assert pages._module_assurance(manager, module, _operational(), enabled=True) is first
    assert len(calls) == 1


def test_every_input_change_reassesses_and_matches_a_fresh_result(harness):
    module, anchor, calls = harness
    state = {"platform": "windows", "enabled": True, "operational": _operational()}

    def check():
        before = len(calls)
        manager = SimpleNamespace(platform=state["platform"])
        result = pages._module_assurance(
            manager, module, state["operational"], enabled=state["enabled"])
        assert len(calls) == before + 1
        assert result == assess_capability(
            module, contract=module._angerona_contract, operational=state["operational"],
            platform=state["platform"], enabled=state["enabled"], source_anchor=anchor[0])

    check()
    for field, value in (("status", "error"), ("status", "stopped"), ("health", 40),
                         ("health_state", "critical"), ("thread_alive", False),
                         ("first_cycle_complete", False), ("event_overflow_count", 2),
                         ("crash_count", 1)):
        state["operational"] = {**state["operational"], field: value}
        check()
    state["enabled"] = False
    check()
    state["platform"] = "linux"
    check()
    anchor[0] = SourceAnchor(source_state="available", source_path="x.py", source_line=3)
    check()
    module._angerona_contract = SimpleNamespace(metadata_gaps=("b",), self_test="module-specific")
    check()
    module._angerona_contract = SimpleNamespace(metadata_gaps=("b",), self_test="readiness-only")
    check()
    module.supported_platforms = ("linux",)
    check()


def test_inspector_snapshots_with_evidence_are_never_memoized(harness):
    module, _anchor, calls = harness
    manager = SimpleNamespace(platform="windows")
    detailed = {**_operational(health=50), "health_note": "first"}
    pages._module_assurance(manager, module, detailed, enabled=True)
    pages._module_assurance(manager, module, detailed, enabled=True)
    assert len(calls) == 2
    assert not pages._ASSURANCE_MEMO

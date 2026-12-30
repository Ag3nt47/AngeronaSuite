"""Check offline evidence without creating a drill, listener, worker or host sensor."""
from __future__ import annotations

import json
from pathlib import Path
import socket
import subprocess

import pytest

from tools import benchmark_simulation_coverage as bench


def test_default_inventory_excludes_noise_and_observations_never_score():
    plan, steps = bench._plans()
    result = bench._red_team(plan)
    assert result["expected_positive"] == 50
    assert result["distinct_contracts"] == 37
    assert result["matcher_inputs"] == {"file": 48, "process": 2}
    assert result["excluded"] == {"unmonitored": 2}
    assert result["matched_expected_id"] == 50
    assert result["raw_observations_only"] == {
        "attributed": 50, "analytic_credit": 0, "containment_credit": 0,
    }
    assert len({row["id"] for row in result["classifications"]}) == 50
    assert sum(bool(row.control_kinds) for row in steps) == 6


def test_no_classifier_cannot_be_credited_from_expected_labels(monkeypatch):
    plan, _ = bench._plans()
    monkeypatch.setattr(bench.purple_guard, "classify_marker", lambda _path: None)
    result = bench._red_team(plan)
    assert result["matched_expected_id"] == 2
    assert result["raw_observations_only"]["analytic_credit"] == 0
    assert result["expected_positive"] == 50


def test_neutral_inputs_have_no_purple_match():
    assert bench.purple_guard.classify_marker(Path("_redteam_benign_note_00000001.txt")) is None
    assert bench.purple_guard.classify_marker(Path("notes.txt")) is None
    event = bench.Event("Process Monitor", "ordinary observation", details={
        "event_type": "process_creation", "cmdline": "ordinary note",
    })
    assert bench.purple_guard.classify_process_event(event) is None


def test_default_plan_replay_without_live_runtime(monkeypatch):
    pytest.importorskip("yara_x")

    def forbidden(*_args, **_kwargs):
        pytest.fail("Offline fixtures must not launch a simulation or perform host actions")

    monkeypatch.setattr(socket, "socket", forbidden)
    monkeypatch.setattr(subprocess, "Popen", forbidden)
    monkeypatch.setattr(Path, "write_bytes", forbidden)
    monkeypatch.setattr(Path, "write_text", forbidden)
    monkeypatch.setattr(bench.simulation_session.SimulationSession, "start", forbidden)
    monkeypatch.setattr(bench.red_team.RedTeamEngine, "start", forbidden)
    result = bench.benchmark()
    shark = result["shark"]
    assert result["expected_positive"] == 58
    assert result["live_catch_rate"] is result["live_containment_rate"] is None
    assert shark["expected_positive"] == 8
    assert shark["excluded"] == {"resilience": 1, "unmonitored": 2}
    assert shark["file_inputs"] == 7
    assert shark["file_steps_matching_all_rules"] == shark["file_steps"] == 6
    assert shark["network_steps_untested"] == 2
    assert shark["benign_note_matches"] == []
    assert all(row["all_expected_rules"] is None for row in shark["classifications"]
               if row["operation"] == "exfiltration")
    saved = json.loads((bench.RESULTS / "results.json").read_text(encoding="utf-8"))
    # Release and dependency metadata are snapshots. Recheck the actual classifications.
    assert result["red_team"] == saved["red_team"]
    assert shark["classifications"] == saved["shark"]["classifications"]

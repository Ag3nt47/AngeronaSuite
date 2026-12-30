"""Passive observations must reflect published evidence, never grant live credit."""
from __future__ import annotations

import json
import socket
import subprocess
import threading

import pytest

from tools import benchmark_drill_observation as bench


def test_default_observation_replay_is_offline_and_unscored(monkeypatch):
    pytest.importorskip("yara_x")

    def forbidden(*args, **kwargs):
        pytest.fail("Unexpected host activity during passive replay")

    monkeypatch.setattr(socket, "socket", forbidden)
    monkeypatch.setattr(subprocess, "Popen", forbidden)
    monkeypatch.setattr(threading.Thread, "start", forbidden)
    monkeypatch.setattr(bench.inventory.simulation_session.SimulationSession, "start", forbidden)
    monkeypatch.setattr(bench.red_team.RedTeamEngine, "start", forbidden)
    monkeypatch.setattr(bench.purple_guard, "acquire_redteam_validation_lease", forbidden)
    result = bench.benchmark()
    assert result["live_catch_rate"] is result["live_containment_rate"] is None
    assert result["expected_positive"] == 58
    red = result["red_team"]
    assert red["expected_positive"] == red["matched_steps"] == 50
    assert red["inputs"] == {"file": 48, "process": 2}
    assert red["excluded"] == {"unmonitored": 2}
    assert len({row["id"] for row in red["steps"]}) == 50
    assert all(row["matched"] for row in red["steps"])
    assert red["negative_controls"] == 50
    assert red["false_positives"] == red["repeat_scan_events"] == red["unassigned_events"] == 0
    assert red["aar"] == {
        "attributed_observations": 50, "authenticated_observations": 0,
        "analytic_credit": 0, "containment_credit": 0,
    }
    shark = result["shark"]
    assert shark["expected_positive"] == 8
    assert shark["file_steps_matching_all_rules"] == shark["file_steps"] == 6
    assert shark["negative_controls"] == shark["file_inputs"] == 7
    assert shark["false_positives"] == 0
    assert shark["unmeasured"] == [
        {"cycle": i, "operation": "exfiltration"} for i in (1, 2)
    ]
    assert "offline-observation-" not in json.dumps(result)


def test_no_publication_means_no_observation_even_when_classifiers_match(tmp_path, monkeypatch):
    plan, _ = bench.inventory._plans()
    monkeypatch.setattr(bench.purple_guard.PurpleGuard, "emit", lambda *args, **kwargs: None)
    result = bench._red_team(plan, tmp_path)
    assert result["expected_positive"] == 50
    assert result["matched_steps"] == result["aar"]["attributed_observations"] == 0


def test_incorrect_ids_and_noise_are_counted_separately(tmp_path, monkeypatch):
    plan, _ = bench.inventory._plans()
    monkeypatch.setattr(bench.purple_guard, "classify_marker", lambda path: ("T1059", "test"))
    result = bench._red_team(plan, tmp_path)
    assert result["expected_positive"] == result["aar"]["attributed_observations"] == 50
    assert result["matched_steps"] == 2
    assert result["negative_controls"] == 50
    assert set(result["false_positives_by_kind"]) == {"unrelated", "custom", "noise"}
    assert result["false_positives"] > 0
    assert result["aar"]["analytic_credit"] == 0


def test_held_out_control_rows_and_repeated_inputs(tmp_path):
    pytest.importorskip("yara_x")
    measured = bench.neutral_controls()
    report = json.loads(bench.NEUTRAL.with_name("observations.json").read_text(encoding="utf-8"))
    assert measured == report["independent_controls"]
    assert measured["counts"] == {"process": 30, "text": 100}
    assert len(measured["rows"]) == 130 and measured["false_positives"] == 0
    case = tmp_path / "duplicate.jsonl"
    case.write_text('{"id":"a","text":"note"}\n{"id":"b","text":"note"}\n', encoding="utf-8")
    with pytest.raises(ValueError, match="duplicate"):
        bench.neutral_controls(case)


def test_offline_benchmark_refuses_shared_active_guard(tmp_path, monkeypatch):
    monkeypatch.setattr(bench.purple_guard, "_runtime_targets_snapshot", lambda: (tmp_path,))
    with pytest.raises(RuntimeError, match="offline interpreter"):
        bench._observe(tmp_path, [], [])

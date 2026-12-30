"""Passive report accounting over in-memory fixture events and plans."""

import json

import pytest

from angerona.core import report_attest
from angerona.core.eventbus import Event, Severity
from angerona.shark import aar_report as aar


def _history(count=1):
    return {
        "kind": "red_team", "run_id": "fixture", "status": "completed",
        "campaign": {"score_eligible": True},
        "steps": [
            {"stage": "Fixture", "description": "Inert marker", "technique": "test",
             "ts_start": 100.0 + i, "step_id": f"step-{i}", "artifact_paths": ["shared.txt"]}
            for i in range(count)
        ],
    }


def _event(step, **fields):
    return Event("Fixture Detector", "fixture alert", Severity.HIGH, step["ts_start"] + 1, {
        "run_id": "fixture", "step_id": step["step_id"], "path": "shared.txt",
        "evidence_type": "native_analytic_detection", "detector_verdict": "positive",
        **fields,
    })


def test_repeated_path_preserves_each_exact_detection_and_an_actual_miss():
    history = _history(10)
    events = [_event(step) for step in history["steps"]]
    rows = aar.evaluate(history, events[::-1])
    assert [row.catch for row in rows] == events
    assert [row.observation for row in rows] == events
    # A duplicate of another step's evidence cannot replace a missing detection.
    events[4] = events[3]
    rows = aar.evaluate(history, events)
    assert rows[4].catch is None and rows[4].observation is None
    assert sum(row.catch is not None for row in rows) == 9
    assert aar._containment_metrics(history, rows)["count"] == 0


@pytest.mark.parametrize("conflict", [
    {"run_id": "another-run"}, {"step_id": "another-step"},
    {"drill_run_id": "another-run"}, {"drill_step_id": "another-step"},
])
def test_explicit_conflict_cannot_fall_back_to_shared_artifact(conflict):
    history = _history()
    event = _event(history["steps"][0], **conflict)
    row, = aar.evaluate(history, [event])
    assert row.observation is None and row.catch is None


def test_untagged_path_evidence_still_requires_an_analytic_verdict():
    history = _history()
    event = _event(history["steps"][0])
    del event.details["run_id"], event.details["step_id"]
    assert aar.evaluate(history, [event])[0].catch is event
    event.details["evidence_type"] = "sensor_observation"
    row, = aar.evaluate(history, [event])
    assert row.observation is event and row.catch is None


def test_run_scoped_file_receipts_without_step_id_share_one_detection():
    history = _history()
    step = history["steps"][0]
    step["attack_ids"] = ["T1003"]
    native = _event(step)
    del native.details["step_id"]
    validation = Event("Purple Remediation Guard", "fixture validation", Severity.HIGH, 102, {
        "run_id": history["run_id"], "path": "shared.txt", "mitre": "T1003",
        "detector_policy": "reviewed-redteam-candidate", "detector_verdict": "positive",
        "evidence_type": "simulation_contract_validation",
    })
    row, = aar.evaluate(history, [validation, native])
    assert row.catch is row.native_catch is native
    assert row.simulation_validation is validation
    assert "Detection coverage : 1/1" in aar.render(history, [row])


@pytest.mark.parametrize("status", ["incomplete", "cancelled"])
def test_withheld_plan_never_turns_unattempted_steps_into_misses(status, tmp_path, monkeypatch):
    history = _history(10)
    history["campaign"] = {
        "expected_steps": 10, "score_eligible": False,
        "expected_plan": [dict(step, plan_step_id=step["step_id"]) for step in history["steps"]],
    }
    history.update(status=status, steps=[])
    rows = aar._incomplete_redteam_verdicts(history)
    text = aar.render(history, rows, "RED TEAM")
    assert aar._containment_metrics(history, rows) == {
        "count": 0, "eligible": 10, "rate": None, "outcome": "inconclusive",
    }
    assert "Steps run  : 0" in text
    assert "Detection coverage : WITHHELD" in text
    assert "MISSED" not in text and "not detected inside" not in text
    assert "correlated response actions: 0/0" not in text
    assert "Action contracts   : WITHHELD" in text
    key = tmp_path / "fixture.key"
    key.write_text("42" * 32, encoding="ascii")
    monkeypatch.setattr(report_attest, "_key_path", lambda: key)
    report = aar._write_report(tmp_path, history, rows, text, "redteam_aar")
    payload = json.loads(report.report_bytes)
    assert report_attest.verify(payload) == "ok"
    assert payload["steps_run"] == 0 and payload["detection_steps"] == 10
    assert payload["evidence_taxonomy"]["compatible_analytic_union"]["rate"] is None

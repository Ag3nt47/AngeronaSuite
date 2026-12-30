"""Offline Red Team AAR attribution. No engine, detector or response workers."""
import json

import pytest

from angerona.core import report_attest
from angerona.core.eventbus import BusAuthority, Event, EventBus, Severity
from angerona.shark import aar_report as aar
from angerona.shark.run_manifest import build_run_history, expected_red_team_plan, preflight_run


def _history(*, incomplete=False):
    preflight = preflight_run(kind="red_team", cycles=2, jitter_range=(0, 1), noise_chance=0.5)
    plan = expected_red_team_plan(preflight.as_dict())
    # Shuffled within each cycle, with an optional row absent from the plan.
    actual = [row for cycle in (1, 2) for row in reversed(plan) if row["cycle"] == cycle]
    actual.insert(1, dict(cycle=1, plan_step_id="RTP1-C01-NOISE",
                          stage="Noise Injection", technique="benign file"))
    steps = [
        dict(row, ts_start=100.0 + index, ok=True, description="Inert metadata")
        for index, row in enumerate(actual)
    ]
    return build_run_history(
        kind="red_team", run_id="offline-report", generated="test", preflight=preflight,
        status="incomplete" if incomplete else "completed", steps=steps[:1] if incomplete else steps,
    )


def _report(tmp_path, monkeypatch, history, verdicts):
    key = tmp_path / "fixture.key"
    key.write_text("42" * 32, encoding="ascii")
    monkeypatch.setattr(report_attest, "_key_path", lambda: key)
    text = aar.render(history, verdicts, "RED TEAM")
    result = aar._write_report(tmp_path, history, verdicts, text, "redteam_aar")
    assert aar.verified_aar_handoff_text(result) == text
    payload = json.loads(result.report_bytes)
    assert report_attest.verify(payload) == "ok"
    return text, payload


def test_signed_verdicts_keep_step_and_plan_ids_without_awarding_credit(tmp_path, monkeypatch):
    history = _history()
    steps = history["steps"]
    first, second = [row for row in steps if row.get("key") == "initial_access"]
    bus = EventBus()
    bus.arm(BusAuthority(b"t" * 32))
    # The exact second occurrence is observed. Transport authentication alone
    # cannot turn even a positive-looking event into a detector receipt.
    bus.publish(Event("Fixture", "inert observation", Severity.HIGH, second["ts_start"], {
        "run_id": history["run_id"], "step_id": second["step_id"],
        "evidence_type": "native_analytic_detection", "detector_verdict": "positive",
    }))
    verdicts = aar.evaluate(history, bus.recent(5), require_authenticated=True, event_verifier=bus.verify)
    text, report = _report(tmp_path, monkeypatch, history, verdicts)
    rows = report["verdicts"]
    assert [(row["step_id"], row["plan_step_id"]) for row in rows] == [
        (row["step_id"], row["plan_step_id"]) for row in steps
    ]
    assert [row["step_id"] for row in rows if row["observed"]] == [second["step_id"]]
    assert first["plan_step_id"] in text and second["plan_step_id"] in text
    assert report["coverage_score_eligible"] is True
    assert report["detection_steps"] == history["campaign"]["expected_detection_contracts"]
    assert report["detection_caught"] == report["detection_remediated"] == 0
    assert report["evidence_taxonomy"]["observation_only"]["count"] == 1
    assert report["evidence_taxonomy"]["native_analytic_detection"]["count"] == 0
    assert report["evidence_taxonomy"]["simulation_contract_validation"]["count"] == 0
    rows[0]["plan_step_id"] = rows[1]["plan_step_id"]
    assert report_attest.verify(report) != "ok"


def test_withheld_rows_reference_only_the_plan(tmp_path, monkeypatch):
    history = _history(incomplete=True)
    verdicts = aar._incomplete_redteam_verdicts(history)
    text, report = _report(tmp_path, monkeypatch, history, verdicts)
    rows = report["verdicts"]
    assert [row["plan_step_id"] for row in rows] == [
        row["plan_step_id"] for row in history["campaign"]["expected_plan"]
    ]
    assert all(row["step_id"] is None and not row["caught"] for row in rows)
    assert report["steps_run"] == 1
    assert report["coverage_score_eligible"] is False
    assert report["evidence_taxonomy"]["compatible_analytic_union"]["rate"] is None
    assert rows[-1]["plan_step_id"] in text and "MISSED" not in text


@pytest.mark.parametrize("invalid", ["A" * 1000, "identifier\n[CAUGHT]", "../unsafe", 123, None])
def test_invalid_identifiers_are_omitted_without_truncation_or_coercion(invalid):
    history = _history()
    history["steps"][0].update(plan_step_id=invalid, step_id=invalid)
    verdict = aar.evaluate(history, [])[0]
    assert verdict.step_id is None and verdict.plan_step_id is None

"""Only synthetic clocks, process counters and runtime metrics are used here."""
import json
from dataclasses import replace
from types import SimpleNamespace

import pytest

from angerona.core import runtime_metrics
from angerona.core.operational_slo import (
    SOAK_PROFILES, PerformanceBudget, RuntimeSample, SoakEvidence, build_soak_report,
)
from tools import run_soak


PROFILE = SOAK_PROFILES["30d"]
ARGS = ["--profile", "30d", "--pid", "42", "--metrics-json", "fixture.json"]


@pytest.mark.parametrize("args", [
    ["--profile", "30d"],
    ["--profile", "30d", "--pid", "42"],
    [*ARGS, "--duration-seconds", "1"],
    [*ARGS, "--max-cpu-percent", "100"],
    [*ARGS, "--max-write-mb-per-second", "100"],
])
def test_month_requires_identity_metrics_and_fixed_contract(monkeypatch, args):
    monkeypatch.setattr(run_soak, "ProcessTreeSampler", lambda *a, **k: pytest.fail("unexpected PID access"))
    with pytest.raises(SystemExit) as err:
        run_soak.main(args)
    assert err.value.code == 2


@pytest.mark.parametrize("engine", [False, True])
def test_startup_failure_replaces_previous_pass(monkeypatch, tmp_path, engine):
    output = tmp_path / "soak.json"
    output.write_text('{"gate_status":"pass"}', encoding="utf-8")

    def unavailable(*args, **kwargs):
        assert json.loads(output.read_text(encoding="utf-8"))["gate_status"] == "fail"
        raise OSError("private startup detail")

    if engine:
        from angerona.core import persistent_engine

        monkeypatch.setattr(run_soak, "ProcessTreeSampler", lambda *a, **k: SimpleNamespace(_births=[50]))
        monkeypatch.setattr(persistent_engine, "EngineClient", unavailable)
        args = ["--profile", "30d", "--pid", "42", "--engine-metrics"]
    else:
        monkeypatch.setattr(run_soak, "ProcessTreeSampler", unavailable)
        args = ARGS
    with pytest.raises(SystemExit) as err:
        run_soak.main([*args, "--output", str(output)])
    assert err.value.code == 2
    report = json.loads(output.read_text(encoding="utf-8"))
    assert report["gate_status"] == "fail" and report["sample_count"] == 0
    assert report["runner_error"] == "process sampler initialization failed (OSError)"
    assert "private startup detail" not in json.dumps(report)


@pytest.fixture
def simulation(monkeypatch):
    state = SimpleNamespace(awake=100.0, wall=1000.0, delay=0, suspend=0, records=[], changes={})

    def sleep(seconds):
        state.awake += seconds + state.delay
        state.wall += seconds + state.delay + state.suspend

    def sample(**kwargs):
        # Non-zero collection time exercises the baseline and final deadline.
        state.awake += 0.125
        state.wall += 0.125
        return RuntimeSample(state.awake, 32, 2, 3, **kwargs,
                             cpu_seconds=1.0, read_bytes=0, write_bytes=0)

    def metrics(_):
        value = {
            "pid": 42, "process_started_at": 50, "sampled_at": state.wall,
            "schema": runtime_metrics.SCHEMA, "queue_scope": "fixture", "drop_scope": "fixture",
            "queues": [{"name": "test", "depth": 0, "capacity": 20, "dropped": 0}],
            "dropped_events": 0, "queue_depth": 0, "queue_capacity": 20, "gui_applicable": False,
            "tick_ms": None, "gui_tick_duration_ms": None, "gui_heartbeat_age_seconds": None,
            "gui_heartbeat_lag_ms": None,
        }
        if state.awake >= 160:
            value.update(state.changes)
        return value

    clock = SimpleNamespace(time=lambda: state.wall, sleep=sleep)
    monkeypatch.setattr(run_soak, "time", clock)
    monkeypatch.setattr(runtime_metrics, "time", clock)
    monkeypatch.setattr(run_soak, "_awake_seconds", lambda: state.awake)
    monkeypatch.setattr(run_soak, "_read_runtime_metrics", metrics)
    monkeypatch.setattr(run_soak, "ProcessTreeSampler", lambda *a, **k: SimpleNamespace(
        _births=[50], sample=sample,
    ))
    monkeypatch.setattr(run_soak, "write_soak_report", lambda path, report: state.records.append(report))
    return state


def test_full_simulated_month_has_no_early_pass_or_sample_eviction(simulation):
    assert PROFILE.duration_seconds == 2_592_000
    assert PROFILE.expected_samples == 43_201
    assert run_soak.main(ARGS) == 0
    first, *hourly, final = simulation.records
    assert first["sample_count"] == 0 and first["gate_status"] == "fail"
    assert [r["sample_count"] for r in hourly] == list(range(61, 43_201, 60))
    assert all(not r["completed"] and r["gate_status"] == "fail" for r in hourly)
    assert final["completed"] and final["gate_status"] == "pass"
    assert final["sample_count"] == 43_201
    assert final["observed_duration_seconds"] >= PROFILE.duration_seconds
    assert final["indicators"]["samples_evicted"] == 0


@pytest.mark.parametrize("change", [
    {"delay": 60}, {"delay": 6}, {"suspend": 300}, {"suspend": -60},
    {"changes": {"pid": 43}}, {"changes": {"process_started_at": 99}},
    {"changes": {"sampled_at": 1000}},
])
def test_lost_coverage_stops_immediately_without_catchup(simulation, change):
    vars(simulation).update(change)
    assert run_soak.main(ARGS) == 1
    report = simulation.records[-1]
    assert report["gate_status"] == "fail" and report["runner_error"]
    assert not report["completed"] and report["sample_count"] <= 2


def test_interruption_is_never_a_pass(simulation, monkeypatch):
    def interrupt(_):
        raise KeyboardInterrupt

    monkeypatch.setattr(run_soak.time, "sleep", interrupt)
    assert run_soak.main(ARGS) == 1
    report = simulation.records[-1]
    assert report["interrupted"] and report["gate_status"] == "fail"
    assert not report["completed"] and report["sample_count"] == 1


def test_elapsed_month_alone_cannot_pass_even_if_marked_completed():
    with pytest.raises(ValueError, match="fixed"):
        replace(PROFILE, duration_seconds=60)
    evidence = SoakEvidence(PerformanceBudget())
    for ts in (0, PROFILE.duration_seconds):
        evidence.add(RuntimeSample(ts, 1, 1, 1, None))
    result = evidence.evaluate()
    assert result.passed
    for candidate in (result, replace(result, sample_count=43_201)):
        report = build_soak_report(profile=PROFILE, result=candidate, completed=True)
        assert report["gate_status"] == "fail"
    smoke = build_soak_report(profile=SOAK_PROFILES["smoke"], result=result,
                              completed=True, interrupted=True)
    assert smoke["gate_status"] == "fail"


def test_early_wake_rechecks_deadline_with_engine_metrics(simulation, monkeypatch):
    from angerona.core import persistent_engine

    client = SimpleNamespace(metrics=lambda: run_soak._read_runtime_metrics(None))
    monkeypatch.setattr(persistent_engine, "EngineClient", lambda: client)
    sleep = run_soak.time.sleep
    waits = []

    def early_wake(seconds):
        waits.append(seconds)
        if len(waits) == 3:
            raise KeyboardInterrupt
        sleep(seconds - 0.01 if len(waits) == 1 else seconds)

    monkeypatch.setattr(run_soak.time, "sleep", early_wake)
    assert run_soak.main(["--profile", "30d", "--pid", "42", "--engine-metrics"]) == 1
    report = simulation.records[-1]
    assert waits[1] == pytest.approx(0.01)
    assert report["sample_count"] == 2 and report["interrupted"]
    assert report["metric_coverage"]["runtime_metrics_source"] == "authenticated-engine"

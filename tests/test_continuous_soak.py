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
LONG_PROFILES = ("8h", "24h", "7d", "30d")


def _args(profile):
    return ["--profile", profile, *ARGS[2:]]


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


@pytest.mark.parametrize("profile", LONG_PROFILES)
@pytest.mark.parametrize("engine", [False, True])
def test_startup_failure_replaces_previous_pass(monkeypatch, tmp_path, engine, profile):
    output = tmp_path / "soak.json"
    output.write_text('{"gate_status":"pass"}', encoding="utf-8")

    def unavailable(*args, **kwargs):
        assert json.loads(output.read_text(encoding="utf-8"))["gate_status"] == "fail"
        raise OSError("private startup detail")

    if engine:
        from angerona.core import persistent_engine

        monkeypatch.setattr(run_soak, "ProcessTreeSampler", lambda *a, **k: SimpleNamespace(_births=[50]))
        monkeypatch.setattr(persistent_engine, "EngineClient", unavailable)
        args = ["--profile", profile, "--pid", "42", "--engine-metrics"]
    else:
        monkeypatch.setattr(run_soak, "ProcessTreeSampler", unavailable)
        args = _args(profile)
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
        if state.awake > 100:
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


@pytest.mark.parametrize("name,hours,interval,count", [
    ("8h", 8, 15, 1_921), ("24h", 24, 30, 2_881),
    ("7d", 168, 60, 10_081), ("30d", 720, 60, 43_201),
])
def test_full_simulated_profile_has_no_early_pass_or_eviction(simulation, name, hours, interval, count):
    profile = SOAK_PROFILES[name]
    assert profile.duration_seconds == 3600 * hours
    assert profile.sample_interval_seconds == interval
    assert profile.expected_samples == count
    assert run_soak.main(_args(name)) == 0
    first, *hourly, final = simulation.records
    assert first["sample_count"] == 0 and first["gate_status"] == "fail"
    hourly_counts = [hour * (3600 // interval) + 1 for hour in range(1, hours)]
    assert [r["sample_count"] for r in hourly] == hourly_counts
    assert all(not r["completed"] and r["gate_status"] == "fail" for r in hourly)
    assert final["completed"] and final["gate_status"] == "pass"
    assert final["sample_count"] == count
    assert final["observed_duration_seconds"] >= profile.duration_seconds
    assert final["coverage_ratio"] == 1.0
    assert final["indicators"]["samples_evicted"] == 0


@pytest.mark.parametrize("profile", LONG_PROFILES)
@pytest.mark.parametrize("change", [
    {"delay": 60}, {"delay": 6}, {"suspend": 300}, {"suspend": -60},
    {"changes": {"pid": 43}}, {"changes": {"process_started_at": 99}},
    {"changes": {"sampled_at": 1000}},
])
def test_lost_coverage_stops_immediately_without_catchup(simulation, change, profile):
    vars(simulation).update(change)
    assert run_soak.main(_args(profile)) == 1
    report = simulation.records[-1]
    assert report["gate_status"] == "fail" and report["runner_error"]
    assert not report["completed"] and report["sample_count"] <= 2
    if profile in ("8h", "24h") and change.get("changes", {}).get("sampled_at") == 1000:
        # A repeated snapshot is still within the 35s freshness limit.
        assert report["runner_error"] == "runtime metrics did not advance"


@pytest.mark.parametrize("profile", LONG_PROFILES)
def test_interruption_is_never_a_pass(simulation, monkeypatch, profile):
    def interrupt(_):
        raise KeyboardInterrupt

    monkeypatch.setattr(run_soak.time, "sleep", interrupt)
    assert run_soak.main(_args(profile)) == 1
    report = simulation.records[-1]
    assert report["interrupted"] and report["gate_status"] == "fail"
    assert not report["completed"] and report["sample_count"] == 1


def test_interruption_during_startup_records_no_samples(simulation, monkeypatch):
    def interrupt(*args, **kwargs):
        raise KeyboardInterrupt

    monkeypatch.setattr(run_soak, "ProcessTreeSampler", interrupt)
    assert run_soak.main(_args("8h")) == 1
    first, final = simulation.records
    assert first["gate_status"] == final["gate_status"] == "fail"
    assert final["interrupted"] and not final["completed"] and final["sample_count"] == 0


@pytest.mark.parametrize("profile", ["8h", "24h", "7d"])
@pytest.mark.parametrize("option", ["--max-cpu-percent", "--max-write-mb-per-second"])
def test_long_profile_budgets_cannot_be_relaxed(profile, option, simulation):
    with pytest.raises(SystemExit) as err:
        run_soak.main([*_args(profile), option, "100"])
    assert err.value.code == 2
    assert simulation.records == []


def test_tighter_budget_is_recorded_from_initial_checkpoint(simulation):
    simulation.delay = 6
    assert run_soak.main([*_args("8h"), "--max-cpu-percent", "2",
                          "--max-write-mb-per-second", "1.5"]) == 1
    first, last = simulation.records
    assert first["budgets"] == last["budgets"]
    assert last["budgets"]["max_p95_cpu_percent"] == 2
    assert last["budgets"]["max_write_mb_per_second"] == 1.5


@pytest.mark.parametrize("change", [
    {"gui_applicable": True, "tick_ms": 1, "gui_tick_duration_ms": 1,
     "gui_heartbeat_age_seconds": 0.1, "gui_heartbeat_lag_ms": 0},
    {"queues": [{"name": "private-queue", "depth": 0, "capacity": 20, "dropped": 0}]},
])
def test_runtime_coverage_changes_stop_collection_without_exposing_names(simulation, change):
    simulation.changes = change
    assert run_soak.main(_args("8h")) == 1
    report = simulation.records[-1]
    assert report["sample_count"] == 1 and not report["completed"]
    assert report["runner_error"] == "runtime metric coverage changed"
    assert "private-queue" not in json.dumps(report)


def test_per_queue_reset_is_detected_even_when_aggregate_is_unchanged(simulation, monkeypatch):
    read = run_soak._read_runtime_metrics

    def changing(path):
        value = read(path)
        first = int(simulation.awake == 100)
        value["queues"][0]["dropped"] = first
        value["queues"].append({"name": "private-queue", "depth": 0, "capacity": 20,
                                "dropped": 1 - first})
        value["dropped_events"] = 1
        return value

    monkeypatch.setattr(run_soak, "_read_runtime_metrics", changing)
    assert run_soak.main(_args("8h")) == 1
    report = simulation.records[-1]
    assert report["sample_count"] == 1 and report["runner_error"] == "runtime queue drop counter reset"
    assert "private-queue" not in json.dumps(report)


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


def test_required_worker_gate_rejects_old_snapshots_before_waiting(simulation):
    assert run_soak.main([*_args("8h"), "--require-module-continuity"]) == 1
    report = simulation.records[-1]
    assert report["gate_status"] == "fail" and not report["completed"]
    assert report["module_continuity"]["issues"] == ["Worker observations unavailable"]
    assert report["module_continuity"]["peak_counts"] is None
    assert simulation.awake == 100


@pytest.mark.parametrize(("required", "change", "passed"), [
    (True, {}, True),
    (True, {"roster_changes": 1}, False),
    (True, {"incomplete_observations": 2}, False),
    (True, {"overflow_changes": 1}, False),
    (True, {"incomplete_observations": 0}, False),
    (True, {"ready": 1}, False),
    (False, {"roster_changes": 1}, True),
])
def test_long_profile_module_coverage(simulation, monkeypatch, required, change, passed):
    from angerona.core.module_continuity import COUNTERS, STATES
    original = run_soak._read_runtime_metrics

    def read(path):
        value = original(path)
        row = dict.fromkeys(STATES + COUNTERS, 0)
        row.update(inventory_available=True, ready=2, held=1, incomplete_observations=1)
        if simulation.awake >= 3700:
            row.update(change)
        value.update(schema=runtime_metrics.MODULE_SCHEMA, module_health=row)
        return value

    monkeypatch.setattr(run_soak, "_read_runtime_metrics", read)
    args = [*_args("8h"), "--require-module-continuity"] if required else _args("8h")
    assert run_soak.main(args) == (0 if passed else 1)
    report = simulation.records[-1]
    assert report["completed"] is passed
    assert report["gate_status"] == ("pass" if passed else "fail")
    block = report["module_continuity"]
    assert block["required"] is required
    assert bool(block["issues"]) is bool(change)
    assert block["peak_counts"]["ready"] == 2
    assert not simulation.records[0]["module_continuity"]["observations"]
    assert block["observations"] == (1921 if passed else 241)

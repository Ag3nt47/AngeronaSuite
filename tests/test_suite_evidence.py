"""Check the published measurements, including sign, denominators and bounds."""
import json
import math
from pathlib import Path
from statistics import median

import pytest

from tools import benchmark_suite_evidence as bench
from tools import probe_component_stability as probe

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / "analysis/validation-1.17.3/performance"


def test_published_pairs_and_deltas():
    raw = json.loads((DATA / "paired.json").read_text(encoding="utf-8"))
    assert raw["trees"] == bench.TREES
    assert raw["counts"] == bench.COUNTS
    assert len(raw["pairs"]) == 20
    for idx, pair in enumerate(raw["pairs"]):
        assert pair["order"] == (["candidate", "baseline"] if idx % 2 else ["baseline", "candidate"])
        for side in bench.TREES:
            assert set(pair[side]) == set(bench.METRICS)
    assert raw["summary"] == bench.summarize(raw["pairs"])
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    for key, result in raw["summary"].items():
        changes = [100 * (p["candidate"][key] - p["baseline"][key]) / p["baseline"][key]
                   for p in raw["pairs"]]
        assert result["median_delta_pct"] == pytest.approx(median(changes), abs=0.00051)
        row = f'| {result["baseline"]:,.2f} | {result["candidate"]:,.2f} | {result["median_delta_pct"]:+.2f}% |'
        assert row in readme


@pytest.mark.parametrize("bad", [True, 0, -1, float("inf"), float("nan")])
def test_invalid_measurements_cannot_become_a_speedup(bad):
    with pytest.raises(ValueError):
        bench.summarize([{"baseline": {"export_us": 50}, "candidate": {"export_us": bad}}])


def test_measured_component_smoke_is_bounded_and_complete():
    data = json.loads((DATA / "component-smoke.json").read_text(encoding="utf-8"))
    assert data["profile"] == "smoke"
    assert data["expected_duration_seconds"] == 300
    assert data["gate_status"] == "pass" and data["completed"] and not data["interrupted"]
    assert not data["violations"] and not data["unknowns"]
    assert data["events_verified"] == data["events_sent"] == 16 * data["cycles"]
    assert data["findings"] == data["cycles"]
    samples = [dict(zip(data["columns"], row, strict=True)) for row in data["samples"]]
    assert len(samples) == data["sample_count"]
    assert 300 <= samples[-1]["seconds"] < 302
    assert samples[-1]["cycles"] == data["cycles"]
    for a, b in zip(samples, samples[1:]):
        assert 0 < b["seconds"] - a["seconds"] <= 2
        assert b["cycles"] > a["cycles"]
        assert b["cpu_seconds"] >= a["cpu_seconds"]
    growth = max(r["rss_mib"] for r in samples) - samples[0]["rss_mib"]
    assert growth == pytest.approx(data["indicators"]["rss_growth_mb"], abs=1e-6)
    assert max(r["max_inbox_depth"] for r in samples) / 64 == data["indicators"]["max_queue_utilization"]
    p95 = sorted(r["max_cycle_ms"] for r in samples)[math.ceil(0.95 * len(samples)) - 1]
    assert p95 == pytest.approx(data["indicators"]["p95_tick_ms"], abs=0.000051)
    for column, indicator in (("threads", "thread_growth"), ("handles_or_fds", "handle_growth")):
        assert max(r[column] for r in samples) - samples[0][column] == data["indicators"][indicator]


@pytest.mark.parametrize("seconds", [-1, 0, 301])
def test_component_smoke_cannot_replace_the_long_profile(seconds):
    with pytest.raises(ValueError):
        probe.run(seconds)


def test_readme_reports_each_detection_set_and_observed_smoke_duration():
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    for name in ("results.json", "holdout-results.json"):
        data = json.loads((DATA.parent / "detection" / name).read_text(encoding="utf-8"))
        cells = data["pooled"]
        rows = [r for r in readme.splitlines() if f"/detection/{name})" in r]
        assert len(rows) == 1
        for count, denominator in (
            (cells["tp"], cells["positive"]),
            (cells["fp"], cells["benign"]),
            (cells["tp"], cells["tp"] + cells["fp"]),
        ):
            assert f"| {count}/{denominator} ({100*count/denominator:.2f}%) |" in rows[0]
        assert rows[0].endswith(f'| {cells["fn"]} |')
    data = json.loads((DATA / "component-smoke.json").read_text(encoding="utf-8"))
    assert f'{data["observed_duration_seconds"]:.3f}-second' in readme
    assert f'{data["events_verified"]:,} signed events across {data["cycles"]:,} cycles' in readme

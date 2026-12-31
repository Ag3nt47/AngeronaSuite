"""Long-profile reports require complete intervals, even with a full elapsed span."""
from dataclasses import replace

import pytest

from angerona.core.operational_slo import (
    SOAK_PROFILES, PerformanceBudget, RuntimeSample, SoakEvidence, build_soak_report,
)


@pytest.mark.parametrize(("name", "seconds", "interval", "count"), [
    ("8h", 28_800, 15, 1_921), ("24h", 86_400, 30, 2_881),
    ("7d", 604_800, 60, 10_081), ("30d", 2_592_000, 60, 43_201),
])
def test_long_profile_cannot_be_shortened_or_thinned(name, seconds, interval, count):
    profile = SOAK_PROFILES[name]
    assert profile.duration_seconds == seconds
    assert profile.sample_interval_seconds == interval
    assert profile.expected_samples == count
    for change in ({"duration_seconds": seconds - 1}, {"sample_interval_seconds": interval * 2},
                   {"minimum_coverage_ratio": .95}):
        with pytest.raises(ValueError, match="fixed"):
            replace(profile, **change)


def _report(*, change=None, skip=None, max_samples=None):
    profile = SOAK_PROFILES["8h"]
    evidence = SoakEvidence(PerformanceBudget(), max_samples=max_samples or profile.expected_samples)
    for index in range(profile.expected_samples):
        if index == skip:
            continue
        sample = RuntimeSample(index * 15, 64, 4, 8, 2.5, cpu_seconds=index,
                               read_bytes=index * 7, write_bytes=index * 10)
        if change is not None and index == 12:
            sample = replace(sample, **change)
        evidence.add(sample)
    return build_soak_report(profile=profile, result=evidence.evaluate(), completed=True)


def test_full_span_with_a_missing_or_displaced_sample_cannot_pass():
    for report in (_report(skip=12), _report(change={"timestamp": 186}), _report(max_samples=1920)):
        assert report["coverage_ratio"] == 1.0
        assert report["gate_status"] == "fail"
        assert report["coverage_issues"]


@pytest.mark.parametrize(("field", "counter"), [
    ("cpu_seconds", "cpu_intervals"), ("read_bytes", "read_intervals"),
    ("write_bytes", "write_intervals"), ("tick_ms", "gui_samples"),
])
def test_incomplete_counters_cannot_silently_pass_on_remaining_samples(field, counter):
    report = _report(change={field: None})
    assert report["gate_status"] == "fail"
    assert report["indicators"][counter] == (1920 if field == "tick_ms" else 1918)
    assert report["coverage_issues"]


def test_report_separates_peak_from_end_and_preserves_the_budget_verdict():
    report = _report(change={"rss_mb": 400, "handles": 608, "threads": 34})
    assert not report["coverage_issues"]
    assert report["gate_status"] == "fail"
    values = report["indicators"]
    assert (values["rss_growth_mb"], values["thread_growth"], values["handle_growth"]) == (336, 30, 600)
    assert (values["rss_change_mb"], values["thread_change"], values["handle_change"]) == (0, 0, 0)
    assert len(report["violations"]) == 3


def test_complete_intervals_and_headroom_pass_without_requiring_zero_cpu():
    report = _report()
    assert report["gate_status"] == "pass"
    assert report["coverage_issues"] == []
    values = report["indicators"]
    assert values["cpu_intervals"] == values["read_intervals"] == values["write_intervals"] == 1920
    assert values["gui_samples"] == 1921
    assert values["p95_cpu_percent"] == pytest.approx(100 / 15)


def test_isolated_gui_stall_is_visible_even_when_percentile_is_normal():
    assert _report(change={"tick_ms": 1000})["gate_status"] == "pass"
    report = _report(change={"tick_ms": 1100})
    assert report["gate_status"] == "fail"
    assert report["indicators"]["p95_tick_ms"] == 2.5
    assert report["indicators"]["peak_tick_ms"] == 1100
    assert any("peak_tick_ms" in item for item in report["violations"])


def test_stall_and_unknowns_survive_eviction_with_bounded_diagnostics():
    evidence = SoakEvidence(PerformanceBudget(), max_samples=2)
    for index in range(1000):
        evidence.add(RuntimeSample(index, 64, 4, 8, 2000 if index == 1 else 0,
                                   resource_unknowns=(f"test diagnostic {index}",)))
    result = evidence.evaluate()
    assert not result.passed and result.indicators["peak_tick_ms"] == 2000
    assert len(result.unknowns) <= 49
    assert "additional resource diagnostics omitted" in result.unknowns

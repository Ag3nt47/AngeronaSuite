"""The console explains signed report counts without running a drill."""

import pytest

from angerona.gui.red_team_console import RedTeamConsole
from test_drill_response_ui import _accepted, console  # noqa: F401 - owned Qt fixture
from test_simulation_live_badge_binding import snapshot, view  # noqa: F401 - bound view
from test_simulation_workflow_progress import _report


def _fixture(run="redteam-current"):
    payload = _report(run, caught=1, total=10)
    payload["evidence_taxonomy"].update(
        sensor_observation={"count": 3},
        observation_only={"count": 2},
        simulation_contract_validation={"count": 1},
    )
    return payload


def test_low_catch_rate_keeps_unobserved_checks_and_counts_overlapping_detections_once(console):
    dialog, _ = console
    _accepted(dialog)
    dialog.record_verified_report("red_team", "redteam-current", _fixture())
    bar = dialog.catch_comparison
    assert "Final detection" in bar.accessibleName()
    assert "Caught 1/10 (10%)" in bar.toolTip()
    assert "2 observed misses · 7 unobserved" in bar.toolTip()
    assert "9 detection gaps" in dialog.performance_badge.text()
    assert dialog.performance_badge.property("performanceState") == "failing"
    log = dialog.log.toPlainText()
    assert "APT · Detected 1/10" in log
    assert "Native 1/10 · simulation validation 1/10 · 1 matched both" in log
    assert "Check suite status" in log
    assert "4 unscored steps and 1 benign control." in log


def test_display_combines_profiles_only_after_both_reports_and_resets_on_launch(console):
    dialog, _ = console
    _accepted(dialog, both=True)
    dialog.record_verified_report("red_team", "redteam-current", _fixture())
    assert dialog.catch_comparison._caught is None
    dialog.record_verified_report("shark", "shark-current", _fixture("shark-current"))
    assert "Caught 2/20 (10%)" in dialog.catch_comparison.toolTip()
    assert "4 observed misses · 14 unobserved" in dialog.catch_comparison.toolTip()
    assert "Shark · Detected 1/10" in dialog.log.toPlainText()
    _accepted(dialog)
    assert "unobserved" not in dialog.catch_comparison.toolTip()


@pytest.mark.parametrize("count", [True, -1, 3, 10, None])
def test_inconsistent_observations_cannot_infer_a_miss_reason_or_raise_score(console, count):
    dialog, _ = console
    _accepted(dialog, containment=False)
    payload = _fixture()
    payload["evidence_taxonomy"]["observation_only"]["count"] = count
    dialog.record_verified_report("red_team", "redteam-current", payload)
    assert "Caught 1/10 (10%)" in dialog.catch_comparison.toolTip()
    assert "Observation breakdown unavailable" in dialog.catch_comparison.toolTip()
    assert "measured miss" not in dialog.performance_badge.text()
    assert "Check suite status" not in dialog.log.toPlainText()


def test_no_diagnostics_for_unscored_reports_or_stale_runs(console):
    dialog, _ = console
    _accepted(dialog)
    dialog.record_verified_report("red_team", "stale", _fixture("stale"))
    payload = _fixture()
    payload.update(coverage_score_eligible=False, outcome="inconclusive")
    dialog.record_verified_report("red_team", "redteam-current", payload)
    assert dialog.catch_comparison._caught is None
    assert "Detected 1/10" not in dialog.log.toPlainText()


def test_live_response_and_final_detection_have_distinct_labels_at_small_width(console):
    dialog, _ = console
    bar = dialog.catch_comparison
    bar.resize(510, bar.height())
    bar.set_counts(1, 2, provisional=True, containment_required=True)
    assert "Live containment" in bar.accessibleName()
    assert "1/3" in bar.toolTip()
    bar.set_counts(2, 0, provisional=True)
    assert "Live detection" in bar.accessibleName()
    bar.set_counts(3, 7)
    assert "Final detection" in bar.accessibleName()
    assert "Caught 3/10 (30%)" in bar.toolTip()
    assert not bar.grab().isNull()


def test_live_response_does_not_show_a_perfect_rate_while_eight_checks_are_pending(view):
    assert RedTeamConsole.record_performance_snapshot(view, snapshot())
    assert "2/10 settled" in view.catch_comparison.toolTip()
    assert "100%" not in view.catch_comparison.toolTip()

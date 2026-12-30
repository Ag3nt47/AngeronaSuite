"""Fixed 1.17.6 holdout explanation, separate from the detector and scorer."""

import json

import pytest

from tools import diagnose_transfer_context as diagnostic


def test_replay_matches_sanitized_summary():
    summary = diagnostic.diagnose()
    assert summary == json.loads((diagnostic.DATA / "misses.json").read_text(encoding="utf-8"))
    positive, benign = (summary["groups"][label] for label in ("positive", "benign"))
    assert positive["cases"] == benign["cases"] == 100
    assert positive["transfer_profiles"] == {"ordered_access": 23}
    assert benign["transfer_profiles"] == {"single_interval": 1}
    assert sum(summary["misses"].values()) == 77
    assert [summary["misses"][key] for key in diagnostic.REASONS] == [33, 4, 4, 8, 27, 1]
    assert positive["context"]["same_process_increase_strictly_after_access"] == 91
    assert benign["context"]["same_process_increase_strictly_after_access"] == 20


def _event(ts, sent=None, created=1):
    common = dict(pid=7, process_create_time=created, ts=ts)
    if sent is None:
        return dict(common, event_type="file_read", authorized=False, path="/test")
    return dict(common, event_type="network_egress", encrypted=True, bytes_sent=sent)


def test_raw_context_separates_process_generations_and_excludes_straddling_bytes():
    rows = [_event(10, 0), _event(11), _event(12, 2, created=2), _event(13, 3, created=2)]
    assert diagnostic._context(rows) == {
        "unauthorized_access": 1,
        "same_process_increase_any_time": 0,
        "same_process_increase_strictly_after_access": 0,
    }
    rows.append(_event(14, 4))
    assert diagnostic._context(rows)["same_process_increase_any_time"] == 1
    assert diagnostic._context(rows)["same_process_increase_strictly_after_access"] == 0
    rows.extend([_event(15, 5), _event(16, 6)])
    assert diagnostic._context(rows)["same_process_increase_strictly_after_access"] == 1


def test_later_read_does_not_erase_progress_or_join_distinct_candidates():
    rows = [_event(10, 0), _event(11, 1), _event(12), _event(13, 2), _event(14, 3)]
    assert diagnostic._trace(rows) == (set(), "too_few_nonempty_intervals")
    rows.extend([_event(15), _event(16, 4)])
    assert diagnostic._trace(rows) == (set(), "too_few_nonempty_intervals")


def test_per_case_prediction_disagreement_is_rejected(monkeypatch):
    monkeypatch.setattr(diagnostic, "_trace", lambda events: (set(), "miss"))
    with pytest.raises(ValueError, match="scored predictions"):
        diagnostic.diagnose()

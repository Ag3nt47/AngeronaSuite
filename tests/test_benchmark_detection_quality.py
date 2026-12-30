"""Regression checks for the fixed, offline detection challenge set."""
import json
from collections import Counter

import pytest

from tools import benchmark_detection_quality as bench


def test_replay_matches_published_rows_and_denominators():
    result = bench.benchmark()
    assert result == json.loads(bench.CASES.with_name("results.json").read_text(encoding="utf-8"))
    rows = result["rows"]
    assert Counter((r["label"], r["predicted"]) for r in rows) == {
        (True, True): 16, (True, False): 8, (False, True): 9, (False, False): 39,
    }
    assert result["pooled"] == {
        "positive": 24, "benign": 48, "tp": 16, "fn": 8, "fp": 9, "tn": 39,
        "recall": 16 / 24, "false_positive_rate": 9 / 48, "precision": 16 / 25,
    }


def test_order_labels_and_scenario_text_do_not_change_predictions(tmp_path):
    cases = [json.loads(s) for s in bench.CASES.read_text(encoding="utf-8").splitlines()]
    path = tmp_path / "flipped.jsonl"
    path.write_text("\n".join(
        json.dumps(dict(x, label=not x["label"], scenario="redacted")) for x in reversed(cases)
    ), encoding="utf-8")
    baseline = bench.benchmark()["rows"]
    assert bench.benchmark(path)["rows"] == [
        dict(row, label=not row["label"]) for row in reversed(baseline)
    ]


@pytest.mark.parametrize("change", [{"id": "new-id"}, {"label": "false"}])
def test_duplicate_payloads_and_ambiguous_labels_rejected(tmp_path, change):
    line = bench.CASES.read_text(encoding="utf-8").splitlines()[0]
    path = tmp_path / "invalid.jsonl"
    path.write_text(line + "\n" + json.dumps(dict(json.loads(line), **change)), encoding="utf-8")
    with pytest.raises(ValueError, match="Duplicate|Invalid case"):
        bench.benchmark(path)


def test_denominators_and_missing_predictions():
    missed = {"label": True, "predicted": False}
    benign = {"label": False, "predicted": False}
    assert bench.score([missed, benign])["precision"] is None
    with pytest.raises(ValueError, match="Both positive and benign"):
        bench.score([missed])


def test_blind_set_excludes_prior_inputs_before_prediction(monkeypatch):
    held = bench.CASES.with_name("holdout.jsonl")
    original_predict = bench.predict
    observed = []

    def count(family, payload):
        observed.append(bench.input_key({"family": family, "input": payload}))
        return original_predict(family, payload)

    monkeypatch.setattr(bench, "predict", count)
    actual = bench.benchmark(held, exclude=bench.CASES)
    assert actual == json.loads(held.with_name("holdout-results.json").read_text(encoding="utf-8"))
    assert actual["excluded_overlap"] == {"Z01": "P01", "Z06": "P09"}
    assert len(observed) == len(set(observed)) == 34
    assert set(observed).isdisjoint(
        bench.input_key(json.loads(line)) for line in bench.CASES.read_text(encoding="utf-8").splitlines()
    )
    assert actual["pooled"] == {
        "positive": 17, "benign": 17, "tp": 6, "fn": 11, "fp": 1, "tn": 16,
        "recall": 6 / 17, "false_positive_rate": 1 / 17, "precision": 6 / 7,
    }
    assert actual["by_family"]["egress"]["precision"] is None

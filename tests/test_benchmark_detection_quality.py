"""Regression checks for the fixed, offline detection challenge set."""
import json
from collections import Counter

import pytest

from angerona import __version__
from tools import benchmark_detection_quality as bench


def test_replay_matches_published_rows_and_denominators():
    result = bench.benchmark()
    assert result == json.loads((bench.UPDATE / "initial-1.17.4.json").read_text(encoding="utf-8"))
    rows = result["rows"]
    assert Counter((r["label"], r["predicted"]) for r in rows) == {
        (True, True): 18, (True, False): 6, (False, True): 7, (False, False): 41,
    }
    assert result["pooled"] == {
        "positive": 24, "benign": 48, "tp": 18, "fn": 6, "fp": 7, "tn": 41,
        "recall": 18 / 24, "false_positive_rate": 7 / 48, "precision": 18 / 25,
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
    assert actual == json.loads((bench.UPDATE / "previous-1.17.4.json").read_text(encoding="utf-8"))
    assert actual["excluded_overlap"] == {"Z01": "P01", "Z06": "P09"}
    assert len(observed) == len(set(observed)) == 34
    assert set(observed).isdisjoint(
        bench.input_key(json.loads(line)) for line in bench.CASES.read_text(encoding="utf-8").splitlines()
    )
    assert actual["pooled"] == {
        "positive": 17, "benign": 17, "tp": 10, "fn": 7, "fp": 1, "tn": 16,
        "recall": 10 / 17, "false_positive_rate": 1 / 17, "precision": 10 / 11,
    }
    assert actual["by_family"]["egress"]["precision"] is None


@pytest.mark.parametrize("name", ["initial", "holdout", "fresh", "final", "sealed"])
def test_paired_same_denominators_and_no_false_positive_increase(name):
    archived = {"initial": "results.json", "holdout": "holdout-results.json"}
    old = (bench.CASES.with_name(archived[name]) if name in archived
           else bench.UPDATE / f"{name}-1.17.3.json")
    new = bench.UPDATE / f"{'previous' if name == 'holdout' else name}-1.17.4.json"
    before = json.loads(old.read_text(encoding="utf-8"))
    after = json.loads(new.read_text(encoding="utf-8"))
    for key in ("cases_sha256_lf", "reference_sha256_lf", "excluded_overlap", "rules"):
        assert before.get(key) == after.get(key)
    for baseline, current in zip(before["rows"], after["rows"], strict=True):
        assert all(baseline[k] == current[k] for k in ("family", "id", "label"))
    assert after["pooled"]["fp"] <= before["pooled"]["fp"]
    # Pin the one newly flagged benign lineage even though the pooled
    # count fell. Never conceal a new false alarm behind a net improvement.
    new_false_alarms = {
        current["id"] for baseline, current in zip(before["rows"], after["rows"], strict=True)
        if not current["label"] and current["predicted"] and not baseline["predicted"]
    }
    assert new_false_alarms == ({"S043"} if name == "sealed" else set())
    for family, metrics in after["by_family"].items():
        previous = before["by_family"][family]
        assert metrics["tp"] >= previous["tp"]


def test_aliases_and_references_without_trailing_newline_are_deduplicated(tmp_path):
    case = {"family": "office", "input": {"parent_exe": '"D:/Apps/Editor.exe"', "child_exe": "host.exe"}}
    same = {"family": "office", "input": {"ParentImage": "editor.EXE", "Image": "Host.exe"}}
    assert bench.input_key(case) == bench.input_key(same)
    refs = []
    for idx, row in enumerate((case, same)):
        path = tmp_path / f"ref{idx}.jsonl"
        path.write_text(json.dumps(dict(row, id=str(idx))), encoding="utf-8")
        refs.append(path)
    assert bench.benchmark(exclude=refs)["rows"] == bench.benchmark()["rows"]


def test_readme_compares_identical_cohorts_in_release_order():
    readme = (bench.ROOT / "README.md").read_text(encoding="utf-8")
    headings = ["# Angerona Security Suite", "## Video overview", "## Downloads",
                "## Capabilities", f"## What's new in {__version__}", "## Measured results"]
    offsets = [readme.index("\n" + h + "\n") for h in headings]
    assert offsets == sorted(offsets)
    for name in ("initial", "holdout", "fresh", "final", "sealed"):
        archived = {"initial": "results.json", "holdout": "holdout-results.json"}
        path = (bench.CASES.with_name(archived[name]) if name in archived
                else bench.UPDATE / f"{name}-1.17.3.json")
        before = json.loads(path.read_text(encoding="utf-8"))["pooled"]
        tag = "previous" if name == "holdout" else name
        after = json.loads((bench.UPDATE / f"{tag}-1.17.4.json").read_text(encoding="utf-8"))["pooled"]
        cells = [f"{r[n]}/{r[d]} ({100*r[n]/r[d]:.2f}%)"
                 for n, d in (("tp", "positive"), ("fp", "benign")) for r in (before, after)]
        assert f"/{tag}-1.17.4.json) | " + " | ".join(cells) + " |" in readme


def test_sensitivity_includes_every_raw_case():
    paired = bench.replay("sealed")
    complete = bench.replay("all-sealed")
    assert complete == json.loads((bench.LATEST / "all-sealed-1.17.5.json").read_text(encoding="utf-8"))
    assert len(complete["rows"]) == 180
    assert [row for row in complete["rows"] if row["id"] not in paired["excluded_overlap"]] == paired["rows"]
    assert complete["pooled"]["tp"] == 55 and complete["pooled"]["fp"] == 3

@pytest.mark.parametrize("name", [*bench.SETS, "all-sealed", "all-unseen", "all-independent"])
def test_release_replay_no_new_false_alarms_or_lost_hits(name):
    tag = "previous" if name == "holdout" else name
    folder = bench.LATEST if name.removeprefix("all-") in {"unseen", "independent"} else bench.UPDATE
    baseline = folder / f"{tag}-1.17.4.json"
    candidate = (baseline if name in {"initial", "holdout", "fresh"}
                 else bench.LATEST / f"{tag}-1.17.5.json")
    before = json.loads(baseline.read_text(encoding="utf-8"))
    after = bench.replay(name)
    assert after == json.loads(candidate.read_text(encoding="utf-8"))
    for key in ("cases_sha256_lf", "reference_sha256_lf", "excluded_overlap", "rules"):
        assert before.get(key) == after.get(key)
    for a, b in zip(before["rows"], after["rows"], strict=True):
        assert (a["id"], a["label"], a["family"]) == (b["id"], b["label"], b["family"])
        if a["predicted"] != b["predicted"]:
            assert b["predicted"] and b["label"], b["id"]


def test_first_pass_is_preserved_separately_from_the_revised_egress_rule():
    reports = [json.loads((bench.LATEST / f"unseen-{tag}.json").read_text(encoding="utf-8"))
               for tag in ("1.17.4", "first-pass", "1.17.5")]
    assert len({r["cases_sha256_lf"] for r in reports}) == 1
    assert [(r["pooled"]["tp"], r["pooled"]["fp"]) for r in reports] == [(48, 8), (53, 13), (50, 8)]
    for r in reports:
        assert bench.score(r["rows"]) == r["pooled"]
        assert len(r["excluded_overlap"]) == 50


@pytest.mark.parametrize("name,previous,current,fp,events", [
    ("access", 18, 30, 5, 4588), ("paired", 0, 8, 0, 2331), ("holdout", 0, 23, 1, 4433),
])
def test_transfer_context_replays_exactly_without_new_false_alarms(name, previous, current, fp, events):
    from tools.benchmark_transfer_context import benchmark
    folder = bench.ROOT / "analysis/validation-1.17.6/detection"
    base = folder if name == "holdout" else bench.LATEST
    report = benchmark(paired=name == "paired", holdout=name == "holdout")
    assert report == json.loads((folder / f"{name}-1.17.6.json").read_text(encoding="utf-8"))
    assert (report["tp"], report["fp"], report["events"]) == (current, fp, events)
    assert report.get("duplicate_events", 0) == int(name == "holdout")
    before = json.loads((base / f"{name}-1.17.5.json").read_text(encoding="utf-8"))
    assert (before["tp"], before["fp"], before["events"]) == (previous, fp, events)
    versions = [before, report]
    if name != "holdout":
        versions.insert(0, json.loads((base / f"{name}-1.17.4.json").read_text(encoding="utf-8")))
    assert len({v["cases_sha256_lf"] for v in versions}) == 1
    assert all(v["predictions"].keys() == report["predictions"].keys() for v in versions)
    cases = (base / f"{name}.jsonl").read_text(encoding="utf-8").splitlines()
    for case in map(json.loads, cases):
        decisions = [v["predictions"][case["id"]] for v in versions]
        if len(set(decisions)) > 1:
            assert case["positive"] and decisions == sorted(decisions)


def test_readme_tracks_current_blind_totals_and_denominators():
    readme = (bench.ROOT / "README.md").read_text(encoding="utf-8")
    saved = bench.replay("independent")
    for result in [saved["pooled"], *saved["by_family"].values()]:
        values = [f"{result['tp']}/{result['positive']}", str(result["fn"]),
                  f"{result['fp']}/{result['benign']}"]
        assert "| " + " | ".join(values) + " |" in readme.replace("**", "")
    assert f'{saved["pooled"]["recall"]:.2%} recall' in readme

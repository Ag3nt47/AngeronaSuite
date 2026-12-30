"""Cross-check the 1.17.3 fixtures directly, without importing the benchmark."""
import hashlib
import json
import ntpath
from collections import Counter
from pathlib import Path
from types import SimpleNamespace

from angerona.core import sentinel_lens
from angerona.core.spyware_behavior import SpywareBehaviorEngine


DATA = Path(__file__).resolve().parents[1] / "analysis/validation-1.17.3/detection"
RULES = {
    "office": "SL-OFFICE-SCRIPT",
    "http": "cleartext_advertising_identifier",
    "egress": "encrypted_egress_spike",
}


def _detect(family, data):
    if family == "office":
        findings = sentinel_lens.analyze_events([SimpleNamespace(details=data)])
        return any(f.rule_id == RULES[family] for f in findings)

    now = 1000
    engine = SpywareBehaviorEngine(clock=lambda: now)
    if family == "http":
        findings = engine.observe(dict(data, event_type="http_request", ts=now))
        assert engine.stats()["accepted"] == 1
        return any(f["kind"] == RULES[family] for f in findings)

    assert family == "egress"
    kinds = set()
    sent = 0
    # Include the zero-byte initial sample, then consume every interval even after a hit.
    for delta in [0, *data["deltas_kib"]]:
        sent += delta * 1024
        findings = engine.observe({
            "event_type": "network_egress", "pid": 42, "process_create_time": 900,
            "encrypted": True, "ts": now, "bytes_sent": sent,
        })
        kinds.update(f["kind"] for f in findings)
        now += data["seconds"]
    assert engine.stats()["accepted"] == len(data["deltas_kib"]) + 1
    return RULES[family] in kinds


def _check_score(counts, report):
    tp, fn, fp, tn = (counts[k] for k in ("tp", "fn", "fp", "tn"))
    assert report == {
        "tp": tp, "fn": fn, "fp": fp, "tn": tn,
        "positive": tp + fn, "benign": tn + fp,
        "precision": tp / (tp + fp) if tp + fp else None,
        "recall": tp / (tp + fn),
        "false_positive_rate": fp / (fp + tn),
    }


def _input_key(case):
    family, data = case["family"], case["input"]
    if family != "office":
        return family, json.dumps(data, sort_keys=True).lower()

    def basename(*aliases):
        path = next((data[name] for name in aliases if name in data), "")
        return ntpath.basename(path).lower()

    return (
        family,
        basename("ParentImage", "ParentProcessName", "parent_image"),
        basename("Image", "NewProcessName", "image"),
    )


def _replay(cases):
    calls = {}
    counts = {family: Counter() for family in RULES}
    for case in cases:
        key, family, label = case["id"], case["family"], case["label"]
        assert key not in calls and type(label) is bool
        hit = _detect(family, case["input"])
        calls[key] = (family, label, hit)
        cell = ("t" if hit == label else "f") + ("p" if hit else "n")
        counts[family][cell] += 1
    return calls, counts


def _check_report(raw, saved, calls, counts, expected_size):
    assert saved["cases_sha256_lf"] == hashlib.sha256(raw.encode("utf-8")).hexdigest()
    assert saved["rules"] == RULES
    assert len(calls) == len(saved["rows"]) == expected_size
    for row in saved["rows"]:
        key = row["id"]
        assert key in calls, f"Missing or repeated case {key}"
        family, label, hit = calls.pop(key)
        assert row["family"] == family and row["label"] is label, key
        assert row["predicted"] is hit, key
    assert not calls
    assert saved["by_family"].keys() == counts.keys()
    for family, cells in counts.items():
        _check_score(cells, saved["by_family"][family])
    pooled = sum(counts.values(), Counter())
    _check_score(pooled, saved["pooled"])
    return pooled


def test_independent_replay():
    raw = (DATA / "cases.jsonl").read_text(encoding="utf-8")
    calls, counts = _replay(map(json.loads, raw.splitlines()))
    # Read the recorded calls only once all independent decisions are complete.
    saved = json.loads((DATA / "results.json").read_text(encoding="utf-8"))
    pooled = _check_report(raw, saved, calls, counts, 72)
    assert pooled == {"tp": 16, "fn": 8, "fp": 9, "tn": 39}


def test_independent_holdout_replay():
    reference = (DATA / "cases.jsonl").read_text(encoding="utf-8")
    original = {_input_key(c): c["id"] for c in map(json.loads, reference.splitlines())}
    assert len(original) == 72
    raw = (DATA / "holdout.jsonl").read_text(encoding="utf-8")
    cases = list(map(json.loads, raw.splitlines()))
    assert len(cases) == len({c["id"] for c in cases}) == 36
    assert len({_input_key(c) for c in cases}) == 36
    excluded = {}
    retained = []
    for case in cases:
        key = _input_key(case)
        if key in original:
            excluded[case["id"]] = original[key]
        else:
            retained.append(case)

    calls, counts = _replay(retained)
    saved = json.loads((DATA / "holdout-results.json").read_text(encoding="utf-8"))
    assert saved["reference_sha256_lf"] == hashlib.sha256(reference.encode("utf-8")).hexdigest()
    assert saved["excluded_overlap"] == excluded == {"Z01": "P01", "Z06": "P09"}
    pooled = _check_report(raw, saved, calls, counts, 34)
    assert pooled == {"tp": 6, "fn": 11, "fp": 1, "tn": 16}

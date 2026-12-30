"""Cross-check current and unchanged historical reports directly, without importing the benchmark."""
import hashlib
import json
import ntpath
from collections import Counter
from pathlib import Path
from types import SimpleNamespace

from angerona.core import sentinel_lens
from angerona.core.spyware_behavior import SpywareBehaviorEngine


ANALYSIS = Path(__file__).resolve().parents[1] / "analysis"
HISTORICAL = ANALYSIS / "validation-1.17.3/detection"
CURRENT = ANALYSIS / "validation-1.17.4/detection"
LATEST = ANALYSIS / "validation-1.17.5/detection"
INITIAL = HISTORICAL / "cases.jsonl"
PREVIOUS = HISTORICAL / "holdout.jsonl"
FRESH = CURRENT / "fresh.jsonl"
FINAL = CURRENT / "final.jsonl"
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
        return family, json.dumps(data, sort_keys=True, allow_nan=False).casefold()

    def basename(*aliases):
        path = next((data[name] for name in aliases if name in data), "")
        return ntpath.basename(path).casefold()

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


def _verify_set(path, references, report, submitted, overlaps):
    # Include every prior submission, even earlier exclusions. The latest matching
    # submission supplies the reference ID when a normalized input occurs again.
    reference = "".join(p.read_text(encoding="utf-8") for p in references)
    original = {_input_key(c): c["id"] for c in map(json.loads, reference.splitlines())}
    raw = path.read_text(encoding="utf-8")
    cases = list(map(json.loads, raw.splitlines()))
    assert len(cases) == len({c["id"] for c in cases}) == submitted
    assert len({_input_key(c) for c in cases}) == submitted
    excluded = {}
    retained = []
    for case in cases:
        assert type(case["label"]) is bool
        key = _input_key(case)
        if key in original:
            excluded[case["id"]] = original[key]
        else:
            retained.append(case)

    assert excluded == overlaps
    calls, counts = _replay(retained)
    # Read the recorded calls only once all independent decisions are complete.
    folder = LATEST if report.endswith("-1.17.5.json") else CURRENT
    saved = json.loads((folder / report).read_text(encoding="utf-8"))
    if references:
        assert saved["reference_sha256_lf"] == hashlib.sha256(reference.encode("utf-8")).hexdigest()
        assert saved["excluded_overlap"] == excluded
    else:
        assert "reference_sha256_lf" not in saved and "excluded_overlap" not in saved
    return _check_report(raw, saved, calls, counts, submitted - len(overlaps))


def test_independent_replay():
    pooled = _verify_set(INITIAL, (), "initial-1.17.4.json", 72, {})
    assert pooled == {"tp": 18, "fn": 6, "fp": 7, "tn": 41}


def test_independent_holdout_replay():
    pooled = _verify_set(PREVIOUS, (INITIAL,), "previous-1.17.4.json", 36, {
        "Z01": "P01", "Z06": "P09",
    })
    assert pooled == {"tp": 10, "fn": 7, "fp": 1, "tn": 16}


def test_independent_fresh_replay():
    pooled = _verify_set(FRESH, (INITIAL, PREVIOUS), "fresh-1.17.4.json", 90, {
        "B005": "P13", "B010": "Z10", "B014": "P04", "B037": "Z08",
        "B038": "Z06", "B059": "Z01", "B083": "Z09",
    })
    assert pooled == {"tp": 22, "fn": 20, "fp": 1, "tn": 40}


def test_independent_final_replay():
    pooled = _verify_set(FINAL, (INITIAL, PREVIOUS, FRESH), "final-1.17.5.json", 120, {
        "F003": "B015", "F009": "P18", "F040": "B068", "F049": "Z12",
        "F069": "B071", "F082": "B055", "F088": "P05", "F089": "Z11",
        "F094": "B059", "F104": "B024", "F109": "B089",
    })
    assert pooled == {"tp": 31, "fn": 20, "fp": 4, "tn": 54}


def test_independent_sealed_replay():
    pooled = _verify_set(CURRENT / "sealed.jsonl", (INITIAL, PREVIOUS, FRESH, FINAL),
                         "sealed-1.17.5.json", 180, {
        "S013": "F062", "S026": "B037", "S042": "F111", "S050": "F082",
        "S054": "P10", "S056": "P02", "S061": "F092", "S064": "F094",
        "S065": "F005", "S075": "F004", "S079": "P03", "S082": "B017",
        "S087": "F109", "S089": "P06", "S090": "Z04", "S099": "F024",
        "S105": "Z02", "S113": "P07", "S116": "B038", "S124": "F069",
        "S133": "P11", "S137": "F003", "S148": "F088", "S155": "F049",
        "S156": "F089", "S163": "P12", "S179": "B014",
    })
    assert pooled == {"tp": 41, "fn": 34, "fp": 1, "tn": 77}

def test_both_new_captures_including_overlaps():
    for name in ("unseen", "independent"):
        raw = (LATEST / f"{name}.jsonl").read_text(encoding="utf-8")
        cases = list(map(json.loads, raw.splitlines()))
        assert len(cases) == len({_input_key(c) for c in cases})
        calls, counts = _replay(cases)
        saved = json.loads((LATEST / f"all-{name}-1.17.5.json").read_text(encoding="utf-8"))
        _check_report(raw, saved, calls.copy(), counts, len(cases))
        paired = json.loads((LATEST / f"{name}-1.17.5.json").read_text(encoding="utf-8"))
        excluded = paired["excluded_overlap"]
        assert [r for r in saved["rows"] if r["id"] not in excluded] == paired["rows"]

"""Replay the checked-in, inert detection cases. No collectors, models or responses."""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from itertools import accumulate
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from angerona.core.sentinel_lens import analyze_events
from angerona.core.spyware_behavior import SpywareBehaviorEngine

CASES = ROOT / "analysis/validation-1.17.3/detection/cases.jsonl"
RULES = {
    "office": "SL-OFFICE-SCRIPT",
    "http": "cleartext_advertising_identifier",
    "egress": "encrypted_egress_spike",
}


def predict(family, payload):
    """Keep case identifiers, labels and scenario descriptions outside both engines."""
    rule = RULES[family]
    if family == "office":
        findings = analyze_events([SimpleNamespace(details=payload)])
        return any(item.rule_id == rule for item in findings)

    now = 1000
    engine = SpywareBehaviorEngine(clock=lambda: now)
    if family == "http":
        records = [{"event_type": "http_request", "ts": now, **payload}]
    else:
        records = [
            {"event_type": "network_egress", "pid": 42, "process_create_time": 900,
             "ts": now + i * payload["seconds"], "encrypted": True, "bytes_sent": kib * 1024}
            for i, kib in enumerate(accumulate(payload["deltas_kib"], initial=0))
        ]
    hits = []
    for record in records:
        now = record["ts"]
        hits.extend(engine.observe(record))
    if engine.stats()["accepted"] != len(records):
        raise ValueError("Incomplete replay of synthetic telemetry")
    return any(hit["kind"] == rule for hit in hits)


def score(rows):
    positive = sum(row["label"] for row in rows)
    benign = len(rows) - positive
    if not positive or not benign:
        raise ValueError("Both positive and benign cases required per family")
    tp = sum(row["label"] and row["predicted"] for row in rows)
    fp = sum(not row["label"] and row["predicted"] for row in rows)
    return {
        "positive": positive, "benign": benign,
        "tp": tp, "fn": positive - tp, "fp": fp, "tn": benign - fp,
        "recall": tp / positive, "false_positive_rate": fp / benign,
        "precision": tp / (tp + fp) if tp + fp else None,
    }


def input_key(case):
    data = case["input"]
    if case["family"] == "office":
        names = {k.replace("_", "").casefold(): v for k, v in data.items()}
        return ("office", *(str(value).replace(chr(92), "/").split("/")[-1].casefold()
                            for value in (names.get("parentimage", names.get("parentprocessname")),
                                          names.get("image", names.get("newprocessname")))))
    return case["family"], json.dumps(data, sort_keys=True, allow_nan=False).casefold()


def benchmark(path=CASES, *, exclude=None):
    lines = path.read_text(encoding="utf-8")
    rows = []
    ids, inputs = set(), set()
    known, omitted = {}, {}
    if exclude is not None:
        for line in exclude.read_text(encoding="utf-8").splitlines():
            original = json.loads(line)
            known[input_key(original)] = original["id"]
    for line in lines.splitlines():
        case = json.loads(line)
        family, payload = case["family"], case["input"]
        if (family not in RULES or type(case["label"]) is not bool
                or not case["scenario"].strip() or not case["id"] or not payload):
            raise ValueError("Invalid case or missing label")
        key = input_key(case)
        if case["id"] in ids or key in inputs:
            raise ValueError("Duplicate case ID or input")
        ids.add(case["id"])
        inputs.add(key)
        if key in known:
            omitted[case["id"]] = known[key]
            continue
        rows.append({"id": case["id"], "family": family, "label": case["label"],
                     "predicted": predict(family, payload)})
    return {
        "scope": "Synthetic challenge set. One binary outcome per case. No fleet inference.",
        "cases_sha256_lf": hashlib.sha256(lines.encode("utf-8")).hexdigest(),
        "rules": RULES,
        "by_family": {f: score([r for r in rows if r["family"] == f]) for f in RULES},
        "pooled": score(rows),
        "rows": rows,
        **({"excluded_overlap": omitted,
            "reference_sha256_lf": hashlib.sha256(exclude.read_text(encoding="utf-8").encode()).hexdigest()}
           if exclude is not None else {}),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, help="Write full JSON instead of printing it")
    parser.add_argument("--holdout", action="store_true", help="Exclude overlaps with the initial fixtures")
    args = parser.parse_args()
    held = CASES.with_name("holdout.jsonl")
    if args.output and args.output.resolve() in {CASES.resolve(), held.resolve()}:
        parser.error("Output must differ from the fixture")
    report = benchmark(held, exclude=CASES) if args.holdout else benchmark()
    text = json.dumps(report, indent=2, sort_keys=True, allow_nan=False) + "\n"
    if args.output:
        args.output.write_text(text, encoding="utf-8", newline="\n")
        print(json.dumps(report["pooled"], sort_keys=True))
    else:
        print(text, end="")


if __name__ == "__main__":
    main()

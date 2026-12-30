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
CASES = ROOT / "analysis/validation-1.17.3/detection/cases.jsonl"
UPDATE = ROOT / "analysis/validation-1.17.4/detection"
LATEST = ROOT / "analysis/validation-1.17.5/detection"
SETS = {
    "initial": CASES, "holdout": CASES.with_name("holdout.jsonl"),
    "fresh": UPDATE / "fresh.jsonl", "final": UPDATE / "final.jsonl",
    "sealed": UPDATE / "sealed.jsonl", "unseen": LATEST / "unseen.jsonl",
    "independent": LATEST / "independent.jsonl",
}

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, default=ROOT / "src", help="Trusted checkout src directory")
    parser.add_argument("--output", type=Path, help="Write a JSON report instead of printing it")
    selection = parser.add_mutually_exclusive_group()
    for key in list(SETS)[1:]:
        selection.add_argument("--" + key, dest="choice", action="store_const", const=key,
                               help=f"Replay {key} after excluding all preceding sets")
    for key in ("sealed", "unseen", "independent"):
        selection.add_argument("--all-" + key, dest="choice", action="store_const", const="all-" + key,
                               help=f"Include every submission in the {key} set")
    args = parser.parse_args()
    if not (args.source / "angerona/__init__.py").is_file():
        parser.error("Expected a trusted Angerona source directory")
    if args.output and (args.output.suffix != ".json" or args.output.resolve() in
                        {path.resolve() for path in SETS.values()}):
        parser.error("Choose a JSON output path distinct from the fixtures")
    sys.path.insert(0, str(args.source.resolve()))
else:
    sys.path.insert(0, str(ROOT / "src"))

from angerona.core.sentinel_lens import analyze_events
from angerona.core.spyware_behavior import SpywareBehaviorEngine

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
        # Independent of either version's rule table. A renamed collector
        # field must not let the same pair into the unseen denominator twice.
        names = {k.replace("_", "").casefold(): v for k, v in data.items()}

        def basename(*aliases):
            value = next((names[k] for k in aliases if k in names), None)
            return str(value).strip().strip("\"'").replace(chr(92), "/").split("/")[-1].casefold()

        return (
            "office",
            basename("parentimage", "parentprocessname", "creatorprocessname", "parentexe",
                     "parentexecutable", "parentpath", "process.parent.executable",
                     "process.parent.name", "parentname", "parent"),
            basename("image", "newprocessname", "processname", "exe", "processimage",
                     "processpath", "executable", "process.executable", "childimage",
                     "childexe", "process.name", "childname", "path", "name"),
        )
    return case["family"], json.dumps(data, sort_keys=True, allow_nan=False).casefold()


def benchmark(path=CASES, *, exclude=None):
    lines = path.read_text(encoding="utf-8")
    rows = []
    ids, inputs = set(), set()
    known, omitted = {}, {}
    if exclude is not None:
        references = (exclude,) if isinstance(exclude, Path) else tuple(exclude)
        parts = [p.read_text(encoding="utf-8") for p in references]
        reference = "".join(parts)
        for part in parts:
            for line in part.splitlines():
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
            "reference_sha256_lf": hashlib.sha256(reference.encode()).hexdigest()}
           if exclude is not None else {}),
    }


def replay(choice="initial"):
    if choice in {"all-sealed", "all-unseen", "all-independent"}:
        return benchmark(SETS[choice.removeprefix("all-")])
    preceding = tuple(SETS.values())[:list(SETS).index(choice)]
    return benchmark(SETS[choice], exclude=preceding or None)


if __name__ == "__main__":
    import angerona

    if Path(angerona.__file__).resolve().parents[1] != args.source.resolve():
        parser.error("Loaded a different checkout")
    report = replay(args.choice or "initial")
    text = json.dumps(report, indent=2, sort_keys=True, allow_nan=False) + "\n"
    if args.output:
        args.output.write_text(text, encoding="utf-8", newline="\n")
        print(json.dumps(report["pooled"], sort_keys=True))
    else:
        print(text, end="")

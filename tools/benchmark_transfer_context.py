"""Independent synthetic process telemetry with access context. Score transfer hits only."""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / "analysis/validation-1.17.5/detection/access.jsonl"

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, default=ROOT / "src", help="Trusted checkout src directory")
    parser.add_argument("--paired", action="store_true", help="Replay the last independent cohort")
    args = parser.parse_args()
    sys.path.insert(0, str(args.source.resolve()))

from angerona.core.spyware_behavior import SpywareBehaviorEngine


def benchmark(*, paired=False):
    path = DATA.with_name("paired.jsonl") if paired else DATA
    text = path.read_text(encoding="utf-8")
    seen = set()
    predictions = {}
    positive = tp = fp = total = 0
    for line in text.splitlines():
        case = json.loads(line)
        key, label, events = case["id"], case["positive"], case["events"]
        body = json.dumps(events, sort_keys=True)
        if not events or key in predictions or type(label) is not bool or body in seen:
            raise ValueError("Invalid or duplicate case")
        seen.add(body)
        now = 0
        engine = SpywareBehaviorEngine(clock=lambda: now)
        detected = False
        for row in events:
            if row["ts"] < now or row["event_type"] not in {"file_read", "api_access", "network_egress"}:
                raise ValueError("Invalid event stream")
            now = row["ts"]
            hits = engine.observe(row)
            if any(hit["kind"] == "encrypted_egress_spike" for hit in hits):
                detected = True
        if engine.stats()["accepted"] != len(events):
            raise ValueError("Incomplete event stream")
        predictions[key] = detected
        positive += label
        tp += detected and label
        fp += detected and not label
        total += len(events)
    benign = len(predictions) - positive
    return {
        "scope": "Synthetic process access and transfer sequences. Transfer findings only.",
        "cases_sha256_lf": hashlib.sha256(text.encode()).hexdigest(),
        "positive": positive, "benign": benign, "events": total,
        "tp": tp, "fp": fp, "fn": positive - tp, "tn": benign - fp,
        "predictions": predictions,
    }


if __name__ == "__main__":
    import angerona

    if Path(angerona.__file__).resolve().parents[1] != args.source.resolve():
        parser.error("Loaded a different checkout")
    print(json.dumps(benchmark(paired=args.paired), sort_keys=True, indent=2))

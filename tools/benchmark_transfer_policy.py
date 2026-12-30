"""Check the independent policy conformance set, separate from rate-based detection."""
from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / "analysis/validation-1.17.5/policy"
if __name__ == "__main__":
    sys.path.insert(0, str(ROOT / "src"))

from angerona.core.encrypted_transfers import review_transfers


def benchmark():
    raw_policy = (DATA / "policy.json").read_text(encoding="utf-8")
    raw_cases = (DATA / "flows.jsonl").read_text(encoding="utf-8")
    policy = json.loads(raw_policy)
    seen = set()
    answers = {}
    total = tp = fp = positives = 0
    for line in raw_cases.splitlines():
        case = json.loads(line)
        key, label, events = case["id"], case["positive"], case["events"]
        body = json.dumps(events, sort_keys=True)
        if key in answers or type(label) is not bool or not events or body in seen:
            raise ValueError("Duplicate or invalid sequence")
        seen.add(body)
        # Fresh state per sequence, identical policy, labels stay outside the engine.
        result = review_transfers(policy, events)
        if result["reviewed"] != len(events) or result["response_authorized"]:
            raise ValueError("Unexpected authority or incomplete transfer analysis")
        prediction = bool(result["violations"])
        answers[key] = prediction
        total += len(events)
        positives += label
        tp += prediction and label
        fp += prediction and not label
    benign = len(answers) - positives
    return {
        "scope": "Completed encrypted flow policy conformance only. One decision per sequence.",
        "policy_sha256_lf": hashlib.sha256(raw_policy.encode()).hexdigest(),
        "cases_sha256_lf": hashlib.sha256(raw_cases.encode()).hexdigest(),
        "events": total, "positive": positives, "benign": benign, "predictions": answers,
        "tp": tp, "fp": fp, "fn": positives - tp, "tn": benign - fp,
    }


if __name__ == "__main__":
    print(json.dumps(benchmark(), indent=2, sort_keys=True))

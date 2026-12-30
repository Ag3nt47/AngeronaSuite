"""Explain the fixed 1.17.6 synthetic holdout, offline.

This post-score diagnostic reads private 1.17.6 engine state after each
observation. It neither predicts from labels nor changes the benchmark.
For each missed positive, report the first unmet requirement at the furthest
stage reached by any one ordered-access candidate. Evidence from different
candidates is never combined. Context counts describe raw observations only.
"""

import hashlib
import json
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / "analysis/validation-1.17.6/detection"
if __name__ == "__main__":
    sys.path.insert(0, str(ROOT / "src"))

from angerona.core import spyware_behavior as behavior


# In evaluation order. A later read or a reset can discard an earlier candidate.
REASONS = (
    "no_eligible_timed_baseline_at_access",
    "no_post_access_anchor",
    "no_complete_interval_after_anchor",
    "too_few_nonempty_intervals",
    "below_minimum_bytes",
    "rate_did_not_exceed_baseline_requirement",
)


def _stage(state):
    read = state.ordered_access if state else None
    if read is None:
        return 0
    if read.anchor_ts is None:
        return 1
    if not read.intervals:
        return 2
    if read.nonempty < (1 if read.repeated else 2):
        return 3
    if state.sent - read.anchor_sent < behavior._ACCESS_BYTES:
        return 4
    # A passing rate would have emitted a finding and cleared the candidate.
    return 5


def _context(events):
    """Count each signal once per case, matching PID and creation time.

    The stricter overlap measure needs two consecutive counter samples
    strictly after a read. Neither measure applies detector thresholds.
    """
    reads, previous = {}, {}
    increases, later = set(), set()
    for row in events:
        key = (row["pid"], row["process_create_time"])
        if row.get("authorized") is False:
            reads.setdefault(key, row["ts"])
        if row["event_type"] != "network_egress":
            continue
        prior = previous.get(key)
        if prior and row["bytes_sent"] > prior["bytes_sent"]:
            increases.add(key)
            if key in reads and reads[key] < prior["ts"] < row["ts"]:
                later.add(key)
        previous[key] = row
    return {
        "unauthorized_access": int(bool(reads)),
        "same_process_increase_any_time": int(bool(reads.keys() & increases)),
        "same_process_increase_strictly_after_access": int(bool(later)),
    }


def _trace(events):
    engine = behavior.SpywareBehaviorEngine(clock=lambda: now)
    furthest = 0
    profiles = set()
    for row in events:
        now = row["ts"]
        for hit in engine.observe(row):
            if hit["kind"] == "encrypted_egress_spike":
                profiles.add(hit["evidence"].get("profile", "single_interval"))
        state = engine._processes.get((row["pid"], row["process_create_time"]))
        furthest = max(furthest, _stage(state))
    return profiles, REASONS[furthest] if not profiles else None


def diagnose():
    source = Path(behavior.__file__).read_text(encoding="utf-8")
    frozen = (DATA / "frozen.sha256").read_text(encoding="utf-8").splitlines()
    hashes = {path: digest for digest, path in (row.split() for row in frozen)}
    expected = hashes["src/angerona/core/spyware_behavior.py"]
    if hashlib.sha256(source.encode()).hexdigest() != expected:
        raise ValueError("Requires the frozen 1.17.6 behavior engine")
    text = (DATA / "holdout.jsonl").read_text(encoding="utf-8")
    report = json.loads((DATA / "holdout-1.17.6.json").read_text(encoding="utf-8"))
    if hashlib.sha256(text.encode()).hexdigest() != report["cases_sha256_lf"]:
        raise ValueError("Holdout differs from the scored input")
    predictions = report["predictions"]
    groups = {
        name: {"cases": 0, "context": Counter(), "transfer_profiles": Counter()}
        for name in ("positive", "benign")
    }
    misses = Counter()
    for line in text.splitlines():
        case = json.loads(line)
        profiles, reason = _trace(case["events"])
        if predictions.pop(case["id"], None) is not bool(profiles):
            raise ValueError("Replay differs from the scored predictions")
        group = groups["positive" if case["positive"] else "benign"]
        group["cases"] += 1
        group["context"].update(_context(case["events"]))
        group["transfer_profiles"].update(profiles)
        if case["positive"] and reason:
            misses[reason] += 1
    if predictions or sum(misses.values()) != report["fn"]:
        raise ValueError("Incomplete holdout comparison")
    return {
        "scope": "1.17.6 synthetic holdout. Context counts overlap. Each miss is counted once.",
        "cases_sha256_lf": report["cases_sha256_lf"],
        "groups": groups,
        "misses": {reason: misses[reason] for reason in REASONS},
    }


if __name__ == "__main__":
    print(json.dumps(diagnose(), indent=2))

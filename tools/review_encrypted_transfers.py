"""Compare a local policy JSON and an ordered flow JSONL capture. Read only."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from angerona.core.encrypted_transfers import review_transfers


def _unique(items):
    result = dict(items)
    if len(items) != len(result):
        raise ValueError("Duplicate JSON key")
    return result


def _flows(stream):
    while line := stream.readline(2049):
        if len(line) > 2048:
            raise ValueError("Oversized flow record")
        yield json.loads(line.decode("utf-8"), object_pairs_hook=_unique)


def review_files(policy_path, flows_path):
    with policy_path.open("rb") as stream:
        raw = stream.read(524289)
    if len(raw) > 524288:
        raise ValueError("Oversized policy")
    policy = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique)
    with flows_path.open("rb") as stream:
        return review_transfers(policy, _flows(stream))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("policy", type=Path)
    parser.add_argument("flows", type=Path)
    args = parser.parse_args()
    try:
        report = review_files(args.policy, args.flows)
    except (OSError, ValueError, RecursionError):
        parser.error("Incomplete review. Check policy, file limits, event order and field types.")
    print(json.dumps(report, sort_keys=True))

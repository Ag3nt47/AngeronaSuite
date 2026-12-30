"""Read-only review of normalized flows or paired Zeek JSON logs against a local policy."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from angerona.core.transfer_review import review_files

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("policy", type=Path)
    parser.add_argument("flows", type=Path)
    parser.add_argument("--zeek-tls", type=Path,
                        help="Read flows as Zeek conn.log JSONL paired with this ssl.log JSONL")
    args = parser.parse_args()
    try:
        report = review_files(args.policy, args.flows, tls_path=args.zeek_tls)
    except (OSError, ValueError, RecursionError, OverflowError):
        parser.error("Incomplete review. Check policy, file limits, event order and field types.")
    print(json.dumps(report, sort_keys=True))

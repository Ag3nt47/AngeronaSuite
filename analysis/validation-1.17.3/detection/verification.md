# Independent replay of the 1.17.3 challenge set

**All 72 decisions matched.** The case IDs, labels, three rule names, fixture digest, confusion counts and rates also agreed with [results.json](results.json). Of 25 flagged cases, 16 carried positive labels. Eight of the 24 positives went unflagged.

| Cases | True positives | False negatives | False positives | True negatives |
|---|---:|---:|---:|---:|
| Office | 5 | 3 | 3 | 13 |
| HTTP | 6 | 2 | 3 | 13 |
| Encrypted egress | 5 | 3 | 3 | 13 |
| **Total** | **16** | **8** | **9** | **39** |

A separate AI reviewer inspected [the scenarios](cases.jsonl) for ambiguous labels, then recorded predictions and counts before reading the benchmark runner, method or results. The reviewer had the rule names and input protocol. The [replay test](../../../tests/test_independent_replay.py) calls the same production detectors directly and reads the saved scores only after computing every decision. It uses 24 process records, 24 HTTP records and 193 cumulative counter samples across 24 egress series. Each series can contribute at most one positive prediction.

Run from the repository root with project dependencies installed.

```sh
python -m pytest -q tests/test_independent_replay.py
```

The check reproduced **66.67% recall** (16/24), **18.75% false-positive rate** (9/48) and **64% precision** (16/25) on these fixtures. Its independence covers replay and arithmetic only. The same authored labels and production code underlie both runs.

Approvals in P09–P11 and E09, E10 and E22 appear only in scenario text. H06 supplies a field name without its value. H18 uses the same name for an unrelated identifier. These distinctions require context beyond the rule inputs. Neither the labels nor the one-third positive share come from observed deployments, so these figures cannot estimate field accuracy or alert volume.

## Follow-up verification

A separate replay of the blindly authored [second set](holdout.jsonl) independently identified the same two overlaps and matched all 34 remaining decisions. The [saved scores](holdout-results.json) contain 6 true positives, 11 false negatives, 1 false positive and 16 true negatives. No encrypted egress case produced a flag, so its precision is undefined. Both sets now run in the test above. Neither set has external human adjudication.

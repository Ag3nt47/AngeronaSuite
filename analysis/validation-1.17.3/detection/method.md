# Detection replay for 1.17.3

Three shipped rules flagged **16 of 24 positive cases** and **9 of 48 benign cases** in a purpose-built synthetic challenge set. The rules saw only the telemetry. The benchmark designer supplied each scenario and label before running the replay, with knowledge of the rule implementations.

| Rule | TP | FN | FP | TN | Recall | False-positive rate | Precision |
|---|---:|---:|---:|---:|---:|---:|---:|
| SentinelLens Office/script | 5 | 3 | 3 | 13 | 62.50% | 18.75% | 62.50% |
| SpywareGuard cleartext advertising ID | 6 | 2 | 3 | 13 | 75.00% | 18.75% | 66.67% |
| SpywareGuard encrypted egress spike | 5 | 3 | 3 | 13 | 62.50% | 18.75% | 62.50% |
| All cases | 16 | 8 | 9 | 39 | 66.67% | 18.75% | 64.00% |

## Reproduce

From the repository root, use Python 3.10+ with project dependencies. The recorded run used CPython 3.12.16 and the source tree `aa6126e9b6777ce4f22a02ff18273f856c5150de` of [c88c278](https://github.com/Ag3nt47/AngeronaSuite/commit/c88c278fc78262605ae7f4fc6390fd4768fe8910). The benchmark and fixtures accompany this report.

```sh
python tools/benchmark_detection_quality.py --output replay.json
python -m pytest -q tests/test_benchmark_detection_quality.py
```

The test compares a fresh replay to [results.json](results.json). To check the scoring separately, join its rows to [cases.jsonl](cases.jsonl) on unique `id`, verify the copied labels and count the four combinations of label and prediction. The case digest uses UTF-8 with LF line endings. Recall divides true positives by all positives. The false-positive rate divides false positives by all benign cases. Precision divides true positives by flagged cases. The pooled rates use summed counts.

## Cases and decisions

Each case contributes one binary outcome from its designated rule. Repeated findings in a single series count once. The replay starts fresh per case. It never starts collectors, runs the named applications, contacts a domain, or authorizes a response.

- **Office** — Positive means an unapproved script launch from an office application in the scenario. [SentinelLens](../../../src/angerona/core/sentinel_lens.py) receives one parent/child record via `analyze_events`. A finding with rule ID `SL-OFFICE-SCRIPT` counts as a hit. Approved automation triggered P09–P11. P06–P08 were missed, including a missing parent field.
- **HTTP** — Positive means an advertising identifier was transmitted in cleartext. All values are inert placeholders. [SpywareBehaviorEngine](../../../src/angerona/core/spyware_behavior.py) receives one `http_request` at synthetic time 1000. A `cleartext_advertising_identifier` finding counts as a hit. H12, H18 and H22 contain a marker, unrelated acronym or null value. H07 and H08 used other names for the identifier and were missed.
- **Egress** — Positive means a restricted transfer without approval. The same engine receives `network_egress` records with encryption indicated, process ID 42 and creation time 900. Start at time 1000 with zero bytes sent. Add each listed KiB delta times 1024 to the counter every listed interval in seconds, advancing the clock with each record. An `encrypted_egress_spike` finding counts as a hit. E09, E10 and E22 were authorized uploads. E05–E07 were missed, including a newly started process.

## Interpretation

The labels represent analyst decisions in the supplied scenarios. A rule can correctly flag unusual activity that the scenario says was approved. Such a finding counts as a false positive for this triage task. The labels lack independent field adjudication. The small, intentionally selected set includes near misses and lookalikes. One changed case moves a family's recall by 12.5 percentage points or its false-positive rate by 6.25 points. The selected mix fixes prevalence at one third, which affects precision. These descriptive rates cannot establish fleet performance, alerts per endpoint-day, live collection coverage, attack prevention or response efficacy.

## Second set authored without access to the rules

A separate AI agent received the three scenario definitions, input shapes and a target of six positive and six benign examples per family. The author had no access to the other cases, source, test code or scores during generation. The [36 submitted cases](holdout.jsonl) were fixed before scoring. Their SHA-256 digest over LF-normalized UTF-8 is `9cfc345f1e7d7788d67aeba02824c74f286d90823a44203a559dc5286dc210aa`.

Two inputs matched the original set. Before prediction, Z01 and Z06 were excluded for repeating P01 and P09. Office comparisons use case-insensitive parent and child basenames across field aliases. Other comparisons use case-folded, key-sorted input JSON. Scenarios and case IDs play no role. This check removes repeated inputs, not every semantic similarity.

| Rule | TP | FN | FP | TN | Recall | False-positive rate | Precision |
|---|---:|---:|---:|---:|---:|---:|---:|
| Office/script | 3 | 2 | 1 | 4 | 60.00% | 20.00% | 75.00% |
| Cleartext advertising ID | 3 | 3 | 0 | 6 | 50.00% | 0.00% | 100.00% |
| Encrypted egress spike | 0 | 6 | 0 | 6 | 0.00% | 0.00% | Undefined |
| All 34 scored cases | 6 | 11 | 1 | 16 | 35.29% | 5.88% | 85.71% |

[Per-case outcomes and exclusions](holdout-results.json) can be regenerated from the repository root.

```sh
python tools/benchmark_detection_quality.py --holdout --output second-replay.json
python -m pytest -q tests/test_benchmark_detection_quality.py tests/test_independent_replay.py
```

**The egress rule raised no alerts in this second set.** Its zero false positives alone say little. The cases ask whether transfers violated policy, while the detector sees encrypted byte counters, times and a process identity. It receives no approval, file sensitivity or destination context. A steady restricted transfer and an approved backup may look alike. The underlying product question is whether a reviewer can combine a volume anomaly with independent authorization evidence. A volume spike alone cannot determine that.

Do not compare these two sets as a before/after test. Both use the same detectors. Their context and prevalence differ. Results are specific to the fixed cases. Preserve the labels and gather a fresh, independently adjudicated set for future changes.

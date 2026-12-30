# Default simulation coverage check

**No live catch rate was measured.** The [c88c278 baseline](https://github.com/Ag3nt47/AngeronaSuite/commit/c88c278fc78262605ae7f4fc6390fd4768fe8910) and the updated implementation gave
identical offline results. The fixture measures contract recognition and raw
observation accounting. It cannot establish live detection or containment.

The console selects both profiles, Medium intensity, campaign order, the
comprehensive catalog and a request for automatic containment. The benchmark
freezes those settings and asks the production planner for the inventory only.
Seed 0 fixes Shark's order and variants. Red Team optional noise is omitted.

| Default profile | Expected positives | Offline check | Outside this check |
| --- | ---: | --- | --- |
| Red Team | 50 | Purple Guard returned the planned ID for 48 filenames and 2 synthetic process tags. | Sensor delivery, file integrity scans, process identity, policy, authentication and response |
| Shark | 8 | Bundled YARA-X rules matched all 7 benign byte inputs across 6 file steps. A neutral note matched no rule. | Both network steps, producer delivery, authentication and response |

The 37 distinct Red Team contracts are 13 base contracts repeated twice and 24
catalog additions applied once. Each profile excludes two Discovery steps. The
seeded Shark plan also excludes one noise check. A file step with two objects
still counts once. The total expected-positive denominator is **58**. To illustrate
its scale, six credits alone would display as 10.3%. That calculation does not
identify which checks received credit on any machine.

The separate after-action report (AAR) negative control passed only raw synthetic
events into the in-memory evaluator. All 50 observations were attributed and
none received detection or containment credit. This is the expected result
for observation-only inputs. No positive verdicts, signatures, trusted
receipts, or successful responses were supplied. Live rates are null in both
JSON files. The dry run starts no engine or sensor and performs no host drill,
process launch, network activity, quarantine or report signing.

To investigate a low score, first distinguish the provisional containment
comparison from the finalized detection counts. In the authenticated final
reports, compare eligible steps, raw observations, native analytics,
simulation validations, and verified containment by profile. Native and
simulation checks can overlap. Count their union once per eligible step.
Incomplete evidence or unavailable producers need separate investigation.

## Event attribution and operator diagnostics

The [accounting regression](../../../tests/test_simulation_accounting.py) isolates a distinct issue. It passes ten synthetic analytic events for ten steps with different step identifiers, overlapping time windows and one shared path directly to the after-action evaluator. It does not run a detector or issue an authenticated receipt.

| Test input | Prior attribution | Updated attribution | Verified containment |
| --- | ---: | ---: | ---: |
| Ten distinct tagged events in reverse delivery order | 1/10 | 10/10 | 0/10 |
| Replace one event with a duplicate of another | 1/10 | 9/10 | 0/10 |

An earlier step could consume a later event on path alone. The evaluator now rejects conflicting explicit run or step identities before considering a path. An interrupted plan has withheld rows and a separate executed count. Ordinary runs can use distinct paths, so these results do not identify the cause of any particular low score.

The console labels the live criterion and shows settled counts. The final detection bar uses the signed expected-positive denominator. The log separates native and simulation evidence, overlap, observed misses and missing observations. Select **Diagnostics / Explain failures** in the after-action report to filter for **Detection misses**, **Detected without verified containment**, **Observation only** or **No credited observation**. Filtering leaves the reported counts unchanged. A missing observation can reflect several stages. Review sensor readiness and recorder coverage before deciding which stage failed.

During preflight and after completed file batches, an event wakes the existing Purple Guard worker. Multiple notifications can coalesce. The hint carries no file or result, supplies no detection credit and does not satisfy the final proof check. [Inert scheduling tests](../../../tests/test_simulation_observation_scheduling.py) cover cancellation, changed ownership and generation changes. The effect on live scheduling and native sensor overlap requires a supported host.

## Reproduction

Use a trusted checkout with the project dependencies and YARA-X 1.19.0. The
second command uses the source tree created by the [paired benchmark procedure](../performance/method.md). Both commands
use the same benchmark, loading rules from the selected checkout. Each run
uses a fresh Python interpreter.

```sh
python tools/benchmark_simulation_coverage.py --output current-replay.json
python tools/benchmark_simulation_coverage.py --source ../angerona-after/src --output baseline-replay.json
python -m pytest -q tests/test_simulation_coverage.py tests/test_simulation_accounting.py
python -m pytest -q tests/test_simulation_display.py tests/test_simulation_observation_scheduling.py
```

The saved `baseline.json` and `results.json` each have SHA-256
`0c27555f04c2f2b308f739368bc95d4b3e28d95db62dc1b0847b1d306dec0aad`.

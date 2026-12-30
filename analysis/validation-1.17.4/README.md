# Validation for Angerona 1.17.4

December 30, 2026 · Linux x86-64 · Python 3.12.16 · YARA-X 1.19.0

The reference was the [1.17.3 source on main](https://github.com/Ag3nt47/AngeronaSuite/commit/6a8fc4b68427408c00e10b692c60bed941476fcc).
The local baseline Git tree matched `cf1dd5cce44c4e6ac4d801c255213c05a56c4173`.
Each comparison loaded the two versions in separate Python processes. No
host captures or private identifiers are included.

## Blind result

Independent AI authors produced synthetic labels and inputs in separate
contexts with no access to detector source, earlier fixtures or results.
The final author submitted [180 cases](detection/sealed.jsonl) after both
detector files were frozen. Matching earlier Office pairs accounted for
27 exclusions, including 15 positive and 12 benign cases. Labels stayed
outside the rule inputs. Every eligible case was scored, including
ambiguous inputs, data with missing context and all 60 transfer cases.

| Sealed set | Prior TP / FN | Updated TP / FN | Prior FP / TN | Updated FP / TN |
| --- | ---: | ---: | ---: | ---: |
| Direct document-to-script launch | 3 / 12 | 14 / 1 | 0 / 18 | 1 / 17 |
| Advertising ID over HTTP | 8 / 22 | 24 / 6 | 4 / 26 | 0 / 30 |
| Encrypted transfer spike | 0 / 30 | 0 / 30 | 0 / 30 | 0 / 30 |
| All three | 11 / 64 | 38 / 37 | 4 / 74 | 1 / 77 |

[1.17.3 predictions](detection/sealed-1.17.3.json) · [1.17.4 predictions](detection/sealed-1.17.4.json)

The revision added 27 true positives and lost none. Recall rose 36 percentage
points to **50.67%**, short of the 90% goal. Precision was 38/39. The overall
false-positive rate fell from 5.13% to 1.28%. Office increased from zero
to one false positive. S043 was an approved Access export. The two image
names do not convey authorization. No exclusion or exception was made for it.
A separate sensitivity check included **all 180 cases**. It yielded
[23/90 true positives and 6/90 false positives](detection/all-sealed-1.17.3.json)
on the reference, and [52/90 and 3/90](detection/all-sealed-1.17.4.json) on
the update. Use `--all-sealed` to include overlaps.

The replay converts each egress fixture's KiB increments and interval
length into cumulative byte counters for an encrypted connection. Ground truth includes policy decisions that those measurements
cannot reveal. The detector measures abrupt volume changes. It needs six
complete warmup intervals and a transfer of at least 5 MiB at 1 MiB/s or
more, over eight times the baseline. Fast sampling now preserves complete
intervals. [Cadence tests](../../tests/test_spyware_behavior.py) give the
same result at 1, 2, 4 and 8 samples per second. No new labeled set
used subsecond samples, so this fix earns no gain in the table. Lowering volume thresholds
would also expose ordinary backups to more alarms. A useful next measurement
needs independently verified process, destination, data classification and
approval evidence. An approval claim embedded in untrusted telemetry cannot
supply that evidence.

These are small synthetic challenge sets with different class frequencies.
They cannot estimate fleet prevalence, day-to-day false alarms or performance
against live attacks. The independent replay is a software check. The labels
have no external human adjudication.

## Development history and overlap policy

| Set | Submitted | Excluded | Scored | First candidate TP / FP | Shipping TP / FP |
| --- | ---: | ---: | ---: | ---: | ---: |
| [Original](../validation-1.17.3/detection/cases.jsonl) | 72 | 0 | 72 | Already public | [18 / 7](detection/initial-1.17.4.json) |
| [Prior holdout](../validation-1.17.3/detection/holdout.jsonl) | 36 | 2 | 34 | Already public | [10 / 1](detection/previous-1.17.4.json) |
| [Development A](detection/fresh.jsonl) | 90 | 7 | 83 | [19 / 4](detection/fresh-first-pass.json) | [22 / 1](detection/fresh-1.17.4.json) |
| [Development B](detection/final.jsonl) | 120 | 11 | 109 | [29 / 5](detection/final-first-pass.json) | [29 / 4](detection/final-1.17.4.json) |
| [Sealed](detection/sealed.jsonl) | 180 | 27 | 153 | 38 / 1 | [38 / 1](detection/sealed-1.17.4.json) |

[Baseline A](detection/fresh-1.17.3.json) · [Baseline B](detection/final-1.17.3.json) · [Earlier baseline reports](../validation-1.17.3/detection/)

After A, review identified false alarms on campaign UUIDs and gaps in
structured document and identifier types. After B, a field containing an
unexpanded advertising template prompted a general template check. Those
rounds became development data. The first-pass files are historical snapshots,
not results of the shipping rules. No detector changes followed the sealed run.

One outcome is recorded per input for a named rule. Each case gets a new
analyzer context. Counts use TP / (TP + FN) for recall, FP / (FP + TN)
for false-positive rate and TP / (TP + FP) for precision. The replay rejects
duplicate IDs and duplicate inputs in the same set. Before scoring, it
excludes matches to all earlier submitted inputs by case-folded parent/child
basenames for Office and case-folded sorted JSON for HTTP and egress.
The latest prior matching ID appears in each report. Equal basenames can
carry opposite labels. For example, F003 and B015 describe different intent.
This overlap check does not establish semantic independence.

The SHA-256 digests below use LF line endings. The raw fixture digests and
all exclusions are included in the corresponding JSON reports.

| Frozen revision | sentinel_lens.py | spyware_behavior.py |
| --- | --- | --- |
| A | `12ccb83a317d816bd1463fb878334f49db5a4f28f3c833227258315f9cf8fbfb` | `42bbb20441861a8db7f15963d8119e6f3d5d4c595d21c0628d22747435488f71` |
| B | `46a72098de8e4a692bdda225594c79f07ebeaa2ba5ef407ab1b5dab0ddca7ee5` | `3691354d3248148458a51fea5ee39ca3bb7647553cb6cc992e931429419a4e5d` |
| Sealed | `46a72098de8e4a692bdda225594c79f07ebeaa2ba5ef407ab1b5dab0ddca7ee5` | `fa406d6357ee9654d9917b3da4d3078f559e6d26d15fd8674137c0927f91ddca` |

## Red Team and Shark

The fixed plan has 52 mandatory Red Team steps. Two are explicitly
unmonitored, leaving 50 expected positives across 37 contracts. Repeating
a policy in cycle two requires separate evidence. Shark adds eight expected
positives. Do not combine rates from these different tests.

| Evidence path | Positive result | Benign controls | Limit |
| --- | --- | --- | --- |
| [Passive Purple Guard](simulation/observations.json) | 50/50 published observations with the expected technique | 0/50 flagged | Unleased, 0 accredited detections and 0 verified responses |
| [Authenticated file test](../../tests/test_guard_file_pipeline.py) | 48/48 signed simulation validations across 36 file contracts | 0/48 flagged | Two process steps unmeasured. No native analytic verdicts or responses |
| [Shark byte checks](simulation/observations.json) | 7/7 objects across 6/8 planned steps | 0/7 flagged | Two network steps unmeasured |
| [Independent controls](simulation/neutral.jsonl) | Negative controls only | 0/100 text and 0/30 process inputs flagged | Text goes to YARA-X, process metadata to the Purple token classifier |

The passive and authenticated file tests reuse the same controls. The latter
test creates harmless notes under a temporary root. A real validation lease
enrolls the markers and eligible controls. The isolated signed EventBus feeds
the asynchronous recorder and SQLite. Strict after-action evaluation checks
the exact signatures, technique and object path. A second scan emits no
duplicates. After release all 48 observations remain, but validation credit
falls to zero. Empty process inventory is supplied and no response consumer
is attached. The run does not generate a full desktop campaign report.

### Windows campaign verification

The dedicated [Windows Python 3.12 step](https://github.com/Ag3nt47/AngeronaSuite/actions/runs/52775645102/job/163351384968#step:9:1)
completed successfully on [81048d1](https://github.com/Ag3nt47/AngeronaSuite/commit/81048d137456bcf0cc5ba3eb5f5ec54e1a6594b4).
The [parameterized regression](https://github.com/Ag3nt47/AngeronaSuite/blob/81048d137456bcf0cc5ba3eb5f5ec54e1a6594b4/tests/test_redteam_live_scoring_regression.py)
requires an eligible after-action report, unique plan and execution IDs,
the expected number of validation receipts and all target postconditions.
The [aggregate log records](simulation/windows.json) show three passes in
20.47 seconds. All three reports recorded **zero native analytic detections**.
The dedicated test uses Purple Guard and Adversary Combat with the validation
lease. An independent native sensor evaluation needs a separate measurement.
The subsequent documentation push superseded the wider job after this step passed.

| Profile | Mandatory steps | Unmonitored | Simulation validation | Verified response |
| --- | ---: | ---: | ---: | ---: |
| Base | 14 | 1 | 13/13 | 13/13 |
| Comprehensive | 38 | 1 | 37/37 | 37/37 |
| Two-cycle comprehensive | 52 | 2 | 50/50 | 50/50 |

These campaigns deliberately omit random noise. They provide no benign
denominator. Use the separately measured controls above. A 100% campaign
pass cannot be used as the detection rate for unknown threats.

### Prior Windows evidence and test conditions

The [Windows one-cycle tests](../../tests/test_redteam_live_scoring_regression.py)
passed on 1.17.3 under [Python 3.10](https://github.com/Ag3nt47/AngeronaSuite/actions/runs/52699218736/job/163094408623),
[3.11](https://github.com/Ag3nt47/AngeronaSuite/actions/runs/52699218736/job/163094408606),
[3.12](https://github.com/Ag3nt47/AngeronaSuite/actions/runs/52699218736/job/163094408399)
and [3.13](https://github.com/Ag3nt47/AngeronaSuite/actions/runs/52699218736/job/163094408479).
The checks asserted 13/13 base and 37/37 comprehensive marker validations
and verified responses. These overlapping plans use the same test families.
The new two-cycle case asserts 50 distinct validation results across 48
files and two process steps. All three run with zero jitter and no random
noise, with supplied unrelated inventory, actual enrolled test processes and
an isolated synchronous recorder. This exercises the engine and after-action
report. Desktop pacing, user configuration, a field protection rate and a
continuous 30-day run remain outside the test.

A [recorder scheduling regression](../../tests/test_simulation_recorder_settlement.py)
pauses a dequeued batch before commit. A quiet queue alone does not prove
that the report can read the last event. The session now waits for the
captured batch under its original deadline. Unrelated later traffic cannot
extend that wait. This test does not quantify how often the race occurred.

## Reproduce

Use a separate process in a configured checkout. The reference must be a
trusted 1.17.3 checkout of the commit above. Each command reads checked-in
fixtures and writes results to stdout. Omit the flag for the original set,
or substitute `--holdout`, `--fresh` or `--final` for the earlier sets.

```sh
python -I tools/benchmark_detection_quality.py --sealed --source ../baseline/src
python -I tools/benchmark_detection_quality.py --sealed
python -I tools/benchmark_drill_observation.py
python -m pytest -q tests/test_benchmark_detection_quality.py tests/test_independent_replay.py
python -m pytest -q tests/test_drill_observation.py tests/test_guard_file_pipeline.py
```

The [independent implementation](../../tests/test_independent_replay.py)
replays each family without importing the benchmark runner and verifies
every recorded decision, exclusion and denominator against the reports.

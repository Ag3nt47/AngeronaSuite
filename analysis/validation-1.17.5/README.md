# Angerona 1.17.5 measurements

December 30, 2026 · Linux x86-64 · Python 3.12.16 · Qt offscreen

**The three-rule blind replay fell short of the goal.** Both revisions
detected 72 of 149 positives and produced zero false alarms on 173 controls.
There were 77 misses. Zero observed false alarms in this sample does not
establish a zero field rate.

## Blind replay and the rejected candidate

The base was [the previous main revision](https://github.com/Ag3nt47/AngeronaSuite/commit/7144bed02556493d69cad8a840bbaad470d8d75e)
with source tree `f4300a72c777385badec052b361e760cfba57db2`. Separate agents
authored synthetic cases without access to the detectors or prior fixtures.
There was no outside evaluator. Each agent provided a digest before the
replay. The [initial detector hashes](detection/pre-access.sha256) were recorded
before the independent three-rule replay. The [revised hashes](detection/frozen.sha256)
precede the separate follow-up with access context. Reports include LF-normalized input
digests, row decisions, exclusions, per-rule and pooled counts.

For the three-rule comparison the scorer removes prior inputs before calling the engines.
It compares normalized parent/child executable basenames for Office and
case-folded, sorted JSON for the other rules. It sends only the telemetry
to the detectors. Each case gets one outcome for its designated rule.
No label, case ID or scenario determines a finding. A process trace starts
with a zero observation and includes every supplied interval.

| Set | 1.17.4 hits | 1.17.5 hits | False alarms in each version |
| --- | ---: | ---: | ---: |
| [Initial](../validation-1.17.4/detection/initial-1.17.4.json) | 18/24 | 18/24 | 7/48 |
| [Previous holdout](../validation-1.17.4/detection/previous-1.17.4.json) | 10/17 | 10/17 | 1/17 |
| [Development A](../validation-1.17.4/detection/fresh-1.17.4.json) | 22/42 | 22/42 | 1/41 |
| [Development B](detection/final-1.17.5.json) | 29/51 | 31/51 | 4/58 |
| [Former sealed set](detection/sealed-1.17.5.json) | 38/75 | 41/75 | 1/78 |
| [First holdout after revision](detection/unseen-1.17.5.json) | 48/90 | 50/90 | 8/100 |
| [Final independent set](detection/independent-1.17.5.json) | 72/149 | 72/149 | 0/173 |

The first three reports are unchanged byte for byte. Tests compare every
prediction, including benign cases, against the old version. None of the
retained revisions lost a previous hit or introduced a new false alarm on
these sets.

The first candidate accumulated consecutive intervals without a separate
access signal. On [the first 240 submissions](detection/unseen.jsonl),
50 inputs already occurred in earlier sets. The [first attempt](detection/unseen-first-pass.json)
caught 53/90 with 13/100 false alarms. The [baseline](detection/unseen-1.17.4.json)
caught 48/90 with 8/100 false alarms. The five extra benign alerts included
legitimate mail and backup activity. Including all overlaps, that candidate
scored [82/120 with 16/120 false alarms](detection/all-unseen-first-pass.json).
The [rejected build hashes](detection/first-pass.sha256) identify that
experiment. Its predictions are archived for comparison.

After rejecting this approach, we used the first set for development.
The new multi-interval rules require a separate sensitive-access event.
The single-interval threshold remains unchanged. The two recovered hits
on the first set came from more specific cleartext device identifier parsing.
We then opened [a fresh 360-case set](detection/independent.jsonl).
There were 38 earlier inputs. The [baseline](detection/independent-1.17.4.json)
and [candidate](detection/independent-1.17.5.json) made identical predictions.
On all 360, both scored [100/180 with 0/180 false alarms](detection/all-independent-1.17.5.json).
These fixtures are now public regression sets. A new blind evaluation
requires new inputs.

On the final 322 unique cases, SentinelLens detected 18/29 document launches
and SpywareGuard detected 54/60 advertising-ID disclosures and 0/60 transfers.
The transfer inputs have only elapsed seconds and byte increments. The
engine gets explicit encryption and one stable process identity. It has no
destination, data classification, access history or permission record.
An authorized and a prohibited transfer can produce the same observations.
A rate anomaly cannot decide which policy applied.

## Access and transfer correlation

Two additional agents generated independent process streams. We scored
one encrypted transfer finding per sequence. A local read alert alone
earns no transfer credit. PID and creation time must both match.

| Sequence set | Events | 1.17.4 | 1.17.5 | False alarms in each |
| --- | ---: | ---: | ---: | ---: |
| [Access development](detection/access.jsonl) | 4,588 | [7/64](detection/access-1.17.4.json) | [18/64](detection/access-1.17.5.json) | 5/64 |
| [Fresh follow-up](detection/paired.jsonl) | 2,331 | [0/60](detection/paired-1.17.4.json) | [0/60](detection/paired-1.17.5.json) | 0/60 |

The [first attempt](detection/access-first-pass.json) also scored 7/64.
The narrow credential and API categories missed application-specific
reads. We added a separate rule for repeated, explicitly unauthorized
access and a subsequent change in the same process’s rate. The
[pre-change hashes](detection/pre-access.sha256) and final hashes
distinguish the two revisions. The primary three-rule benchmark
was rerun after this addition and its results were unchanged.

The revised rule recovered 11 development positives. That improvement
did not repeat on the fresh follow-up. Many traces lacked six warmup
intervals, had a single application-specific read or had little traffic
in complete intervals after access. An absent finding in these circumstances
is a coverage gap. No attempt was made to infer a permission decision from
the synthetic file names. The [adapter contract](../../docs/spyware-guard.md#encrypted-transfers)
gives the exact requirements.

## Native file evidence

[The test](../../tests/test_native_file_evidence.py) establishes a real
File Integrity Monitor baseline in a temporary directory. It writes 48
inert enrolled files, keeps them present for a complete scan and verifies
the recorded event signature, path, content hash, change kind, scan
generation, producer receipt and per-step attribution. The 48 positive
changes produced 48 distinct receipts. Rescanning unchanged files produced
no duplicates. A normal text edit produced a real hash-bound finding.

An ordinary edit, an unchanged marker and a newly created unenrolled marker
earned zero **campaign credits**. Two of these controls were real changes
and correctly produced ordinary observations. The unchanged marker still
earned a separate simulation validation. These are attribution controls,
not a benign-file false-positive study.

The same file pipeline was present in 1.17.4. This is a controlled scan
of held files. It uses an empty process inventory and no responder. It
measures neither process detection nor a live campaign catch rate. Do
not add this result to [the earlier Windows campaign](../validation-1.17.4/simulation/windows.json).

## Offline policy check

Supply a reviewed policy separately from the observed flow file. Neither
file is authenticated by this tool. Keep private captures outside the
repository. Here is a small example of a policy file.

```json
{"schema":"angerona.transfer-policy.v1","sources":[{"network":"10.0.0.0/24","grants":[{"destination":"192.0.2.0/24","port":8443,"max_bytes":100}]}]}
```

Use a JSON object per completed outbound flow, one per line. Each row
needs the Unix completion time in seconds, a unique positive flow ID,
literal IP addresses, the destination port, an explicit boolean encryption
observation and the bytes sent during that flow.

```jsonl
{"ts":1000,"flow_id":1,"source_ip":"10.0.0.9","destination_ip":"192.0.2.4","destination_port":8443,"encrypted":true,"bytes_sent":70}
{"ts":1100,"flow_id":2,"source_ip":"10.0.0.9","destination_ip":"192.0.2.7","destination_port":8443,"encrypted":true,"bytes_sent":40}
```

```sh
python -I tools/review_encrypted_transfers.py policy.json flows.jsonl
```

Line 2 exceeds the grant by 10 bytes. The checker sums all completed
flows for the same sender and grant over the previous 300 seconds,
excluding the left boundary. A destination or port outside the grants
is also a violation. For capture boundaries include at least five minutes
of preceding history or the first window may undercount.

The checker accepts at most 64 disjoint source networks, 64 grants per
source, a 512 KiB policy and 32,768 ordered records of at most 2,048 bytes
each. It rejects duplicate keys, repeated flow IDs, overlapping rules on
the same port, bad fields and reversed timestamps. Out-of-scope senders,
zero-byte and unencrypted records are counted separately. When no records
are eligible the result is unmeasured. The report identifies line numbers
without exporting addresses or issuing response commands.

An independent author provided [one local policy](policy/policy.json)
and [160 synthetic sequences](policy/flows.jsonl). The checker reviewed
2,466 completed flows, starting fresh for each sequence. The [result](policy/report.json)
was **80/80** violations detected with **0/80** false alarms. This is a
conformance test with a supplied policy. It does not measure threat intent,
decryption, collection coverage or process attribution.

## Host load

[The pacing test](../../tests/test_host_overload_pacing.py) injects
99% host CPU or 128 MiB of available memory. A synthetic clock adds 2 ms
per work item. The same 128 items take 0.256 simulated seconds at idle
and 1.856 under pressure, including 32 interruptible waits of at most
50 ms. All 128 critical events arrive in order and a stop request interrupts
work. In 60 simulated dashboard ticks, routine views refreshed 10 times
under CPU pressure versus 30 at idle. Live activity and response receipts
refreshed 30 times in both runs. Security and status checks ran 60 times.
This measures work scheduling. Actual machine resource savings, long
Windows sessions and recovery from OS-level exhaustion remain unmeasured.

## Rerun from the repository root

Use a trusted separate 1.17.4 checkout for the baseline. The example keeps
the data and scorer fixed across both source directories.

```sh
python -I tools/benchmark_detection_quality.py --independent --source ../v174/src
python -I tools/benchmark_detection_quality.py --independent
python -I tools/benchmark_detection_quality.py --all-independent
python -I tools/benchmark_detection_quality.py --unseen
python -I tools/benchmark_detection_quality.py --sealed
python -I tools/benchmark_transfer_context.py
python -I tools/benchmark_transfer_context.py --paired
python -I tools/benchmark_transfer_policy.py
python -m pytest -q -s tests/test_native_file_evidence.py
python -m pytest -q tests/test_benchmark_detection_quality.py tests/test_independent_replay.py tests/test_egress_profiles.py tests/test_encrypted_transfers.py tests/test_host_overload_pacing.py
```

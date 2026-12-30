# Encrypted transfer validation for 1.17.6

December 30, 2026 · [Release notes](../../docs/releases/v1.17.6.md) · [Detector contract](../../docs/spyware-guard.md#encrypted-transfers)

## What changed on the blind set

SpywareGuard flagged **23 of 100** positive sequences and **1 of 100**
benign sequences. The 1.17.5 engine missed every positive and flagged the
same benign case. All 23 gains came from checking the order of file or
API access and subsequent increases in encrypted process counters.
The older single-interval rule raised the one false alarm.

| Synthetic cohort | 1.17.5 | 1.17.6 | Misses on 1.17.6 | False positives on both | Events |
| --- | ---: | ---: | ---: | ---: | ---: |
| [Fresh holdout](detection/holdout.jsonl) | [0/100](detection/holdout-1.17.5.json) | [23/100](detection/holdout-1.17.6.json) | 77 | 1/100 | 4,433 |
| [Development](../validation-1.17.5/detection/access.jsonl) | [18/64](../validation-1.17.5/detection/access-1.17.5.json) | [30/64](detection/access-1.17.6.json) | 34 | 5/64 | 4,588 |
| [Previously blind](../validation-1.17.5/detection/paired.jsonl) | [0/60](../validation-1.17.5/detection/paired-1.17.5.json) | [8/60](detection/paired-1.17.6.json) | 52 | 0/60 | 2,331 |

Each row compares identical cases. No previous hit disappeared and no
benign decision changed. A separate author prepared the fresh synthetic
set before scoring. Only that set was blind for this revision. It is
now public and future runs on it are regressions. None of these scores
estimates the real-world detection or false-positive rate.

The [old three-family replay](../validation-1.17.5/detection/independent-1.17.5.json)
remained byte-for-byte identical at 72/149 with 0/173 false positives.
Its 60 positive encrypted sequences include no access context. All 60
were missed. Including the 38 previously seen inputs reproduced
[100/180 with 0/180 false positives](../validation-1.17.5/detection/all-independent-1.17.5.json).
The **above 90%** goal remains open.

## Why 77 cases were missed

The [post-score diagnostic](../../tools/diagnose_transfer_context.py)
reproduces every decision before summarizing the furthest stage reached
by a single candidate. Each miss appears once in the [counts](detection/misses.json).

| First unmet condition at that stage | Positive sequences |
| --- | ---: |
| Timed baseline before an eligible access | 33 |
| Usable counter anchor after the access | 4 |
| Complete interval following that anchor | 4 |
| Enough intervals showing an increase | 8 |
| At least 256 KiB of new outbound data | 27 |
| Rate above eight times the prior baseline with a 1 KiB/s floor | 1 |

A simple check for two increasing counter samples strictly after an
unauthorized access by the same process would match **91 positives and
20 controls**. That would violate the false-alarm requirement. The input
does not identify the transferred data, destination or permission to send.
The separate flow review below lets an operator supply a destination policy.
It cannot add evidence to any of these synthetic process sequences.

## Reproduction and scorer correction

The [detector hashes](detection/frozen.sha256) were recorded before opening
the holdout. The LF-normalized input SHA-256 was
`7c4eefcdee17504f56a951aab033b052ac88fbf724650f7d5500a2d5a939a87b`.
The first scorer (SHA-256
`ea728f1c09cde225dc8166c24fd595485475326f259f7a2b95e0ee0923fa981c`)
stopped during the baseline run because one benign case repeated an
identical counter poll. It had required all 4,433 rows to be accepted
individually. The [revised scorer](detection/scorer.sha256) requires every
distinct row to be accepted, the exact number of repeated rows to be
reported as duplicates and no rejections. Both engines processed 4,432
unique events and identified one repeat. No case or input was removed.
Neither detector changed. Replaying both older cohorts reproduced the
previous 1.17.5 reports byte for byte.

The [scorer](../../tools/benchmark_transfer_context.py) creates a new
engine per case, passes only the ordered events and advances the clock
from their timestamps. Only an `encrypted_egress_spike` counts, once per
case. The scoring process alone sees IDs and labels. The diagnostic
depends on the internal state of this exact 1.17.6 engine.

Use a separate trusted checkout of
[1.17.5](https://github.com/Ag3nt47/AngeronaSuite/commit/10d8dbd419736e81a1fd8edddedf3d6ad94bcfbc)
at `../v175`. From the root of this revision run the following commands.
Use LF checkouts for the byte-level SHA-256 checks.

```sh
sha256sum -c analysis/validation-1.17.6/detection/frozen.sha256
sha256sum -c analysis/validation-1.17.6/detection/scorer.sha256
python -I tools/benchmark_transfer_context.py --holdout --source ../v175/src
python -I tools/benchmark_transfer_context.py --holdout
python -I tools/benchmark_transfer_context.py --source ../v175/src
python -I tools/benchmark_transfer_context.py
python -I tools/benchmark_transfer_context.py --paired --source ../v175/src
python -I tools/benchmark_transfer_context.py --paired
python -I tools/diagnose_transfer_context.py
python -I tools/benchmark_detection_quality.py --independent
python -I tools/benchmark_detection_quality.py --all-independent
python -m pytest -q tests/test_benchmark_detection_quality.py tests/test_transfer_context_diagnostics.py tests/test_short_transfer_context.py tests/test_egress_loss.py
```

## Review a Zeek capture

Use a separate [policy JSON](../validation-1.17.5/README.md#offline-policy-check)
and stable local copies of the [connection](https://docs.zeek.org/en/current/reference/logs/conn.html)
and [TLS](https://docs.zeek.org/en/current/reference/logs/ssl.html) logs
from the same capture. Choose JSON Lines output, one object per line.
Keep private captures outside this repository. The reviewer does not
authenticate these files. Include five minutes of preceding history so
the first rolling window is complete.

Open **Flow Dashboard → Parity & Interop → Network evidence import →
Review encrypted transfers…**. Choose **Zeek JSON logs**, select the
three files and click **Review**. To see every flagged line from the
command line, run the following from the repository root.

```sh
python -I tools/review_encrypted_transfers.py policy.json conn.log --zeek-tls ssl.log
```

- A unique UID must join a completed TCP connection to an established
  TLS 1.2 or 1.3 record with the same directional addresses and ports.
  The handshake must fall within the connection. This version requires
  `service=ssl`, `conn_state=SF` and zero missed bytes. Port 443 alone
  never qualifies. Unpaired rows in each log have separate counts.
- The reviewer charges the entire `orig_bytes` count at completion,
  including protocol overhead. It ignores reply bytes. It sorts by end
  time at microsecond resolution and sums within `(end − 300 s, end]`
  per sender and grant. A long-lived connection can concentrate its
  charge at completion. Review grant sizes with this in mind.
- Both logs are limited to 32 MiB each, 16,384 rows per file and
  64 KiB per row. Sessions longer than seven days exceed the reader's
  time budget for an individual flow. Duplicate keys or UIDs, malformed
  eligible records and changing files fail the review.
- The dashboard shows up to 20 original connection line numbers and
  records a local audit summary. With an active signed mesh and live
  Sysmon sensor it also checks the latest 2,048 bus events. A local
  outbound TCP Event ID 3 needs a process GUID, PID, matching live
  sensor generation and an exact socket tuple. Both timestamps must
  be fresh within five minutes, with five seconds of clock tolerance.
  The source time must fall within two seconds of the connection start.
  Multiple candidates in either direction preclude a match. CLI review
  has no live bus and explicitly reports matching unavailable.
- A match corroborates a connection. It cannot authenticate the imported
  TLS metadata or assign the process's other traffic to a destination.
  No packets are captured, decrypted or sent. No imported event enters
  the bus. No policy decision grants containment authority.

The [format regression](../../tests/test_transfer_policy_roundtrip.py)
converted the earlier 2,466 synthetic flows to paired records with varied
durations and reversed handshake order. Every one of 160 policy outcomes
matched the original. The same 80 violations and 80 compliant cases were
identified. This checks format compatibility using a supplied policy.
It provides no additional blind or live detection credit.

```sh
python -m pytest -q tests/test_encrypted_transfers.py tests/test_transfer_review.py tests/test_transfer_review_ui.py tests/test_transfer_policy_roundtrip.py tests/test_sysmon_network_xml.py
```

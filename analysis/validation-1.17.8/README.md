# Worker recovery and evidence performance in 1.17.8

December 31, 2026 · [Operator guide and screenshot](../../docs/releases/v1.17.8.md) · [Benchmark data](evidence-benchmark.json)

## What changed in the local evidence database

The baseline was [89805bf](https://github.com/Ag3nt47/AngeronaSuite/commit/89805bfa310d1e47a7bcb284fc3c7acd3c3f15e7).
Both versions ran four times in alternating order, each in a fresh Python
process and a fresh temporary SQLite database. Results are the median
across those four runs. The shared Linux environment ran Python 3.12.16
and SQLite 3.55.0. Other checks ran during the experiment.

| Synthetic operation | 1.17.7 | 1.17.8 |
| --- | ---: | ---: |
| Append one event at a 100,000-row cap, median | 4.3984 ms | 0.0947 ms |
| Look up a module absent from 100,000 rows, median | 78.2216 ms | 0.0142 ms |
| Peak Python allocations for the large-record hunt | 18.12 MiB | 1.85 MiB |

The first two cases used 64-character seed messages, five warm-ups and
60 measured iterations per process. Each append evicted one oldest entry.
The module lookup deliberately tests an empty result, where a matching
index can avoid an entire scan. Other predicates and actual matches can
cost more. Schema creation, index setup and initial data loading are
outside the timings.

The memory case used 2,001 messages of 8,192 characters each. Both
versions reported a 2,000-row candidate window and returned the same
newest 200 IDs in order with truncation indicated. The new reader fetches
at most 32 payloads per page. Peak allocations from Python's
`tracemalloc` fell by 89.8%. This excludes native SQLite memory and
does not measure total application RAM, CPU or detection performance.

[Regression tests](../../tests/test_evidence_store_scaling.py) check index
use, timestamp ties, concurrent writes during reads, rollback, malformed
inputs and bounded batches. The additional index consumes space. A long
read snapshot can delay WAL checkpoint progress.

### Repeat the database comparison

Use the same [benchmark script](../../tools/benchmark_evidence_store.py)
from the updated tree in both processes. In PowerShell, set `$Baseline`
to a separate clean checkout of 89805bf and run from the updated root.

```powershell
$env:PYTHONPATH = Join-Path $Baseline 'src'
python tools/benchmark_evidence_store.py
$env:PYTHONPATH = "$PWD/src"
python tools/benchmark_evidence_store.py
```

Reverse the order for pairs two and four. Compare the LF-normalized
source digests, case sizes and returned counts before comparing timings.

## Worker failure checks

The [recovery tests](../../tests/test_supervised_module_recovery.py)
use real threads and controlled clocks. One worker stays blocked while a
second handles requests. Repeated sweeps keep the first replacement
pending, report a prolonged retirement once and preserve the next retry.
The tests cover STOP, disable, a refused thread start, unavailable locks
and an alert sink that raises. No live service was terminated.

The [continuity tests](../../tests/test_module_continuity.py) include a
worker that crashes and retries between observations without changing its
generation. Its crash counter still marks an interruption. They also
cover replacement, missed deadlines, incomplete startup, a busy inventory
and event cursor loss. [Offscreen checks](../../tests/test_module_health_review.py)
exercise review filters at 370 pixels and two text scales.

```powershell
$env:PYTHONPATH = "$PWD/src"
$env:QT_QPA_PLATFORM = 'offscreen'
python -m pytest -q tests/test_supervised_module_recovery.py tests/test_module_continuity.py tests/test_module_health_review.py tests/test_continuous_soak.py tests/test_evidence_store_scaling.py
```

## Require continuity in an endurance run

Follow the [physical-host setup](../validation-1.17.7/README.md#reproduce-the-checks).
Enable `ANGERONA_RUNTIME_METRICS=1` before launching Core for file-based
measurements. Verify the Core PID and creation time, check that its private
metrics file is advancing and wait for the intended modules to complete
their first work cycles. Use distinct private paths for input and output.

```powershell
python tools/run_soak.py --profile 8h --pid $CorePid --metrics-json $MetricsFile --output $ReportFile --require-module-continuity
```

For the detached engine, replace `--metrics-json $MetricsFile` with
`--engine-metrics` and supply the engine PID. Use one fixed operating
mode per run. The option applies to 8h, 24h, 7d and 30d. The short smoke
profile cannot establish continuous readiness.

- Core metrics v2 adds aggregate worker counts. Old v1 files and the
  standalone console cannot establish worker continuity. Missing or busy
  observations, zero active workers and inventories above 512 are gaps.
- Workers disabled by selection or platform are excluded. Workers held by
  Chill are counted separately. A live worker with positive but reduced
  health can complete cycles. Continuity alone cannot prove sensor coverage.
- The strict option stops on a gap, a change of active workers or
  generations, a changed crash or event overflow counter, or a counter reset.
  Without the option, long runs record issues in `module_continuity` while
  keeping the resource verdict separate.
- Peak counts can come from different samples. Counter deltas count
  observations of change, not individual lost events. Short interruptions
  can escape sampling if they leave no counter or generation change.

The long-profile tests use simulated clocks. Physical-host 8-hour through
30-day runs, power transitions and whole-application resource use remain
open. Keep raw telemetry and host reports private.

# Stability checks for Angerona 1.17.7

December 31, 2026 · [Release notes](../../docs/releases/v1.17.7.md) · [Performance backlog](../../ENTERPRISE_UPGRADE_TODO.txt)

## Recovery after a gap in measurements

A simulated low-memory sequence put routine work at eight times its usual
interval. After all readings expired, the next quiet CPU sample restored
the normal interval immediately. The previous build needed another 24
simulated seconds. This measures scheduling decisions. CPU savings and
end-to-end scan time have yet to be measured on a physical host.

| Seconds on simulated clock | 104 | 117 | 125 | 133 | 141 |
| --- | ---: | ---: | ---: | ---: | ---: |
| Interval multiplier on 8ea4d7a | 8 | 8 | 4 | 2 | 1 |
| Interval multiplier on 1.17.7 | 8 | 1 | 1 | 1 | 1 |

To repeat, give the controller 20% CPU, 60% RAM and 128 MiB free at
seconds 100, 102 and 104. Leave UI monitoring inactive. Make no reads
during the gap. Report only 10% CPU at each remaining time in the table.
Read the multiplier after each report. With a visible unresponsive UI,
the controller still applies conservative pacing. See the
[recovery tests](../../tests/test_host_pacing_recovery.py).

## Five-minute component test

The [recorded run](component-smoke.json) passed after 300.05 elapsed
seconds on Linux with Python 3.12 and offscreen Qt. All 88,624 signed
in-memory test events arrived in order and verified, with no observed
drops. Each of the 5,539 cycles produced its one expected fixture match
and an offscreen heartbeat image.

The probe recorded 289 observations. Its largest gap was 1.20 seconds,
within the two-second smoke limit. The 95th percentile of the slowest
cycle per interval was 190.16 ms, with a 330.99 ms peak. RSS increased
by 0.46 MiB and thread and file descriptor counts stayed flat. Other
checks ran in this workspace during the probe. These timings describe a
synthetic component workload and cannot establish whole-app performance,
user-visible latency or a detection rate.

To repeat with the source environment below, run
`python tools/probe_component_stability.py --seconds 300 --output ../component-smoke.json`
with a fresh output path.

## Continuous observation

The [runner tests](../../tests/test_continuous_soak.py) drive simulated
clocks through the schedules below. They do not establish physical uptime.

| Profile | Time between samples | Samples including baseline |
| --- | ---: | ---: |
| 8h | 15 s | 1,921 |
| 24h | 30 s | 2,881 |
| 7d | 60 s | 10,081 |
| 30d | 60 s | 43,201 |

The runner anchors deadlines to the first observation and allows up to
five seconds of delay. Each interval needs CPU, read and write counters.
Check `coverage_issues` for gaps even if elapsed time looks complete.
Repeated timestamps, changed queues, reset loss counters and a change
in GUI availability invalidate the run. Initial and hourly reports stay
failed until the final observation completes the run. Never resume a
checkpoint as a new baseline.

| Default check | Limit |
| --- | --- |
| Process-tree CPU, p95 | 25% of logical host capacity |
| Process writes, peak interval rate | 10 MiB/s |
| Peak growth from baseline | 256 MiB RSS, 24 threads, 500 handles or open file descriptors |
| Queue utilization and additional observed drops | 90% and zero drops |
| GUI timing when applicable | 250 ms p95, 1,000 ms peak |

These limits apply to observed samples. Short-lived children and spikes
between polls may escape measurement. Process I/O counters differ from
physical disk traffic. Headless results make no claim about GUI timing.
Compare peak growth with `rss_change_mb`, `thread_change` and
`handle_change` to see how much remained at the end. A single run cannot
establish the presence or absence of a leak.

## Reproduce the checks

From the repository root with test dependencies installed, use PowerShell.

```powershell
$env:PYTHONPATH = "$PWD/src"
python -m pytest -q tests/test_continuous_soak.py tests/test_soak_coverage.py tests/test_soak_runner.py tests/test_runtime_metrics.py tests/test_host_pacing_recovery.py
```

For a separate physical-host test, enable `ANGERONA_RUNTIME_METRICS=1`
before launching Angerona. Verify the Core process ID and creation time.
Wait for fresh snapshots in its private `diagnostics/runtime-metrics-PID.json`
file, normally refreshed every ten seconds. Set `$CorePid` and
`$MetricsFile` to those verified values and `$ReportFile` to a new, distinct
private path outside the checkout. For an authenticated persistent engine,
use `--engine-metrics` in place of `--metrics-json $MetricsFile`.

```powershell
python tools/run_soak.py --profile 8h --pid $CorePid --metrics-json $MetricsFile --output $ReportFile
```

Run each profile separately on documented hardware. Record Eco on and off,
active modules, ordinary use, bursts, repeated windows and drills, network
changes, and database and report growth. Test sleep and resume separately.
A detected suspension or clock discontinuity invalidates continuous timing.
Keep host reports and raw telemetry private. All physical endurance runs
and workload comparisons remain open.

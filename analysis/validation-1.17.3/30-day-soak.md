# Continuous 30-day soak for Angerona 1.17.3

**Status — pending physical-host validation.** This is an opt-in procedure. A simulated clock test exercises the runner. It provides no evidence of 30 days of uptime or Windows behavior.

## Before starting

Use a dedicated, authorized host that can stay awake, powered and logged in for 720 hours. Plan around maintenance and updates. Keep the application revision, test workload and competing diagnostic load in a private operator log. Record the start and finish in UTC. Do not disable protection or change baselines to obtain a pass.

From the repository root, use the environment containing this build and its dependencies. Check the actual core or detached engine PID and creation time against the authorized launch record. Do not select the launcher, scanner or Black Box. Set the example variables to the verified PID and file path for this run. Prefer a distinct private output path for concurrent runs. Archive any previous result privately before reusing a path.

## Choose one source

For the desktop, set `ANGERONA_RUNTIME_METRICS=1` **before launching** Angerona. Wait for a fresh `diagnostics/runtime-metrics-PID.json` in its data directory. In PowerShell, with `$CorePid` and `$MetricsFile` set, run

```powershell
$env:PYTHONPATH = (Resolve-Path .\src).Path
python tools/run_soak.py --profile 30d --pid $CorePid --metrics-json $MetricsFile
```

For the detached engine, use the same account and data directory as the authenticated engine client. With `$EnginePid` set, run

```powershell
$env:PYTHONPATH = (Resolve-Path .\src).Path
python tools/run_soak.py --profile 30d --pid $EnginePid --engine-metrics
```

Each observation checks the target lifetime and requires fresh, matching runtime metrics. A headless engine cannot establish GUI latency. Add `--include-pid` only for explicitly verified, separate process roots that will remain alive throughout. Polling can miss transient children and activity between observations.

## Monitor and evaluate

The runner atomically replaces the ignored local aggregate `analysis/soak-evidence-local-30d.json` at initialization, hourly and at exit. Each checkpoint has `completed=false` and `gate_status=fail`. A forced stop may leave only the last checkpoint. Never resume, concatenate runs or extrapolate a pass. Keep metrics and reports private. Review any findings before sharing.

A complete run requires a baseline plus 43,200 one-minute observations, at least 2,592,000 seconds of awake time and no evictions. Each sample must finish within five seconds of its fixed deadline. The runner compares wall and awake time at each observation. A discrepancy over one second, including a detected suspend or clock step, invalidates the run. Smaller discrepancies can fall below the detection threshold. A lost process, stale metrics, missed deadline, interruption or unavailable counter prevents a pass. After failure, investigate the last checkpoint and start a new run from zero.

Accept only exit code zero and a fresh final report with `profile=30d`, `completed=true`, `interrupted=false`, `sample_count=43201`, full coverage, no unknowns or violations and `gate_status=pass`. The fixed budgets are 256 MiB RSS growth, 24 extra threads, 500 additional handles or file descriptors, 250 ms P95 GUI tick when applicable, 90% peak queue utilization, zero observed additional drops, 25% P95 host CPU and 10 MiB/s peak process writes. Results apply only to this host, workload and observed counters.

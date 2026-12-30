# Reproducing the paired measurements

[Raw pairs and summary](paired.json) · [Benchmark program](../../../tools/benchmark_suite_evidence.py) · [Five-minute sample series](component-smoke.json)

These measurements compare the 1.17.3 source trees immediately before and after the desktop and local AI change. The benchmark and the subsequent changes to health reporting, consent text and soak instrumentation are outside both timed trees. There was no installed Windows agent, live network, model, hardware acceleration requirement or file scan.

## Run

Use a full Git clone, a disposable environment with Python and Angerona's project dependencies, and two **clean, trusted** source checkouts. Run the new script from the checkout containing this report. The two worktrees below require those revisions to be present locally. Remove the two worktrees with Git when finished.

```sh
git worktree add --detach ../angerona-before cea2d7e0048e8974499309c98686c6a04bd51cf4
git worktree add --detach ../angerona-after c88c278fc78262605ae7f4fc6390fd4768fe8910
python tools/benchmark_suite_evidence.py --baseline ../angerona-before --candidate ../angerona-after --pairs 20 --output measured.json
python -m pytest -q tests/test_suite_evidence.py
```

The program checks committed Git tree identities and ordinary working-tree status before and after the experiment. Use fresh paths without ignored files or local plugins. The regression tests recalculate published values and verify README transcription. They do not impose timing thresholds on a new machine.

The measured host was a shared Linux x86-64 environment reporting an Intel Xeon Platinum 8573C and nine logical CPUs, with CPython 3.12.16, PySide6 6.11.1, offscreen Qt and psutil 7.2.2. Other tests and the smoke exercise could run concurrently. CPU affinity, turbo, filesystem cache and other tenants were uncontrolled. Reproduce on a quiet dedicated machine before drawing conclusions about small changes.

## What is timed

Each pair runs in alternating order, starting with the baseline first. Both sides use the same driver with a fresh interpreter, temporary profile, isolated import path, the corresponding source tree and no running module workers. Each process discovers Windows-target built-ins while disabling external class discovery. The workload checks all 86 exports against their own dataclass reference. It warms up the signed bus, pipe and strip 16 times, analyzes one batch and collects garbage before timing.

| Metric | Work per process and boundary |
| --- | --- |
| Export time | Mean wall time of 40 complete lists of 86 module contract dictionaries. Discovery is outside the timer. |
| Bus p95 | 1,024 synchronous signed publications through an in-memory EventBus with a 256-entry ring and one verifying subscriber. All deliveries must verify. |
| Record rate | SentinelLens analyzes 32 batches of the same 128 in-memory process events. One in 16 has an Office/script relationship. Exactly 256 corresponding matches are required. This excludes filesystem, registry and collector I/O. |
| Pipe p95 | 512 sequential round trips over real subprocess stdin and stdout using a fixed, pre-encoded JSON line with a 256-character payload. The peer decodes and re-encodes using the engine codec. The caller flushes, decodes and checks equality. This excludes engine authentication, mesh, sockets and dispatch. |
| Paint p95 | 128 synchronous grabs of a static 220 × 38 heartbeat strip with no telemetry supplier. This includes pixmap creation and excludes dashboard composition, physical presentation and input latency. |
| Worker CPU | Process CPU time for the fixed five timed loops, including their Python bookkeeping. Excludes initialization, warm-up and the pipe peer's CPU. The mix heavily weights repeated exports. |
| Peak RSS | Worker lifetime high-water mark, including imports, discovery, Qt and warm-up. Linux uses getrusage in KiB converted to MiB. The peer and other suite processes are excluded. |

Latency percentiles use nearest rank inside each process. The table in the README gives medians across the 20 processes per revision. Each percent change is the median of 20 paired values of `100 × (candidate / baseline − 1)`. A lower latency, CPU cost or RSS is favorable. A higher record rate is favorable. The JSON includes nearest-rank 10th and 90th percentiles of the changes and counts of favorable pairs. These are descriptive sample statistics. No outliers were removed. SentinelLens, the engine codec and heartbeat strip are unchanged across the two trees. The event bus change adds a cleanup method outside the timed path. Treat these as controls for run-to-run variation. A ratio of medians can even move in the opposite direction from the median paired percentage, as seen on the strip and bus. The 50% goal requires separate evidence for each metric and preservation of functionality.

## Component smoke

Run the probe with the candidate's source on the import path. On Linux or macOS use the same environment as above.

```sh
PYTHONPATH=../angerona-after/src python tools/probe_component_stability.py --seconds 300 --output smoke.json
```

The probe targets a 50 ms start interval. It verifies the order and signature of 16 events per cycle from a bounded 64-entry test queue, checks one expected finding and grabs a real offscreen widget. The sample series stores the longest cycle and maximum queue depth within each interval. A tick includes the whole synthetic cycle and excludes scheduled sleep. A stall between samples above two seconds fails this smoke gate. Process memory growth uses the largest sampled RSS above the first sample. The sampler normalizes CPU by logical processor count. Its process counters and sample cadence can miss short-lived spikes.

This short exercise does not establish endpoint uptime. See the [continuous 30-day procedure](../30-day-soak.md) for coverage, interruptions, budgets and checkpoints.

The recorded exercise used the c88c278 component code through `PYTHONPATH=src` before the new soak implementation was loaded. There were 290 observations over 300.017 seconds. The observation loop samples at the first completed cycle at or after one second since the previous sample, so an ideal one-second grid would have 301 observations. The longest gap was 1.1461 seconds. The 95th percentile of per-interval cycle maxima was 39.57 ms. No thread or file descriptor growth was observed. All 95,920 event signatures and sequence numbers matched. Raw process CPU rose from 0.63 to 21.46 seconds across the sample window.

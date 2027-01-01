"""Run a bounded local process soak and write privacy-minimized evidence."""
from __future__ import annotations

import argparse
import os
import time
from dataclasses import asdict, replace
from pathlib import Path
from typing import Any, Mapping

from angerona.core.operational_slo import (
    CONTINUOUS_JITTER_SECONDS,
    SOAK_PROFILES,
    PerformanceBudget,
    ProcessTreeSampler,
    RuntimeSample,
    SoakEvidence,
    SoakProfile,
    build_soak_report,
    sample_process,
    write_soak_report,
)
from angerona.core.runtime_metrics import validate_metrics
from angerona.core.module_continuity import COUNTERS, STATES, complete

ROOT = Path(__file__).resolve().parents[1]
_MAX_METRICS_BYTES = 64 * 1024


def _reject_constant(value: str) -> None:
    raise ValueError(f"non-finite JSON constant is forbidden: {value}")


def _read_runtime_metrics(path: Path | None) -> Mapping[str, Any]:
    if path is None:
        return {}
    from angerona.core.source_sandbox import _absolute, _hold_plain_directories, _validate_regular_file
    from angerona.core.executable_trust import _open_sealed
    from angerona.core.engine_transport import EngineError, decode
    target = _absolute(Path(path))
    with _hold_plain_directories(target.parent):
        _validate_regular_file(target)
        if target.stat().st_nlink != 1:
            raise ValueError("runtime metrics must not be linked")
        with _open_sealed(target) as handle:
            raw = handle.read(_MAX_METRICS_BYTES + 1)
    if len(raw) > _MAX_METRICS_BYTES:
        raise ValueError("runtime metrics exceed byte budget")
    try:
        value = decode(raw)
    except EngineError as exc:
        raise ValueError("runtime metrics must be strict JSON without duplicate or non-finite fields") from exc
    if not isinstance(value, dict):
        raise ValueError("runtime metrics must be a JSON object")
    return value


def _metric_number(
    metrics: Mapping[str, Any], name: str, default: float,
) -> float:
    value = metrics.get(name, default)
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"runtime metric {name!r} must be numeric")
    return float(value)


def _metric_integer(
    metrics: Mapping[str, Any], name: str, default: int,
) -> int:
    value = metrics.get(name, default)
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"runtime metric {name!r} must be an integer")
    return value


class _ContinuityError(ValueError):
    """Fixed diagnostic text safe for the private evidence report."""


class _MetricsContinuity:
    """Keep one validated snapshot's comparison fields in memory only."""

    def __init__(self, *, require_modules: bool = False) -> None:
        self.sampled_at: float | None = None
        self.gui: bool | None = None
        self.drops: dict[str, int] = {}
        self.require_modules = require_modules
        self.module_samples = 0
        self.module_baseline: dict | None = None
        self.module_previous: dict | None = None
        self.module_peaks = dict.fromkeys(STATES, 0)
        self.module_issues: set[str] = set()

    def _observe_modules(self, row: dict | None) -> None:
        if row is None:
            self.module_issues.add("Worker observations unavailable")
        else:
            self.module_samples += 1
            if not complete(row):
                self.module_issues.add("Incomplete worker readiness")
            if self.module_previous is not None:
                for key in COUNTERS:
                    if row[key] < self.module_previous[key]:
                        self.module_issues.add("Worker counters regressed")
                    elif row[key] > self.module_previous[key]:
                        self.module_issues.add({
                            "incomplete_observations": "Worker readiness gap",
                            "roster_changes": "Active workers or generations changed",
                            "overflow_changes": "Worker event cursor overflow changed",
                            "crash_changes": "Worker crash counter changed",
                        }[key])
                if (sum(row[k] for k in ("ready", "degraded")) !=
                        sum(self.module_previous[k] for k in ("ready", "degraded"))):
                    self.module_issues.add("Live worker count changed")
            for key in STATES:
                self.module_peaks[key] = max(self.module_peaks[key], row[key])
            self.module_baseline = self.module_baseline or row
            self.module_previous = row
        if self.require_modules and self.module_issues:
            raise _ContinuityError("required module continuity unavailable or interrupted")

    def module_report(self) -> dict:
        first, last = self.module_baseline, self.module_previous
        return {
            "required": self.require_modules,
            "observations": self.module_samples,
            "issues": sorted(self.module_issues),
            "peak_counts": dict(self.module_peaks) if last else None,
            "last_counts": {key: last[key] for key in STATES} if last else None,
            "counter_deltas": {key: last[key] - first[key] for key in COUNTERS}
            if first and last else None,
        }

    def observe(self, metrics: Mapping[str, Any]) -> None:
        # A snapshot can still pass the freshness check twice at 15s or 30s
        # intervals. Do not reuse it or silently lose a queue or GUI coverage.
        drops = {row["name"]: row["dropped"] for row in metrics["queues"]}
        if self.sampled_at is not None:
            if metrics["sampled_at"] <= self.sampled_at:
                raise _ContinuityError("runtime metrics did not advance")
            if self.gui != metrics["gui_applicable"] or drops.keys() != self.drops.keys():
                raise _ContinuityError("runtime metric coverage changed")
            if any(count < self.drops[name] for name, count in drops.items()):
                raise _ContinuityError("runtime queue drop counter reset")
        self._observe_modules(metrics.get("module_health"))
        self.sampled_at = metrics["sampled_at"]
        self.gui = metrics["gui_applicable"]
        self.drops = drops


def _sample(
    process_id: int, metrics_path: Path | None,
    sampler: ProcessTreeSampler | None = None,
    *, engine_client=None, process_started_at: float | None = None,
    continuity: _MetricsContinuity | None = None,
) -> tuple[RuntimeSample, bool]:
    metrics = engine_client.metrics() if engine_client is not None else _read_runtime_metrics(metrics_path)
    requested = engine_client is not None or metrics_path is not None
    if requested:
        if process_started_at is None:
            import psutil
            process_started_at = psutil.Process(process_id).create_time()
        validate_metrics(metrics, pid=process_id, process_started_at=process_started_at)
        if continuity is not None:
            continuity.observe(metrics)
    depth = metrics["queue_depth"] if requested else 0
    capacity = metrics["queue_capacity"] if requested else 1
    dropped = metrics["dropped_events"] if requested else 0
    arguments = dict(tick_ms=0, queue_depth=depth,
                     queue_capacity=capacity, dropped_events=dropped)
    observed = (
        sampler.sample(**arguments) if sampler is not None
        else sample_process(process_id, **arguments)
    )
    # Sampling the target process is not evidence of GUI responsiveness.
    # Headless/unsupplied timing stays absent and is omitted from SLO results.
    tick_ms = metrics["tick_ms"] if requested else None
    return replace(observed, tick_ms=tick_ms), requested


def _profile(name: str, duration_override: int | None) -> SoakProfile:
    selected = SOAK_PROFILES[name]
    if duration_override is None:
        return selected
    if name != "smoke":
        raise ValueError("duration override is allowed only for smoke runs")
    if not 1 <= duration_override <= 300:
        raise ValueError("smoke duration override must be between 1 and 300 seconds")
    return replace(selected, duration_seconds=duration_override)


def _awake_seconds() -> float:
    """Use a clock that excludes suspend for continuous profiles."""
    if os.name != "nt":
        return time.monotonic()
    import ctypes
    # Windows' performance counter can advance during sleep.
    ticks = ctypes.c_ulonglong()
    if not ctypes.windll.kernel32.QueryUnbiasedInterruptTime(ctypes.byref(ticks)):
        raise OSError("awake time unavailable")
    return ticks.value / 10_000_000


def main(argv: list[str] | None = None) -> int:
    defaults = PerformanceBudget()
    parser = argparse.ArgumentParser(
        description=(
            "Collect bounded process-tree CPU/I/O/memory and UI/queue evidence. Long profiles require "
            "a runtime metrics JSON file or authenticated engine metrics. The 8h, 24h and 7d "
            "profiles permit tighter CPU and write limits. The 30d limits are fixed."
        ),
    )
    parser.add_argument("--profile", choices=tuple(SOAK_PROFILES), default="smoke")
    parser.add_argument("--pid", type=int)
    parser.add_argument("--include-pid", type=int, action="append", default=[],
                        help="Additional known root, e.g. separately started Ollama; repeatable")
    parser.add_argument("--max-cpu-percent", type=float, default=defaults.max_p95_cpu_percent,
                        help="P95 CPU budget as percent of the host's logical CPU capacity")
    parser.add_argument("--max-write-mb-per-second", type=float,
                        default=defaults.max_write_mb_per_second)
    metrics_options = parser.add_mutually_exclusive_group()
    metrics_options.add_argument("--metrics-json", type=Path,
                                 help="Production diagnostics/runtime-metrics-PID.json; enable ANGERONA_RUNTIME_METRICS=1")
    metrics_options.add_argument("--engine-metrics", action="store_true",
                                 help="Read authenticated live metrics from the detached protection engine")
    parser.add_argument("--require-module-continuity", action="store_true",
                        help="For long runs, fail on worker gaps, generation changes or cursor overflow")
    parser.add_argument("--duration-seconds", type=int)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args(argv)

    try:
        profile = _profile(args.profile, args.duration_seconds)
    except ValueError as exc:
        parser.error(str(exc))
    continuous = profile.name != "smoke"
    if args.require_module_continuity and not continuous:
        parser.error("--require-module-continuity requires an 8h, 24h, 7d or 30d profile")
    if continuous and args.pid is None:
        parser.error("--pid is required for long-duration profiles")
    if continuous and args.metrics_json is None and not args.engine_metrics:
        parser.error("--metrics-json or --engine-metrics is required for long-duration profiles")

    process_id = os.getpid() if args.pid is None else args.pid
    output = (args.output or (
        ROOT / "analysis" / f"soak-evidence-local-{profile.name}.json"
    )).resolve()
    if args.metrics_json is not None and args.metrics_json.resolve() == output:
        parser.error("--output must differ from --metrics-json")
    try:
        budget = PerformanceBudget(
            max_p95_cpu_percent=args.max_cpu_percent,
            max_write_mb_per_second=args.max_write_mb_per_second,
        )
        if profile.name == "30d" and budget != defaults:
            parser.error("the 30d performance budgets are fixed")
        if continuous and (budget.max_p95_cpu_percent > defaults.max_p95_cpu_percent
                           or budget.max_write_mb_per_second > defaults.max_write_mb_per_second):
            parser.error("long-duration performance budgets cannot be relaxed")
    except ValueError as exc:
        parser.error(str(exc))
    evidence = SoakEvidence(budget, max_samples=profile.expected_samples)
    continuity = _MetricsContinuity(require_modules=args.require_module_continuity) if continuous else None
    samples_per_hour = int(3600 / profile.sample_interval_seconds)
    completed = False
    interrupted = False
    metrics_observed = False
    gui_observed = False
    error = ""

    def persist() -> dict[str, Any]:
        result = evidence.evaluate()
        report = build_soak_report(
            profile=profile, result=result, completed=completed,
            interrupted=interrupted,
        )
        report["budgets"] = asdict(budget)
        if continuity is not None:
            report["module_continuity"] = continuity.module_report()
            report["limitations"].append(
                "Module continuity covers enabled, unheld workers at observation times. "
                "A completed cycle does not prove detection coverage. "
                "Worker gaps affect the gate only with --require-module-continuity."
            )
        report["metric_coverage"] = {
            "process_resources": result.sample_count > 0,
            "process_tree": True,
            "explicit_additional_roots": len(args.include_pid),
            "queue_and_ui_runtime_file": metrics_observed,
            "runtime_metrics_source": "authenticated-engine" if args.engine_metrics else "file" if args.metrics_json else "none",
            "gui_latency": "measured" if gui_observed else "not-applicable-headless" if metrics_observed else "unavailable",
        }
        report["limitations"].extend([
            "Process-tree polling excludes processes born and exited between samples, "
            "and detached services unless their PID is supplied with --include-pid.",
            "CPU percentage is normalized to host logical CPU capacity; native handles "
            "on Windows and open file descriptors on Unix are not interchangeable.",
            "Read/write bytes are native process I/O counters, not a measurement of "
            "physical disk traffic; summed RSS can include shared pages more than once.",
            "P95 latency/CPU covers retained samples; peak growth, write rate and "
            "observed dropped-event deltas persist across sample eviction.",
        ])
        if metrics_observed and not gui_observed:
            report["limitations"].append("The measured engine is headless; GUI latency is not applicable and no GUI SLO was asserted.")
        if error:
            report["gate_status"] = "fail"
            report["runner_error"] = error
        if not metrics_observed:
            report["limitations"].append(
                "Queue depth, dropped-event count, and GUI tick latency were not supplied."
            )
        write_soak_report(output, report)
        return report

    # An unavailable root or engine must not leave an earlier pass in place.
    # Checkpoints are diagnostic only, never resumable or eligible to pass.
    if continuous:
        persist()
    clock = _awake_seconds if continuous else time.monotonic
    try:
        sampler = ProcessTreeSampler(
            process_id, additional_pids=tuple(args.include_pid), clock=clock,
        )
        process_started_at = sampler._births[0]
        if args.engine_metrics:
            from angerona.core.persistent_engine import EngineClient
            engine_client = EngineClient()
        else:
            engine_client = None
    except KeyboardInterrupt:
        interrupted = True
        persist()
        return 1
    except Exception as exc:
        error = f"process sampler initialization failed ({type(exc).__name__})"
        if continuous:
            persist()
        parser.error(error)

    try:
        start = clock()
        previous = start
        wall = time.time()
        for index in range(profile.expected_samples):
            deadline = start + index * profile.sample_interval_seconds
            if index:
                # The sleep timer and awake clock can have different resolutions.
                while (remaining := deadline - clock()) > 0:
                    time.sleep(max(0.001, remaining))
            sample, had_metrics = _sample(
                process_id, args.metrics_json, sampler, engine_client=engine_client,
                process_started_at=process_started_at, continuity=continuity,
            )
            evidence.add(sample)
            metrics_observed = metrics_observed or had_metrics
            gui_observed = gui_observed or sample.tick_ms is not None
            if continuous:
                now = time.time()
                elapsed = sample.timestamp - previous
                if not had_metrics:
                    error = "runtime metrics missing"
                    break
                if abs((now - wall) - elapsed) > 1.0:
                    error = "suspend or clock discontinuity detected"
                    break
                if not 0 <= sample.timestamp - deadline <= CONTINUOUS_JITTER_SECONDS:
                    error = "sample outside scheduled interval"
                    break
                previous, wall = sample.timestamp, now
                if index == 0:
                    # Anchor all deadlines to the first actual observation so
                    # collection latency cannot shorten the measured run.
                    start = sample.timestamp
                elif index % samples_per_hour == 0 and index < profile.expected_samples - 1:
                    persist()
            elif sample.timestamp - start >= profile.duration_seconds:
                completed = True
                break
        else:
            completed = True
    except KeyboardInterrupt:
        interrupted = True
    except _ContinuityError as exc:
        error = str(exc)
    except Exception as exc:  # evidence is still written for operator diagnosis
        error = f"{type(exc).__name__}: runtime sampling failed"

    report = persist()
    print(f"{report['gate_status']}: {output}")
    return 0 if report["gate_status"] == "pass" else 1


if __name__ == "__main__":
    raise SystemExit(main())

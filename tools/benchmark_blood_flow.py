"""Compare the real Flow snapshot and signed publish paths with inert events.

Run from a trusted source checkout. No sensors, network, disk recorder or
user key material. Results are local observations, never capacity targets.
"""
from __future__ import annotations

import argparse
from collections import deque
import json
from pathlib import Path
import platform
import secrets
from statistics import median
import sys
from time import perf_counter_ns, process_time_ns
from unittest.mock import patch

import psutil

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from angerona.core import blood_telemetry as flow  # noqa: E402
from angerona.core.eventbus import BusAuthority, Event, EventBus, Severity  # noqa: E402

_INFO = Event("Self-Test", "Inert publication", ts=0.0, details={"fixture": 1})
_HIGH = Event("Self-Test", "Inert priority", Severity.HIGH, ts=0.0)


def _measure(call, iterations):
    for _ in range(25):
        call()
    samples = []
    cpu = process_time_ns()
    for _ in range(iterations):
        start = perf_counter_ns()
        call()
        samples.append(perf_counter_ns() - start)
    per_call = (process_time_ns() - cpu) / iterations
    samples.sort()
    return median(samples) / 1000, samples[int(.95 * iterations)] / 1000, per_call / 1000


def _snapshot_case(dense, iterations):
    # One 10 s trace with either ten isolated ticks or all 1,000 ticks busy.
    bus = EventBus(ring_size=4)
    tick = 10_000
    with patch.object(flow, "_tick", lambda: tick):
        for tick in range(10_000, 11_000):
            if dense or tick % 100 == 0:
                bus.publish(_HIGH)
                if dense:
                    for _ in range(9):
                        bus.publish(_INFO)
        expected = (10_000, 1_000, 1_000) if dense else (10, 1, 10)
        if bus.flow_counts() != expected:
            raise RuntimeError("incorrect publication counts")
        return _measure(bus.flow_counts, iterations)


def _signed_case(iterations):
    # Mode cannot change the signed delivery path. This measures its noise floor.
    bus = EventBus()
    bus.arm(BusAuthority(secrets.token_bytes(32)))
    for _ in range(6):
        bus.subscribe(deque(maxlen=512).append)
    timings = _measure(lambda: bus.publish(_INFO), iterations)
    if (not bus.verify(bus.recent(1)[0]) or bus.revision() != iterations + 25
            or len(bus.subscriber_metrics()) != 6
            or any(s.failures or s.deliveries != bus.revision() for s in bus.subscriber_metrics())):
        raise RuntimeError("signed fixture delivery failed")
    return timings


def benchmark(trials=7, *, python_only=False):
    modes = ["python"] if python_only else ["python", "blood"]
    results = {key: {"sparse": [], "dense": [], "signed_publish": []} for key in modes}
    activation = None
    try:
        if not python_only:
            # Run from a fresh process for a cold activation measurement.
            process = psutil.Process()
            before = process.memory_info().rss
            start = perf_counter_ns()
            state = flow.set_enabled(True)
            elapsed_ms = (perf_counter_ns() - start) / 1e6
            if not state.active:
                raise RuntimeError("Blood did not activate. " + state.reason)
            activation = {
                "elapsed_ms": round(elapsed_ms, 2),
                "rss_delta_mib": round((process.memory_info().rss - before) / 2**20, 2),
            }
            flow.set_enabled(False)
        for i in range(trials):
            for name in (modes if i % 2 == 0 else modes[::-1]):
                state = flow.set_enabled(name == "blood")
                if state.active != (name == "blood"):
                    raise RuntimeError("Blood did not activate. " + state.reason)
                rows = results[name]
                rows["sparse"].append(_snapshot_case(False, 500))
                rows["dense"].append(_snapshot_case(True, 500))
                rows["signed_publish"].append(_signed_case(2000))
                if flow.status() != state:
                    raise RuntimeError("backend changed during measurement")
    finally:
        flow.set_enabled(False)
    keys = ("p50_us", "p95_us", "mean_cpu_us")
    return {
        "synthetic": True, "platform": platform.system(), "machine": platform.machine(),
        "python": platform.python_version(), "trials": trials,
        "first_activation": activation,
        "results": {name: {
            case: dict(zip(keys, (round(median(column), 3) for column in zip(*samples))))
            for case, samples in rows.items()
        } for name, rows in results.items()},
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--trials", type=int, default=7, choices=range(1, 32), metavar="1..31")
    parser.add_argument("--python-only", action="store_true")
    args = parser.parse_args()
    print(json.dumps(benchmark(args.trials, python_only=args.python_only), indent=2))

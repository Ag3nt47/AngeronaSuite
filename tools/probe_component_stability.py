"""Exercise a bounded, inert Qt -> bus -> queue -> detector loop in real time."""
from __future__ import annotations

import argparse
import os
import queue
import secrets
import time
from dataclasses import asdict, replace
from pathlib import Path

from angerona.core.eventbus import BusAuthority, Event, EventBus
from angerona.core.operational_slo import (
    SOAK_PROFILES, PerformanceBudget, ProcessTreeSampler, SoakEvidence,
    build_soak_report, write_soak_report,
)
from angerona.core.sentinel_lens import analyze_events


def run(seconds: int) -> dict:
    if not 1 <= seconds <= 300:
        raise ValueError("component smoke duration must be 1 to 300 seconds")
    os.environ["QT_QPA_PLATFORM"] = "offscreen"
    from PySide6.QtWidgets import QApplication
    from angerona.gui.component_heartbeat import ComponentHeartbeatStrip

    app = QApplication.instance() or QApplication([])
    widget = ComponentHeartbeatStrip()
    widget.show()
    app.processEvents()
    bus = EventBus(ring_size=256)
    bus.arm(BusAuthority(secrets.token_bytes(32)))
    inbox = queue.Queue(maxsize=64)
    bus.subscribe(inbox.put_nowait)
    sampler = ProcessTreeSampler(os.getpid())
    profile = replace(SOAK_PROFILES["smoke"], duration_seconds=seconds)
    budget = PerformanceBudget()
    evidence = SoakEvidence(budget, max_samples=seconds + 2)
    rows = []
    sent = verified = hits = frames = 0
    previous = start = time.monotonic()
    next_sample = next_frame = start
    peak_tick = peak_depth = max_gap = 0
    while True:
        began = time.monotonic()
        for index in range(16):
            msg = Event("Lab", "fixture", details={
                "ParentImage": "winword.exe" if index == 0 else "editor.exe",
                "Image": "powershell.exe" if index == 0 else "viewer.exe",
                "sequence": sent,
            })
            bus.publish(msg)
            sent += 1
        peak_depth = max(peak_depth, inbox.qsize())
        for _ in range(16):
            item = inbox.get_nowait()
            if item.details["sequence"] != verified or not bus.verify(item):
                raise RuntimeError("delivery or integrity mismatch")
            verified += 1
            hits += sum(f.rule_id == "SL-OFFICE-SCRIPT" for f in analyze_events([item]))
            inbox.task_done()
        app.processEvents()
        if widget.grab().isNull() or hits != frames + 1:
            raise RuntimeError("paint or finding mismatch")
        frames += 1
        now = time.monotonic()
        peak_tick = max(peak_tick, (now - began) * 1000)
        if now >= next_sample:
            sample = sampler.sample(tick_ms=peak_tick, queue_depth=peak_depth,
                                    queue_capacity=inbox.maxsize, dropped_events=sent - verified)
            evidence.add(sample)
            max_gap = max(max_gap, sample.timestamp - previous)
            previous = sample.timestamp
            if not rows:
                first = sample.timestamp
            elapsed = sample.timestamp - first
            rows.append([round(elapsed, 4), sample.rss_mb, sample.cpu_seconds,
                         sample.threads, sample.handles, round(peak_tick, 4), peak_depth, frames])
            if elapsed >= seconds:
                break
            peak_depth = peak_tick = 0
            next_sample = min(first + seconds, sample.timestamp + 1.0)
        next_frame = max(next_frame + 0.05, now)
        time.sleep(max(0, next_frame - time.monotonic()))
    widget.close()
    report = build_soak_report(profile=profile, result=evidence.evaluate(), completed=True)
    report.update(
        workload="16 signed in-memory events, one SentinelLens match and one offscreen heartbeat grab per cycle",
        cycles=frames, events_sent=sent, events_verified=verified, findings=hits,
        max_sample_gap_seconds=round(max_gap, 4), logical_cpus=sample.logical_cpus,
        budget=asdict(budget),
        columns=["seconds", "rss_mib", "cpu_seconds", "threads", "handles_or_fds",
                 "max_cycle_ms", "max_inbox_depth", "cycles"], samples=rows,
    )
    report["limitations"].append(
        "Tick is the largest synthetic cycle duration per interval. Queue depth is the probe inbox peak. "
        "No live endpoint, scanner service, physical display, model or external transport was exercised."
    )
    if max_gap > 2 or verified != sent or hits != frames:
        report["violations"].append("cycle integrity or sampling continuity failure")
        report["gate_status"] = "fail"
    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--seconds", type=int, default=300)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    report = run(args.seconds)
    write_soak_report(args.output, report)
    print(report["gate_status"], report["events_verified"], report["indicators"])
    raise SystemExit(0 if report["gate_status"] == "pass" else 1)

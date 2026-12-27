"""Reproduce dashboard scheduling and hot paths without launching sensors.

Run the same file under tools/ in each checkout. Timings depend on the host.
The recovery trace uses injected observations, independent of the timings.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
from statistics import median
import sys
import time
from timeit import repeat

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from angerona.core.background_pacing import BackgroundPacingController, RoutineWorkPacer
from angerona.core.eventbus import Event, EventBus, Severity
from angerona.core.threat import recent_threat_candidates


def recovery_trace() -> dict[int, float]:
    """Five seconds of severe stalls, then continuous mild UI pressure."""
    result = {}
    second = 0
    controller = BackgroundPacingController(clock=lambda: second)
    for second in range(46):
        controller.report_host(40)
        controller.report_memory(70)
        controller.report_ui(8 if second < 5 else 21, worst_lag_ms=400 if second < 5 else 60)
        if second in (0, 2, 4, 5, 13, 21, 45):
            result[second] = controller.snapshot()["pace_percent"]
    return result


def candidate_read_us() -> float:
    bus = EventBus()
    for i in range(1200):
        bus.publish(Event("fixture", str(i), Severity.HIGH if i % 10 == 0 else Severity.INFO))
    # 200 recent publications plus 100 older serious ones.
    assert len(recent_threat_candidates(bus)) == 300
    samples = repeat(lambda: recent_threat_candidates(bus), number=1000, repeat=7,
                     timer=time.thread_time)
    return round(median(samples) * 1000, 2)


def cheap_batches_ms() -> float:
    """Process 512 small synthetic batches of 64 telemetry rows, yielding every eight."""
    payload = json.dumps([{"pid": n, "name": "fixture", "status": "ready"} for n in range(64)])

    def read():
        controller = BackgroundPacingController()
        controller.report_ui(21)
        pacer = RoutineWorkPacer(controller)
        count = 0
        for i in range(1, 513):
            count += sum(row["status"] == "ready" for row in json.loads(payload))
            delay = pacer.pause_seconds(i, batch_size=8)
            if delay:
                time.sleep(delay)
                pacer.resume()
        assert count == 32768

    return round(median(repeat(read, number=1, repeat=7)) * 1000, 2)


def heartbeat_frame_us() -> float:
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    from PySide6.QtWidgets import QApplication
    from angerona.gui.component_heartbeat import ComponentHeartbeatStrip, EXPECTED_ROLES

    app = QApplication.instance() or QApplication([])
    now = 100.0
    strip = ComponentHeartbeatStrip(clock=lambda: now)
    rows = [dict(role=role, generation_id=f"pid{pid}", pid=pid, state="running",
                 last_heartbeat_monotonic=now, deadline_seconds=120)
            for pid, role in enumerate((*EXPECTED_ROLES, "watchdog3"), 1)]
    strip.resize(220, 38)
    strip.set_source(lambda: rows)
    strip.show()
    strip._animation_timer.stop()
    strip._poll_timer.stop()
    app.processEvents()
    samples = []
    try:
        assert sum(row.fresh for row in strip.snapshot()) == 5
        for _ in range(8):
            start = time.thread_time_ns()
            for i in range(200):
                now = 100.0 + i * 0.05
                strip._animate()
                app.processEvents()
            samples.append((time.thread_time_ns() - start) / 200_000)
    finally:
        strip.close()
    return round(median(samples[1:]), 2)


if __name__ == "__main__":
    print(json.dumps({
        "method": "Synthetic inputs, seven-trial medians. No physical GPU or end-to-end estimate.",
        "virtual_second_to_pace_percent": recovery_trace(),
        "candidate_read_cpu_us": candidate_read_us(),
        "half_pace_batch_wall_ms": cheap_batches_ms(),
        "five_lane_frame_cpu_us": heartbeat_frame_us(),
    }, indent=2))

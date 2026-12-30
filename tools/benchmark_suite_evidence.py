"""Paired, offline component measurements for two pinned Angerona trees."""
from __future__ import annotations

import argparse
import gc
import json
import math
import os
import platform
import secrets
import statistics
import subprocess
import sys
import tempfile
import time
from dataclasses import asdict
from pathlib import Path
from types import SimpleNamespace

HERE = Path(__file__).resolve()
TREES = {
    "baseline": "2a41a30811f49baef34625eab0fff81a815b0f5f",
    "candidate": "aa6126e9b6777ce4f22a02ff18273f856c5150de",
}
COUNTS = dict(exports=40, contracts=86, signed_events=1024, records=4096,
              pipe_exchanges=512, paints=128)
METRICS = ("export_us", "bus_p95_us", "records_per_second", "pipe_p95_us",
           "paint_p95_us", "worker_cpu_ms", "peak_rss_mib")


def percentile(values, fraction):
    return sorted(values)[math.ceil(len(values) * fraction) - 1]


def summarize(pairs):
    output = {}
    for key in METRICS:
        before = [pair["baseline"][key] for pair in pairs]
        after = [pair["candidate"][key] for pair in pairs]
        if any(type(x) not in (float, int) or x <= 0 or not math.isfinite(x)
               for x in before + after):
            raise ValueError(f"invalid sample for {key}")
        changes = [100 * (b / a - 1) for a, b in zip(before, after)]
        output[key] = {
            "baseline": round(statistics.median(before), 4),
            "candidate": round(statistics.median(after), 4),
            "median_delta_pct": round(statistics.median(changes), 3),
            "p10_delta_pct": round(percentile(changes, .1), 3),
            "p90_delta_pct": round(percentile(changes, .9), 3),
            "improved_pairs": sum(c > 0 if key == "records_per_second" else c < 0 for c in changes),
        }
    return output


def run_batch(root: Path):
    from PySide6.QtWidgets import QApplication
    from angerona.core.engine_transport import canonical, decode
    from angerona.core.eventbus import BusAuthority, Event, EventBus
    from angerona.core.module_manager import ModuleManager
    from angerona.core.sentinel_lens import analyze_events
    from angerona.gui.component_heartbeat import ComponentHeartbeatStrip

    manager = ModuleManager(EventBus(), SimpleNamespace(module_states={}), target_platform="windows")
    manager._external_classes = lambda: []
    manager.discover()
    contracts = [m._angerona_contract for m in manager.modules.values()]
    if manager.discovery_errors or len(contracts) != COUNTS["contracts"]:
        raise RuntimeError("incomplete discovery")
    if [c.as_dict() for c in contracts] != [asdict(c) for c in contracts]:
        raise RuntimeError("changed export semantics")

    app = QApplication([])
    widget = ComponentHeartbeatStrip()
    widget.resize(220, 38)
    widget.show()
    app.processEvents()
    bus = EventBus(ring_size=256)
    bus.arm(BusAuthority(secrets.token_bytes(32)))
    received = []

    def check(item):
        received.append(bus.verify(item))

    bus.subscribe(check)
    batch = [Event("Lab", "fixture", ts=1000.0 + i, details={
        "ParentImage": "WINWORD.EXE" if not i % 16 else "editor.exe",
        "Image": "powershell.exe" if not i % 16 else "viewer.exe",
    }) for i in range(128)]
    message = {"kind": "status", "sequence": 42, "payload": "x" * 256}
    wire = canonical(message) + b"\n"
    clock = time.perf_counter_ns

    def latencies(count, fn):
        samples = []
        for i in range(count):
            t = clock()
            fn(i)
            samples.append(clock() - t)
        return percentile(samples, .95) / 1000

    def paint(_):
        if widget.grab().isNull():
            raise RuntimeError("painting failed")

    def send(i):
        bus.publish(batch[i % len(batch)])

    with subprocess.Popen([sys.executable, "-I", "-B", str(HERE), "--echo", str(root)],
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE) as peer:
        def exchange(_):
            peer.stdin.write(wire)
            peer.stdin.flush()
            if decode(peer.stdout.readline(8192)) != message:
                raise RuntimeError("wrong IPC response")

        for i in range(16):
            exchange(i)
            paint(i)
            send(i)
        analyze_events(batch)
        gc.collect()
        cpu = time.process_time_ns()
        t = clock()
        for _ in range(COUNTS["exports"]):
            [contract.as_dict() for contract in contracts]
        export = (clock() - t) / 1000 / COUNTS["exports"]
        bus_us = latencies(COUNTS["signed_events"], send)
        t = clock()
        hits = 0
        for _ in range(COUNTS["records"] // len(batch)):
            hits += sum(f.rule_id == "SL-OFFICE-SCRIPT" for f in analyze_events(batch))
        throughput = COUNTS["records"] * 1e9 / (clock() - t)
        pipe_us = latencies(COUNTS["pipe_exchanges"], exchange)
        paint_us = latencies(COUNTS["paints"], paint)
        cpu_ms = (time.process_time_ns() - cpu) / 1e6
        peer.stdin.close()
        if peer.wait(timeout=10) != 0:
            raise RuntimeError("IPC worker failed")
    if len(received) != COUNTS["signed_events"] + 16 or not all(received) or hits != COUNTS["records"] // 16:
        raise RuntimeError("result mismatch")
    if sys.platform == "win32":
        import psutil
        rss = psutil.Process().memory_info().peak_wset / 2**20
    else:
        import resource
        rss = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / (2**20 if sys.platform == "darwin" else 1024)
    return dict(export_us=export, bus_p95_us=bus_us, records_per_second=throughput,
                pipe_p95_us=pipe_us, paint_p95_us=paint_us, worker_cpu_ms=cpu_ms, peak_rss_mib=rss)


def check_tree(root, label):
    def git(*args):
        return subprocess.check_output(["git", "-C", str(root), *args], text=True).strip()

    if git("rev-parse", "HEAD^{tree}") != TREES[label] or git("status", "--porcelain", "--untracked-files=all"):
        raise ValueError(f"{label} requires a clean checkout of tree {TREES[label]}")


def worker(root):
    with tempfile.TemporaryDirectory() as tmp:
        env = dict(os.environ, HOME=tmp, USERPROFILE=tmp, ANGERONA_DATA=tmp,
                   XDG_RUNTIME_DIR=tmp, QT_QPA_PLATFORM="offscreen", QT_SCALE_FACTOR="1")
        result = subprocess.run([sys.executable, "-I", "-B", str(HERE), "--worker", str(root)],
                                capture_output=True, cwd=tmp, env=env, timeout=90)
        if result.returncode != 0:
            raise RuntimeError(result.stderr.decode(errors="replace")[-1500:])
        return json.loads(result.stdout)


def main():
    if len(sys.argv) == 3 and sys.argv[1] in {"--worker", "--echo"}:
        root = Path(sys.argv[2]).resolve()
        sys.path.insert(0, str(root / "src"))
        if sys.argv[1] == "--echo":
            from angerona.core.engine_transport import canonical, decode
            while line := sys.stdin.buffer.readline(8192):
                sys.stdout.buffer.write(canonical(decode(line)) + b"\n")
                sys.stdout.buffer.flush()
        else:
            print(json.dumps(run_batch(root), allow_nan=False))
        return

    parser = argparse.ArgumentParser(description=__doc__)
    for label in TREES:
        parser.add_argument(f"--{label}", type=Path, required=True)
    parser.add_argument("--pairs", type=int, default=20)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if not 1 <= args.pairs <= 100:
        parser.error("choose 1 to 100 pairs")
    roots = {label: getattr(args, label).resolve() for label in TREES}
    for label, root in roots.items():
        check_tree(root, label)
    from PySide6 import __version__ as qt_binding
    rows = []
    for i in range(args.pairs):
        order = list(TREES)[::1 if i % 2 == 0 else -1]
        rows.append({"order": order, **{label: worker(roots[label]) for label in order}})
        print(f"pair {i+1}/{args.pairs}", file=sys.stderr, flush=True)
    for label, root in roots.items():
        check_tree(root, label)
    report = dict(schema=1, trees=TREES, counts=COUNTS, pairs=rows, summary=summarize(rows),
                  host=dict(os=platform.system(), machine=platform.machine(), python=platform.python_version(),
                            pyside6=qt_binding, logical_cpus=os.cpu_count(), qt_platform="offscreen"))
    args.output.write_text(json.dumps(report, indent=2, allow_nan=False) + "\n", encoding="utf-8")
    print(json.dumps(report["summary"], indent=2))


if __name__ == "__main__":
    main()

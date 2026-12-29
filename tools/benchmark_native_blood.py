"""Developer trial of the native Flow counter in a disposable benchmark process.

Run only from a trusted checkout with a verified Blood compiler. No native
plugin search, installation or library loading in the Angerona application.
"""
from __future__ import annotations

import argparse
from array import array
import ctypes as c
import json
import os
from pathlib import Path
import platform
import random
import shutil
from statistics import median
import subprocess
import sys
from tempfile import TemporaryDirectory
from unittest.mock import patch

_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(_ROOT))

from tools import benchmark_blood_flow as bench  # noqa: E402

flow = bench.flow
_CASES = 250


def _build(compiler: Path, work: Path) -> Path:
    system = platform.system()
    if (system, platform.machine()) not in {
        ("Darwin", "arm64"), ("Linux", "x86_64"), ("Linux", "aarch64"),
    }:
        raise RuntimeError("Use Apple Silicon or 64-bit Linux (x86-64 or Arm64)")
    if not compiler.is_absolute() or not compiler.is_file():
        raise ValueError("Pass an absolute path to a verified Blood compiler")
    for name in ("flow.blood", "package.blood"):
        shutil.copyfile(_ROOT / "native" / "blood" / name, work / name)

    def run(*args):
        return subprocess.run(
            [str(compiler), *args], check=True, cwd=work, timeout=180,
            stdout=subprocess.PIPE, text=True,
            env=dict(os.environ, BLOOD_TOOLCHAIN="local", BLOOD_TOOLCHAIN_AUTO="0", BLOOD_CALLS="off"),
        ).stdout

    if run("--version").split()[:2] != ["blood", "0.0.26"]:
        raise RuntimeError("This benchmark requires Blood 0.0.26")
    for action in ("check", "test", "lint"):
        run(action)
    out = work / ("libflow.dylib" if system == "Darwin" else "libflow.so")
    run("build", "flow", "--release", "--emit", "cdylib", "-o", str(out))
    if out.is_symlink() or not out.is_file():
        raise RuntimeError("Expected a freshly built Flow library")
    return out


class _Native:
    """Single-threaded benchmark adapter for the Blood C ABI."""

    def __init__(self, library: Path):
        lib = self.lib = c.CDLL(str(library))
        for fn, result in (
            (lib.blood_thread_enter, c.c_int32), (lib.blood_thread_leave, None),
            (lib.blood_last_trap_code, c.c_int32),
        ):
            fn.argtypes = []
            fn.restype = result
        ptr = c.POINTER(c.c_uint64)
        self.call = lib.flow_counts
        self.call.argtypes = [ptr, c.c_size_t, c.c_uint64, ptr, c.c_size_t]
        self.call.restype = c.c_uint32
        self.result = (c.c_uint64 * 3)()
        if lib.blood_thread_enter() != 0:
            raise RuntimeError("Blood thread initialization failed")

    def count(self, rows: array, now: int) -> flow.Counts:
        if (rows.typecode != "Q" or rows.itemsize != 8 or len(rows) != 3000
                or not 0 <= now < 2**64):
            raise ValueError("Invalid native Flow input")
        buf = (c.c_uint64 * 3000).from_buffer(rows)
        ok = self.call(buf, len(rows), now, self.result, 3)
        if self.lib.blood_last_trap_code() or ok != 1:
            raise RuntimeError("Native Blood counter failed")
        total, burst, priority = self.result
        if burst > total or priority > total:
            raise ValueError("Invalid native Flow result")
        return total, burst, priority


def _compare(native: _Native, trials: int) -> dict:
    rng = random.Random(118)
    wasm = flow._Blood()
    for _ in range(_CASES):
        rows = array("Q")
        for _ in range(1000):
            tick = rng.randrange(700, 2100)
            count = rng.randrange(1000)
            rows.extend((tick, count, rng.randrange(count + 1)))
        if not native.count(rows, 2000) == wasm.count(rows, 2000) == flow._python_counts(rows, 2000):
            raise RuntimeError("Flow implementations disagree")

    guests = {"python": None, "wasm": wasm, "native": native}
    samples = {name: {"sparse": [], "dense": []} for name in guests}
    for _ in range(trials):
        order = list(guests)
        rng.shuffle(order)
        for name in order:
            guest = guests[name]
            # Exercise the real session toggle in this process only. Fail the
            # trial if fallback occurs, even if it yields identical counts.
            try:
                with patch.object(flow, "_Blood", return_value=guest):
                    state = flow.set_enabled(guest is not None)
                if state.active != (guest is not None) or flow._guest is not guest:
                    raise RuntimeError(state.reason)
                for case in samples[name]:
                    samples[name][case].append(bench._snapshot_case(case == "dense", 500))
                    if flow.status() != state:
                        raise RuntimeError("Flow changed engines during the benchmark")
            finally:
                flow.set_enabled(False)
    keys = ("p50_us", "p95_us", "mean_cpu_us")
    return {
        "synthetic": True, "platform": platform.system(), "machine": platform.machine(),
        "python": platform.python_version(), "blood": "0.0.26", "trials": trials,
        "parity_windows": _CASES,
        "results": {name: {
            case: dict(zip(keys, (round(median(column), 3) for column in zip(*times))))
            for case, times in cases.items()
        } for name, cases in samples.items()},
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    parser.add_argument("--trials", type=int, default=9, choices=range(1, 32), metavar="1..31")
    args = parser.parse_args()
    with TemporaryDirectory(prefix="angerona-flow-") as directory:
        native = _Native(_build(args.compiler, Path(directory)))
        try:
            print(json.dumps(_compare(native, args.trials), indent=2))
        finally:
            native.lib.blood_thread_leave()

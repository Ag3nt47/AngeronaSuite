"""Optional, session-only Blood reducer for Flow's numeric publication counters.

Publishers never call the guest, load Wasmtime, or take the runtime lock.
The signed event and recorder paths are independent of this display feature.
"""
from __future__ import annotations

import hashlib
import os
import struct
import sys
import threading
from array import array
from dataclasses import dataclass
from pathlib import Path
from time import monotonic_ns

_TICK_NS = 10_000_000
_SLOTS = 1000
_COLUMNS = 3
_BYTES = _SLOTS * _COLUMNS * 8
_RESULT = struct.Struct("<QQQ")
_SHA256 = "69866eaf0108d52c1c56e8db1fcafb58cc0c34ce850dd05f23f373df066a4f38"
_FUEL = 250_000
Counts = tuple[int, int, int]


def _tick() -> int:
    return monotonic_ns() // _TICK_NS


class FlowCounters:
    """24 KiB per bus. The caller holds the bus lock for updates and copying."""

    def __init__(self) -> None:
        self._rows = array("Q", [0]) * (_SLOTS * _COLUMNS)

    def record(self, priority: bool) -> None:
        tick = _tick()
        i = (tick % _SLOTS) * _COLUMNS
        rows = self._rows
        if rows[i] != tick:
            rows[i] = tick
            rows[i + 1] = 1
            rows[i + 2] = int(priority)
        else:
            rows[i + 1] += 1
            if priority:
                rows[i + 2] += 1

    def snapshot(self) -> tuple[array, int]:
        return self._rows[:], _tick()


def _python_counts(rows: array, now: int) -> Counts:
    total = burst = priority = 0
    start = now - _SLOTS
    last_second = now - 100
    for i in range(0, len(rows), _COLUMNS):
        tick = rows[i]
        if start < tick <= now:
            count = rows[i + 1]
            total += count
            priority += rows[i + 2]
            if tick > last_second:
                burst += count
    return total, burst, priority


def _module_bytes() -> bytes:
    path = Path(__file__).with_name("flow_counts.wasm")
    with path.open("rb") as stream:
        raw = stream.read(65537)
    if len(raw) > 65536 or hashlib.sha256(raw).hexdigest() != _SHA256:
        raise ValueError("unexpected Flow module")
    return raw


def _windows_allows_jit() -> bool:
    """Read Windows' process policy. Never change it or request a thread exemption."""
    import ctypes

    if sys.maxsize <= 2**32 or os.getenv("ANGERONA_HARDEN_AGGRESSIVE") == "1":
        return False
    # ProcessDynamicCodePolicy (winnt.h) returns one DWORD, bit 0 forbids JIT.
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    current = kernel.GetCurrentProcess
    current.argtypes = []
    current.restype = ctypes.c_void_p
    query = kernel.GetProcessMitigationPolicy
    query.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_void_p, ctypes.c_size_t]
    query.restype = ctypes.c_int
    flags = ctypes.c_uint32()
    return bool(query(current(), 2, ctypes.byref(flags), ctypes.sizeof(flags))) and not flags.value & 1


def _runtime_hold() -> str:
    if getattr(sys, "frozen", False):
        return "This packaged build uses Python. Blood is available in source builds."
    if sys.platform == "win32":
        try:
            if not _windows_allows_jit():
                return "Windows process policy or architecture requires Python."
        except (AttributeError, OSError):
            return "Windows dynamic code policy could not be verified."
    return ""


class _Blood:
    """One import-free WebAssembly instance with a reusable bounded buffer."""

    def __init__(self) -> None:
        from importlib.metadata import PackageNotFoundError, version

        try:
            if version("wasmtime") != "51.0.0":
                raise ImportError("unexpected Wasmtime version")
        except PackageNotFoundError as exc:
            raise ImportError("Wasmtime missing") from exc
        import wasmtime as wasm

        if sys.byteorder != "little" or array("Q").itemsize != 8:
            raise RuntimeError("unsupported numeric layout")
        cfg = wasm.Config()
        cfg.consume_fuel = True
        cfg.parallel_compilation = False
        cfg.memory_reservation = 2 << 20
        engine = wasm.Engine(cfg)
        module = wasm.Module(engine, _module_bytes())
        if module.imports:
            raise ValueError("unexpected guest imports")
        self.store = store = wasm.Store(engine)
        store.set_limits(memory_size=2 << 20, instances=1, memories=1, tables=1)
        store.set_fuel(_FUEL)
        exports = wasm.Instance(store, module, []).exports(store)
        exports["__wasm_call_ctors"](store)
        self.memory = exports["memory"]
        self.run = exports["flow_counts"]
        self.base = exports["blood_alloc"](store, _BYTES + _RESULT.size, 16)
        self.out = self.base + _BYTES
        if self.base <= 0 or self.out + _RESULT.size > self.memory.data_len(store):
            raise RuntimeError("invalid guest buffer")
        # Include exact expiry boundaries, the final slot and a future tick.
        fixture = array("Q", [0]) * (_SLOTS * _COLUMNS)
        fixture[:12] = array("Q", [1, 11, 3, 2, 5, 1, 901, 3, 1, 1002, 12, 1])
        fixture[-3:] = array("Q", [1001, 4, 2])
        if self.count(fixture, 1001) != (12, 4, 4):
            raise ValueError("Flow self-test failed")

    def count(self, rows: array, now: int) -> Counts:
        if len(rows) != _SLOTS * _COLUMNS or rows.itemsize != 8:
            raise ValueError("invalid counter snapshot")
        self.store.set_fuel(_FUEL)
        self.memory.write(self.store, bytearray(rows), self.base)
        ok = self.run(self.store, self.base, len(rows), now, self.out, 3)
        if ok != 1:
            raise RuntimeError("reducer failed")
        result = self.memory.read(self.store, self.out, self.out + _RESULT.size)
        total, burst, priority = _RESULT.unpack(result)
        if burst > total or priority > total:
            raise ValueError("invalid Flow totals")
        return total, burst, priority


@dataclass(frozen=True)
class Status:
    enabled: bool
    active: bool
    reason: str


_lock = threading.Lock()
_guest: _Blood | None = None
_off = Status(False, False, "Python is counting Flow events.")
_state = _off


def status() -> Status:
    return _state


def _fallback(reason: str) -> None:
    global _guest, _state
    _guest = None
    _state = Status(True, False, reason)


def set_enabled(enabled: bool) -> Status:
    """Opt in explicitly. Never fetch code, install dependencies or persist a setting."""
    global _guest, _state
    with _lock:
        if not enabled:
            _guest = None
            _state = _off
        elif _guest is None:
            try:
                hold = _runtime_hold()
                if hold:
                    _fallback(hold)
                    return _state
                _guest = _Blood()
                _state = Status(True, True, "Experimental Blood code is running for Flow counts.")
            except ImportError:
                _fallback("Wasmtime 51.0.0 is required. See native/blood/wasmtime.txt for source setup.")
            except Exception:
                _fallback("The Blood module could not start or pass its integrity and startup checks.")
        return _state


def reduce_counts(rows: array, now: int) -> Counts:
    """Serialize guest access and recompute the same snapshot on failure."""
    with _lock:
        if _guest is not None:
            try:
                return _guest.count(rows, now)
            except Exception:
                _fallback("Blood stopped after a runtime error. Turn it off and on to retry.")
    return _python_counts(rows, now)

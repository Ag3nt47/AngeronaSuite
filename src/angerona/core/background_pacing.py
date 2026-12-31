"""Bounded cooperative pacing for routine inventories, separate from UI cosmetics.

Existing GUI paint/host samples supply feedback. This module starts no sampler,
thread or timer, and never gates event delivery, response actions or watchdogs.
"""
from __future__ import annotations

import math
import re
import threading
import time
from dataclasses import dataclass
from typing import Callable


def _number(value: object) -> float | None:
    if isinstance(value, bool):
        return None
    try:
        result = float(value)
    except (TypeError, ValueError, OverflowError):
        return None
    return result if math.isfinite(result) else None


@dataclass(frozen=True)
class HostLoad:
    """One host observation shared by routine work, analytics and presentation."""

    cpu: float | None = None
    ram: float | None = None
    available: float | None = None

    @classmethod
    def from_values(cls, cpu=None, ram=None, available=None) -> HostLoad:
        processor, memory, free = map(_number, (cpu, ram, available))
        if processor is None or not 0 <= processor <= 100:
            processor = None
        if (memory is None or not 0 <= memory <= 100
                or (available is not None and (free is None or free < 0))):
            memory = free = None
        return cls(processor, memory, free)

    @classmethod
    def collect(cls, provider) -> HostLoad:
        """Read the two independent collectors without waiting for a CPU interval."""
        try:
            cpu = provider.cpu_percent(interval=None)
        except Exception:
            cpu = None
        try:
            vm = provider.virtual_memory()
            return cls.from_values(cpu, vm.percent, getattr(vm, "available", None))
        except Exception:
            return cls.from_values(cpu)

    @property
    def cpu_pressure(self) -> int:
        cpu = self.cpu or 0.0
        return 2 if cpu >= 95 else int(cpu >= 85)

    @property
    def _ram_pressure(self) -> int:
        ram = self.ram or 0.0
        return 2 if ram >= 92 else int(ram >= 85)

    @property
    def _headroom_pressure(self) -> int:
        if self.available is None:
            return 0
        return 2 if self.available <= 256 * 1024 ** 2 else int(self.available <= 512 * 1024 ** 2)

    @property
    def memory_pressure(self) -> int:
        return max(self._ram_pressure, self._headroom_pressure)

    @property
    def pressure(self) -> int:
        return max(self.cpu_pressure, self.memory_pressure)

    @property
    def comfortable(self) -> bool:
        """A missing sensor or reading in the hysteresis gap cannot prove recovery."""
        return (self.cpu is not None and self.cpu < 75
                and self.ram is not None and self.ram < 75
                and (self.available is None or self.available > 768 * 1024 ** 2))


class BackgroundPacingController:
    """Thread-safe hysteresis shared by explicitly opted-in background work."""

    SIGNAL_TTL = 12.0
    UI_STALE_SECONDS = 30.0
    STEP_SECONDS = 2.0
    RECOVERY_SECONDS = 8.0
    MAX_ADDED_INTERVAL = 30.0
    CHILL_MULTIPLIER = 8
    CHILL_MAX_ADDED_INTERVAL = 300.0
    _FACTORS = (1, 2, 4, 8)

    def __init__(self, *, clock: Callable[[], float] = time.monotonic) -> None:
        self._clock = clock
        self._lock = threading.Lock()
        self._enabled = True
        self._chill_active = False
        self._step = 0
        self._changed_at = float("-inf")
        self._recovery_since: float | None = None
        self._ui: tuple[float, int] | None = None
        self._host: tuple[float, int] | None = None
        self._memory: tuple[float, int] | None = None
        self._headroom: tuple[float, int] | None = None
        self._reason = "No recent pressure"
        self._priority_focus: tuple[str, float, float, int] | None = None

    def begin_priority_focus(self, owner: str, background_percent: int = 10,
                             *, seconds: float = 900.0, blocking: bool = True) -> bool:
        """Lease routine-work pacing without changing operator preferences."""
        if type(owner) is not str or re.fullmatch(r"[a-f0-9]{32}", owner) is None:
            raise ValueError("A priority scan requires an exact owner identity.")
        if type(background_percent) is not int or not 1 <= background_percent <= 100:
            raise ValueError("Background cadence must be between 1 and 100 percent.")
        duration = _number(seconds)
        if duration is None or not 1 <= duration <= 900:
            raise ValueError("Priority pacing lease exceeds its lifetime bound.")
        if not self._lock.acquire(blocking=blocking):
            return False
        try:
            current = self._priority_focus_locked()
            if current is not None and current[0] != owner:
                raise RuntimeError("Another priority scan owns routine pacing.")
            self._priority_focus = (owner, min(32.0, 100.0 / background_percent),
                                    self._clock() + duration, background_percent)
            return True
        finally:
            self._lock.release()

    def end_priority_focus(self, owner: str) -> bool:
        with self._lock:
            current = self._priority_focus_locked()
            if current is None or current[0] != owner:
                return False
            self._priority_focus = None
            return True

    def _priority_focus_locked(self):
        current = self._priority_focus
        if current is not None and self._clock() >= current[2]:
            self._priority_focus = None
            return None
        return current

    def work_multiplier(self) -> float:
        """Requested routine duty factor, never a measured CPU percentage."""
        with self._lock:
            self._evaluate_locked(self._clock())
            focus = self._priority_focus_locked()
            return max(float(self._FACTORS[self._step]), focus[1] if focus else 1.0,
                       float(self.CHILL_MULTIPLIER) if self._chill_active else 1.0)

    def set_enabled(self, enabled: bool) -> None:
        with self._lock:
            self._enabled = bool(enabled)
            if not self._enabled:
                self._reset_locked()
                self._ui = self._host = None
                self._memory = self._headroom = None

    def set_chill_active(self, active: bool) -> None:
        """Publish quiet-mode policy independently from adaptive CPU feedback."""
        with self._lock:
            self._chill_active = bool(active)

    def chill_active(self) -> bool:
        with self._lock:
            return self._chill_active

    def _reset_locked(self) -> None:
        self._step = 0
        self._recovery_since = None
        self._changed_at = float("-inf")
        self._reason = "No recent pressure" if self._enabled else "Disabled"

    def _expire_locked(self, now: float) -> bool:
        """Discard expired observations and return whether any feedback remains."""
        # Expire before accepting new feedback as well as on reads. Otherwise
        # a gap with no polling carries the previous slowdown into a new run.
        if self._ui and now < self._ui[0]:
            self._ui = None
        if self._host and not 0 <= now - self._host[0] <= self.SIGNAL_TTL:
            self._host = None
        if self._memory and not 0 <= now - self._memory[0] <= self.SIGNAL_TTL:
            self._memory = None
        if self._headroom and not 0 <= now - self._headroom[0] <= self.SIGNAL_TTL:
            self._headroom = None
        if self._ui or self._host or self._memory or self._headroom:
            return True
        self._reset_locked()
        return False

    def begin_ui_monitoring(self) -> None:
        """Arm the visible heartbeat lease before its first measured frame.

        This is presence information, not a fabricated FPS sample. A GUI that
        freezes during warmup must still let background readers detect it.
        """
        with self._lock:
            if self._enabled and self._ui is None:
                now = self._clock()
                self._expire_locked(now)
                self._ui = (now, 0)

    def report_ui(
        self, fps: float, target_fps: float = 30.0,
        worst_lag_ms: float = 0.0, active: bool = True,
    ) -> None:
        measured, target, lag = map(_number, (fps, target_fps, worst_lag_ms))
        with self._lock:
            now = self._clock()
            if not active:
                self._ui = None
                self._evaluate_locked(now, reset_absent=True)
                return
            if (not self._enabled or measured is None or target is None
                    or lag is None or target <= 0 or measured < 0 or lag < 0):
                return
            ratio = measured / target
            severity = 2 if ratio < 0.5 or lag >= 250 else int(ratio < 0.8 or lag >= 80)
            self._expire_locked(now)
            self._ui = (now, severity)
            self._evaluate_locked(now, measured=True)

    def report_host(self, cpu_percent: float) -> None:
        self.report_load(HostLoad.from_values(cpu=cpu_percent))

    def report_memory(self, percent: float, available_bytes: int | None = None) -> None:
        """Use existing RAM observations, including small hosts' absolute headroom.

        Invalid/unavailable observations do not overwrite a recent valid lease.
        This affects only opted-in routine work; it never drops evidence or
        changes event/response delivery. No sampler is started here.
        """
        self.report_load(HostLoad.from_values(ram=percent, available=available_bytes))

    def report_load(self, sample: HostLoad) -> None:
        """Publish paired values together. Missing readings keep their previous TTL."""
        # The public dataclass can also be constructed without from_values().
        sample = HostLoad.from_values(sample.cpu, sample.ram, sample.available)
        if sample.cpu is None and sample.ram is None:
            return
        with self._lock:
            if not self._enabled:
                return
            now = self._clock()
            self._expire_locked(now)
            if sample.cpu is not None:
                self._host = (now, sample.cpu_pressure)
            if sample.ram is not None:
                self._memory = (now, sample._ram_pressure)
                # A percentage-only observation cannot refresh or clear a
                # recent measurement of the number of bytes still available.
                if sample.available is not None:
                    self._headroom = (now, sample._headroom_pressure)
            self._evaluate_locked(now, measured=True)

    def _evaluate_locked(
        self, now: float, *, reset_absent: bool = False, measured: bool = False,
    ) -> None:
        if not self._enabled:
            self._reset_locked()
            return
        if not measured and not self._expire_locked(now):
            return
        ui = self._ui
        # A visible heartbeat that cannot report is itself pressure. Hidden and
        # minimized/destroyed windows explicitly clear it. Prolonged missing
        # feedback falls back to conservative 2x rather than staying at 8x or
        # restoring full scans while the GUI may still be frozen.
        ui_pressure = max(ui[1], 2 if now - ui[0] >= 2.5 else 0) if ui else 0
        stale_ui = bool(ui and now - ui[0] > self.UI_STALE_SECONDS)
        if stale_ui:
            ui_pressure = 1
        # Mild paint jitter alone requests half pace. Host pressure keeps
        # its stronger limits, including when the UI is also a little slow.
        ui_step = 3 if ui_pressure >= 2 else ui_pressure
        host_step = self._host[1] + 1 if self._host and self._host[1] else 0
        memory_pressure = max(self._memory[1] if self._memory else 0,
                              self._headroom[1] if self._headroom else 0)
        memory_step = memory_pressure + 1 if memory_pressure else 0
        target = max(ui_step, host_step, memory_step)
        if target:
            if memory_step == target:
                self._reason = "Host memory pressure"
            elif host_step == target:
                self._reason = "Host CPU pressure"
            elif stale_ui:
                self._reason = "UI feedback unavailable"
                self._step = min(self._step, target)
            else:
                self._reason = "UI responsiveness"
        elif reset_absent and ui is None and self._memory is None:
            self._reset_locked()
            return

        # A lower pressure band also permits gradual recovery. Requiring
        # completely idle samples here left 8x latched under mild jitter.
        if self._step > target:
            if self._recovery_since is None:
                self._recovery_since = now
            # A worker polling its budget cannot turn one quiet observation
            # into sustained recovery. Wait for a fresh lower-pressure report.
            if measured and now - self._recovery_since >= self.RECOVERY_SECONDS:
                self._step -= 1
                self._recovery_since = now if self._step > target else None
                self._changed_at = now
        else:
            self._recovery_since = None
            if self._step < target and now - self._changed_at >= self.STEP_SECONDS:
                self._step += 1
                self._changed_at = now
        if not target:
            self._reason = "Recovering" if self._step else "Normal responsiveness"

    def multiplier(self) -> int:
        with self._lock:
            self._evaluate_locked(self._clock())
            return self._FACTORS[self._step]

    def interval(self, seconds: float) -> float:
        """Add at most 30 seconds to a routine interval; never shorten it."""
        base = max(0.0, float(seconds))
        with self._lock:
            self._evaluate_locked(self._clock())
            focus = self._priority_focus_locked()
            factor = max(float(self._FACTORS[self._step]), focus[1] if focus else 1.0)
        return min(base * factor, base + self.MAX_ADDED_INTERVAL)

    def batch_delay(self) -> float:
        """At most 50ms per cooperative batch; zero at normal load."""
        return min(0.05, (self.work_multiplier() - 1) * (0.05 / 7.0))

    def optional_interval(self, seconds: float) -> float:
        """Slow explicitly optional maintenance, preserving live inventory cadence.

        Full retains the existing resource-feedback interval. Quiet Chill uses
        at least 8x, adding at most five minutes. Do not use for live event or
        response workers, watchdogs or threat-wake monitoring.
        """
        base = max(0.0, float(seconds))
        if self.chill_active():
            return max(self.interval(base), min(base * self.CHILL_MULTIPLIER,
                                               base + self.CHILL_MAX_ADDED_INTERVAL))
        return self.interval(base)

    def snapshot(self) -> dict[str, object]:
        with self._lock:
            self._evaluate_locked(self._clock())
            result = {
                "enabled": self._enabled,
                "chill_active": self._chill_active,
                "multiplier": self._FACTORS[self._step],
                # Requested pacing level, not measured CPU/scan throughput.
                "pace_percent": 100.0 / self._FACTORS[self._step],
                "level": "strained" if self._step >= 2 else "busy" if self._step else "normal",
                "reason": self._reason,
            }
            focus = self._priority_focus_locked()
            if focus is not None:
                result["priority_focus"] = {
                    "owner": focus[0], "requested_background_percent": focus[3],
                    "routine_multiplier": focus[1],
                    "remaining_seconds": max(0.0, focus[2] - self._clock()),
                    "scope": "opted-in routine work; not a CPU quota",
                }
            return result


_CONTROLLER = BackgroundPacingController()


def get_pacing_controller() -> BackgroundPacingController:
    return _CONTROLLER


class RoutineWorkPacer:
    """Per-worker elapsed-work budget, independent of CPU model or item cost.

    Fast batches can share a half-pace yield. Slow items still trigger a
    pause before the count boundary: at 8x, aim for roughly 7ms of work followed
    by up to 50ms of rest. A native call cannot be preempted. This is cooperative
    scheduling, not a process CPU quota or a guaranteed throughput percentage.
    Call resume after waits so idle time is never charged as active work.
    """

    MAX_WORK_SLICE = 0.05
    MAX_PAUSE = 0.05

    def __init__(self, controller=None, *, clock=time.monotonic) -> None:
        self._controller = controller if controller is not None else get_pacing_controller()
        self._clock = clock
        self._work_started = clock()
        self._refresh_budget()

    def _refresh_budget(self) -> float:
        # Read the active policy once. A second controller lookup could
        # change mid-checkpoint and charged every worker another lock.
        factor_reader = getattr(self._controller, "work_multiplier", None)
        if callable(factor_reader):
            factor = max(1.0, min(32.0, float(factor_reader())))
            requested = min(self.MAX_PAUSE, (factor - 1) * (self.MAX_PAUSE / 7))
        else:
            # Standalone pacing adapters supply only a bounded batch delay.
            requested = min(self.MAX_PAUSE, max(0.0, self._controller.batch_delay()))
            factor = 1 + 7 * requested / self.MAX_PAUSE
        self._work_budget = self.MAX_WORK_SLICE / max(1.0, factor - 1)
        return requested

    def pause_seconds(self, completed: int, *, batch_size: int) -> float:
        now = self._clock()
        elapsed = max(0.0, now - self._work_started)
        count_due = completed > 0 and completed % max(1, int(batch_size)) == 0
        if not count_due and elapsed < self._work_budget:
            return 0.0
        requested = self._refresh_budget()
        # At half pace, paying 7 ms for every sub-millisecond batch can
        # reduce actual duty to single digits. Accumulate that work across
        # count boundaries, then rest for elapsed work. Keep checking the
        # policy at each boundary and retain stronger pressure/Chill waits.
        if 0 < requested <= self.MAX_PAUSE / 7 and elapsed < requested:
            return 0.0
        self._work_started = now
        # A nested loop restarting its item counter must not reset elapsed
        # work. Only a serviced checkpoint (or explicit resume) does that.
        return min(self.MAX_PAUSE, max(requested, elapsed * 7 * requested / self.MAX_PAUSE))

    def resume(self) -> None:
        self._work_started = self._clock()

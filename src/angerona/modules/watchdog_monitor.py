"""
watchdog_monitor.py — Self-healing module supervisor.

Watches every other module; if one crashes (status 'error') or its worker
thread dies while it should be running, the watchdog restarts it — throttled so
a module that crashes repeatedly is left down (with a CRITICAL alert) instead of
thrashing. Drop-in BaseModule; auto-discovered. Gets the ModuleManager via the
optional bind_manager() hook the manager calls at discovery.
"""
from __future__ import annotations
from dataclasses import dataclass
import time

try:
    from angerona.core.module_base import BaseModule, watchdog_fault_kind
    from angerona.core.eventbus import Severity
except Exception:                                   # standalone/test fallback
    class Severity:
        INFO = "INFO"; LOW = "LOW"; MEDIUM = "MEDIUM"; HIGH = "HIGH"; CRITICAL = "CRITICAL"
    class BaseModule:
        name = "base"; description = ""; category = ""; version = "1.0.0"
        enabled_by_default = True
        def __init__(self): self.health = 100; self.health_note = ""; self.status = "stopped"; self.last_error = ""
        def set_health(self, p, n=""): self.health = max(0, min(100, int(p))); self.health_note = n
        def emit(self, *a, **k): pass
        def sleep(self, s): time.sleep(min(s, 0.01))
        @property
        def stopping(self): return getattr(self, "_stopflag", False)

    def watchdog_fault_kind(snapshot):
        status = snapshot.get("status")
        if status == "error":
            return "error"
        if status == "running" and not snapshot.get("thread_alive", False):
            return "thread_exit"
        if snapshot.get("watchdog_deadline_missed", False):
            return "deadline"
        return None


@dataclass
class _RestartState:
    module_identity: int
    attempts: int = 0
    incident_generation: int = 0
    last_attempt_at: float = 0.0
    backoff_until: float = 0.0
    stable_since: float = 0.0
    terminal_reported: bool = False
    last_reason: str = ""
    stable_worker: tuple[int, int] | None = None
    retiring_since: float | None = None
    retirement_reported: bool = False

    def interrupt_stability(self) -> None:
        self.stable_since = 0.0
        self.stable_worker = None


class WatchdogMonitor(BaseModule):
    name = "Watchdog Monitor"
    description = "Self-healing supervisor: detects crashed/hung modules and restarts them (throttled)."
    category = "Resilience"
    version = "1.14.0"
    enabled_by_default = True

    MAX_RESTARTS = 3
    SWEEP_SECONDS = 8.0
    RESTART_BACKOFF_SECONDS = (8.0, 30.0, 120.0)
    STABILITY_RESET_SECONDS = 300.0
    RETIREMENT_ALERT_SECONDS = 120.0

    def __init__(self) -> None:
        super().__init__()
        self._mgr = None
        self._restart_state: dict[str, _RestartState] = {}
        self._notice_failures = 0

    def bind_manager(self, manager) -> None:
        """Called by ModuleManager at discovery so we can see/restart siblings."""
        self._mgr = manager

    def run(self) -> None:
        while not self.stopping:
            try:
                self._sweep()
            except Exception as exc:
                self.last_error = str(exc)
            self.sleep(self.SWEEP_SECONDS)

    @staticmethod
    def _snapshot(mod) -> dict[str, object] | None:
        watchdog_snapshot = getattr(mod, "try_watchdog_snapshot", None)
        if callable(watchdog_snapshot):
            return watchdog_snapshot()
        snapshot = getattr(mod, "operational_snapshot", None)
        if callable(snapshot):
            value = snapshot()
            if isinstance(value, dict):
                return value
        thread = getattr(mod, "_thread", None)
        return {
            "status": str(getattr(mod, "status", "unknown")),
            "health": int(getattr(mod, "health", 0)),
            "thread_alive": bool(thread is not None and thread.is_alive()),
            "lifecycle_generation": int(getattr(mod, "lifecycle_generation", 0)),
            "first_cycle_complete": False,
            "cycle_count": 0,
            "last_cycle_age_seconds": None,
            "watchdog_deadline_missed": False,
        }

    @staticmethod
    def _module_fault(snapshot: dict[str, object]) -> str | None:
        fault_kind = watchdog_fault_kind(snapshot)
        if fault_kind == "error":
            return "worker reported terminal lifecycle error"
        if fault_kind == "thread_exit":
            return "running lifecycle has no live worker thread"
        if fault_kind == "deadline":
            age = snapshot.get("last_cycle_age_seconds")
            if bool(snapshot.get("first_cycle_complete", False)):
                rendered = f"{float(age):.1f}s" if isinstance(age, (int, float)) else "unknown"
                return f"worker heartbeat/cycle deadline missed (last cycle age {rendered})"
            return "worker startup deadline elapsed without a completed cycle"
        return None

    def _restart_exact_generation(
        self,
        name: str,
        mod,
        generation: int,
    ) -> bool:
        guarded_authority = getattr(self._mgr, "restart_faulted_module_generation", None)
        if callable(guarded_authority):
            return bool(guarded_authority(name, mod, generation))
        authority = getattr(self._mgr, "restart_module_generation", None)
        if callable(authority):
            return bool(authority(name, mod, generation))
        # Restricted fallback supports a minimal embedded manager while keeping
        # the same generation CAS.  Never fall back to a racy stop/start pair.
        restart_faulted = getattr(mod, "restart_faulted_generation", None)
        if callable(restart_faulted):
            return bool(restart_faulted(generation))
        restart = getattr(mod, "restart_if_generation", None)
        return bool(callable(restart) and restart(generation))

    def _report_recovery(self, message: str, severity, **details) -> None:
        """A failed alert sink must not prevent checks of later workers."""
        try:
            self.emit(message, severity, **details)
        except Exception as exc:
            self._notice_failures += 1
            self.last_error = f"Recovery alert delivery failed ({type(exc).__name__})"

    def _healthy_state(self, name: str, mod, snapshot: dict, now: float) -> bool:
        """Only a live generation with completed work can clear retry debt."""
        state = self._restart_state.get(name)
        if state is None:
            return False
        if state.module_identity != id(mod) or state.attempts == 0:
            self._restart_state.pop(name, None)
            return False
        state.retiring_since = None
        if (snapshot.get("status") not in ("running", "healthy")
                or snapshot.get("thread_alive") is not True
                or snapshot.get("first_cycle_complete") is not True):
            state.interrupt_stability()
            return True
        # A local retry may start and finish between sweeps. Its crash
        # counter changes even when its generation number does not.
        worker = (snapshot["lifecycle_generation"], snapshot.get("crash_count", 0))
        if state.stable_worker != worker:
            state.stable_worker = worker
            state.stable_since = now
        if now - state.stable_since >= self.STABILITY_RESET_SECONDS:
            self._restart_state.pop(name, None)
            return False
        return True

    def _retirement_stalled(self, name: str, mod, generation: int, now: float) -> bool:
        """Observe one queued handoff without scheduling or charging it again."""
        state = self._restart_state.get(name)
        if state is None or state.module_identity != id(mod):
            state = self._restart_state[name] = _RestartState(module_identity=id(mod))
        state.interrupt_stability()
        if state.retiring_since is None or state.incident_generation != generation:
            state.incident_generation = generation
            state.retiring_since = now
            state.retirement_reported = False
        if now - state.retiring_since < self.RETIREMENT_ALERT_SECONDS:
            return False
        if not state.retirement_reported:
            state.retirement_reported = True
            self._report_recovery(
                f"Module '{name}' is still retiring after {self.RETIREMENT_ALERT_SECONDS:.0f}s. "
                "Replacement held until the previous worker exits. Manual attention needed.",
                Severity.CRITICAL,
                module=name,
                lifecycle_generation=generation,
                finding_code="watchdog.restart.retirement_stalled",
                response_authorized=False,
            )
        return True

    def _sweep(self) -> None:
        mgr = self._mgr
        if mgr is None:
            self.set_health(60, "manager not bound — detection only")
            return
        now = time.monotonic()
        self._notice_failures = 0
        recovery_scheduled = 0
        unresolved = 0
        terminal = 0
        retiring = 0
        stalled = 0
        stabilizing = 0
        unavailable = 0
        monitored = 0
        active_names: set[str] = set()
        for name, mod in list(getattr(mgr, "modules", {}).items()):
            if mod is self:
                continue
            # A failed adapter or malformed sample is unknown coverage for
            # just this worker. Never use it to authorize a restart, forgive
            # restart debt or skip supervision of the rest of the queue.
            try:
                if hasattr(mgr, "is_enabled") and not mgr.is_enabled(name):
                    self._restart_state.pop(name, None)
                    continue
                snapshot = self._snapshot(mod)
                if snapshot is not None:
                    generation = snapshot.get("lifecycle_generation")
                    if type(generation) is not int or generation < 0:
                        raise ValueError("invalid lifecycle generation")
                    pending = snapshot.get("restart_pending", False)
                    crashes = snapshot.get("crash_count", 0)
                    if type(pending) is not bool or type(crashes) is not int or crashes < 0:
                        raise ValueError("invalid recovery evidence")
                    fault = self._module_fault(snapshot)
            except Exception as exc:
                self.last_error = f"Lifecycle sample failed for {name}: {type(exc).__name__}"
                snapshot = None
            monitored += 1
            active_names.add(name)
            if snapshot is None:
                unavailable += 1
                state = self._restart_state.get(name)
                if state is not None and state.module_identity == id(mod):
                    state.interrupt_stability()
                continue
            if pending:
                unresolved += 1
                retiring += 1
                stalled += int(self._retirement_stalled(name, mod, generation, now))
                continue
            if fault is None:
                if self._healthy_state(name, mod, snapshot, now):
                    stabilizing += 1
                continue
            unresolved += 1
            state = self._restart_state.get(name)
            if state is None or state.module_identity != id(mod):
                state = _RestartState(module_identity=id(mod))
                self._restart_state[name] = state
            state.interrupt_stability()
            state.retiring_since = None
            state.incident_generation = generation
            state.last_reason = fault

            if state.attempts >= self.MAX_RESTARTS:
                terminal += 1
                if not state.terminal_reported:
                    state.terminal_reported = True
                    self._report_recovery(
                        f"Module '{name}' remains unavailable after "
                        f"{self.MAX_RESTARTS} bounded restart attempts; manual attention needed.",
                        Severity.CRITICAL,
                        module=name,
                        lifecycle_generation=generation,
                        finding_code="watchdog.restart.exhausted",
                        reason=fault,
                        response_authorized=False,
                    )
                continue
            if now < state.backoff_until:
                continue

            attempt = state.attempts + 1
            # Charge an attempt before invoking module code so a throwing or
            # adversarial worker cannot force an unbounded hot restart loop.
            state.attempts = attempt
            state.last_attempt_at = now
            state.backoff_until = now + self.RESTART_BACKOFF_SECONDS[attempt - 1]
            try:
                accepted = self._restart_exact_generation(name, mod, generation)
            except Exception as exc:
                accepted = False
                state.last_reason = f"restart authority failed: {type(exc).__name__}"
            if accepted:
                recovery_scheduled += 1
                state.retiring_since = now
                state.retirement_reported = False
                self._report_recovery(
                    f"Watchdog scheduled exact-generation recovery for '{name}' "
                    f"(attempt {attempt}/{self.MAX_RESTARTS}).",
                    Severity.HIGH,
                    module=name,
                    lifecycle_generation=generation,
                    finding_code="watchdog.restart.accepted",
                    reason=fault,
                    response_authorized=True,
                )
            else:
                self._report_recovery(
                    f"Watchdog rejected stale or unauthorized recovery for '{name}'.",
                    Severity.HIGH,
                    module=name,
                    lifecycle_generation=generation,
                    finding_code="watchdog.restart.rejected",
                    reason=state.last_reason,
                    response_authorized=False,
                )

        # Drop state for capabilities removed from the manager. This also keeps
        # memory bounded if an integration repeatedly replaces module names.
        for stale_name in set(self._restart_state).difference(active_names):
            self._restart_state.pop(stale_name, None)

        if terminal:
            health = 20
            note = (
                f"{terminal} enabled module(s) exhausted restart recovery; "
                f"{unresolved} unresolved of {monitored} monitored"
            )
        elif unresolved:
            health = 55 if recovery_scheduled else 45
            note = (
                f"{unresolved} enabled module(s) unresolved; "
                f"{recovery_scheduled} exact-generation recovery request(s) scheduled"
            )
        elif stabilizing:
            health = 85
            note = (
                f"{stabilizing} module(s) awaiting completion of the "
                f"{self.STABILITY_RESET_SECONDS:.0f}s stability window"
            )
        elif unavailable:
            health = 60
            note = f"{monitored - unavailable} enabled sibling worker(s) observed without a fault"
        else:
            health = 100
            note = (
                f"{monitored} enabled sibling workers have no observed "
                "lifecycle/deadline faults; detector coverage is separate."
            )
        if retiring:
            note += f"; {retiring} awaiting worker retirement, {stalled} stalled"
            if stalled:
                health = min(health, 20)
        if unavailable:
            health = min(health, 60)
            note += f"; {unavailable} lifecycle sample(s) unavailable during worker transition or operation"
        if self._notice_failures:
            health = min(health, 60)
            note += f"; {self._notice_failures} recovery alert delivery failure(s)"
        self.set_health(health, note)

    def self_test(self) -> tuple[bool, str]:
        class _Fake:
            def __init__(s): s.status = "error"; s.health = 0; s.started = 0; s.generation = 7
            def operational_snapshot(s):
                return {"status": s.status, "health": s.health, "thread_alive": False,
                        "lifecycle_generation": s.generation,
                        "first_cycle_complete": False,
                        "watchdog_deadline_missed": False}
            def restart_if_generation(s, generation):
                if generation != s.generation: return False
                s.status = "running"; s.health = 100; s.started += 1; s.generation += 1
                return True
        class _Mgr:
            def __init__(s, f): s.modules = {"Fake": f}
            def is_enabled(s, n): return True
        # Self-Test may overlap a real sweep. Never swap live bindings, debt
        # or health, even temporarily, to run a simulated recovery.
        f = _Fake()
        probe = WatchdogMonitor()
        probe.bind_manager(_Mgr(f))
        probe._sweep()
        ok = f.status == "running" and f.started == 1
        return (ok, f"auto-recovered a simulated crashed module: {ok}")


def register():
    return WatchdogMonitor()


if __name__ == "__main__":
    import json
    print(json.dumps({"self_test": register().self_test()}, indent=2))

"""lsass_guard.py — LSASS Credential-Access Guard (Code: CREDG).

Detects credential-dumping activity against LSASS (T1003.001) — the classic
Mimikatz / procdump / comsvcs-MiniDump technique used to steal Windows
credentials. It watches running command lines and dropped artifacts for the
signatures of the common dumping tools and living-off-the-land methods, and
raises a CRITICAL (with the offending pid, so SOAR active defense can contain it).

Detection is behavioral/signature based on process command lines and file drops —
it never reads LSASS memory itself. Read-only, no host change.

A second, independent evidence path reports a process that *requests a handle*
to lsass.exe with memory-read rights, whatever its command line says. The guard
opens no handles and installs no hooks: observations come from an injectable
process-access provider. The default provider consumes the Sysmon Event ID 10
(ProcessAccess) records which the Sysmon Event Bridge already publishes on the
authenticated event bus. Without a live provider (Sysmon absent, non-Windows)
that coverage is reported as unavailable; it is never implied. A handle
request alone is alert-only and grants no response authority.

Drop-in contract: BaseModule subclass + CODE/NAME/state/health_pct/self_test +
module-level register().
"""
from __future__ import annotations

import math
import os
import re
import threading
from collections import OrderedDict
from datetime import datetime, timezone
from pathlib import PureWindowsPath
from typing import NamedTuple, Protocol, Sequence

try:
    import psutil
except Exception:  # pragma: no cover
    psutil = None

from angerona.core.action_policy import _PROTECTED_PROCESS_NAMES
from angerona.core.eventbus import is_remote_observe_only
from angerona.core.module_base import BaseModule, Severity
from angerona.core.response_contract import process_response
from angerona.telemetry.sensors import process_snapshot

# Command-line signatures of common LSASS credential-dumping techniques.
_DUMP_SIGNATURES = (
    ("comsvcs", "minidump"),          # rundll32 comsvcs.dll, MiniDump <pid> lsass.dmp full
    ("procdump", "lsass"),            # procdump -ma lsass.exe
    ("-ma", "lsass"),
    ("rundll32", "minidump"),
    ("sqldumper", "lsass"),
    ("createdump", "lsass"),
)
_DUMP_TOKENS = (
    "sekurlsa", "mimikatz", "lsass.dmp", "nanodump", "dumpert", "lsassy",
    "pypykatz", "handlekatz", "safetykatz", "invoke-mimikatz",
)

# ── Process-access (handle request) evidence ─────────────────────────────────
_PROCESS_VM_READ = 0x0010          # the right a memory dump of LSASS requires
_LSASS_IMAGE_NAME = "lsass.exe"
_SYSMON_MODULE = "Sysmon Event Bridge"
_SYSMON_PROCESS_ACCESS_EID = 10
_MAX_ACCESS_OBSERVATIONS_PER_POLL = 512
_MAX_ACCESS_ALERTED = 4096
_ACCESS_CLOCK_TOLERANCE_S = 0.05   # Sysmon UtcTime is truncated to milliseconds
_ACCESS_MASK_TEXT = re.compile(r"0[xX][0-9a-fA-F]{1,8}\Z")
_SYSMON_UTC_TEXT = re.compile(r"\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?\Z")


class ProcessAccessObservation(NamedTuple):
    """One observed request by ``source`` for a handle to ``target``.

    Providers report what a sensor recorded; the guard decides relevance.
    ``granted_access`` is ``None`` when the sensor did not record a mask and
    ``process_create_time`` is ``None`` unless the provider knows the exact
    birth time of the source process generation.
    """

    source_pid: int
    source_image: str
    target_image: str
    granted_access: int | None = None
    observed_at: float | None = None
    process_create_time: float | None = None
    source_process_guid: str = ""
    evidence_source: str = ""
    evidence_digest: str = ""


class ProcessAccessProvider(Protocol):
    """Read-only source of process-access observations for the guard."""

    name: str

    def availability(self) -> tuple[bool, str]:
        """Return ``(live, reason)``; ``live`` is False when nothing is observed."""

    def poll(self) -> tuple[Sequence[ProcessAccessObservation], bool]:
        """Return new observations and whether some were lost before delivery."""


def _access_mask(value: object) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value if 0 <= value <= 0xFFFFFFFF else None
    if type(value) is str and _ACCESS_MASK_TEXT.fullmatch(value):
        return int(value, 16)
    return None


def _sysmon_utc(value: object) -> float | None:
    if type(value) is not str or not _SYSMON_UTC_TEXT.fullmatch(value):
        return None
    try:
        return datetime.fromisoformat(value).replace(tzinfo=timezone.utc).timestamp()
    except (OSError, OverflowError, ValueError):
        return None


def _finite_positive(value: object) -> float | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    try:
        number = float(value)
    except OverflowError:
        return None
    return number if math.isfinite(number) and number > 0 else None


def _system32_directory() -> str | None:
    """Return the WinAPI System32 directory, or ``None`` when it is unknown."""
    if os.name != "nt":
        return None
    try:
        from angerona.core.privilege import trusted_windows_directories

        return str(trusted_windows_directories()[1])
    except Exception:
        return None


def _is_lsass_image(image: object) -> bool:
    """True for the LSASS image itself, not a same-named file elsewhere."""
    if type(image) is not str or not image or len(image) > 1024:
        return False
    path = PureWindowsPath(image)
    if path.name.casefold() != _LSASS_IMAGE_NAME:
        return False
    parent = str(path.parent)
    return parent in ("", ".") or path.parent.name.casefold() == "system32"


def _expected_lsass_opener(pid: int, image: str) -> bool:
    """Conservatively recognize openers whose LSASS access is routine.

    Only this process, the kernel's System process, and the suite's existing
    protected Windows process names *running from the real System32 directory*
    qualify. A protected name anywhere else, or an unknown System32 location,
    is not excused.
    """
    if pid == os.getpid():
        return True
    if pid == 4 and image.strip().casefold() == "system":
        return True
    path = PureWindowsPath(image)
    if path.name.casefold() not in _PROTECTED_PROCESS_NAMES:
        return False
    system32 = _system32_directory()
    return bool(system32) and path.parent == PureWindowsPath(system32)


def _lsass_access_request(observation: object) -> tuple[int, str, int | None] | None:
    """Return ``(pid, image, mask)`` for a reportable LSASS handle request."""
    if not isinstance(observation, ProcessAccessObservation):
        return None
    pid = observation.source_pid
    image = observation.source_image
    if (isinstance(pid, bool) or not isinstance(pid, int) or not 0 < pid <= 0xFFFFFFFF
            or type(image) is not str or not image or len(image) > 1024):
        return None
    if not _is_lsass_image(observation.target_image):
        return None
    mask = _access_mask(observation.granted_access)
    if observation.granted_access is not None and mask is None:
        return None  # A malformed mask is not evidence of memory-read rights.
    if mask is not None and not mask & _PROCESS_VM_READ:
        return None
    if _expected_lsass_opener(pid, image):
        return None
    return pid, image, mask


class SysmonProcessAccessProvider:
    """Default provider: Sysmon Event ID 10 records already on the event bus.

    The Sysmon Event Bridge owns the native channel. This reader only consumes
    its authenticated ProcessAccess publications through the guard's own
    priority-lane cursor; it never opens the event log or a process handle.
    """

    name = "sysmon-process-access"

    def __init__(self, guard: "LsassGuardModule") -> None:
        self._guard = guard

    def _bridge(self):
        modules = getattr(getattr(self._guard, "_manager", None), "modules", None)
        module = modules.get(_SYSMON_MODULE) if type(modules) is dict else None
        if ((type(module).__module__, type(module).__name__)
                != ("angerona.modules.sysmon_listener", "SysmonListenerModule")):
            return None
        return module

    def _authenticated_bus(self):
        bus = getattr(self._guard, "_bus", None)
        if bus is None or getattr(bus, "integrity_enabled", None) is not True:
            return None
        return bus

    def availability(self) -> tuple[bool, str]:
        if getattr(self._guard, "_bus", None) is None:
            return False, "event bus is not bound"
        if self._authenticated_bus() is None:
            return False, "event bus is not authenticated"
        bridge = self._bridge()
        if bridge is None:
            return False, "Sysmon Event Bridge is not loaded"
        try:
            state = bridge.collection_snapshot()
        except (OSError, RuntimeError, TypeError, ValueError):
            return False, "Sysmon Event Bridge collection state is unreadable"
        if (type(state) is not dict or state.get("mode") != "native"
                or state.get("live") is not True):
            mode = str(state.get("mode") or "unknown")[:40] if type(state) is dict else "unknown"
            return False, f"Sysmon native channel is not live (mode: {mode})"
        return True, "Sysmon Event ID 10 (ProcessAccess) via Sysmon Event Bridge"

    def poll(self) -> tuple[Sequence[ProcessAccessObservation], bool]:
        bus = self._authenticated_bus()
        if bus is None or self._bridge() is None:
            return (), False
        events, overflow = self._guard.poll_bus_events(priority=True)
        loss = bool(overflow) or len(events) > _MAX_ACCESS_OBSERVATIONS_PER_POLL
        observations: list[ProcessAccessObservation] = []
        for event in events[-_MAX_ACCESS_OBSERVATIONS_PER_POLL:]:
            details = getattr(event, "details", None)
            if (getattr(event, "module", "") != _SYSMON_MODULE or type(details) is not dict
                    or type(details.get("eid")) is not int
                    or details["eid"] != _SYSMON_PROCESS_ACCESS_EID
                    or details.get("sensor_source") != "sysmon-native"
                    or details.get("raw_sensor_evidence") is not True
                    or is_remote_observe_only(event)):
                continue
            try:
                if bus.verify(event) is not True:
                    continue
            except (AttributeError, RuntimeError, TypeError, ValueError,
                    OverflowError, RecursionError):
                continue
            raw_pid = details.get("source_pid")
            if (type(raw_pid) is not str or not raw_pid.isascii()
                    or not raw_pid.isdecimal() or len(raw_pid) > 10):
                continue
            guid = details.get("source_process_guid")
            signature = getattr(event, "hmac_sig", "")
            observations.append(ProcessAccessObservation(
                source_pid=int(raw_pid),
                source_image=str(details.get("source_image") or "")[:1024],
                target_image=str(details.get("target_image") or "")[:1024],
                granted_access=details.get("granted_access") or None,
                observed_at=_sysmon_utc(details.get("source_utc_time")),
                source_process_guid=guid[:64] if type(guid) is str else "",
                evidence_source="sysmon-native",
                evidence_digest=signature[:64] if type(signature) is str else "",
            ))
        return observations, loss


def _process_generation(info: dict) -> tuple[tuple[int, str, str] | None, bool]:
    try:
        pid = int(info.get("pid"))
    except (TypeError, ValueError):
        return None, False
    if pid <= 0:
        return None, False
    executable = str(info.get("exe") or info.get("name") or "").casefold()
    try:
        birth = float(info.get("create_time"))
    except (TypeError, ValueError):
        birth = float("nan")
    complete = math.isfinite(birth) and birth > 0
    token = f"{birth:.6f}" if complete else f"unknown:{executable}"
    return (pid, token, executable), complete


def _looks_like_lsass_dump(cmdline: str) -> str | None:
    """Return a short reason if the command line looks like LSASS dumping, else None."""
    cl = (cmdline or "").lower()
    if not cl:
        return None
    for tok in _DUMP_TOKENS:
        if tok in cl:
            return f"credential-dump token: {tok}"
    for sig in _DUMP_SIGNATURES:
        if all(part in cl for part in sig):
            # A flag must be a complete raw argument, not --max-cases or a
            # path fragment. This remains a semantic observation, not argv
            # execution/target proof; role-aware response checks stay separate.
            if "-ma" in sig and not re.search(r"(?<!\S)(?:-ma|\"-ma\"|'-ma')(?=\s|$)", cl):
                continue
            return "credential-dump pattern: " + " + ".join(sig)
    return None


def _argv(raw_cmdline: object) -> tuple[str, ...]:
    if not isinstance(raw_cmdline, (list, tuple)):
        return ()
    return tuple(
        str(value).strip().strip('"').casefold()
        for value in raw_cmdline
        if str(value).strip()
    )


def _exact_process_image(process_name: object, executable: object) -> str | None:
    raw = str(executable or "")
    if not raw or not os.path.isabs(raw):
        return None
    image_name = os.path.basename(raw).casefold()
    if image_name != os.path.basename(str(process_name or "")).casefold():
        return None
    return raw


def _trusted_system_image(executable: str, expected_name: str) -> bool:
    """Require the genuine signed System32 image before host escalation."""
    if os.name != "nt":
        return False
    try:
        from angerona.core.privilege import (
            _authenticode_valid,
            trusted_windows_directories,
        )

        _windows, system32 = trusted_windows_directories()
        image = os.path.realpath(executable)
        expected = os.path.realpath(str(system32 / expected_name))
        return os.path.normcase(image) == os.path.normcase(expected) and bool(
            _authenticode_valid(system32 / expected_name)
        )
    except Exception:
        return False


def _rundll32_targets_lsass(args: tuple[str, ...]) -> bool:
    if os.name != "nt" or len(args) < 2:
        return False
    try:
        from angerona.core.privilege import trusted_windows_directories

        _windows, system32 = trusted_windows_directories()
        canonical = os.path.normcase(os.path.realpath(str(system32 / "comsvcs.dll")))
        first = args[0].replace("/", "\\")
        combined_suffix = ",minidump"
        if first.endswith(combined_suffix):
            dll = first[:-len(combined_suffix)]
            pid_index = 1
        elif first.endswith(",") and args[1] == "minidump":
            dll = first[:-1]
            pid_index = 2
        else:
            return False
        if os.path.normcase(os.path.realpath(dll)) != canonical:
            return False
        target = args[pid_index]
    except (IndexError, OSError, RuntimeError, ValueError):
        return False
    if not target.isdecimal():
        return False
    try:
        return psutil is not None and psutil.Process(int(target)).name().casefold() == "lsass.exe"
    except Exception:
        return False


def _lsass_response_scope(
    process_name: object,
    executable: object,
    raw_cmdline: object,
) -> str | None:
    """Return ``process``/``host`` only for role-aware, unambiguous argv."""
    image = _exact_process_image(process_name, executable)
    args = _argv(raw_cmdline)
    if image is None or not args:
        return None
    name = os.path.basename(image).casefold()
    command_args = args[1:] if os.path.basename(args[0]).casefold() == name else args
    if name in {"procdump.exe", "procdump64.exe"}:
        try:
            target_index = command_args.index("-ma") + 1
            target = command_args[target_index].replace("/", "\\").rsplit("\\", 1)[-1]
        except (IndexError, ValueError):
            return None
        return "process" if target in {"lsass", "lsass.exe"} else None
    if name == "rundll32.exe" and _rundll32_targets_lsass(command_args):
        return (
            "host"
            if _trusted_system_image(image, "rundll32.exe")
            else "process"
        )
    if name in {"mimikatz.exe", "safetykatz.exe"} and any(
        value.startswith("sekurlsa::") for value in command_args
    ):
        return "process"
    return None


class LsassGuardModule(BaseModule):
    CODE = "CREDG"
    NAME = "LSASS Credential-Access Guard"
    name = "LSASS Credential-Access Guard"
    description = ("Detects LSASS credential-dumping (Mimikatz/procdump/comsvcs MiniDump, "
                   "T1003.001) by process command line + artifact signatures, and "
                   "handle requests to lsass.exe when Sysmon ProcessAccess telemetry "
                   "is live. Read-only.")
    category = "Detection"
    version = "1.14.0"

    _POLL = 3.0

    def __init__(self, process_access_provider: ProcessAccessProvider | None = None) -> None:
        super().__init__()
        self.state_lock = threading.Lock()
        self._alerted: set[tuple[int, str, str]] = set()
        self._detections = 0
        self._manager = None
        # Read-only evidence source. Replacing it changes what is observed,
        # never what the guard is allowed to do: handle requests stay alert-only.
        self._process_access_provider: ProcessAccessProvider = (
            process_access_provider
            if process_access_provider is not None
            else SysmonProcessAccessProvider(self)
        )
        self._access_alerted: OrderedDict[tuple[int, str, str], None] = OrderedDict()
        self._access_detections = 0
        self._access_coverage: dict[str, object] = {
            "provider": str(getattr(self._process_access_provider, "name", "unknown"))[:80],
            "status": "unknown",
            "reason": "not checked yet",
            "evidence_gap": False,
        }
        self._last_coverage = {
            "enumerated": 0,
            "readable": 0,
            "unreadable": 0,
            "identity_incomplete": 0,
            "skipped": 0,
            "enumeration_complete": False,
        }

    @property
    def state(self) -> str:
        return self.status

    @property
    def health_pct(self) -> int:
        return self.health

    def bind_manager(self, manager) -> None:
        """Let the default provider find the Sysmon Event Bridge; read-only."""
        self._manager = manager

    def coverage_snapshot(self) -> dict[str, dict[str, object]]:
        """Return current evidence coverage for UI/diagnostics."""
        return {
            "command_line": dict(self._last_coverage),
            "process_access": dict(self._access_coverage),
        }

    def _refresh_access_coverage(self) -> bool:
        """Record whether handle requests are observable; announce changes."""
        provider = self._process_access_provider
        try:
            live, reason = provider.availability()
            live, reason = live is True, str(reason)[:240]
        except Exception as exc:
            live, reason = False, f"provider error: {type(exc).__name__}"
        status = "available" if live else "unavailable"
        previous = self._access_coverage.get("status"), self._access_coverage.get("reason")
        self._access_coverage.update(status=status, reason=reason)
        if previous != (status, reason):
            if live:
                self.emit(
                    f"CREDG handle-request coverage active — {reason}.",
                    Severity.INFO,
                    finding_code="lsass.process_access.available",
                    disposition="health", coverage_state="available",
                    provider=self._access_coverage["provider"],
                    active_attack=False, response_authorized=False,
                    response_authority="observe-only",
                )
            else:
                self.emit(
                    f"CREDG handle-request coverage unavailable — {reason}. Only command-line "
                    "signatures are checked; a process that opens lsass.exe without "
                    "dump-tool words on its command line is not observed.",
                    Severity.LOW,
                    finding_code="lsass.process_access.unavailable",
                    disposition="health", coverage_state="unavailable",
                    provider=self._access_coverage["provider"],
                    active_attack=False, response_authorized=False,
                    response_authority="observe-only",
                )
        return live

    def _access_coverage_note(self) -> str:
        coverage = self._access_coverage
        if coverage.get("status") != "available":
            return (f"LSASS handle-request coverage UNAVAILABLE ({coverage.get('reason')}); "
                    "command-line signatures only")
        note = (f"handle requests observed via {coverage.get('reason')}; "
                f"{self._access_detections} LSASS handle request(s) flagged")
        if coverage.get("evidence_gap"):
            note += "; handle-request evidence gap in the last poll"
        return note

    def _inspect_process_access(self, processes: Sequence[dict]) -> None:
        """Report non-routine memory-read handle requests to lsass.exe.

        ``processes`` is the shared snapshot already taken for the command-line
        pass. It is used only to bind an observation to an exact live process
        generation; it never widens what counts as a handle request.
        """
        try:
            observations, loss = self._process_access_provider.poll()
        except Exception as exc:
            self._access_coverage["evidence_gap"] = True
            self.last_error = f"process-access provider: {type(exc).__name__}"
            return
        loss = bool(loss) or len(observations) > _MAX_ACCESS_OBSERVATIONS_PER_POLL
        self._access_coverage["evidence_gap"] = loss
        by_pid: dict[int, dict] = {}
        for info in processes:
            pid = info.get("pid")
            if type(pid) is int:
                by_pid[pid] = info
        for observation in list(observations)[-_MAX_ACCESS_OBSERVATIONS_PER_POLL:]:
            request = _lsass_access_request(observation)
            if request is None:
                continue
            pid, image, mask = request
            name = PureWindowsPath(image).name or image
            observed_at = _finite_positive(observation.observed_at)
            created = _finite_positive(observation.process_create_time)
            row = by_pid.get(pid)
            cmdline = None
            if row is not None and str(row.get("exe") or "").casefold() == image.casefold():
                born = _finite_positive(row.get("create_time"))
                # A process that is alive now and was born before the access
                # is the generation that held this PID when the access happened.
                if (created is None and born is not None and observed_at is not None
                        and born <= observed_at + _ACCESS_CLOCK_TOLERANCE_S):
                    created = born
                if created is not None and born == created:
                    try:
                        cmdline = " ".join(row.get("cmdline") or [])[:200]
                    except Exception:
                        cmdline = None
            guid = observation.source_process_guid
            guid = guid[:64] if type(guid) is str else ""
            token = guid or (f"{created:.6f}" if created is not None else "unknown")
            identity = (pid, token, image.casefold())
            if identity in self._access_alerted:
                continue
            self._access_alerted[identity] = None
            while len(self._access_alerted) > _MAX_ACCESS_ALERTED:
                self._access_alerted.popitem(last=False)
            self._access_detections += 1
            access = f"access 0x{mask:04x}" if mask is not None else "access mask unavailable"
            details: dict[str, object] = {
                "pid": pid, "name": name, "exe": image,
                "process_create_time": created,
                "process_identity": "exact" if created is not None else "unverified",
                "mitre": "T1003.001",
                "target_image": observation.target_image[:1024],
                "granted_access": f"0x{mask:04x}" if mask is not None else None,
                "evidence": "process-access",
                "evidence_provider": self._access_coverage["provider"],
                "evidence_source": str(observation.evidence_source or "")[:80],
                # A handle request is strong but not exclusive evidence:
                # security tools, crash handlers and debuggers also read LSASS.
                # It alerts; it never carries a process or host response contract.
                "active_attack": False,
                "disposition": "observation",
                "detector_policy": "lsass-handle-request-alert-only",
                "response_authorized": False,
            }
            if observed_at is not None:
                details["observed_at"] = observed_at
            if guid:
                details["source_process_guid"] = guid
            digest = observation.evidence_digest
            if type(digest) is str and digest:
                details["source_event_digest"] = digest[:64]
            if cmdline is not None:
                details["cmdline"] = cmdline
            self.emit(
                f"⚠ LSASS credential-access attempt: {name} (pid {pid}) — requested a "
                f"handle to lsass.exe ({access}). Possible credential theft.",
                Severity.CRITICAL, **details)

    def run(self) -> None:
        if psutil is None:
            self.set_health(50, "psutil unavailable — cannot inspect processes")
            self.emit("CREDG unavailable — psutil not present.", Severity.LOW)
            while not self.stopping:
                self.sleep(self._POLL)
            return
        self.emit("CREDG online — watching for LSASS credential-dumping.", Severity.INFO)
        while not self.stopping:
            try:
                # State the handle-request coverage before any finding so a
                # command-line-only session is never read as handle coverage.
                self._refresh_access_coverage()
                live: set[tuple[int, str, str]] = set()
                enumerated = 0
                readable = 0
                unreadable = 0
                identity_incomplete = 0
                snapshot = process_snapshot(max_age=1.5)
                for info in snapshot.processes:
                    enumerated += 1
                    identity, complete = _process_generation(info)
                    if identity is None:
                        identity_incomplete += 1
                        continue
                    live.add(identity)
                    identity_incomplete += int(not complete)
                    raw_cmdline = info.get("cmdline")
                    if raw_cmdline is None:
                        unreadable += 1
                        continue
                    try:
                        cmd = " ".join(raw_cmdline or [])
                    except Exception:
                        unreadable += 1
                        continue
                    readable += 1
                    if identity in self._alerted:
                        continue
                    reason = _looks_like_lsass_dump(cmd)
                    if reason:
                        self._alerted.add(identity)
                        self._detections += 1
                        pid = identity[0]
                        created = info.get("create_time")
                        response = {}
                        scope = _lsass_response_scope(
                            info.get("name"),
                            info.get("exe"),
                            raw_cmdline,
                        )
                        if scope:
                            response = process_response(
                                pid, created, escalate_host=scope == "host"
                            )
                        self.emit(
                            f"⚠ LSASS credential-access attempt: {info.get('name','?')} "
                            f"(pid {pid}) — {reason}. Possible credential theft.",
                            Severity.CRITICAL, pid=pid, name=info.get("name"),
                            exe=info.get("exe"),
                            process_create_time=created, mitre="T1003.001",
                            cmdline=cmd[:200], active_attack=bool(scope),
                            disposition="active" if scope else "observation",
                            detector_policy=(
                                "exact-tool-lsass-dump"
                                if scope
                                else "semantic-indicator-alert-only"
                            ),
                            **(response or {"response_authorized": False}))
                self._inspect_process_access(snapshot.processes)
                # Evict exact generations that exited. A new birth at the same
                # PID remains distinct even if PID continuity spans snapshots.
                # A partial enumeration is not evidence that a previously
                # observed generation exited. Preserve deduplication until a
                # complete inventory arrives, bounded even under repeated loss.
                if snapshot.enumeration_complete:
                    self._alerted &= live
                elif len(self._alerted) > 16_384:
                    self._alerted = live
                self._last_coverage = {
                    "enumerated": enumerated,
                    "readable": readable,
                    "unreadable": unreadable,
                    "identity_incomplete": identity_incomplete,
                    "skipped": snapshot.skipped,
                    "enumeration_complete": snapshot.enumeration_complete,
                }
                if not snapshot.enumeration_complete:
                    self.set_health(60, snapshot.error or "process collection incomplete")
                elif enumerated == 0:
                    self.set_health(60, "process enumeration returned no LSASS coverage")
                elif unreadable or identity_incomplete:
                    self.set_health(
                        70,
                        f"LSASS coverage incomplete: {readable}/{enumerated} command "
                        f"lines readable, {identity_incomplete} identity gap(s)",
                    )
                elif self._access_coverage.get("evidence_gap"):
                    self.set_health(
                        70,
                        "LSASS handle-request evidence gap: observations were lost "
                        f"before delivery; {self._access_coverage_note()}",
                    )
                else:
                    self.set_health(
                        100,
                        f"{readable}/{enumerated} process generations inspected; "
                        f"{self._detections} credential-dump attempt(s) seen; "
                        f"{self._access_coverage_note()}",
                    )
            except Exception as exc:
                self.last_error = str(exc)
                self.set_health(60, f"scan error: {exc}")
            self.sleep(self._POLL)

    def self_test(self) -> tuple[bool, str]:
        pos = _looks_like_lsass_dump(
            r'rundll32.exe C:\Windows\System32\comsvcs.dll, MiniDump 640 C:\lsass.dmp full')
        pos2 = _looks_like_lsass_dump("procdump64.exe -ma lsass.exe out.dmp")
        neg = _looks_like_lsass_dump(r"C:\Windows\explorer.exe")
        # Inert handle-request fixtures: no provider, process or handle is touched.
        lsass = r"C:\Windows\System32\lsass.exe"
        tool = r"C:\Users\Public\synthetic-self-test.exe"
        requested = _lsass_access_request(ProcessAccessObservation(
            0x7FFFFFF0, tool, lsass, granted_access=0x1410))
        no_read = _lsass_access_request(ProcessAccessObservation(
            0x7FFFFFF0, tool, lsass, granted_access=0x1000))
        other_target = _lsass_access_request(ProcessAccessObservation(
            0x7FFFFFF0, tool, r"C:\Windows\System32\notepad.exe", granted_access=0x1410))
        access_ok = requested is not None and no_read is None and other_target is None
        ok = bool(pos) and bool(pos2) and neg is None and access_ok
        return ok, ("LSASS-dump signature matcher verified (comsvcs+procdump flagged, "
                    "benign ignored); handle-request classifier verified with inert "
                    "fixtures (memory-read request flagged, query-only and non-LSASS "
                    "targets ignored)" if ok else
                    f"failed: comsvcs={pos} procdump={pos2} benign={neg} "
                    f"handle_request={requested} query_only={no_read} "
                    f"other_target={other_target}")


def register() -> LsassGuardModule:
    return LsassGuardModule()

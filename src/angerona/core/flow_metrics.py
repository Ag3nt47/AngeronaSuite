"""
core/flow_metrics.py — live metrics feed for the flow-visualization canvas.

Builds a small JSON snapshot of the running system (per architecture node) and
writes it to diagnostics/flow_metrics.json on a timer. flow_canvas.html fetches
that file and updates each node's metrics + turns a node red when it is in an
error/stopped state. Pure/derivable from live objects; best-effort, never raises.
"""
from __future__ import annotations

import json
import os
import stat
import threading
import time
from dataclasses import dataclass
from pathlib import Path

from angerona.core.data_paths import data_dir
from angerona.core.module_usage import enabled_module_items

_SENSOR_MODULES = {
    "Packet Sniffer", "ETW Core Listener", "File Integrity Monitor",
    "Process Monitor", "Network Monitor", "Network Protocol Deep Decoder",
}
_DETECT_MODULES = {
    "File Integrity Monitor", "Process Monitor", "Network Monitor",
    "Network Protocol Deep Decoder", "YARA Scanner", "Deception Engine",
    "API Patch / Anti-Blinding Detector",
}
_ATTACK_MODULES = {
    "Shark Attack", "Self-Attack Engine", "Red Team", "Adversarial Test",
    "MTTR Engine", "Evolution Engine",
}
_HARDEN_MODULES = {"Posture Hardening", "API Patch / Anti-Blinding Detector",
                   "Anti-Suspension Heartbeat", "Active Response SOAR"}

_hw_cache: dict | None = None
_AUDIT_READ_CHUNK = 64 * 1024
_AUDIT_GUARD_BYTES = 64


@dataclass(frozen=True)
class _AuditCount:
    path: str
    fingerprint: tuple[int, int, int, int]
    newlines: int
    last_byte: bytes
    head: bytes
    tail: bytes

    @property
    def count(self) -> int:
        # Binary file iteration also counts an unterminated final line.
        return self.newlines + int(self.last_byte not in (b"", b"\n"))


_audit_cache: _AuditCount | None = None
_audit_lock = threading.Lock()

# Numeric projections only. Missing samples stay distinct from observed zeros.
_RECORDER_COUNTS = ("queue_depth", "overflow_queue_depth", "admission_rejected")
_MAX_SAFE_INTEGER = (1 << 53) - 1  # Also representable on the web canvas.


def _valid_count(value: object) -> bool:
    return type(value) is int and 0 <= value <= _MAX_SAFE_INTEGER


def _pipeline(manager, bus) -> dict[str, int | None]:
    """Measure intake independently of history eviction or the refresh cadence."""
    try:
        ten, one, priority = bus.flow_counts()
        if (not all(_valid_count(n) for n in (ten, one, priority))
                or one > ten or priority > ten):
            raise ValueError("invalid publication counters")
    except Exception:
        ten = one = priority = None
    sample = {"events_10s": ten, "events_1s": one, "priority_10s": priority}
    try:
        view = manager.flow_recorder_status()
        recorder = {name: view[name] for name in _RECORDER_COUNTS}
        if not all(_valid_count(n) for n in recorder.values()):
            raise ValueError("invalid recorder counters")
    except Exception:
        recorder = dict.fromkeys(_RECORDER_COUNTS)
    return {**sample, **recorder}


def _audit_line_count(path) -> int:
    """Count an append-only display log without rereading its growing history.

    One bounded cache holds newline counts and small append guards, not log
    contents or an open descriptor. Rotation, truncation, same-size rewrites
    and changed guards trigger a recount. This is presentation only; metadata
    and guards must never be used to authenticate audit evidence.
    """
    global _audit_cache
    path = Path(path)
    identity = os.path.abspath(path)

    def fingerprint(info):
        return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns

    with _audit_lock:
        cached = _audit_cache
        fallback = 0
        try:
            info = path.stat()
            if not stat.S_ISREG(info.st_mode):
                return 0
            key = fingerprint(info)
            same_file = bool(cached and cached.path == identity
                             and cached.fingerprint[:2] == key[:2])
            fallback = cached.count if same_file else 0
            if same_file and cached.fingerprint == key:
                return cached.count
            with path.open("rb") as stream:
                if fingerprint(os.fstat(stream.fileno())) != key:
                    return cached.count if same_file else 0
                offset = newlines = 0
                last_byte = b""
                if same_file and key[2] > cached.fingerprint[2]:
                    previous_size = cached.fingerprint[2]
                    head = stream.read(len(cached.head))
                    stream.seek(previous_size - len(cached.tail))
                    tail = stream.read(len(cached.tail))
                    if head == cached.head and tail == cached.tail:
                        offset = previous_size
                        newlines = cached.newlines
                        last_byte = cached.last_byte
                stream.seek(offset)
                remaining = key[2] - offset
                while remaining:
                    chunk = stream.read(min(remaining, _AUDIT_READ_CHUNK))
                    if not chunk:
                        raise OSError("audit log changed during counting")
                    newlines += chunk.count(b"\n")
                    last_byte = chunk[-1:]
                    remaining -= len(chunk)
                stream.seek(0)
                head = stream.read(min(key[2], _AUDIT_GUARD_BYTES))
                stream.seek(max(0, key[2] - _AUDIT_GUARD_BYTES))
                tail = stream.read(min(key[2], _AUDIT_GUARD_BYTES))
                if (fingerprint(os.fstat(stream.fileno())) != key
                        or fingerprint(path.stat()) != key):
                    raise OSError("audit log changed during counting")
            _audit_cache = _AuditCount(identity, key, newlines, last_byte, head, tail)
            return _audit_cache.count
        except OSError:
            # Do not cache an unsuccessful read as current: the next refresh
            # must retry even if the file metadata has not changed again.
            return fallback


def _hw() -> dict:
    global _hw_cache
    if _hw_cache is None:
        try:
            from angerona.core import hw_profile
            _hw_cache = hw_profile.apply_profile()
        except Exception:
            _hw_cache = {"tier": "?", "model": "?", "max_batch_size": "?",
                         "num_ctx": "?", "vram_mb": None}
    return _hw_cache


def _running(manager, names) -> tuple[int, int]:
    have = [mod for name, mod in enabled_module_items(manager) if name in names]
    up = sum(1 for m in have if getattr(m, "status", "") == "running")
    return up, len(have)


def build_metrics(manager, bus, config) -> dict:
    """Return the six display nodes and independent bus and recorder counts."""
    now = time.time()
    pipeline = _pipeline(manager, bus)
    ten, one, priority = (pipeline[k] for k in ("events_10s", "events_1s", "priority_10s"))

    # Recent event details are used only for the existing threat label.
    try:
        from angerona.core.threat import threat_label
        threat, _ = threat_label(bus.recent(400))
    except Exception:
        threat = "?"
    hw = _hw()

    s_up,  s_tot  = _running(manager, _SENSOR_MODULES)
    d_up,  d_tot  = _running(manager, _DETECT_MODULES)
    h_up,  h_tot  = _running(manager, _HARDEN_MODULES)
    atk_up, atk_tot = _running(manager, _ATTACK_MODULES)
    run_total = sum(1 for _, m in enabled_module_items(manager)
                    if getattr(m, "status", "") == "running")

    # AI guardrail audit-log line count — only appended bytes are recounted.
    audit_n = _audit_line_count(
        data_dir() / "diagnostics" / "ai_security_audit.log")

    # UI not-responding watchdog
    ui_err = False
    try:
        nr = data_dir() / "diagnostics" / "not_responding.log"
        ui_err = nr.exists() and (now - nr.stat().st_mtime) < 30
    except Exception:
        pass

    def node(state, metrics):
        return {"state": "err" if state else "ok", "metrics": metrics}

    return {
        "schema_version": 2,
        "generated_at_epoch": now,
        "generated": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now)),
        "live":      True,
        "pipeline": pipeline,
        "nodes": {
            # ① CAPTURE
            "capture": node(s_up == 0, {
                "Events/sec": ten / 10 if ten is not None else "unavailable",
                "Last second": one if one is not None else "unavailable",
                "Sensors up":  f"{s_up}/{s_tot}",
            }),
            # ② DETECT
            "detect": node(False, {
                "Detectors up": f"{d_up}/{d_tot}",
                "High/critical per sec": priority / 10 if priority is not None else "unavailable",
                "Modules total": run_total,
            }),
            # ③ AI TRIAGE
            "triage": node(False, {
                "Audit events": audit_n,
                "Model":        getattr(config, "ollama_model", hw.get("model", "?")),
                "GPU tier":     hw.get("tier", "?"),
            }),
            # ④ RESPOND
            "respond": node(False, {
                "SOAR port": 8000,
                "Redacts":   "PII/keys/paths",
                "Gate":      "review-gated",
            }),
            # ⑤ ATTACK
            "attack": node(False, {
                "Red-team up": (f"{atk_up}/{atk_tot}" if atk_tot else "standby"),
                "Mode":        ("active" if atk_up else "idle"),
                "Trigger":     "F9 / operator",
            }),
            # ⑥ SELF-HARDEN
            "harden": node(ui_err, {
                "Threat level": threat,
                "Harden mods":  f"{h_up}/{h_tot}",
                "Watchdog":     "ALERT" if ui_err else "ok",
            }),
        },
    }


def write(manager, bus, config, path=None) -> None:
    try:
        if path is None:
            path = data_dir() / "diagnostics" / "flow_metrics.json"
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(build_metrics(manager, bus, config), default=str),
                        encoding="utf-8")
    except Exception:
        pass

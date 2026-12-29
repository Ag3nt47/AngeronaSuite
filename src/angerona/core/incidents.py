"""core/incidents.py — live alert-to-incident correlation.

The event stream is flat: hundreds of individual alerts, each meaningless on its
own. This correlator rolls related alerts into *incidents* — a burst of activity
close together in time — and scores each incident's risk, so the analyst (and the
AI) sees "one HIGH-risk incident spanning 4 modules" instead of 40 loose lines.

Design constraints:
  * O(1) per event — this runs on the bus's publish path (producer threads), so
    it must never do real work per event beyond a couple of comparisons.
  * Never raises into the producer (a bad subscriber must not crash a module).
  * Bounded memory — a deque of the most recent incidents only.

An event joins the current OPEN incident if it arrives within WINDOW seconds of
the incident's last activity; otherwise the open incident is closed and a new one
opens. Pure INFO/low-noise bookkeeping events are ignored so they can't inflate
a score or hold an incident open forever.
"""
from __future__ import annotations

import copy
import hashlib
import ipaddress
import json
import math
import re
import threading
import time
from collections import deque
from dataclasses import dataclass, field
from typing import Deque, Dict, List, Optional

from angerona.core.eventbus import Event, Severity

# Risk weight per severity — non-linear so one CRITICAL outweighs many INFOs.
_WEIGHT = {Severity.INFO: 0, Severity.LOW: 1, Severity.MEDIUM: 3,
           Severity.HIGH: 7, Severity.CRITICAL: 15}
# Modules whose chatter should never open or extend an incident.
_IGNORE_MODULES = {"Self-Test", "Status", "Console", "StatusReporter"}
_WINDOW_SECONDS = 120          # gap that ends an incident
_MAX_INCIDENTS = 200
_MAX_EVENTS_PER_INCIDENT = 60


@dataclass
class Incident:
    iid: str
    started: float
    last: float = 0.0
    max_severity: Severity = Severity.INFO
    score: int = 0
    status: str = "open"       # "open" | "closed"
    modules: set = field(default_factory=set)
    mitre: set = field(default_factory=set)
    count: int = 0
    events: List[tuple] = field(default_factory=list)   # (ts, module, sev, message)

    def risk_band(self) -> str:
        if self.score >= 60:
            return "CRITICAL"
        if self.score >= 30:
            return "HIGH"
        if self.score >= 12:
            return "MEDIUM"
        return "LOW"

    def as_dict(self) -> dict:
        return {"id": self.iid, "started": self.started, "last": self.last,
                "status": self.status, "score": self.score, "band": self.risk_band(),
                "max_severity": self.max_severity.label, "count": self.count,
                "modules": sorted(self.modules), "mitre": sorted(self.mitre)}


class IncidentCorrelator:
    def __init__(self, window_seconds: int = _WINDOW_SECONDS) -> None:
        self.window = window_seconds
        self._incidents: Deque[Incident] = deque(maxlen=_MAX_INCIDENTS)
        self._open: Optional[Incident] = None
        self._lock = threading.Lock()
        self._seq = 0

    # ── bus subscriber (hot path — keep it cheap) ────────────────────────────
    def on_event(self, event: Event) -> None:
        try:
            if event.module in _IGNORE_MODULES or event.severity < Severity.LOW:
                return
            now = event.ts or time.time()
            with self._lock:
                inc = self._open
                if inc is None or (now - inc.last) > self.window:
                    if inc is not None:
                        inc.status = "closed"
                    self._seq += 1
                    inc = Incident(iid=f"INC-{int(now)}-{self._seq:03d}", started=now)
                    self._open = inc
                    self._incidents.append(inc)
                inc.last = now
                inc.count += 1
                inc.modules.add(event.module)
                mid = (event.details or {}).get("mitre")
                if mid:
                    inc.mitre.add(str(mid))
                if event.severity > inc.max_severity:
                    inc.max_severity = event.severity
                # Score: severity weight + a small breadth bonus (distinct modules).
                inc.score = min(100, inc.score + _WEIGHT.get(event.severity, 0)
                                + (1 if len(inc.modules) > 1 else 0))
                if len(inc.events) < _MAX_EVENTS_PER_INCIDENT:
                    inc.events.append((now, event.module, int(event.severity), event.message))
        except Exception:
            # Must never crash a producer thread.
            pass

    # ── read API (GUI / console) ─────────────────────────────────────────────
    def incidents(self, limit: int = 20) -> List[Incident]:
        with self._lock:
            items = list(self._incidents)
        return items[::-1][:limit]

    def render(self, limit: int = 12) -> str:
        incs = self.incidents(limit)
        if not incs:
            return "No incidents correlated yet."
        out = [f"{'ID':<20} {'BAND':<9} {'SCORE':>5}  {'SEV':<9} {'#EV':>4}  MODULES",
               "-" * 78]
        for i in incs:
            when = time.strftime("%H:%M:%S", time.localtime(i.started))
            mods = ", ".join(sorted(i.modules))[:32]
            flag = "•" if i.status == "open" else " "
            out.append(f"{flag}{i.iid:<19} {i.risk_band():<9} {i.score:>5}  "
                       f"{i.max_severity.label:<9} {i.count:>4}  {mods}  [{when}]")
        return "\n".join(out)

    def detail(self, iid_fragment: str) -> str:
        with self._lock:
            match = next((i for i in reversed(self._incidents)
                          if iid_fragment.lower() in i.iid.lower()), None)
        if match is None:
            return f"no incident matching '{iid_fragment}'"
        lines = [f"{match.iid}  [{match.risk_band()} risk, score {match.score}, "
                 f"{match.status}]",
                 f"  span    : {time.strftime('%H:%M:%S', time.localtime(match.started))} "
                 f"→ {time.strftime('%H:%M:%S', time.localtime(match.last))}",
                 f"  modules : {', '.join(sorted(match.modules))}",
                 f"  mitre   : {', '.join(sorted(match.mitre)) or '—'}",
                 f"  events  : {match.count} (showing up to {_MAX_EVENTS_PER_INCIDENT})",
                 "  ── timeline ──"]
        for ts, mod, sev, msg in match.events:
            lines.append(f"    {time.strftime('%H:%M:%S', time.localtime(ts))} "
                         f"[{Severity(sev).label:<8}] {mod}: {msg}")
        return "\n".join(lines)


# ── multi-stage case rule ────────────────────────────────────────────────────
#
# Time adjacency alone never creates a case. The burst correlator above only
# groups alerts for an analyst's convenience. A *multi-stage case* is a much
# stricter, separately verified object that the breach-review controller may
# latch. Every lead must be a signed HIGH/CRITICAL active alert published by a
# registered built-in detector instance, and the group must satisfy every
# threshold below. A case is evidence for review: it authorizes no host action.
CASE_WINDOW_SECONDS = 120.0          # largest gap between consecutive leads
# A fourth 60-second callback takes three minutes to observe. Allow up to
# another minute for polling, for display on an existing case only.
CASE_BEACON_CONTEXT_SECONDS = 240.0
CASE_MIN_MODULES = 4                 # distinct detector modules
CASE_MIN_STAGES = 3                  # distinct ATT&CK tactics / attack stages
CASE_MIN_ACTIVE_MODULES = 3          # distinct modules whose leads are active alerts
CASE_MIN_CRITICAL = 1                # either this many CRITICAL leads ...
CASE_MIN_HIGH = 2                    # ... or this many HIGH-or-above leads
CASE_LEAD_MIN_SEVERITY = Severity.HIGH
CASE_LEAD_MAX_AGE_SECONDS = 30.0     # a lead must be fresh when it is admitted
CASE_MAX_LEADS = 16                  # bounded evidence per case
_CASE_TEXT_LIMIT = 400
_CASE_ID = re.compile(r"[0-9a-f]{32}\Z")
_SHA256 = re.compile(r"[0-9a-f]{64}\Z")
_TECHNIQUE = re.compile(r"T[0-9]{4}(?:\.[0-9]{3})?\Z")
# A supporting lead is a HIGH/CRITICAL alert-only observation from one of the
# reviewed (module, detector policy) pairs below. It can add its module and
# stage to a group that active alerts from CASE_MIN_ACTIVE_MODULES other
# modules already anchor; it can never anchor a case or meet the severity
# threshold, and it names a process target only with an exact live identity.
_SUPPORTING_POLICIES = frozenset({
    ("LSASS Credential-Access Guard", "lsass-handle-request-alert-only"),
})
# Response and review layers summarize other detectors; they are never leads.
_NON_LEAD_MODULES = frozenset({
    "Adversary Combat", "Active Response SOAR", "SOAR Automation",
    "Scan Center", "Automatic Scan",
})
# ATT&CK technique prefix -> tactic. A lead's own technique wins over the
# producer default below; an unmapped lead has no stage and is not a lead.
_TECHNIQUE_STAGE = {
    "T1566": "initial-access",
    "T1059": "execution", "T1203": "execution", "T1204": "execution", "T1047": "execution",
    "T1037": "persistence", "T1053": "persistence", "T1543": "persistence",
    "T1546": "persistence", "T1547": "persistence", "T1574": "persistence",
    "T1027": "defense-evasion", "T1055": "defense-evasion", "T1070": "defense-evasion",
    "T1218": "defense-evasion", "T1562": "defense-evasion",
    "T1003": "credential-access", "T1552": "credential-access",
    "T1555": "credential-access", "T1558": "credential-access",
    "T1021": "lateral-movement", "T1091": "lateral-movement",
    "T1071": "command-and-control", "T1090": "command-and-control",
    "T1095": "command-and-control", "T1105": "command-and-control",
    "T1568": "command-and-control", "T1572": "command-and-control",
    "T1041": "exfiltration", "T1048": "exfiltration", "T1567": "exfiltration",
    "T1485": "impact", "T1486": "impact", "T1490": "impact",
}
_MODULE_STAGE = {
    "Process Monitor": "execution",
    "ETW Real-Time Process Sensor": "execution",
    "AMSI Bridge": "execution",
    # Both observe the same dropped payload, so together they are one stage.
    "File Integrity Monitor": "payload-delivery",
    "YARA Scanner": "payload-delivery",
    "Persistence Sweep": "persistence",
    "Memory Injection Scanner": "defense-evasion",
    "LSASS Credential-Access Guard": "credential-access",
    "C2 Beacon Detector": "command-and-control",
    "Ransomware Heuristics": "impact",
    "Shadow-Copy / Recovery Tamper Guard": "impact",
}
_REMOTE_KEYS = ("remote_ip", "destination_ip", "dest_ip", "dst_ip", "remote", "ip", "raddr")
_BIRTH_KEYS = ("process_create_time", "pid_create_time", "create_time", "process_start_time")
_NAME_KEYS = ("name", "process_name")
_IMAGE_KEYS = ("exe", "image", "process_path")


def lead_technique(details) -> str:
    """Return the lead's own ATT&CK technique id, or '' when it names none."""
    if type(details) is not dict:
        return ""
    for key in ("mitre", "technique", "mitre_technique"):
        value = details.get(key)
        if type(value) is str and _TECHNIQUE.fullmatch(value.strip().upper()):
            return value.strip().upper()
    return ""


def lead_stage(module: str, technique: str = "") -> str:
    """Map one lead to an ATT&CK tactic / attack stage; '' means unmapped."""
    if technique:
        stage = _TECHNIQUE_STAGE.get(technique.split(".", 1)[0])
        if stage:
            return stage
    return _MODULE_STAGE.get(module, "")


@dataclass(frozen=True)
class CaseLead:
    """One verified alert. ``event`` is the detached signed original."""

    module: str
    severity: int
    message: str
    ts: float
    technique: str
    stage: str
    signature: str
    event: Event
    supporting: bool = False     # alert-only observation; see _SUPPORTING_POLICIES


@dataclass(frozen=True)
class CaseTargets:
    """Typed targets copied only from the leads' own details.

    ``processes`` are exact generations ``(pid, process_create_time, name)``,
    ``files`` are ``(path, observed_content_sha256)`` and ``remote_ips`` are
    literal addresses. Nothing is inferred from message text. A supporting
    lead contributes only a process, and only when its detector proved the
    exact live generation (``process_identity == "exact"``).
    """

    processes: tuple = ()
    files: tuple = ()
    remote_ips: tuple = ()


@dataclass(frozen=True)
class MultiStageCase:
    case_id: str
    opened_at: float
    leads: tuple
    targets: CaseTargets
    modules: tuple
    stages: tuple


@dataclass(frozen=True)
class VerifiedCase:
    """A re-verified case and the exact actions an operator may request.

    This is still not permission to mutate the host: operator approval,
    installed Protect authority, saved policy and the exact live target are
    checked again by the response worker.
    """

    case_id: str
    case: MultiStageCase
    authorized_actions: frozenset


def _event_signature(event: Event) -> str:
    return str(getattr(event, "hmac_sig", "") or getattr(event, "mesh_sig", "") or "")


def _lead_birth(details: dict):
    for key in _BIRTH_KEYS:
        value = details.get(key)
        if value in (None, ""):
            continue
        if type(value) in (int, float) and math.isfinite(value) and value > 0:
            return float(value)
        return None      # A malformed birth time is unknown, never a target.
    return None


def _lead_name(details: dict) -> str:
    for key in _NAME_KEYS:
        value = details.get(key)
        if type(value) is str and value.strip():
            return " ".join(value.split())[:120]
    for key in _IMAGE_KEYS:
        value = details.get(key)
        if type(value) is str and value.strip():
            return value.replace("\\", "/").rsplit("/", 1)[-1][:120]
    return ""


def lead_remote_ips(details) -> tuple:
    """Literal peer addresses named by one lead (``host:port`` is accepted)."""
    found = []
    if type(details) is not dict:
        return ()
    for key in _REMOTE_KEYS:
        raw = details.get(key)
        if type(raw) is not str or not raw.strip():
            continue
        value = raw.strip()
        candidates = [value.strip("[]")]
        if value.startswith("[") and "]:" in value:
            candidates.append(value[1:value.index("]:")])
        elif value.count(":") == 1:
            candidates.append(value.rsplit(":", 1)[0])
        for candidate in candidates:
            try:
                address = str(ipaddress.ip_address(candidate))
            except ValueError:
                continue
            if address not in found:
                found.append(address)
            break
    return tuple(found)


def harvest_targets(leads) -> CaseTargets:
    """Collect exact response targets from the leads' own details only."""
    processes, files, remotes, conflicted = [], [], [], set()
    for lead in leads:
        details = lead.event.details if type(lead.event.details) is dict else {}
        pid = details.get("pid")
        birth = _lead_birth(details)
        if (type(pid) is int and 0 < pid <= 0xFFFFFFFF and birth is not None
                and (not lead.supporting or details.get("process_identity") == "exact")):
            if not any(row[0] == pid and abs(row[1] - birth) <= 0.001 for row in processes):
                processes.append((pid, birth, _lead_name(details)))
        if lead.supporting:
            continue     # No file or network target from an alert-only observation.
        path = details.get("path")
        digest = details.get("observed_content_sha256")
        if (type(path) is str and 0 < len(path) <= 1024 and "\x00" not in path
                and type(digest) is str and _SHA256.fullmatch(digest)):
            if path in conflicted:
                pass
            elif not any(row[0] == path for row in files):
                files.append((path, digest))
            elif (path, digest) not in files:
                # Two leads disagree about one path's bytes: neither is exact.
                conflicted.add(path)
                files = [row for row in files if row[0] != path]
        for address in lead_remote_ips(details):
            if address not in remotes:
                remotes.append(address)
    return CaseTargets(tuple(processes[:16]), tuple(files[:16]), tuple(remotes[:16]))


def case_qualifies(leads) -> tuple:
    """Apply the documented thresholds. Returns ``(qualifies, reason)``."""
    leads = tuple(leads)
    if not leads or len(leads) > CASE_MAX_LEADS:
        return False, "no bounded lead group"
    ordered = sorted(lead.ts for lead in leads)
    if any(later - earlier > CASE_WINDOW_SECONDS for earlier, later in zip(ordered, ordered[1:])):
        return False, "leads are not within one correlation window"
    if any(lead.severity < int(CASE_LEAD_MIN_SEVERITY) or not lead.stage for lead in leads):
        return False, "a lead is below the severity floor or has no attack stage"
    modules = {lead.module for lead in leads}
    if len(modules) < CASE_MIN_MODULES:
        return False, f"fewer than {CASE_MIN_MODULES} distinct detector modules"
    # Alert-only observations may complete a group; they never anchor one.
    active = [lead for lead in leads if not lead.supporting]
    if len({lead.module for lead in active}) < CASE_MIN_ACTIVE_MODULES:
        return False, f"fewer than {CASE_MIN_ACTIVE_MODULES} detector modules with active alerts"
    critical = sum(1 for lead in active if lead.severity >= int(Severity.CRITICAL))
    high = sum(1 for lead in active if lead.severity >= int(Severity.HIGH))
    if critical < CASE_MIN_CRITICAL and high < CASE_MIN_HIGH:
        return False, "severity threshold not met"
    if len({lead.stage for lead in leads}) < CASE_MIN_STAGES:
        return False, f"fewer than {CASE_MIN_STAGES} distinct attack stages"
    return True, "multi-stage case"


def case_identity(leads) -> str:
    """Stable id: bound to the earliest lead, so later leads never rename it."""
    anchor = leads[0]
    raw = json.dumps({"module": anchor.module, "signature": anchor.signature, "ts": anchor.ts},
                     sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")
    return hashlib.sha256(b"angerona-multistage-case-v1\0" + raw).hexdigest()[:32]


def late_beacon_matches(case: MultiStageCase, lead: CaseLead) -> bool:
    """Match a freshly admitted beacon to an existing case for review only.

    A later alert cannot open a case, bridge a gap in the grouping rule or
    supply a response target via this path. Require the exact generation
    already identified by a supporting LSASS handle request. Never round the
    birth time or infer the process from the alert text.
    """
    if (lead.module != "C2 Beacon Detector" or lead.supporting
            or lead.technique not in {"T1071", "T1071.001"}
            or not 0 < len(case.leads) < CASE_MAX_LEADS
            or lead.ts - max(row.ts for row in case.leads) <= CASE_WINDOW_SECONDS):
        return False
    details = lead.event.details
    pid, born, name = (details.get(key) for key in ("pid", "process_create_time", "name"))
    interval = details.get("interval_s")
    if (details.get("detector_policy") != "cadence-plus-threat-intel"
            or details.get("threat_intel_corroborated") is not True
            or details.get("active_attack") is not True or not lead_remote_ips(details)
            or type(interval) not in (float, int) or not 3 <= interval <= 3600
            or type(pid) is not int or not 0 < pid <= 0xFFFFFFFF
            or type(born) not in (float, int) or not 0 < born <= lead.ts
            or type(name) is not str or name.strip() in {"", "?"}):
        return False
    for source in case.leads:
        if (not source.supporting or source.module != "LSASS Credential-Access Guard"
                or lead.ts - source.ts > CASE_BEACON_CONTEXT_SECONDS):
            continue
        observed = source.event.details
        if (type(observed) is dict and observed.get("process_identity") == "exact"
                and type(observed.get("pid")) is int and observed["pid"] == pid
                and type(observed.get("process_create_time")) in (float, int)
                and observed["process_create_time"] == born <= source.ts
                and type(observed.get("name")) is str
                and observed["name"].casefold() == name.casefold()):
            return True
    return False


def _builtin_detector(modules, name):
    """Return the registered built-in detector instance for ``name``, or None."""
    from angerona.core.module_base import BaseModule

    producer = modules.get(name) if isinstance(modules, dict) else None
    if (name in _NON_LEAD_MODULES or not isinstance(producer, BaseModule)
            or producer.name != name
            or not type(producer).__module__.startswith("angerona.modules.")
            or type(producer).__module__ == "angerona.modules.adversary_combat"
            or getattr(producer, "_angerona_origin", None) != "builtin"):
        return None
    return producer


def _detector_receipt_ok(producer, event) -> bool:
    """Consult the detector's own retained-observation verifier, if it has one.

    A bus signature identifies a ledger entry, not the code path that produced
    it. Detectors that retain per-observation receipts (for example the YARA
    scanner) must still vouch for the exact event; a generic ``emit`` from the
    same module, or a receipt from an earlier detector generation, is refused.
    """
    verifier = getattr(producer, "verify_detection_event", None)
    if not callable(verifier):
        return True
    try:
        return verifier(event) is True
    except Exception:
        return False


def _lead_role(event) -> str:
    """Return ``"active"``, ``"supporting"`` or ``""`` (not a lead)."""
    from angerona.core.eventbus import is_remote_observe_only
    from angerona.core.threat import event_disposition

    if (type(event) is not Event or type(event.severity) is not Severity
            or event.severity < CASE_LEAD_MIN_SEVERITY or type(event.module) is not str
            or type(event.message) is not str or type(event.details) is not dict
            or type(event.ts) not in (int, float) or not math.isfinite(event.ts)
            or not _event_signature(event)):
        return ""
    details = event.details
    if is_remote_observe_only(event) or details.get("observation_only") is True:
        return ""
    if any(details.get(key) for key in ("practice", "training", "simulated", "synthetic", "imported")):
        return ""
    disposition = event_disposition(event)
    if disposition == "active":
        return "active"
    if (disposition == "observation"
            and (event.module, details.get("detector_policy")) in _SUPPORTING_POLICIES):
        return "supporting"
    return ""


def make_lead(event: Event) -> CaseLead | None:
    """Project one signed event into a lead, or None when it has no stage."""
    role = _lead_role(event)
    if not role:
        return None
    technique = lead_technique(event.details)
    stage = lead_stage(event.module, technique)
    if not stage:
        return None
    return CaseLead(event.module, int(event.severity), " ".join(event.message.split())[:_CASE_TEXT_LIMIT],
                    float(event.ts), technique, stage, _event_signature(event), copy.deepcopy(event),
                    role == "supporting")


def verified_case_lead(bus, manager, revision: int, event: Event, *, now=None) -> CaseLead | None:
    """Admit one fresh priority-lane publication from a live built-in detector.

    ``revision`` is the bus's own priority-lane revision for this exact event
    object. Provenance comes from the bus (the publishing module instance or a
    live mesh receipt), never from the module name written in the event.
    """
    try:
        lead = make_lead(event)
        if lead is None or not getattr(bus, "integrity_enabled", False):
            return None
        age = (time.time() if now is None else now) - event.ts
        if not -1 <= age <= CASE_LEAD_MAX_AGE_SECONDS:
            return None
        producer = _builtin_detector(getattr(manager, "modules", None), event.module)
        if (producer is None or getattr(producer, "_bus", None) is not bus
                or getattr(producer, "status", "") != "running"):
            return None
        if (bus.verified_local_alert(revision, event, producer) is not True
                or not _detector_receipt_ok(producer, event)):
            return None
        return lead
    except Exception:
        return None      # Unverifiable evidence is simply not a lead.


def verify_case(case, bus, modules) -> VerifiedCase | None:
    """Re-verify a retained case before any operator-requested response.

    Every lead's signature is checked again on the live bus, every producer
    must still be a registered built-in detector, and the rule, identity and
    targets are recomputed from the signed originals. Age is deliberately not
    a criterion here: the caller must re-validate each exact live target.
    """
    try:
        if (type(case) is not MultiStageCase or type(case.leads) is not tuple
                or not 0 < len(case.leads) <= CASE_MAX_LEADS
                or type(case.case_id) is not str or not _CASE_ID.fullmatch(case.case_id)
                or not getattr(bus, "integrity_enabled", False)):
            return None
        rebuilt = []
        for lead in case.leads:
            if type(lead) is not CaseLead or bus.verify(lead.event) is not True:
                return None
            current = make_lead(lead.event)
            producer = _builtin_detector(modules, lead.module)
            if (current is None or producer is None or not _detector_receipt_ok(producer, lead.event)
                    or (current.module, current.severity, current.ts, current.signature, current.stage,
                        current.supporting)
                    != (lead.module, lead.severity, lead.ts, lead.signature, lead.stage, lead.supporting)):
                return None
            rebuilt.append(current)
        if (len({lead.signature for lead in rebuilt}) != len(rebuilt)
                or not case_qualifies(rebuilt)[0] or case_identity(rebuilt) != case.case_id):
            return None
        targets = harvest_targets(rebuilt)
        if targets != case.targets:
            return None
        actions = {"isolate_host"}
        if targets.processes:
            actions.add("terminate_process")
        if targets.files:
            actions.add("quarantine_file")
        return VerifiedCase(case.case_id, case, frozenset(actions))
    except Exception:
        return None


class MultiStageCaseBuilder:
    """Group already-verified leads; emit a case only when the rule is met.

    The caller owns provenance (:func:`verified_case_lead`). This class owns
    only the documented grouping rule and bounded memory, and performs no I/O.
    """

    def __init__(self) -> None:
        self._recent: Deque[CaseLead] = deque(maxlen=CASE_MAX_LEADS * 4)
        self._open: Optional[MultiStageCase] = None
        self._seen: Deque[str] = deque(maxlen=256)

    def add(self, lead: CaseLead) -> Optional[MultiStageCase]:
        """Record one lead. Returns the new or extended case, else None."""
        if type(lead) is not CaseLead or lead.signature in self._seen:
            return None
        self._seen.append(lead.signature)
        current = self._open
        if current is not None:
            if abs(lead.ts - current.leads[-1].ts) <= CASE_WINDOW_SECONDS:
                if len(current.leads) >= CASE_MAX_LEADS:
                    return None
                leads = (*current.leads, lead)
                self._open = MultiStageCase(
                    current.case_id, current.opened_at, leads, harvest_targets(leads),
                    tuple(sorted({item.module for item in leads})),
                    tuple(sorted({item.stage for item in leads})))
                return self._open
            self._open = None
        while self._recent and lead.ts - self._recent[0].ts > CASE_WINDOW_SECONDS * CASE_MAX_LEADS:
            self._recent.popleft()
        self._recent.append(lead)
        # Keep only the trailing run whose consecutive gaps fit the window.
        ordered = sorted(self._recent, key=lambda item: item.ts)
        run = [ordered[-1]]
        for earlier in reversed(ordered[:-1]):
            if run[0].ts - earlier.ts > CASE_WINDOW_SECONDS:
                break
            run.insert(0, earlier)
        run = run[-CASE_MAX_LEADS:]
        if not case_qualifies(run)[0]:
            return None
        leads = tuple(run)
        self._recent.clear()
        self._open = MultiStageCase(
            case_identity(leads), lead.ts, leads, harvest_targets(leads),
            tuple(sorted({item.module for item in leads})),
            tuple(sorted({item.stage for item in leads})))
        return self._open


# ── process-wide singleton (app.py subscribes it; console/GUI read it) ───────
_CORRELATOR: Optional[IncidentCorrelator] = None


def get_correlator() -> IncidentCorrelator:
    global _CORRELATOR
    if _CORRELATOR is None:
        _CORRELATOR = IncidentCorrelator()
    return _CORRELATOR

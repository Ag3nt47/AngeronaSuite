"""First-party breach presentation contracts; display state grants no authority."""
from __future__ import annotations

from dataclasses import dataclass, replace
from collections import OrderedDict
import copy
import hashlib
import hmac
import json
import math
import os
import queue
import re
import secrets
import sys
import threading
import time
from pathlib import Path

from angerona.core import incidents as _case_rule
from angerona.core.eventbus import Event, Severity, is_remote_observe_only
from angerona.core.threat import event_disposition

_CASE = re.compile(r"[0-9a-f]{32}\Z")
_HASH = re.compile(r"[0-9a-f]{64}\Z")
_ACTION_ID = re.compile(r"act-[0-9a-f]{16}\Z")
_ACTIONS = frozenset({"investigate", "trace", "isolate", "kill", "patch", "lift_lockdown", "review_resolved"})

# Operator response rows for a correlated case. The first five strings are the
# SOAR Queue's own status vocabulary (gui/pages.py keeps identical constants).
ROW_PENDING = "PENDING REVIEW"
ROW_APPROVED = "APPROVED — execution required"
ROW_DISMISSED = "DISMISSED — no host action taken"
ROW_SUBMITTED = "SUBMITTED — Adversary Combat receipt pending"
ROW_EXECUTED = "EXECUTED — verified Adversary Combat receipt"
ROW_HELD = "HELD — "
ROW_LIFTED = "LIFTED — verified managed-rule removal"
ROW_FAILED = "FAILED — "
ROW_KINDS = ("kill_process", "isolate_host", "quarantine_file")
_ROW_ACTION = {"kill_process": "kill", "isolate_host": "isolate", "quarantine_file": "quarantine"}
_ROW_OPERATIONS = frozenset({"approve", "execute", "dismiss"})
_ISOLATION_SCOPE = "Ethernet · Wi-Fi · other interfaces; IPv4 / IPv6 · inbound and outbound"
_RECOVERED_REASON = ("Saved case evidence is display-only after a restart; a fresh detection is "
                     "required before a new host action. No host action taken.")
_NO_AUTHORITY_NOTICE = ("Displaying a breach grants no response authority. Every host action needs "
                        "typed evidence with an exact target, saved policy, operator approval and "
                        "installed Protect authority.")
_CASE_RULE_TEXT = (f"At least {_case_rule.CASE_MIN_MODULES} detector modules and {_case_rule.CASE_MIN_STAGES} "
                   f"attack stages, with {_case_rule.CASE_MIN_CRITICAL} Critical or {_case_rule.CASE_MIN_HIGH} High "
                   "signed leads from registered built-in detectors, no more than "
                   f"{_case_rule.CASE_WINDOW_SECONDS:g} s apart. Active alerts from at least "
                   f"{_case_rule.CASE_MIN_ACTIVE_MODULES} modules must anchor the group; a reviewed alert-only "
                   "observation may add its module and stage but never anchors a case.")
_STORE_NAME = "breach_cases.json"
_STORE_CONTEXT = b"angerona-breach-case-store-v1"
_STORE_MAX_BYTES = 4 * 1024 * 1024
_TIMELINE_LIMIT = 64
_REVIEWED_LIMIT = 256


@dataclass(frozen=True)
class BreachActionAvailability:
    action: str
    enabled: bool
    reason: str = ""
    confirmation_required: bool = True


@dataclass(frozen=True)
class BreachDisplaySnapshot:
    active: bool = False
    state: str = "monitoring"
    summary: str = ""
    case_id: str = ""
    containment_state: str = "not-requested"
    sequence: int = 0
    details: tuple[tuple[str, str], ...] = ()
    actions: tuple[BreachActionAvailability, ...] = ()
    # Ordered after-action timeline ``(local time, entry)`` and the read-only
    # process/network trace ``(subject, context)`` of a correlated case.
    timeline: tuple[tuple[str, str], ...] = ()
    trace: tuple[tuple[str, str], ...] = ()


@dataclass(frozen=True)
class VerifiedBreachEvidence:
    """A bounded native observation, not a permission to mutate the host."""

    case_id: str
    event: Event
    authorized_actions: frozenset[str]


class _ReviewBudget:
    """Bound one receipt-review pass and immediately honor controller STOP."""

    def __init__(self, stop):
        self._stop = stop
        self._deadline = time.monotonic() + 3.0

    def is_set(self):
        return self._stop.is_set() or time.monotonic() >= self._deadline


def _bounded_tree(value, *, budget=65536) -> bool:
    pending = [(value, 0)]
    visited = 0
    while pending:
        item, depth = pending.pop()
        visited += 1
        if visited > 512 or depth > 8:
            return False
        if type(item) is str:
            budget -= len(item) * 4
        elif type(item) in (int, float):
            if type(item) is float and not math.isfinite(item):
                return False
            budget -= 32
        elif item is None or type(item) is bool:
            budget -= 8
        elif type(item) is dict:
            if len(item) > 64 or any(type(key) is not str for key in item):
                return False
            pending.extend((key, depth + 1) for key in item)
            pending.extend((part, depth + 1) for part in item.values())
        elif type(item) in (tuple, list):
            if len(item) > 128:
                return False
            pending.extend((part, depth + 1) for part in item)
        else:
            return False
        if budget < 0:
            return False
    return True


def _plain(value, limit=512) -> str:
    text = value if type(value) is str else ""
    text = " ".join(text.split())[:limit]
    return re.sub(r"(?i)(?:\bBearer\s+\S+|\b(?:password|secret|token|api[_-]?key)\s*[=:]\s*\S+)",
                  "[redacted]", text)


def verified_breach(event, bus, modules, *, now=None, require_fresh=True) -> VerifiedBreachEvidence | None:
    """Authenticate a live, explicitly actionable native detector observation.

    Severity alone, imported tool results and an unarmed bus never establish a
    breach. Explicit producer uncertainty remains uncertainty, including the
    SpywareGuard single-rule records that publish ``spyware_confirmed=False``.
    """
    from angerona.core.module_base import BaseModule
    from angerona.modules.adversary_combat import AdversaryCombat

    if type(event) is not Event or not isinstance(modules, dict):
        return None
    # Archived HMAC integrity does not prove a live producer identity. The
    # manager-issued mesh receipt also binds the current admitted generation.
    if not getattr(bus, "integrity_enabled", False) or not getattr(bus, "mesh_required", False):
        return None
    try:
        if not _bounded_tree(event.details):
            return None
        producer = modules.get(event.module)
        if (not isinstance(producer, BaseModule) or producer.name != event.module
                or not type(producer).__module__.startswith("angerona.modules.")
                or type(producer).__module__ == "angerona.modules.adversary_combat"):
            return None
        if bus.verify(event) is not True:
            return None
        if is_remote_observe_only(event) or event_disposition(event) != "active":
            return None
        if type(event.ts) not in (int, float) or not math.isfinite(event.ts):
            return None
        age = (time.time() if now is None else now) - event.ts
        if require_fresh and not -1 <= age <= 30:
            return None
        details = event.details
        # event_disposition retains legacy severity fallbacks for dashboards.
        # A breach latch requires the producer's explicit active evidence.
        if details.get("active_attack") is not True and details.get("active_exploitation") is not True:
            return None
        if any(details.get(key) is False for key in ("breach_confirmed", "malware_confirmed", "spyware_confirmed")):
            return None
        if details.get("observation_only") is True:
            return None
        actions = AdversaryCombat._response_actions(event)
        if not actions or event.severity < Severity.HIGH:
            return None
        exact_hash = details.get("observed_content_sha256")
        evidence = details.get("evidence")
        matched_hash = details.get("matched_sha256")
        if type(evidence) is dict and evidence.get("indicator_kind") == "sha256":
            matched_hash = evidence.get("indicator")
        hash_confirmed = bool(type(exact_hash) is str and _HASH.fullmatch(exact_hash)
                              and exact_hash == matched_hash)
        if event.severity < Severity.CRITICAL and not hash_confirmed:
            return None
        contract = details["response_contract"]
        kind = details.get("finding_code") or details.get("kind") or details.get("event_type")
        if type(kind) is not str or not 1 <= len(kind) <= 100:
            return None
        report_id = details.get("report_id")
        if report_id is not None and (type(report_id) is not str
                or not re.fullmatch(r"[A-Za-z0-9_.:-]{1,128}", report_id)):
            return None
        # Host-only findings need an incident identifier. Otherwise lifting one
        # divergence would permanently suppress every later divergence case.
        has_subject = (bool(report_id)
                       or any(type(value) is str and _HASH.fullmatch(value)
                              for value in (exact_hash, matched_hash))
                       or bool(type(details.get("path")) is str and details["path"])
                       or (type(details.get("pid")) is int and details["pid"] > 0
                           and type(details.get("process_create_time")) in (int, float)
                           and math.isfinite(details["process_create_time"])
                           and details["process_create_time"] > 0)
                       or any(key != "host" and value for key, value in contract["targets"].items()))
        if not has_subject:
            return None
        # Stable identities retain the original process/file case contract;
        # report identifiers additionally bind successive host-only incidents.
        identity = {"producer": event.module, "kind": kind,
                    "targets": contract["targets"], "observed_sha256": exact_hash,
                    "matched_sha256": matched_hash, "path": details.get("path"),
                    "pid": details.get("pid"), "process_create_time": details.get("process_create_time")}
        if report_id is not None:
            identity["report_id"] = report_id
        raw = json.dumps(identity, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()
        case_id = hashlib.sha256(b"angerona-confirmed-breach-v1\0" + raw).hexdigest()[:32]
        return VerifiedBreachEvidence(case_id, copy.deepcopy(event), actions)
    except (ValueError, TypeError, AttributeError, RecursionError, OverflowError, RuntimeError):
        return None


def _stamp(value, pattern="%Y-%m-%d %H:%M:%S") -> str:
    try:
        return time.strftime(pattern, time.localtime(float(value)))
    except (TypeError, ValueError, OverflowError, OSError):
        return "unknown time"


def response_row_id(case_id: str, kind: str) -> str:
    """Stable queue identity for one case response row."""
    return hashlib.sha256(f"angerona-case-row-v1\0{case_id}\0{kind}".encode()).hexdigest()[:32]


def _applied_receipt(action, result):
    """Only a completed effect can contribute a receipt to a case row."""
    action_id = result.get("action_id")
    if (result.get("state") != "applied" or type(action_id) is not str
            or not _ACTION_ID.fullmatch(action_id)
            or (action == "isolate" and result.get("scope_verified") is not True)):
        return ""
    return action_id


def _receipt_name(target):
    label = target.get("receipt")
    return f"{label} ({target['action_id']})" if label else target["action_id"]


def _receipt_text(row):
    names = [_receipt_name(item) for item in row["targets"] if item.get("action_id")]
    return (" · receipt " + ", ".join(names) + " · journaled") if names else ""


def _row_summary(row):
    """Use controller state alone, never a label, path, reason or receipt text."""
    status = row["status"]
    if status.startswith(ROW_EXECUTED):
        states = {target["state"] for target in row["targets"]}
        if "restored" in states:
            return "Restored" if states == {"restored"} else "Partly restored"
        return "Executed" if states == {"applied"} else "Partial"
    for prefix, summary in ((ROW_PENDING, "Pending"), (ROW_SUBMITTED, "Submitted"),
                            (ROW_APPROVED, "Approved"), (ROW_DISMISSED, "Dismissed"),
                            (ROW_HELD, "Held"), (ROW_LIFTED, "Lifted"), (ROW_FAILED, "Failed")):
        if status.startswith(prefix):
            return summary
    return "Unverified"


class _CaseStore:
    """Authenticated, bounded case and review persistence in the app data dir.

    The document carries an HMAC-SHA256 made with a purpose-separated key
    derived from the per-install event-bus authority, as the Combat action
    journal's is. It holds presentation and review state only: nothing read
    back from it can authorize a host action.
    """

    def __init__(self, manager, bus):
        self._manager = manager
        self._bus = bus

    def _path(self):
        root = getattr(getattr(self._manager, "config", None), "data_dir", None)
        return Path(root) / _STORE_NAME if isinstance(root, (str, os.PathLike)) else None

    def _key(self):
        key = getattr(getattr(self._bus, "_authority", None), "_key", None)
        if type(key) is not bytes or len(key) < 32:
            return None
        return hmac.new(key, _STORE_CONTEXT, hashlib.sha256).digest()

    @staticmethod
    def _canonical(payload) -> bytes:
        return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
                          allow_nan=False).encode("ascii")

    def load(self):
        """Return ``(state, payload)``: ok, missing, unavailable or invalid."""
        path, key = self._path(), self._key()
        if path is None or key is None:
            return "unavailable", None
        try:
            size = path.stat().st_size
        except FileNotFoundError:
            return "missing", None
        except OSError:
            return "invalid", None
        try:
            if size > _STORE_MAX_BYTES:
                raise ValueError("store exceeds its bound")
            document = json.loads(path.read_bytes().decode("utf-8"))
            if (type(document) is not dict or set(document) != {"version", "hmac", "payload"}
                    or document["version"] != 1 or type(document["hmac"]) is not str
                    or type(document["payload"]) is not dict):
                raise ValueError("store shape")
            expected = hmac.new(key, self._canonical(document["payload"]), hashlib.sha256).hexdigest()
            if not hmac.compare_digest(expected, document["hmac"]):
                raise ValueError("store authentication")
            return "ok", document["payload"]
        except (OSError, UnicodeError, ValueError, TypeError, RecursionError):
            return "invalid", None

    def set_aside(self) -> None:
        """Retain an unauthenticated document for review instead of erasing it."""
        path = self._path()
        try:
            os.replace(path, path.with_name("breach_cases.unverified.json"))
        except (OSError, AttributeError, TypeError):
            pass

    def save(self, payload) -> bool:
        path, key = self._path(), self._key()
        if path is None or key is None:
            return False
        try:
            signature = hmac.new(key, self._canonical(payload), hashlib.sha256).hexdigest()
            encoded = self._canonical({"version": 1, "hmac": signature, "payload": payload})
            if len(encoded) > _STORE_MAX_BYTES:
                return False
            path.parent.mkdir(parents=True, exist_ok=True)
            temp = path.with_name(f"{path.name}.{os.getpid()}.{secrets.token_hex(8)}.tmp")
            try:
                with open(temp, "xb") as handle:
                    handle.write(encoded)
                    handle.flush()
                    os.fsync(handle.fileno())
                os.replace(temp, path)
            finally:
                try:
                    temp.unlink()
                except OSError:
                    pass  # Normally already moved into place.
            return True
        except (OSError, ValueError, TypeError):
            return False


def protect_authority() -> tuple[bool, str]:
    """Observe existing installed authority; this function never requests UAC."""
    if os.name != "nt":
        return False, "An accepted native host-lockdown adapter is unavailable on this platform."
    if not getattr(sys, "frozen", False):
        return False, "Source Observe mode cannot authorize host network or process mutation."
    try:
        from angerona.core.privilege import is_admin
        from angerona.core.windows_package_identity import verify_current_msix_authority
        if not is_admin() or not verify_current_msix_authority().trusted:
            return False, "Verified installed Protect and Administrator authority are required."
        return True, "Installed Protect and Administrator authority verified."
    except Exception:
        return False, "Installed response authority could not be verified."


class BreachStateController:
    """One bounded evidence worker; snapshots and action admission are memory-only.

    Correlated multi-stage cases and every review decision are additionally
    saved to an authenticated store so a restart keeps an unreviewed case
    latched. Saved state is never response authority.
    """

    def __init__(self, manager, *, start=True, clock=time.time):
        self.manager = manager
        self._clock = clock
        self._bus = getattr(manager, "bus", getattr(manager, "_bus", None))
        self._lock = threading.RLock()
        self._stop = threading.Event()
        self._events = queue.Queue(maxsize=64)
        self._requests = queue.Queue(maxsize=16)
        self._cases = OrderedDict()
        self._active_case = ""
        self._published_cases = ()
        self._sequence = 0
        self._snapshot = BreachDisplaySnapshot()
        self._reports_snapshot: tuple[BreachDisplaySnapshot, ...] = ()
        self._reports_dirty = True
        self._pending = {}
        self._dropped = 0
        self._last_sync = 0.0
        self._thread = None
        # Correlated multi-stage cases (see core/incidents.py for the rule).
        from angerona.core.incidents import MultiStageCaseBuilder
        self._case_builder = MultiStageCaseBuilder()
        self._store = _CaseStore(manager, self._bus)
        self._store_state = "pending"
        self._store_dirty = False
        self._last_save_attempt = 0.0
        self._reviewed = OrderedDict()
        self._case_sequence = 0
        self._row_approvals = {}
        self._row_pending = {}
        self._row_index = {}
        self._rows_snapshot = ()
        cursor = getattr(self._bus, "priority_revision", None)
        try:
            # Memory-only: begin after existing history; never replay it.
            self._lead_cursor = cursor() if callable(cursor) else None
        except Exception:
            self._lead_cursor = None
        if self._bus is not None:
            self._bus.subscribe(self._enqueue_event, delivery_budget_ms=5)
        if start:
            self._thread = threading.Thread(target=self._run, name="BreachEvidenceReview", daemon=True)
            self._thread.start()

    def _enqueue_event(self, event):
        details = event.details if type(event) is Event else None
        if (not self._stop.is_set() and type(event) is Event and event.severity >= Severity.HIGH
                and type(details) is dict and details.get("response_authorized") is True):
            try:
                self._events.put_nowait(event)
            except queue.Full:
                with self._lock:
                    self._dropped += 1  # Originals remain in the bus/recorder.

    def snapshot(self) -> BreachDisplaySnapshot:
        with self._lock:
            return self._snapshot

    def retained_reports(self) -> tuple[BreachDisplaySnapshot, ...]:
        """Reviewed case displays, most recently reviewed first. No I/O or actions."""
        with self._lock:
            return self._reports_snapshot

    def request_action(self, case_id, action, *, expected_snapshot=None) -> bool:
        if (type(case_id) is not str or not _CASE.fullmatch(case_id)
                or type(action) is not str or action not in _ACTIONS or self._stop.is_set()):
            return False
        with self._lock:
            if expected_snapshot is not None and expected_snapshot != self._snapshot:
                return False
            if case_id != self._active_case or not any(row.action == action and row.enabled for row in self._snapshot.actions):
                return False
            reviewed_cases = self._published_cases
        try:
            self._requests.put_nowait((case_id, action, reviewed_cases, expected_snapshot))
            return True
        except queue.Full:
            return False

    def record_case_scan(self, case_id, status, finding_count) -> bool:
        """Queue a local folder scan note. No paths, arbitrary text or response rights."""
        if (type(case_id) is not str or not _CASE.fullmatch(case_id) or self._stop.is_set()
                or type(status) is not str or status not in {
                    "completed", "partial", "limited", "unsupported", "rejected",
                    "error", "cancelled", "failed", "unknown"}
                or type(finding_count) is not int or not 0 <= finding_count <= 1_000_000):
            return False
        with self._lock:
            current = self._snapshot
            if not current.active or current.case_id != case_id or "Case" not in dict(current.details):
                return False
        try:
            self._requests.put_nowait(("scan", case_id, status, finding_count))
            return True
        except queue.Full:
            return False

    def _record_scan_result(self, case_id, status, finding_count):
        case = self._cases.get(case_id)
        if (case is None or case_id != self._active_case or case.get("kind") != "correlated"
                or case["resolved"] or case.get("integrity_gap")):
            return
        coverage = "selected scope only" if status == "completed" else "coverage incomplete"
        self._timeline(case, f"Folder re-scan · {status} · {finding_count} reported finding(s) · {coverage}")
        self._publish(case)

    def response_rows(self) -> tuple:
        """Detached SOAR Queue rows for every correlated case (memory-only read)."""
        with self._lock:
            return copy.deepcopy(self._rows_snapshot)

    def request_response(self, row_id, operation, *, expected_row=None) -> bool:
        """Queue an operator decision on one case response row.

        ``approve`` records this session's approval, ``execute`` submits an
        approved row to the response worker and ``dismiss`` closes it. This
        only enqueues; the review worker revalidates everything.
        """
        if (type(row_id) is not str or not _CASE.fullmatch(row_id) or type(operation) is not str
                or operation not in _ROW_OPERATIONS or self._stop.is_set()):
            return False
        with self._lock:
            current = next((row for row in self._rows_snapshot if row["request_id"] == row_id), None)
            if (current is None or current["details"]["case_resolved"]
                    or (expected_row is not None and current != expected_row)):
                return False
        try:
            self._requests.put_nowait(("row", row_id, operation, current))
            return True
        except queue.Full:
            return False

    def request_stop(self):
        self._stop.set()
        if self._bus is not None:
            self._bus.unsubscribe(self._enqueue_event)

    def close(self, timeout=2.0) -> bool:
        self.request_stop()
        thread = self._thread
        if thread is not None and thread is not threading.current_thread():
            thread.join(timeout=max(0.0, min(float(timeout), 5.0)))
        return thread is None or not thread.is_alive()

    def _combat(self):
        from angerona.modules.adversary_combat import AdversaryCombat
        module = getattr(self.manager, "modules", {}).get("Adversary Combat")
        return module if isinstance(module, AdversaryCombat) else None

    def _publish(self, case):
        if case.get("kind") == "correlated":
            self._publish_correlated(case)
            return
        evidence = case["evidence"]
        case_id = evidence.case_id if evidence is not None else case["case_id"]
        if case_id != self._active_case:
            return
        allowed, reason = protect_authority()
        combat = self._combat()
        ready = bool(combat and combat.response_snapshot().get("ready") is True)
        fresh = evidence is not None and -1 <= self._clock() - evidence.event.ts <= 30
        authorized_actions = evidence.authorized_actions if evidence is not None else frozenset()
        actions = [BreachActionAvailability("investigate", True, confirmation_required=False),
                   BreachActionAvailability("trace", True, confirmation_required=False)]
        state = case["containment"]
        for action, contract in (("isolate", "isolate_host"), ("kill", "terminate_process")):
            enabled = allowed and ready and fresh and contract in authorized_actions and not case["resolved"]
            explanation = reason if not allowed else "A ready response worker and detector-authorized exact target are required."
            if action == "isolate" and state == "locked-down":
                enabled, explanation = False, "Verified lockdown is already active."
            actions.append(BreachActionAvailability(action, enabled, "" if enabled else explanation))
        actions.append(BreachActionAvailability("patch", False, "No reviewed patch operation is bound to this detector observation."))
        lift_ready = bool(combat and combat.status == "running" and combat._response_initialized and not combat.stopping)
        can_lift = allowed and lift_ready and case.get("receipt_available", state == "locked-down") and state in {"locked-down", "unknown"}
        actions.append(BreachActionAvailability("lift_lockdown", can_lift,
            "" if can_lift else (reason if not allowed else "No verified applied managed lockdown is available to lift.")))
        unresolved_lockdown = state in {"requested", "locked-down", "unknown"}
        actions.append(BreachActionAvailability("review_resolved", not unresolved_lockdown and not case["resolved"],
            "Complete, lift or verify the existing lockdown before resolving this review." if unresolved_lockdown else ""))
        event = evidence.event if evidence is not None else None
        details = (("Native producer", event.module if event else case.get("producer", "Verified action journal")),
                   ("Observed", time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(event.ts if event else case.get("observed_at", 0)))),
                   ("Evidence digest", (event.hmac_sig or event.mesh_sig) if event else case.get("receipt_digest", "")), ("Containment", state),
                   ("Review", case.get("message", "")), ("Requested scope", "All external traffic: Ethernet, Wi-Fi and other interfaces; IPv4/IPv6, inbound/outbound, all protocols and ports."),
                   ("Authority", reason), ("Coverage", "Lockdown requires effective local-policy and native-rule verification. Packet drops and administrator/kernel tampering are not independently attested."))
        if event is not None:
            native_details = event.details
            targets = native_details["response_contract"]["targets"]
            details += (("Authorized native actions", ", ".join(sorted(authorized_actions))),)
            if type(targets.get("pid")) is int:
                details += (("Observed PID / birth", f"{targets['pid']} / {targets.get('process_create_time')!s}"),)
            if type(targets.get("path")) is str:
                details += (("File target (bounded display)", _plain(targets["path"])),)
            if type(targets.get("remote_ips")) is list:
                details += (("Native peer IP targets", _plain(", ".join(str(value) for value in targets["remote_ips"]))),)
            if type(native_details.get("observed_content_sha256")) is str:
                details += (("Observed content SHA-256", _plain(native_details["observed_content_sha256"], 64)),)
        reviewed_cases = tuple(key for key, row in self._cases.items() if not row["resolved"])
        if len(reviewed_cases) > 1:
            # The global Lift applies to every case included in this review.
            # Publishing the exact bounded set also prevents a later-arriving
            # case from borrowing an earlier operator override.
            for offset in range(0, len(reviewed_cases), 8):
                details += ((f"Verified cases in this review {offset // 8 + 1}", ", ".join(reviewed_cases[offset:offset + 8])),)
        if self._dropped:
            details += (("Review queue coverage", f"{self._dropped} notices were not admitted; authenticated originals remain in the event bus/recorder."),)
        display = BreachDisplaySnapshot(not case["resolved"], "resolved" if case["resolved"] else "breached",
            _plain(event.message if event else "A previously verified breach lockdown receipt requires review."),
            case_id, state, 0, details, tuple(actions))
        self._publish_display(display, reviewed_cases)

    def _publish_display(self, display, reviewed_cases):
        # Rechecking the same receipt must not disturb the reader or expire
        # an open confirmation. Any real change still invalidates that view.
        with self._lock:
            if self._published_cases == reviewed_cases and self._snapshot == replace(display, sequence=self._sequence):
                return
            self._sequence += 1
            self._published_cases = reviewed_cases
            self._snapshot = replace(display, sequence=self._sequence)

    def _accept_event(self, event):
        if self._stop.is_set():
            return
        evidence = verified_breach(event, self._bus, getattr(self.manager, "modules", {}), now=self._clock())
        if evidence is None:
            return
        case = self._cases.get(evidence.case_id)
        if case is None:
            if len(self._cases) >= 32:
                pending_cases = {key for key, _action in self._pending.values()}
                evict = next((key for key, row in self._cases.items()
                              if (key != self._active_case or row["resolved"]) and key not in pending_cases
                              and (row.get("kind") != "correlated" or row["resolved"])
                              and row["containment"] not in {"requested", "locked-down", "unknown"}), None)
                if evict is None:
                    self._dropped += 1
                    return
                self._cases.pop(evict)
                self._reports_dirty = True
                self._store_dirty = True
            case = {"evidence": evidence, "containment": "not-requested", "resolved": False, "message": "Authenticated native active evidence; review exact source coverage.", "auto_requested": False}
            self._cases[evidence.case_id] = case
        else:
            case["evidence"] = evidence
        current = self._cases.get(self._active_case)
        with self._lock:
            if current is None or current["resolved"] or current["containment"] not in {"requested", "locked-down", "unknown"}:
                self._active_case = evidence.case_id
        self._publish(case)
        cfg = getattr(self.manager, "config", None)
        lifted = getattr(cfg, "breach_lifted_cases", ())
        if (getattr(cfg, "breach_auto_isolate_enabled", True) is True
                and evidence.case_id not in lifted and not case["auto_requested"] and not case["resolved"]):
            case["auto_requested"] = self._submit(case, "isolate", automatic=True)
        if self._active_case != evidence.case_id:
            self._publish(self._cases[self._active_case])

    def _submit(self, case, action, *, automatic=False, reviewed_cases=()):
        if self._stop.is_set():
            return False
        admitted = False
        combat = self._combat()
        if combat is None:
            if case["containment"] not in {"locked-down", "unknown"}:
                case["containment"] = "held"
            case["message"] = "The response worker is unavailable; no new network restriction is verified."
        else:
            request_id = __import__("secrets").token_hex(16)
            evidence = case["evidence"]
            case_id = evidence.case_id if evidence is not None else case["case_id"]
            if combat.request_breach_action(evidence.event if evidence else None, case_id, action, request_id,
                                            automatic=automatic, reviewed_cases=reviewed_cases):
                admitted = True
                self._pending[request_id] = (case_id, action)
                case.update(containment="requested" if action == "isolate" else case["containment"], message="Response queued; completion and native scope remain unverified.")
            else:
                if case["containment"] not in {"locked-down", "unknown"}:
                    case["containment"] = "held"
                case["message"] = "Response admission is held; no new network restriction is verified."
        self._publish(case)
        return admitted

    def _process_request(self, case_id, action, reviewed_cases=(), expected_snapshot=None):
        with self._lock:
            if expected_snapshot is not None and expected_snapshot != self._snapshot:
                return
            case = self._cases.get(case_id)
        if case is None:
            return
        if action == "review_resolved":
            if (case["containment"] not in {"requested", "locked-down", "unknown"} and not case["resolved"]
                    and not any(row["status"] == ROW_SUBMITTED for row in case.get("rows", {}).values())):
                case.update(resolved=True, message="Operator marked this case reviewed; this does not attest eradication or change a security baseline.")
                self._record_review(case_id, case)
                # Reviewing one case must not hide another unresolved one.
                following = self._next_unresolved(case_id)
                if following is not None:
                    with self._lock:
                        self._active_case = following
                    self._publish(self._cases[following])
                    self._refresh_rows()
                    return
        elif action in {"isolate", "kill"} and case.get("kind") == "correlated":
            # The dialog's confirmed request is this session's approval of the
            # same queue row; it follows the identical verified route.
            row = case["rows"].get("isolate_host" if action == "isolate" else "kill_process")
            if row is not None and not case["resolved"] and (
                    row["status"] == ROW_APPROVED or self._row_approve(case, row, "case dialog")):
                self._row_execute(case, row)
        elif action in {"isolate", "kill", "lift_lockdown"}:
            if not case["resolved"] or action == "lift_lockdown":
                if case.get("kind") == "correlated":
                    self._timeline(case, "Lift lockdown requested by operator")
                self._submit(case, action, reviewed_cases=reviewed_cases if action == "lift_lockdown" else ())
        self._publish(case)
        self._refresh_rows()

    def _sync_results(self):
        combat = self._combat()
        if combat is None:
            return
        for request_id, (case_id, action) in tuple(self._pending.items()):
            result = combat.breach_action_result(request_id)
            if not result or result.get("state") == "queued":
                continue
            self._pending.pop(request_id, None)
            case = self._cases.get(case_id)
            if case is None:
                continue
            state = result.get("state")
            if action == "isolate":
                # An async response can outlive installed authority. Neither the
                # breach view nor a correlated row may credit a stale completion.
                # Leave the original record intact for signed journal recovery.
                if state == "applied" and (not _applied_receipt(action, result)
                                           or protect_authority()[0] is not True):
                    state = "unknown"
                    result = dict(result, state=state, message=(
                        "Network isolation unverified. Confirm the receipt, native scope "
                        "and current Protect authority in Action history."
                    ))
                case["containment"] = ("locked-down" if state == "applied"
                                       else "unknown" if state == "unknown" else "held")
                case["receipt_available"] = case["containment"] == "locked-down"
            elif action == "lift_lockdown":
                if state == "lifted":
                    case["containment"] = "lifted"
                    case["receipt_available"] = False
                elif state == "unknown":
                    case["containment"] = "unknown"
            case["message"] = _plain(result.get("message"))
            if case.get("kind") == "correlated":
                self._row_result(case, request_id, action, result, combat)
            self._publish(case)

    def _sync_quarantine_undos(self, records):
        """Reconcile Action history with case evidence, without opening files."""
        undos = {}
        for record in records:
            details = record.get("details")
            action_id = record.get("action_id")
            if (record.get("action") == "quarantine_file" and record.get("record_type") == "commit"
                    and record.get("status") == "applied" and record.get("integrity_status") == "verified"
                    and record.get("undone") is True and record.get("reversible") is True
                    and type(action_id) is str and _ACTION_ID.fullmatch(action_id)
                    and type(details) is dict and details.get("postcondition_verified") is True
                    and type(details.get("sha256")) is str and _HASH.fullmatch(details["sha256"])):
                undos[action_id] = details["sha256"]
        if not undos:
            return
        changed = False
        for case in self._cases.values():
            row = case.get("rows", {}).get("quarantine_file")
            if not row or row["status"] == ROW_SUBMITTED:
                continue
            updated = False
            for target in row["targets"]:
                digest = undos.get(target.get("action_id"))
                if target["state"] != "applied" or not digest:
                    continue
                # After restart the signed case retains display leads only.
                # A short receipt label, name or matching hash alone never
                # links an unrelated undo to this row.
                if target["target"]:
                    if target["target"][1] != digest:
                        continue
                elif not any(lead.get("sha256") == digest for lead in case["leads"]):
                    continue
                text = f"quarantine_file restored · verified undo · receipt {_receipt_name(target)}"
                if case.get("message") == target.get("reason") and not case["resolved"]:
                    case["message"] = text
                target.update(state="restored", reason=text)
                self._timeline(case, text)
                updated = changed = True
            if updated:
                states = [item["state"] for item in row["targets"]]
                status = (ROW_EXECUTED if row["status"].startswith(ROW_EXECUTED)
                          else ROW_FAILED + "outcome unverified; review Action history")
                status += _receipt_text(row) + f" · RESTORED · {states.count('restored')} by verified undo"
                if "applied" in states:
                    status += f" · {states.count('applied')} still quarantined · undo available"
                unchanged = sum(state in {"absent", "cancelled", "held"} for state in states)
                if unchanged:
                    status += f" · {unchanged} target(s) unchanged"
                row["status"] = status
                self._publish(case)
        if changed:
            self._refresh_rows()

    def _sync_receipts(self):
        """Recover only authenticated managed receipts, outside the UI thread.

        An old receipt is not a substitute native target or fresh mutation
        authority. It can latch a review and expose exact receipt-bound Undo.
        No raw detector/report text is deserialized into an actionable event.
        """
        if self._clock() - self._last_sync < 2:
            return
        self._last_sync = self._clock()
        try:
            self._reconcile_receipts()
        finally:
            # A recovered case can change containment without a new response
            # or timeline event. Reconcile the detached queue once per pass,
            # including early returns, only if it still shows the old state.
            with self._lock:
                published = self._rows_snapshot
            for row in published:
                case = self._cases.get(row["case_id"])
                if case is not None and row["details"]["containment"] != case["containment"]:
                    self._refresh_rows()
                    break

    def _reconcile_receipts(self):
        combat = self._combat()
        if combat is None:
            for case in tuple(self._cases.values()):
                if case.pop("awaiting_journal", None):
                    case.update(containment="held", receipt_available=False,
                                message="The response worker is unavailable; the saved lockdown state could not be verified.")
                    self._publish(case)
        if combat is None or not combat._response_initialized or self._stop.is_set():
            return
        records = combat.list_actions(limit=512)
        self._sync_quarantine_undos(records)
        budget = _ReviewBudget(self._stop)
        grouped = OrderedDict()
        for record in records:
            details = record.get("details")
            if (record.get("integrity_status") != "verified" or record.get("action") != "isolate_host"
                    or type(details) is not dict or details.get("lockdown_scope_version") != 1
                    or type(details.get("breach_case_id")) is not str or not _CASE.fullmatch(details["breach_case_id"])):
                continue
            case_id = details["breach_case_id"]
            if case_id not in grouped and len(grouped) >= 32:
                continue
            grouped.setdefault(case_id, []).append(record)
        allowed = protect_authority()[0]
        active_receipts = []
        for case_id, receipts in grouped.items():
            if self._stop.is_set():
                return
            active = [row for row in receipts if not row.get("undone") and row.get("status") in {"applied", "recovery_required"}]
            # A committed Undo is the durable counterpart of the operator
            # preference. Restoring the suppression never grants authority.
            if not active and any(row.get("undone") for row in receipts) and not combat._breach_is_lifted(case_id):
                try:
                    combat._record_breach_lift([case_id])
                except Exception:
                    pass  # The signed Undo still establishes the lifted state.
            case = self._cases.get(case_id)
            if case is None:
                if len(self._cases) >= 32:
                    continue  # Do not evict an active response awaiting review.
                latest = receipts[0]
                # A saved review decision survives restart; an active receipt
                # still reopens the case because restrictions need review.
                case = {"case_id": case_id, "evidence": None, "resolved": bool(not active and case_id in self._reviewed),
                        "producer": _plain(latest.get("trigger_module"), 100),
                        "observed_at": latest.get("trigger_ts", 0),
                        "receipt_digest": _plain(latest.get("record_hmac"), 128),
                        "containment": "unknown" if active else "lifted", "auto_requested": True,
                        "message": "A verified native response receipt was recovered; no fresh process target is inferred."}
                self._cases[case_id] = case
                with self._lock:
                    if not self._active_case:
                        self._active_case = case_id
            case.pop("awaiting_journal", None)
            if not active:
                case["receipt_available"] = False
                if case["containment"] in {"locked-down", "unknown"}:
                    case["containment"] = "lifted"
            else:
                active_receipts.append(case_id)
                case["receipt_available"] = True
                verified_scope = allowed and all(
                    row.get("status") == "applied" and row["details"].get("lockdown_scope_verified") is True
                    and row["details"].get("lockdown_policy_verified") is True
                    and type(row["details"].get("rules")) is list
                    and combat._valid_rule_set("isolate_host", row["details"]["rules"])
                    for row in active)
                if verified_scope and not self._stop.is_set():
                    verified_scope = (combat._lockdown_profiles_enabled(cancel=budget)
                                      and combat._lockdown_effective_policy(cancel=budget)) and all(
                        combat._lockdown_rule_scope(rule, rule.rsplit("-", 1)[-1], cancel=budget)
                        for row in active for rule in row["details"]["rules"])
                case["containment"] = "locked-down" if verified_scope else "unknown"
                if not verified_scope:
                    case["message"] = (combat._lockdown_policy_reason
                        or "The recovered receipt lacks current effective-policy or native-scope proof; restrictions require review.")
            self._publish(case)
        for case in tuple(self._cases.values()):
            # A saved lockdown state without any signed receipt is not a
            # restriction Angerona can lift; stop it blocking the review.
            if case.pop("awaiting_journal", None):
                case.update(containment="held", receipt_available=False,
                            message="No applied lockdown receipt for this case was found in the signed action journal.")
                self._store_dirty = True
                self._publish(case)
        current = self._cases.get(self._active_case)
        if active_receipts and (current is None or current["containment"] in {"lifted", "held", "not-requested"}):
            # A partial global Lift may have removed the displayed receipt
            # while another owned case remains restricted. Keep its exact Undo
            # reachable rather than stranding the dashboard on the lifted one.
            with self._lock:
                self._active_case = active_receipts[0]
            self._publish(self._cases[self._active_case])

    # ── correlated multi-stage cases ─────────────────────────────────────────
    #
    # A correlated case latches the same "breached" display as a single
    # mesh-verified native finding, through this separate path. It never
    # requests a host action by itself: ``breach_auto_isolate_enabled`` is not
    # consulted here, and every mutation needs an explicit operator decision
    # that the response worker verifies again.

    def _collect_leads(self):
        reader = getattr(self._bus, "priority_records_since", None)
        if not callable(reader) or self._lead_cursor is None or self._stop.is_set():
            return
        from angerona.core.incidents import verified_case_lead
        current, records, overflow = reader(self._lead_cursor)
        self._lead_cursor = current
        if overflow or len(records) > 128:
            self._dropped += 1  # Originals remain in the bus/recorder.
        for revision, event in reversed(records[:128]):
            lead = verified_case_lead(self._bus, self.manager, revision, event, now=self._clock())
            if lead is None:
                continue
            case = self._case_builder.add(lead)
            if case is not None:
                self._latch_correlated(case)
            elif lead.module == "C2 Beacon Detector":
                self._record_late_beacon(lead)

    def _record_late_beacon(self, lead):
        """Add one display-only corroboration without extending the response case."""
        case = self._cases.get(self._active_case)
        if (not case or self._stop.is_set() or case.get("kind") != "correlated"
                or case["resolved"] or case.get("case") is None
                or len(case["leads"]) >= _case_rule.CASE_MAX_LEADS
                or any(view["module"] == lead.module for view in case["leads"])):
            return
        evidence = case["case"]
        if (not _case_rule.late_beacon_matches(evidence, lead)
                or _case_rule.verify_case(evidence, self._bus, self.manager.modules) is None):
            return
        # Never pass this lead to _latch_correlated, rebuild SOAR rows or
        # replace case["case"]. The original signed group remains unchanged.
        view = {key: value for key, value in self._lead_view(lead).items() if key in {
            "module", "severity", "message", "ts", "technique", "stage", "signature",
            "pid", "born", "name", "remote_ips", "interval_s",
        }}
        view["late_beacon"] = True
        case["leads"].append(view)
        self._timeline(case, f"Lead · {view['module']} (later corroboration only): {view['message']}",
                       ts=view["ts"])
        self._publish(case)

    @staticmethod
    def _lead_view(lead):
        """Bounded display projection of one lead; never an actionable event."""
        from angerona.core.incidents import _lead_birth, _lead_name, lead_remote_ips
        details = lead.event.details if type(lead.event.details) is dict else {}
        view = {"module": _plain(lead.module, 120), "severity": int(lead.severity),
                "message": _plain(lead.message, 400), "ts": float(lead.ts),
                "technique": lead.technique, "stage": lead.stage, "signature": _plain(lead.signature, 128)}
        if lead.supporting:
            view["supporting"] = True
        if lead.module == "Persistence Sweep" and lead.stage == "persistence":
            surface, entry = details.get("surface"), details.get("entry")
            if type(surface) is str and type(entry) is str and surface:
                from angerona.modules.persistence_sweep import _RUN_KEYS
                location = next((label.split("\\", 1)[0] + "\\" + key
                                 for _, key, label, _ in _RUN_KEYS if label == surface), surface)
                view["startup"] = _plain(f"{location} · value {entry or '(default)'}", 700)
        pid, parent_pid = details.get("pid"), details.get("ppid", details.get("parent_pid"))
        if type(pid) is int and pid > 0:
            view["pid"] = pid
            born = _lead_birth(details)
            if born is not None:
                view["born"] = born
            name = _lead_name(details)
            if name:
                view["name"] = _plain(name, 120)
        if type(parent_pid) is int and parent_pid > 0:
            view["parent_pid"] = parent_pid
        parent = details.get("parent", details.get("parent_name"))
        if type(parent) is str and parent.strip():
            view["parent"] = _plain(parent, 120)
        path, digest = details.get("path"), details.get("observed_content_sha256")
        if type(path) is str and path:
            view["path"] = _plain(path, 512)
        if type(digest) is str and _HASH.fullmatch(digest):
            view["sha256"] = digest
        remotes = lead_remote_ips(details)
        if remotes:
            view["remote_ips"] = list(remotes[:8])
        interval = details.get("interval_s")
        if type(interval) in (int, float) and math.isfinite(interval) and interval > 0:
            view["interval_s"] = float(interval)
        return view

    @staticmethod
    def _new_rows(case_id, targets, created_at):
        rows = OrderedDict()

        def row(kind, entries):
            rows[kind] = {"kind": kind, "row_id": response_row_id(case_id, kind), "status": ROW_PENDING,
                          "created_at": created_at, "targets": entries}

        if targets.processes:
            row("kill_process", [{"target": (pid, born), "state": "pending", "action_id": "", "receipt": "", "reason": "",
                                  "label": f"{_plain(name, 120) or 'process'} · PID {pid} · created {_stamp(born, '%H:%M:%S')}"}
                                 for pid, born, name in targets.processes])
        row("isolate_host", [{"target": (), "state": "pending", "action_id": "", "receipt": "", "reason": "",
                              "label": _ISOLATION_SCOPE}])
        if targets.files:
            row("quarantine_file", [{"target": (path, digest), "state": "pending", "action_id": "", "receipt": "", "reason": "",
                                     "label": f"{_plain(path, 512)} · sha256 {digest} · observed hash match required"}
                                    for path, digest in targets.files])
        return rows

    def _timeline(self, case, text, *, ts=None):
        entries = case.setdefault("timeline", [])
        entries.append({"ts": float(self._clock() if ts is None else ts), "text": _plain(text, 600)})
        if len(entries) > _TIMELINE_LIMIT:
            # Keep the opening evidence and the most recent decisions.
            del entries[_TIMELINE_LIMIT // 2:len(entries) - _TIMELINE_LIMIT // 2]
        if case.get("resolved"):
            self._reports_dirty = True
        self._store_dirty = True

    def _room_for_case(self) -> bool:
        if len(self._cases) < 32:
            return True
        pending_cases = {key for key, _action in self._pending.values()}
        evict = next((key for key, row in self._cases.items()
                      if (key != self._active_case or row["resolved"]) and key not in pending_cases
                      and row["resolved"] and row["containment"] not in {"requested", "locked-down", "unknown"}), None)
        if evict is None:
            return False  # An unreviewed case is never evicted for a newer one.
        self._cases.pop(evict)
        self._reports_dirty = True
        return True

    def _latch_correlated(self, evidence):
        from angerona.core.incidents import MultiStageCase
        if type(evidence) is not MultiStageCase or self._stop.is_set():
            return
        case = self._cases.get(evidence.case_id)
        views = [self._lead_view(lead) for lead in evidence.leads]
        if case is None:
            if not self._room_for_case():
                self._dropped += 1
                return
            self._case_sequence += 1
            case = {"kind": "correlated", "case_id": evidence.case_id, "label": f"CASE-{self._case_sequence:04d}",
                    "evidence": None, "case": evidence, "opened_at": float(evidence.opened_at),
                    "containment": "not-requested", "resolved": False, "resolved_at": 0.0, "auto_requested": True,
                    "message": "Correlated multi-stage case; no host action is taken without operator approval.",
                    "leads": views, "rows": self._new_rows(evidence.case_id, evidence.targets, float(evidence.opened_at)),
                    "timeline": []}
            self._cases[evidence.case_id] = case
            for index, view in enumerate(views):
                prefix = "First lead" if index == 0 else "Lead"
                self._timeline(case, f"{prefix} · {view['module']}: {view['message']}", ts=view["ts"])
            self._timeline(case, f"{len(views)} leads correlated · case {case['label']} opened", ts=evidence.opened_at)
        elif case.get("kind") != "correlated" or case.get("case") is None or case["resolved"]:
            return
        else:
            known = {view["signature"] for view in case["leads"]}
            for view in views:
                if view["signature"] not in known:
                    self._timeline(case, f"Lead · {view['module']}: {view['message']}", ts=view["ts"])
            case.update(case=evidence, leads=views)
            fresh = self._new_rows(evidence.case_id, evidence.targets, float(self._clock()))
            for kind, row in fresh.items():
                existing = case["rows"].get(kind)
                # Targets change only before any operator decision on the row.
                if existing is None:
                    case["rows"][kind] = row
                elif existing["status"] == ROW_PENDING:
                    existing["targets"] = row["targets"]
        self._store_dirty = True
        current = self._cases.get(self._active_case)
        with self._lock:
            if current is None or current["resolved"] or current["containment"] not in {"requested", "locked-down", "unknown"}:
                self._active_case = evidence.case_id
        self._publish(case)
        if self._active_case != evidence.case_id:
            self._publish(self._cases[self._active_case])
        self._refresh_rows()

    @staticmethod
    def _trace_rows(case):
        """Read-only lineage and network context taken from the leads' details."""
        rows, lineage, network, files = [], [], [], []
        for view in case.get("leads", ())[:16]:
            parts = []
            if "pid" in view:
                process = f"{view.get('name') or 'process'} (PID {view['pid']}"
                process += f", created {_stamp(view['born'], '%H:%M:%S')})" if "born" in view else ", birth time not reported)"
                parent = view.get("parent") or ""
                if "parent_pid" in view:
                    parent = f"{parent or 'parent'} (PID {view['parent_pid']})"
                chain = f"{parent} → {process}" if parent else process
                parts.append("process " + chain)
                if chain not in lineage:
                    lineage.append(chain)
            if "path" in view:
                entry = view["path"] + (f" · sha256 {view['sha256']}" if "sha256" in view else " · content hash not reported")
                parts.append("file " + entry)
                if entry not in files:
                    files.append(entry)
            for address in view.get("remote_ips", ()):
                peer = f"{view.get('name') or 'process'}" + (f" (PID {view['pid']})" if "pid" in view else "") + f" → {address}"
                if "interval_s" in view:
                    peer += f" about every {view['interval_s']:g} s"
                parts.append("peer " + peer)
                if peer not in network:
                    network.append(peer)
            if view.get("technique"):
                parts.append("technique " + view["technique"])
            parts.append("stage " + view.get("stage", "unknown"))
            rows.append((f"{_stamp(view.get('ts'), '%H:%M:%S')} · {view.get('module', '')}", _plain("; ".join(parts), 2000)))
        for title, values in (("Process lineage", lineage), ("File context", files), ("Network context", network)):
            rows.append((title, _plain(" | ".join(values), 2000) if values else "Not reported by the case leads."))
        rows.append(("Trace scope", "Built only from the retained case leads; no process, file, host or network was queried."))
        return tuple(rows[:40])

    def _publish_correlated(self, case):
        case_id = case["case_id"]
        isolation = case.get("rows", {}).get("isolate_host")
        if (case["containment"] == "lifted" and isolation is not None
                and isolation["status"].startswith(ROW_EXECUTED)):
            # The managed receipt was undone outside this case's Lift request.
            isolation["status"] = ROW_LIFTED
            self._timeline(case, "Lockdown lifted · the managed lockdown receipt was undone")
            self._refresh_rows()
        if case_id != self._active_case:
            return
        allowed, reason = protect_authority()
        combat = self._combat()
        ready = bool(combat and combat.response_snapshot().get("ready") is True)
        live = case.get("case") is not None
        state = case["containment"]
        rows = case.get("rows", {})
        actions = [BreachActionAvailability("investigate", True, confirmation_required=False),
                   BreachActionAvailability("trace", True, confirmation_required=False)]
        for action, kind in (("isolate", "isolate_host"), ("kill", "kill_process")):
            row = rows.get(kind)
            open_row = row is not None and (row["status"] in {ROW_PENDING, ROW_APPROVED} or row["status"].startswith(ROW_HELD))
            enabled = bool(allowed and ready and live and open_row and not case["resolved"])
            explanation = (reason if not allowed else _RECOVERED_REASON if not live
                           else "A ready response worker is required." if not ready
                           else "No open response row with an exact target exists for this case.")
            if action == "isolate" and state == "locked-down":
                enabled, explanation = False, "Verified lockdown is already active."
            elif action == "isolate" and state == "requested":
                enabled, explanation = False, "A lockdown request is already pending."
            if enabled:
                # Shown in the confirmation prompt: exactly what is approved.
                explanation = _plain(
                    ("Approves and submits this case's kill_process row: " if action == "kill"
                     else "Approves and submits this case's isolate_host row: ")
                    + "; ".join(target["label"] for target in row["targets"])
                    + (". Each exact process generation is re-verified and ended; this cannot be undone."
                       if action == "kill" else ". Reversible with Lift Lockdown."), 1900)
            actions.append(BreachActionAvailability(action, enabled, explanation))
        actions.append(BreachActionAvailability("patch", False, "No reviewed patch operation is bound to this detector observation."))
        lift_ready = bool(combat and combat.status == "running" and combat._response_initialized and not combat.stopping)
        can_lift = allowed and lift_ready and case.get("receipt_available", state == "locked-down") and state in {"locked-down", "unknown"}
        actions.append(BreachActionAvailability("lift_lockdown", can_lift,
            "" if can_lift else (reason if not allowed else "No verified applied managed lockdown is available to lift.")))
        unresolved_lockdown = state in {"requested", "locked-down", "unknown"}
        pending_response = any(row["status"] == ROW_SUBMITTED for row in rows.values())
        actions.append(BreachActionAvailability("review_resolved",
            not unresolved_lockdown and not pending_response and not case["resolved"],
            "Complete, lift or verify the existing lockdown before resolving this review." if unresolved_lockdown
            else "Wait for pending response receipts before closing this case." if pending_response
            else "Check the queue, startup entries and scan coverage first. Reviewing closes this case "
                 "without removing any remaining files or startup entries."))
        reviewed_cases = tuple(key for key, row in self._cases.items() if not row["resolved"])
        display = self._correlated_display(case, reason, reviewed_cases=reviewed_cases, actions=tuple(actions))
        self._publish_display(display, reviewed_cases)

    def _refresh_reports(self):
        """Project on the review worker only, when history changes or is loaded."""
        cases = sorted((case for case in self._cases.values()
                        if case.get("kind") == "correlated" and case["resolved"]
                        and not case.get("integrity_gap")),
                       key=lambda case: case["resolved_at"], reverse=True)
        reports = tuple(self._correlated_display(
            case, "Read-only review history. No host action is available.", history=True,
        ) for case in cases[:32])
        with self._lock:
            self._reports_snapshot = reports
        self._reports_dirty = False

    def _correlated_display(self, case, reason, *, reviewed_cases=(), actions=(), history=False):
        """Copy only immutable display fields. Never consult a live provider here."""
        state = case["containment"]
        rows = case.get("rows", {})
        leads = case.get("leads", ())
        first = leads[0] if leads else {}
        modules = sorted({view["module"] for view in leads})
        stages = sorted({view["stage"] for view in leads if view.get("stage")})
        details = (("Native producer", ", ".join(modules) if modules else "Saved breach case state"),
                   ("Observed", _stamp(first.get("ts", case.get("opened_at", 0)))),
                   ("Evidence digest", first.get("signature", "")), ("Containment", state),
                   ("Review", _plain(case.get("message", ""))),
                   ("Requested scope", "All external traffic: Ethernet, Wi-Fi and other interfaces; IPv4/IPv6, inbound/outbound, all protocols and ports."),
                   ("Authority", reason), ("Response authority", _NO_AUTHORITY_NOTICE),
                   ("Coverage", "Lockdown requires effective local-policy and native-rule verification. Packet drops and administrator/kernel tampering are not independently attested."),
                   ("Case", f"{case.get('label', '')} · {len(leads)} leads · {len(modules)} detector modules · stages: {', '.join(stages) or 'not recorded'}"))
        if not case.get("integrity_gap"):
            details += (("Correlation rule", _CASE_RULE_TEXT),)
        if any(view.get("late_beacon") for view in leads):
            details += (("Later corroboration",
                         "The beacon and the earlier handle request share a PID, creation time "
                         "and executable name. This adds context only and does not change "
                         "the case window or response targets."),)
        if history:
            details += (("Reviewed", _stamp(case["resolved_at"])),)
        elif case.get("case") is None:
            details += (("Evidence state", _RECOVERED_REASON if not case.get("integrity_gap")
                         else "Saved case state failed authentication; earlier cases and review decisions are unknown."),)
        for index, view in enumerate(leads[:16], 1):
            technique = f" [{view['technique']}]" if view.get("technique") else ""
            role = " (alert-only observation; supporting evidence)" if view.get("supporting") else ""
            if view.get("late_beacon"):
                role = " (later corroboration only)"
            details += ((f"Lead {index} · {view['module']}",
                         _plain(f"{_stamp(view['ts'], '%H:%M:%S')} {Severity(view['severity']).label}{technique}{role}: {view['message']}", 1000)),)
        for kind in ROW_KINDS:
            row = rows.get(kind)
            if row is not None:
                details += ((f"Response status · {kind}", _row_summary(row)),)
                details += ((f"Response row · {kind}", _plain(f"{row['status']} · " + "; ".join(target["label"] for target in row["targets"]), 2000)),)
        if any(view.get("stage") == "persistence" for view in leads):
            details += (("Persistence entries", "Reported for manual removal; Angerona does not remove persistence entries."),)
            details += tuple((f"Startup location · lead {index}", view["startup"])
                             for index, view in enumerate(leads[:16], 1) if view.get("startup"))
        if self._store_state in {"unavailable", "save-failed"}:
            details += (("Case persistence", "Unavailable; this case and its review decision will not survive a restart."),)
        if len(reviewed_cases) > 1:
            for offset in range(0, len(reviewed_cases), 8):
                details += ((f"Verified cases in this review {offset // 8 + 1}", ", ".join(reviewed_cases[offset:offset + 8])),)
        if self._dropped and not history:
            details += (("Review queue coverage", f"{self._dropped} notices were not admitted; authenticated originals remain in the event bus/recorder."),)
        timeline = tuple((_stamp(entry.get("ts")), _plain(entry.get("text"), 600))
                         for entry in sorted(case.get("timeline", ()), key=lambda entry: entry.get("ts", 0.0))[-_TIMELINE_LIMIT:])
        summary = (f"{case.get('label', 'Case')}: {len(leads)} correlated leads from {len(modules)} detector modules. "
                   + first.get("message", "")) if leads else case.get("message", "")
        return BreachDisplaySnapshot(not case["resolved"], "resolved" if case["resolved"] else "breached",
            _plain(summary), case["case_id"], state, 0, details[:64], actions, timeline, self._trace_rows(case))

    def _refresh_rows(self):
        rows, index = [], {}
        for case in self._cases.values():
            if case.get("kind") != "correlated":
                continue
            for kind, row in case.get("rows", {}).items():
                index[row["row_id"]] = (case["case_id"], kind)
                rows.append({
                    "request_id": row["row_id"], "ts": row.get("created_at", 0.0), "case_response": True,
                    "case_id": case["case_id"], "case_label": case.get("label", ""),
                    "origin_module": f"Breach case {case.get('label', '')}".strip(), "severity": "Critical",
                    "message": f"{kind} · " + "; ".join(target["label"] for target in row["targets"]),
                    "status": row["status"],
                    "action": {"kind": kind, "targets": [target["label"] for target in row["targets"]]},
                    "receipts": [{"label": target.get("receipt", ""), "action_id": target["action_id"]}
                                 for target in row["targets"] if target.get("action_id")],
                    "details": {"case_resolved": bool(case["resolved"]), "evidence_live": case.get("case") is not None,
                                "containment": case["containment"],
                                "leads": sum(not view.get("late_beacon") for view in case.get("leads", ())),
                                "targets": [{"label": target["label"], "state": target["state"],
                                             "reason": target.get("reason", ""), "action_id": target.get("action_id", ""),
                                             "receipt": target.get("receipt", "")} for target in row["targets"]],
                                "authority": _NO_AUTHORITY_NOTICE},
                })
        with self._lock:
            self._rows_snapshot = tuple(rows)
            self._row_index = index

    @staticmethod
    def _row_digest(case, row):
        raw = json.dumps([case["case_id"], row["kind"], [list(target["target"]) for target in row["targets"]]],
                         sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")
        return hashlib.sha256(b"angerona-case-row-approval-v1\0" + raw).hexdigest()

    def _row_hold(self, case, row, reason):
        row["status"] = ROW_HELD + _plain(reason, 400)
        self._row_approvals.pop(row["row_id"], None)
        self._timeline(case, f"{row['kind']} HELD · {reason}")

    def _row_approve(self, case, row, source="SOAR Queue") -> bool:
        if case["resolved"] or not (row["status"] == ROW_PENDING or row["status"].startswith(ROW_HELD)):
            return False
        if case.get("case") is None:
            self._row_hold(case, row, _RECOVERED_REASON)
            return False
        # Session memory only: a saved APPROVED status is never an approval.
        self._row_approvals[row["row_id"]] = self._row_digest(case, row)
        row.update(status=ROW_APPROVED, approved_at=float(self._clock()))
        self._timeline(case, f"{row['kind']} approved by operator ({source})")
        return True

    def _row_execute(self, case, row):
        row_id = row["row_id"]
        if (row["status"] != ROW_APPROVED or case["resolved"]
                or self._row_approvals.get(row_id) != self._row_digest(case, row)):
            self._row_approvals.pop(row_id, None)
            if row["status"] == ROW_APPROVED:
                row["status"] = ROW_PENDING  # e.g. approval from an earlier session
            return
        self._row_approvals.pop(row_id, None)  # One execution per approval.
        evidence, combat = case.get("case"), self._combat()
        action = _ROW_ACTION[row["kind"]]
        if row["kind"] == "isolate_host" and case["containment"] in {"requested", "locked-down"}:
            self._row_hold(case, row, "A managed lockdown is already requested or active for this case.")
            return
        admitted = False
        for index, target in enumerate(row["targets"]):
            if target["state"] == "applied":
                continue
            request_id = secrets.token_hex(16)
            if (combat is not None and evidence is not None and not self._stop.is_set()
                    and combat.request_breach_action(None, case["case_id"], action, request_id,
                                                     case=evidence, target=tuple(target["target"]))):
                self._pending[request_id] = (case["case_id"], action)
                self._row_pending[request_id] = (row_id, index)
                target.update(state="queued", reason="")
                admitted = True
            else:
                target.update(state="held", reason="Response admission was refused for this exact target.")
        if admitted:
            row.update(status=ROW_SUBMITTED, submitted_at=float(self._clock()))
            if action == "isolate":
                case.update(containment="requested", message="Response queued; completion and native scope remain unverified.")
            self._store_dirty = True
            return
        allowed, reason = protect_authority()
        self._row_hold(case, row, reason if not allowed
                       else "The response worker is unavailable." if combat is None or evidence is None
                       else "Response admission was refused; the case evidence or exact target could not be verified.")
        if action == "isolate" and case["containment"] not in {"locked-down", "unknown"}:
            case["containment"] = "held"

    def _process_row_request(self, row_id, operation, expected_row):
        with self._lock:
            location = self._row_index.get(row_id)
            if expected_row not in self._rows_snapshot:
                return
        case = self._cases.get(location[0]) if location else None
        row = case["rows"].get(location[1]) if case is not None and case.get("kind") == "correlated" else None
        if row is None or case["resolved"]:
            return
        if operation == "approve":
            self._row_approve(case, row)
        elif operation == "execute":
            self._row_execute(case, row)
        elif operation == "dismiss":
            if row["status"] in {ROW_PENDING, ROW_APPROVED} or row["status"].startswith(ROW_HELD):
                self._row_approvals.pop(row_id, None)
                row.update(status=ROW_DISMISSED, dismissed_at=float(self._clock()))
                self._timeline(case, f"{row['kind']} dismissed by operator; no host action taken")
        self._store_dirty = True
        self._publish(case)
        self._refresh_rows()

    def _row_result(self, case, request_id, action, result, combat):
        """Fold one verified response-worker result into its queue row."""
        state = result.get("state")
        rows = case.get("rows", {})
        if action == "lift_lockdown":
            row = rows.get("isolate_host")
            if state == "lifted":
                matched = ""
                receipts = {target["action_id"]: target.get("receipt", "") for target in (row["targets"] if row else ())
                            if target.get("action_id")}
                if receipts:
                    try:
                        undone = {str(record.get("action_id")) for record in combat.list_actions(limit=512)
                                  if record.get("integrity_status") == "verified" and record.get("undone") is True}
                    except Exception:
                        undone = set()
                    labels = [label or action_id for action_id, label in receipts.items() if action_id in undone]
                    if labels and len(labels) == len(receipts):
                        matched = " · receipt " + ", ".join(labels) + " matched"
                if row is not None and row["status"].startswith(ROW_EXECUTED):
                    row.update(status=ROW_LIFTED + matched, lifted_at=float(self._clock()))
                self._timeline(case, "Lockdown lifted · verified · only Angerona-managed rules removed" + matched)
            else:
                self._timeline(case, "Lift lockdown did not complete · " + _plain(result.get("message"), 300))
            self._store_dirty = True
            self._refresh_rows()
            return
        binding = self._row_pending.pop(request_id, None)
        row = next((item for item in rows.values() if binding and item["row_id"] == binding[0]), None)
        if row is None or not 0 <= binding[1] < len(row["targets"]):
            return
        target = row["targets"][binding[1]]
        action_id = _applied_receipt(action, result)
        if action_id and any(other.get("action_id") == action_id for other in row["targets"]):
            action_id = ""  # A receipt for one target cannot confirm another.
        if state == "applied" and not action_id:
            case["message"] = "Outcome unverified because the receipt or scope is incomplete. Review Action history."
        target.update(state="applied" if action_id else state if state in {"held", "absent", "unknown", "cancelled"} else "unknown",
                      reason=_plain(case.get("message"), 400))
        if action_id:
            target["action_id"] = action_id
            try:
                target["receipt"] = combat.receipt_labels([action_id]).get(action_id, "")
            except Exception:
                target["receipt"] = ""  # The act-… id remains the receipt.
        self._store_dirty = True
        if any(item["state"] == "queued" for item in row["targets"]):
            self._refresh_rows()
            return
        states = [item["state"] for item in row["targets"]]
        receipt_text = _receipt_text(row)
        if "unknown" in states:
            # A sibling may have completed. Keep its receipt without treating
            # the uncertain outcome as proof that nothing else changed.
            message = "outcome unverified; review Action history" + receipt_text
            row["status"] = ROW_FAILED + message
            self._timeline(case, f"{row['kind']} {message}")
        elif "applied" in states and receipt_text:
            others = len(states) - states.count("applied")
            suffix = "" if not others else f" · {others} target(s) unchanged"
            if row["kind"] == "quarantine_file":
                suffix += " · QUARANTINED · undo available"
            elif row["kind"] == "isolate_host":
                suffix += " · LOCKED DOWN"
            row.update(status=ROW_EXECUTED + receipt_text + suffix, executed_at=float(self._clock()))
            self._timeline(case, f"{row['kind']} executed · verified{receipt_text}{suffix}")
        elif all(item == "absent" for item in states):
            row["status"] = ROW_FAILED + "no host action taken; the exact target is no longer present"
            self._timeline(case, f"{row['kind']} not executed · exact target no longer present")
        else:
            reason = next((item["reason"] for item in row["targets"] if item["state"] in {"held", "cancelled"} and item["reason"]),
                          "The response worker held this request.")
            self._row_hold(case, row, reason + " No host action taken.")
        self._refresh_rows()

    def _record_review(self, case_id, case):
        now = float(self._clock())
        case["resolved_at"] = now
        self._reviewed[case_id] = now
        while len(self._reviewed) > _REVIEWED_LIMIT:
            self._reviewed.popitem(last=False)
        if case.get("kind") == "correlated":
            for row in case.get("rows", {}).values():
                self._row_approvals.pop(row["row_id"], None)
            self._timeline(case, "Case reviewed / resolved by operator · a separate decision from lifting; eradication is not attested")
        self._store_dirty = True

    def _next_unresolved(self, reviewed_case_id):
        candidates = [key for key, row in self._cases.items() if key != reviewed_case_id and not row["resolved"]]
        restricted = [key for key in candidates
                      if self._cases[key]["containment"] in {"requested", "locked-down", "unknown"}]
        return (restricted or candidates or [None])[0]

    # ── authenticated persistence ────────────────────────────────────────────

    def _serialize_case(self, case):
        rows = []
        for kind, row in case.get("rows", {}).items():
            rows.append({"kind": kind, "status": row["status"], "created_at": row.get("created_at", 0.0),
                         "targets": [{"label": target["label"], "state": target["state"],
                                      "action_id": target.get("action_id", ""), "receipt": target.get("receipt", ""),
                                      "reason": target.get("reason", "")} for target in row["targets"]]})
        return {"case_id": case["case_id"], "label": case.get("label", ""), "opened_at": case.get("opened_at", 0.0),
                "containment": case["containment"], "resolved": bool(case["resolved"]),
                "resolved_at": case.get("resolved_at", 0.0), "message": _plain(case.get("message", "")),
                "integrity_gap": bool(case.get("integrity_gap")), "receipt_available": bool(case.get("receipt_available", False)),
                "leads": list(case.get("leads", ()))[:16], "rows": rows,
                "timeline": list(case.get("timeline", ()))[-_TIMELINE_LIMIT:]}

    def _restore_case(self, saved):
        """Rebuild display state; saved evidence never becomes actionable."""
        case_id = saved["case_id"]
        if type(case_id) is not str or not _CASE.fullmatch(case_id):
            raise ValueError("saved case")
        rows = OrderedDict()
        for item in saved["rows"]:
            kind, status = item["kind"], item["status"]
            if kind not in ROW_KINDS or type(status) is not str:
                raise ValueError("saved row")
            if saved["resolved"] is not True and (status in {ROW_PENDING, ROW_APPROVED} or status.startswith(ROW_HELD)):
                status = ROW_HELD + _RECOVERED_REASON
            rows[kind] = {"kind": kind, "row_id": response_row_id(case_id, kind), "status": _plain(status, 600),
                          "created_at": float(item.get("created_at", 0.0)),
                          "targets": [{"target": (), "label": _plain(target["label"], 700), "state": _plain(target["state"], 20),
                                       "action_id": _plain(target.get("action_id", ""), 40), "receipt": _plain(target.get("receipt", ""), 16),
                                       "reason": _plain(target.get("reason", ""), 400)} for target in item["targets"][:16]]}
            # A saved queue entry has no live worker in this session. Preserve
            # any completed sibling receipts, including in the case report.
            row = rows[kind]
            interrupted = status == ROW_SUBMITTED
            for target in row["targets"]:
                if target["state"] == "queued":
                    target.update(state="unknown", reason="Outcome unverified after restart. Review Action history.")
                    interrupted = True
            if interrupted:
                row["status"] = ROW_FAILED + "outcome unverified after restart; review Action history" + _receipt_text(row)
        containment = saved["containment"] if saved["containment"] in {
            "not-requested", "requested", "locked-down", "unknown", "held", "lifted"} else "unknown"
        case = {"kind": "correlated", "case_id": case_id, "label": _plain(saved.get("label", ""), 40), "evidence": None,
                "case": None, "opened_at": float(saved.get("opened_at", 0.0)), "containment": containment,
                "resolved": saved["resolved"] is True, "resolved_at": float(saved.get("resolved_at", 0.0)),
                "auto_requested": True, "message": _plain(saved.get("message", "")),
                "integrity_gap": saved.get("integrity_gap") is True,
                "leads": [self._clean_view(view) for view in saved["leads"][:16]],
                "rows": rows,
                "timeline": [{"ts": float(entry["ts"]), "text": _plain(entry["text"], 600)}
                             for entry in saved["timeline"][-_TIMELINE_LIMIT:]]}
        if containment in {"requested", "locked-down", "unknown"}:
            # Only a signed journal receipt can confirm a saved restriction.
            case.update(containment="unknown", awaiting_journal=True, receipt_available=False)
        return case

    @staticmethod
    def _clean_view(view):
        """Re-type one saved lead projection; unknown fields are dropped."""
        if (type(view) is not dict or type(view.get("module")) is not str or type(view.get("message")) is not str
                or type(view.get("ts")) not in (int, float) or not math.isfinite(view["ts"])
                or type(view.get("severity")) is not int or not 0 <= view["severity"] <= 4):
            raise ValueError("saved lead")
        clean = {"module": _plain(view["module"], 120), "severity": view["severity"],
                 "message": _plain(view["message"], 400), "ts": float(view["ts"]),
                 "technique": _plain(view.get("technique", ""), 16), "stage": _plain(view.get("stage", ""), 40),
                 "signature": _plain(view.get("signature", ""), 128)}
        if view.get("supporting") is True:
            clean["supporting"] = True
        if view.get("late_beacon") is True:
            clean["late_beacon"] = True
        for key in ("pid", "parent_pid"):
            if type(view.get(key)) is int and view[key] > 0:
                clean[key] = view[key]
        for key in ("born", "interval_s"):
            if type(view.get(key)) in (int, float) and math.isfinite(view[key]) and view[key] > 0:
                clean[key] = float(view[key])
        for key, limit in (("name", 120), ("parent", 120), ("path", 512), ("startup", 700)):
            if type(view.get(key)) is str and view[key]:
                clean[key] = _plain(view[key], limit)
        if type(view.get("sha256")) is str and _HASH.fullmatch(view["sha256"]):
            clean["sha256"] = view["sha256"]
        if type(view.get("remote_ips")) is list:
            clean["remote_ips"] = [_plain(value, 64) for value in view["remote_ips"][:8] if type(value) is str]
        return clean

    def _load_store(self):
        state, payload = self._store.load()
        self._store_state = state
        if state == "ok":
            try:
                reviewed = payload.get("reviewed", {})
                restored = [self._restore_case(saved) for saved in payload.get("cases", [])[:32]]
                self._case_sequence = max(0, min(int(payload.get("sequence", 0)), 10**9))
                for key, stamp in list(reviewed.items())[-_REVIEWED_LIMIT:]:
                    if type(key) is str and _CASE.fullmatch(key) and type(stamp) in (int, float):
                        self._reviewed[key] = float(stamp)
            except (KeyError, TypeError, ValueError, AttributeError, OverflowError, IndexError):
                state = self._store_state = "invalid"
            else:
                for case in restored:
                    self._cases.setdefault(case["case_id"], case)
        if state == "invalid":
            # Fail closed: an unreadable review record is treated as an
            # unreviewed breach until an operator explicitly reviews it.
            self._store.set_aside()
            now = float(self._clock())
            case_id = hashlib.sha256(b"angerona-breach-store-integrity-v1\0" + repr(now).encode()).hexdigest()[:32]
            self._cases[case_id] = {
                "kind": "correlated", "case_id": case_id, "label": "CASE-STATE", "evidence": None, "case": None,
                "opened_at": now, "containment": "not-requested", "resolved": False, "resolved_at": 0.0,
                "auto_requested": True, "integrity_gap": True, "leads": [], "rows": OrderedDict(),
                "message": "Saved breach case state could not be authenticated. Earlier cases and review decisions are unknown; review this host before resolving.",
                "timeline": [{"ts": now, "text": "Saved breach case state failed authentication; the unverified file was set aside as breach_cases.unverified.json"}]}
            self._store_state = "ok"
            self._store_dirty = True
        following = self._next_unresolved("")
        if following is not None:
            with self._lock:
                if not self._active_case:
                    self._active_case = following
            self._publish(self._cases[self._active_case])
        self._refresh_rows()

    def _save_store(self):
        if not self._store_dirty or self._store_state in {"pending", "unavailable"}:
            return
        if self._clock() - self._last_save_attempt < 2 and self._store_state == "save-failed":
            return
        self._last_save_attempt = self._clock()
        payload = {"sequence": self._case_sequence, "reviewed": dict(self._reviewed),
                   "cases": [self._serialize_case(case) for case in self._cases.values()
                             if case.get("kind") == "correlated"]}
        if self._store.save(payload):
            if self._store_state == "save-failed":
                self._reports_dirty = True
            self._store_dirty = False
            self._store_state = "ok"
        elif self._store_state != "save-failed":
            self._store_state = "save-failed"
            self._reports_dirty = True
            active = self._cases.get(self._active_case)
            if active is not None:
                self._publish(active)

    def process_once(self):
        if self._stop.is_set():
            return
        if self._store_state == "pending":
            self._load_store()
        try:
            request = self._requests.get_nowait()
        except queue.Empty:
            pass
        else:
            if request[0] == "row":
                self._process_row_request(*request[1:])
            elif request[0] == "scan":
                self._record_scan_result(*request[1:])
            else:
                self._process_request(*request)
        self._collect_leads()
        for _ in range(8):
            try:
                event = self._events.get_nowait()
            except queue.Empty:
                break
            else:
                self._accept_event(event)
        self._sync_results()
        self._sync_receipts()
        cfg = getattr(self.manager, "config", None)
        if getattr(cfg, "breach_auto_isolate_enabled", True) is True:
            lifted = getattr(cfg, "breach_lifted_cases", ())
            for case in tuple(self._cases.values()):
                evidence = case["evidence"]
                if (evidence is not None and not case["auto_requested"] and not case["resolved"] and evidence.case_id not in lifted
                        and -1 <= self._clock() - evidence.event.ts <= 30):
                    case["auto_requested"] = self._submit(case, "isolate", automatic=True)
        self._save_store()
        if self._reports_dirty:
            self._refresh_reports()

    def _run(self):
        while not self._stop.is_set():
            try:
                self.process_once()
            except Exception as error:
                # Retain the latch and surface a bounded coverage gap without
                # asking the UI to do provider IO or exposing exception text.
                notice = ("Review worker coverage", f"Review held after {type(error).__name__}; authenticated originals and prior containment state are preserved.")
                with self._lock:
                    if notice not in self._snapshot.details:
                        self._sequence += 1
                        details = tuple(row for row in self._snapshot.details if row[0] != notice[0])
                        self._snapshot = replace(self._snapshot, sequence=self._sequence, details=(*details, notice))
            self._stop.wait(.25)


def network_containment_snapshot(manager) -> dict:
    """Report the displayed case only. Never start a controller or query the host."""
    state = "unavailable"
    reason = "No cached network isolation evidence available."
    if not getattr(sys, "frozen", False):
        state = "source-observe"
        reason = "Source Observe cannot enforce host network isolation."
    elif os.name != "nt":
        state = "unsupported"
        reason = "No supported host network isolation adapter."
    else:
        try:
            controller = vars(manager).get("_breach_state_controller")
            if (type(controller) is BreachStateController and controller.manager is manager
                    and not controller._stop.is_set()):
                # One immutable, atomically replaced display. Don't wait behind
                # case review or call replaceable methods from the UI thread.
                view = controller._snapshot
                if type(view) is BreachDisplaySnapshot and type(view.containment_state) is str:
                    labels = {
                        "not-requested": ("not-requested", "No isolation requested for the displayed case."),
                        "requested": ("pending", "Isolation requested. Completion unverified."),
                        "held": ("held", "Isolation request held."),
                        "unknown": ("unknown", "Managed restrictions require review."),
                        "lifted": ("lifted", "Managed isolation lifted for the displayed case."),
                        "locked-down": ("managed-receipt", "Cached managed-rule receipt for the displayed case."),
                    }
                    state, reason = labels.get(view.containment_state, (state, reason))
        except (TypeError, AttributeError):
            pass
    return {
        "state": state, "reason": reason, "advisory_only": True,
        "host_wide_verified": False, "response_authorized": False,
    }


_FACTORY_LOCK = threading.Lock()


def ensure_breach_controller(manager) -> BreachStateController:
    with _FACTORY_LOCK:
        current = getattr(manager, "_breach_state_controller", None)
        if type(current) is BreachStateController:
            return current
        controller = BreachStateController(manager)
        manager._breach_state_controller = controller
        return controller

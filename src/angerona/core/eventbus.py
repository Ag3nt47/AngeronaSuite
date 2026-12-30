"""A tiny thread-safe publish/subscribe bus plus the canonical Event type.

Modules run on their own threads and call ``EventBus.publish(...)``. Subscribers
(the flight-recorder and the GUI) receive every event. The bus also keeps a
bounded in-memory ring of recent events so the GUI can render instantly without
hitting the database on every refresh.

G3-A — HMAC-SHA256 bus authentication
--------------------------------------
Each event is optionally signed with HMAC-SHA256 before entering the ring.
A per-install 32-byte secret key is stored (or generated on first run) at
``<ANGERONA_DATA>/bus.key``.

Why:
  A threat actor with filesystem access could tamper with the SQLite ledger
  and inject false events to manipulate the SOAR engine into acting (or not
  acting).  HMAC-signed events let SOAR verify that an event's module/severity/
  message/ts have not been changed since it was published by a legitimate module.

What HMAC does NOT protect:
  A compromised Python module that has already loaded the key can forge valid
  signatures.  HMAC hardens the STORED event path, not the in-process trust
  boundary (which is protected by the supervisor + process isolation layers).

Usage::
    auth = BusAuthority.load()      # or BusAuthority.generate() on first run
    bus.arm(auth)
    # From now on, every published event is signed; bus.verify(ev) → True.
"""
from __future__ import annotations

import dataclasses
import copy
import hashlib
import hmac
import json
import os
import secrets
import threading
import time
import weakref
from collections import OrderedDict, deque
from itertools import islice
from dataclasses import dataclass, field
from enum import IntEnum
from pathlib import Path
from typing import Callable, Deque, List, Optional

from angerona.core import blood_telemetry


class Severity(IntEnum):
    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @property
    def label(self) -> str:
        return self.name.title()


@dataclass(frozen=True)
class Event:
    module: str
    message: str
    severity: Severity = Severity.INFO
    ts: float = field(default_factory=time.time)
    details: dict = field(default_factory=dict)
    # G3-A: HMAC-SHA256 signature over canonical fields (empty = unsigned)
    hmac_sig: str = ""
    mesh_sig: str = ""
    mesh_peer: str = ""

    @property
    def time_str(self) -> str:
        return time.strftime("%H:%M:%S", time.localtime(self.ts))


REMOTE_OBSERVE_AUTHORITY = "remote-observe-only"


def is_remote_observe_only(event: object) -> bool:
    """Return whether an event is cross-host evidence with no local authority.

    A mutually authenticated sensor peer is trusted to describe its own host,
    not to name a process or file that response engines may alter on this host.
    The legacy ``node_origin`` check keeps older forwarded events fail-safe.
    """
    details = getattr(event, "details", None)
    if not isinstance(details, dict):
        return False
    return (
        details.get("response_authority") == REMOTE_OBSERVE_AUTHORITY
        or details.get("response_authority") == "unattributed-advisory"
        or bool(details.get("node_origin"))
    )


Subscriber = Callable[[Event], None]
SUBSCRIBER_LATENCY_WINDOW = 256


@dataclass(frozen=True)
class SubscriberMetrics:
    name: str
    delivery_budget_ms: float
    deliveries: int
    failures: int
    budget_violations: int
    last_delivery_ms: float
    max_delivery_ms: float
    total_delivery_ms: float
    latency_samples: int = 0
    p95_delivery_ms: float | None = None
    p99_delivery_ms: float | None = None


@dataclass(slots=True)
class _SubscriberStats:
    """Owned by one registration. Only completion durations enter the window."""

    name: str
    delivery_budget_ms: float
    deliveries: int = 0
    failures: int = 0
    budget_violations: int = 0
    last_delivery_ms: float = 0.0
    max_delivery_ms: float = 0.0
    total_delivery_ms: float = 0.0
    samples: deque[float] = field(default_factory=lambda: deque(maxlen=SUBSCRIBER_LATENCY_WINDOW))

    def record(self, elapsed_ms: float, failed: bool) -> None:
        self.deliveries += 1
        self.failures += failed
        self.budget_violations += elapsed_ms > self.delivery_budget_ms
        self.last_delivery_ms = elapsed_ms
        self.max_delivery_ms = max(self.max_delivery_ms, elapsed_ms)
        self.total_delivery_ms += elapsed_ms
        self.samples.append(elapsed_ms)

    def snapshot(self) -> tuple[SubscriberMetrics, tuple[float, ...]]:
        return SubscriberMetrics(
            self.name, self.delivery_budget_ms, self.deliveries, self.failures,
            self.budget_violations, self.last_delivery_ms, self.max_delivery_ms,
            self.total_delivery_ms, len(self.samples),
        ), tuple(self.samples)


def _with_percentiles(row: SubscriberMetrics, samples: tuple[float, ...]) -> SubscriberMetrics:
    if not samples:
        return row
    ordered = sorted(samples)
    count = len(ordered)
    # Nearest rank, zero-based. Small windows report actual observations.
    return dataclasses.replace(
        row,
        p95_delivery_ms=ordered[(95 * count - 1) // 100],
        p99_delivery_ms=ordered[(99 * count - 1) // 100],
    )


@dataclass(frozen=True)
class ActiveSubscriberDelivery:
    name: str
    started_monotonic: float


@dataclass(frozen=True)
class SubscriberActivity:
    rows: tuple[ActiveSubscriberDelivery, ...]
    untracked_active: int


# ── G3-A: Bus authentication ──────────────────────────────────────────────────

class BusAuthority:
    """Loads or generates the per-install HMAC key for event signing.

    Key file: ``<ANGERONA_DATA>/bus.key`` (32 random bytes, hex-encoded).
    On first run call ``BusAuthority.generate()`` to create a new key.
    On subsequent runs call ``BusAuthority.load()`` to read the existing key.
    """
    _KEY_BYTES = 32

    def __init__(self, key: bytes) -> None:
        self._key = key

    @staticmethod
    def _key_path() -> Path:
        from angerona.core.data_paths import data_dir
        return data_dir() / "bus.key"

    @classmethod
    def generate(cls) -> "BusAuthority":
        """Generate and atomically create the first-install key.

        This is deliberately create-only: a second process racing first start
        loads the winner's key rather than replacing it and splitting the
        ledger's signing authority.
        """
        key = secrets.token_bytes(cls._KEY_BYTES)
        p   = cls._key_path()
        p.parent.mkdir(parents=True, exist_ok=True)
        from angerona.core.hardening import ensure_sensitive_parent, key_acl_required
        required = key_acl_required()
        ensure_sensitive_parent(p, required=required)
        try:
            fd = os.open(str(p), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError:
            return cls.load()
        try:
            with os.fdopen(fd, "w", encoding="ascii") as fh:
                fh.write(key.hex())
                fh.flush()
                os.fsync(fh.fileno())
            from angerona.core.hardening import secure_sensitive_file
            secure_sensitive_file(p, required=required)
        except Exception:
            try:
                p.unlink()
            except Exception:
                pass
            raise
        return cls(key)

    @classmethod
    def load(cls) -> "BusAuthority":
        """Load the existing key; generate only when it is genuinely absent.

        A malformed or unreadable existing key is an integrity failure, not a
        first run. Silently rotating it would make every signed ledger row look
        corrupt and conceal key-file tampering.
        """
        p = cls._key_path()
        from angerona.core.hardening import key_acl_required, prepare_sensitive_key
        required = key_acl_required()
        if p.exists() and not prepare_sensitive_key(p, required=required):
            return cls.generate()
        try:
            encoded = p.read_text(encoding="ascii").strip()
        except FileNotFoundError:
            return cls.generate()
        except Exception as exc:
            raise RuntimeError(f"event signing key is unreadable: {p}") from exc
        try:
            key = bytes.fromhex(encoded)
        except ValueError as exc:
            raise RuntimeError(f"event signing key is malformed: {p}") from exc
        if len(key) != cls._KEY_BYTES:
            raise RuntimeError(
                f"event signing key has invalid length ({len(key)} bytes): {p}"
            )
        from angerona.core.hardening import secure_sensitive_file
        secure_sensitive_file(p, required=required)
        return cls(key)

    def sign(self, event: "Event") -> str:
        """Return hex HMAC-SHA256 over the event's canonical fields."""
        # Canonical JSON avoids separator ambiguity and includes the full details
        # payload used by triage, forensics, and response decisions.
        canonical = json.dumps(
            {
                "details": event.details or {},
                "message": event.message,
                "module": event.module,
                "severity": int(event.severity),
                "ts": event.ts,
            },
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            default=str,
        ).encode("utf-8")
        return hmac.new(self._key, canonical, hashlib.sha256).hexdigest()

    def verify(self, event: "Event") -> bool:
        """Return True if the event's hmac_sig matches the expected value."""
        if not event.hmac_sig:
            return False
        expected = self.sign(event)
        return hmac.compare_digest(event.hmac_sig, expected)


class EventBus:
    # G3-E: bounded recent-history ring; oldest entries roll off automatically.

    def __init__(
        self,
        ring_size: int = 500,
        *,
        priority_ring_size: int | None = None,
    ) -> None:
        # Copy on registration changes. An in-flight publish keeps its original
        # callbacks and counters even if the same callable is registered again.
        self._subscriptions: tuple[tuple[Subscriber, _SubscriberStats], ...] = ()
        self._subscriber_metrics_cache: tuple[SubscriberMetrics, ...] | None = ()
        self._ring:      Deque[Event]              = deque(maxlen=ring_size)
        # Security consumers must not lose a HIGH/CRITICAL event merely because
        # a chatty INFO producer filled the general presentation ring between
        # polls.  Keep a separately revisioned, still-bounded priority lane.
        # Entries also retain their global revision so ``recent_since`` can
        # recover priority evidence from a general-ring overflow transparently.
        if priority_ring_size is None:
            priority_ring_size = max(64, int(ring_size))
        self._priority_ring: Deque[tuple[int, int, Event]] = deque(
            maxlen=max(1, int(priority_ring_size))
        )
        # Optional advisory scans can distinguish a live module publication
        # from ordinary bus input on installations without the telemetry mesh.
        # Do not serialize producer identities or extend their lifetimes.
        self._priority_origins: dict[int, weakref.ReferenceType] = {}
        self._lock:      threading.RLock           = threading.RLock()
        self._authority: Optional[BusAuthority]    = None   # G3-A
        self._mesh_required = False
        self._mesh_authority = None
        self._mesh_receiver = None
        self._control_mesh = None
        self._control_receiver = None
        # Receipt authority is a live lane/generation, not just a remembered
        # signature. Freezing/replacing the telemetry mesh revokes old work.
        self._mesh_receipts: OrderedDict[str, tuple[bool, int]] = OrderedDict()
        self._mesh_generation = 0
        self._mesh_active = False
        self._mesh_admission_gate = None
        # Monotonic in-process change token for polling consumers. Reading an
        # integer is much cheaper than repeatedly copying and scanning the ring
        # merely to discover that no event arrived since the previous cycle.
        self._revision: int = 0
        self._priority_revision: int = 0
        self._flow: blood_telemetry.FlowCounters | None = blood_telemetry.FlowCounters()
        # No Event, payload, callable or publisher identity is retained here.
        # Concurrent/reentrant publications have separate bounded observations.
        self._active_subscriber_deliveries: dict[object, ActiveSubscriberDelivery] = {}
        self._untracked_active_subscriber_deliveries = 0

    # G3-A: wire in the signing authority
    def arm(self, authority: BusAuthority) -> None:
        """Call once at startup to enable HMAC signing on all published events."""
        self._authority = authority

    def verify(self, event: Event) -> bool:
        """True if event carries a valid HMAC signature (requires arm() first)."""
        if self._mesh_required:
            try:
                with self._lock:
                    receipt = self._mesh_receipts.get(self._mesh_receipt_key(event))
                    if receipt is None or is_remote_observe_only(event):
                        return False
                    control, generation = receipt
                    if not control and (not self._mesh_active or generation != self._mesh_generation
                                        or not self._mesh_gate_open()):
                        return False
                    return self.verify_archived(event)
            except (TypeError, ValueError, AttributeError, RecursionError):
                return False
        return self.verify_archived(event)

    def verify_archived(self, event: Event) -> bool:
        """Stored HMAC integrity alone does not establish live producer identity."""
        if self._authority is None:
            return True   # unarmed bus — all events pass
        return self._authority.verify(event)

    @property
    def mesh_required(self) -> bool:
        return self._mesh_required

    def require_mesh(self) -> None:
        from angerona.core.enclave_mesh import MeshAuthority
        with self._lock:
            self._mesh_required = True
            if self._control_mesh is None:
                self._control_mesh = MeshAuthority(verified=True)
                self._control_receiver = self._control_mesh.enroll("angerona.control.receiver")
                self._control_mesh.start_rotator()

    def activate_mesh(self, *, admission_gate=None) -> None:
        from angerona.core.enclave_mesh import MeshAuthority
        self.require_mesh()
        replacement = MeshAuthority(verified=True)
        receiver = replacement.enroll("angerona.telemetry.receiver")
        replacement.start_rotator()
        with self._lock:
            previous = self._mesh_authority
            self._mesh_generation += 1
            self._mesh_receipts = OrderedDict((key, value) for key, value in self._mesh_receipts.items() if value[0])
            self._mesh_authority, self._mesh_receiver = replacement, receiver
            self._mesh_active = True
            self._mesh_admission_gate = admission_gate
        if previous is not None:
            previous.close()

    def freeze_mesh(self) -> None:
        with self._lock:
            self._mesh_active = False
            self._mesh_generation += 1
            self._mesh_receipts = OrderedDict((key, value) for key, value in self._mesh_receipts.items() if value[0])
            authority = self._mesh_authority
        if authority is not None:
            authority.freeze()

    def close_mesh(self) -> None:
        with self._lock:
            self._mesh_active = False
            self._mesh_generation += 1
            self._mesh_receipts.clear()
            authorities = (self._mesh_authority, self._control_mesh)
        for authority in authorities:
            if authority is not None:
                authority.close()

    def _mesh_gate_open(self) -> bool:
        try:
            return self._mesh_admission_gate is None or self._mesh_admission_gate() is True
        except Exception:
            return False

    @staticmethod
    def _event_payload(event: Event) -> bytes:
        payload = json.dumps({"module": event.module, "message": event.message,
            "severity": int(event.severity), "ts": event.ts, "details": event.details},
            sort_keys=True, separators=(",", ":"), ensure_ascii=False,
            allow_nan=False, default=str).encode("utf-8")
        if len(payload) > 256 * 1024:
            raise ValueError("mesh event exceeds 256 KiB")
        return payload

    @classmethod
    def _mesh_receipt_key(cls, event: Event) -> str:
        return hashlib.sha256(cls._event_payload(event) + b"\0" + event.mesh_sig.encode()
                              + b"\0" + event.mesh_peer.encode()).hexdigest()

    def enroll_mesh_publisher(self, name: str, source_digest: str, *, control: bool = False):
        """Manager-issued possession handle; never infer identity from packet text.

        These Python-held handles require the enclosing process trust boundary.
        They do not sandbox hostile Python running in the same interpreter.
        """
        with self._lock:
            authority = self._control_mesh if control else self._mesh_authority
            receiver = self._control_receiver if control else self._mesh_receiver
            generation = self._mesh_generation
        if authority is None or receiver is None:
            raise RuntimeError("mesh producer enrollment is unavailable")
        label = "module." + hashlib.sha256(name.encode()).hexdigest()[:32]
        peer = authority.enroll(label, source_digest)
        def publish(event: Event):
            if event.module != name:
                raise ValueError("producer handle cannot publish another module identity")
            with authority.transaction():
                envelope = peer.seal(self._event_payload(event), receiver, "telemetry.event")
                payload = receiver.open(envelope, "telemetry.event", expected_sender=peer)
            document = json.loads(payload)
            admitted = Event(document["module"], document["message"], Severity(document["severity"]),
                             document["ts"], document["details"],
                             mesh_sig=envelope["signature"], mesh_peer=peer.peer_id)
            self._deliver(admitted, mesh_admitted=(control, generation, authority))
        return publish

    def mesh_snapshot(self) -> dict:
        return {"required": self._mesh_required,
                "telemetry": self._mesh_authority.snapshot() if self._mesh_authority else {"verified": False},
                "control": self._control_mesh.snapshot() if self._control_mesh else {"verified": False}}

    @property
    def integrity_enabled(self) -> bool:
        """Whether newly published events are HMAC authenticated."""
        return self._authority is not None or self._mesh_required

    @property
    def _subs(self) -> list[Subscriber]:
        """Snapshot of registered callbacks in delivery order."""
        return [fn for fn, _ in self._subscriptions]

    def subscribe(self, fn: Subscriber, *, delivery_budget_ms: float = 25.0) -> None:
        """Register one deterministic, bounded inline callback.

        Callbacks execute in publication order. They must only update bounded
        memory or enqueue work; filesystem, network and database operations
        belong on a worker. Per-callback latency/failure counters make contract
        violations observable through :meth:`subscriber_metrics`.
        """
        try:
            budget = float(delivery_budget_ms)
        except (TypeError, ValueError) as exc:
            raise ValueError("delivery_budget_ms must be numeric") from exc
        if not 0.1 <= budget <= 60_000:
            raise ValueError("delivery_budget_ms must be between 0.1 and 60000")
        with self._lock:
            # Several modules subscribe from run(), so an operator stop/start or
            # Eco pause/resume used to append the same bound method repeatedly.
            # Every later event was then delivered N times, multiplying CPU and
            # state updates for the rest of the process lifetime.
            if fn not in self._subs:
                owner = getattr(fn, "__self__", None)
                owner_name = type(owner).__name__ if owner is not None else ""
                callback_name = getattr(fn, "__qualname__", getattr(fn, "__name__", "subscriber"))
                name = f"{owner_name}.{callback_name}" if owner_name else callback_name
                self._subscriptions += ((fn, _SubscriberStats(str(name)[:200], budget)),)
                self._subscriber_metrics_cache = None

    def discard_owner_subscriptions(self, owner: object) -> None:
        """Remove direct bound methods of a rejected module during discovery.

        Already copied deliveries can still retire. Never remove a callback by
        display name, equality, or matching the class of another instance.
        """
        from types import MethodType
        with self._lock:
            retained = tuple(
                entry for entry in self._subscriptions
                if not (type(entry[0]) is MethodType and entry[0].__self__ is owner)
            )
            if len(retained) != len(self._subscriptions):
                self._subscriptions = retained
                self._subscriber_metrics_cache = None

    def unsubscribe(self, fn: Subscriber) -> None:
        """Detach one callback; an already copied delivery may still finish.

        Lifecycle consumers must also close their own admission gate so an
        in-flight publisher cannot enqueue work for a stopped generation.
        """
        with self._lock:
            for index, (registered, _) in enumerate(self._subscriptions):
                if registered == fn:
                    self._subscriptions = self._subscriptions[:index] + self._subscriptions[index + 1:]
                    self._subscriber_metrics_cache = None
                    break

    def publish(self, event: Event, *, _module_source=None) -> None:
        if self._mesh_required:
            _module_source = None
            details = json.loads(self._event_payload(event))["details"]
            details.pop("response_contract", None)
            details.update(response_authorized=False, response_authority="unattributed-advisory",
                           active_attack=False, disposition="observation",
                           unattributed_module=str(event.module)[:160])
            event = dataclasses.replace(event, module="Unattributed local producer", details=details,
                                        mesh_sig="", mesh_peer="", hmac_sig="")
        self._deliver(event, module_source=_module_source)

    def _deliver(self, event: Event, *, mesh_admitted=None, module_source=None) -> None:
        # A frozen dataclass still contains mutable details. Never retain a
        # caller-owned dictionary after signing or issuing a live receipt.
        event = dataclasses.replace(event, details=copy.deepcopy(event.details))
        # G3-A: sign the event if an authority is registered
        if self._authority is not None:
            sig   = self._authority.sign(event)
            event = dataclasses.replace(event, hmac_sig=sig)

        # deque(maxlen=...) is the backpressure: it evicts old history while
        # every new event still reaches subscribers and persistent storage.
        with self._lock:
            if mesh_admitted:
                control, generation, authority = mesh_admitted
                current = self._control_mesh if control else self._mesh_authority
                if (authority is not current or (not control and
                        (not self._mesh_active or generation != self._mesh_generation
                         or not self._mesh_gate_open()))):
                    raise RuntimeError("mesh event admission was revoked")
                self._mesh_receipts[self._mesh_receipt_key(event)] = (control, generation)
                while len(self._mesh_receipts) > 8192:
                    self._mesh_receipts.popitem(last=False)
            self._ring.append(event)
            self._revision += 1
            priority = event.severity >= Severity.HIGH
            if self._flow is not None:
                try:
                    self._flow.record(priority)
                except Exception:
                    # An incomplete display window must never suppress an
                    # alert, disrupt ordering, or be reported as a quiet bus.
                    self._flow = None
            if priority:
                self._priority_revision += 1
                self._priority_origins.pop(self._priority_revision - self._priority_ring.maxlen, None)
                if module_source is not None:
                    try:
                        self._priority_origins[self._priority_revision] = weakref.ref(module_source)
                    except TypeError:
                        pass  # Missing provenance must never interrupt event delivery.
                self._priority_ring.append(
                    (self._revision, self._priority_revision, event)
                )
            subs = self._subscriptions

        # Notify outside the lock so callbacks cannot hold up ring readers or
        # other publishers waiting on the mutex. Delivery is intentionally
        # inline for deterministic response ordering, so every callback must be
        # an O(1), bounded memory/queue handoff; storage and other I/O use their
        # dedicated workers in both GUI and headless service graphs.
        for fn, stats in subs:
            failed = False
            active_token = object()
            with self._lock:
                started = time.perf_counter()
                if len(self._active_subscriber_deliveries) < 64:
                    self._active_subscriber_deliveries[active_token] = ActiveSubscriberDelivery(
                        name=stats.name, started_monotonic=started,
                    )
                else:
                    self._untracked_active_subscriber_deliveries += 1
                    active_token = None
            try:
                fn(event)
            except Exception:
                # A misbehaving subscriber must never crash the producer.
                failed = True
            finally:
                elapsed_ms = (time.perf_counter() - started) * 1000.0
                with self._lock:
                    if active_token is None:
                        self._untracked_active_subscriber_deliveries -= 1
                    else:
                        self._active_subscriber_deliveries.pop(active_token, None)
                    stats.record(elapsed_ms, failed)
                    self._subscriber_metrics_cache = None

    def flow_counts(self) -> tuple[int, int, int]:
        """Published over 10 s, 1 s, and HIGH/CRITICAL over 10 s (10 ms bins).

        Count local admission time, independently of producer clocks, history
        eviction or recorder outcomes. Never run a reducer under the bus lock.
        """
        with self._lock:
            if self._flow is None:
                raise RuntimeError("publication counters unavailable")
            snapshot = self._flow.snapshot()
        return blood_telemetry.reduce_counts(*snapshot)

    def subscriber_metrics(self) -> tuple[SubscriberMetrics, ...]:
        """Return per-registration totals and rolling callback wall times.

        P95 and P99 use nearest ranks over the last SUBSCRIBER_LATENCY_WINDOW
        completions including failed callbacks, or None before the first one.
        Sort detached samples outside the publisher lock.
        """
        with self._lock:
            if self._subscriber_metrics_cache is not None:
                return self._subscriber_metrics_cache
            subscriptions = self._subscriptions
            snapshots = [stats.snapshot() for _, stats in subscriptions]
        rows = [_with_percentiles(row, samples) for row, samples in snapshots]
        result = tuple(sorted(rows, key=lambda row: row.name.casefold()))
        # Several readers poll the same bus. Reuse the immutable result only
        # when no registration or completion changed during percentile work.
        with self._lock:
            if self._subscriptions is subscriptions and all(
                stats.deliveries == row.deliveries for (_, stats), row in zip(subscriptions, rows)
            ):
                self._subscriber_metrics_cache = result
        return result

    def subscriber_activity(self) -> SubscriberActivity | None:
        """Copy bounded in-flight metadata without clocks, callbacks or I/O.

        A busy cache is explicitly unavailable. Start stamps are observations,
        not sensor heartbeats; quiet reads do not invent changing durations.
        """
        if not self._lock.acquire(blocking=False):
            return None
        try:
            return SubscriberActivity(
                rows=tuple(self._active_subscriber_deliveries.values()),
                untracked_active=self._untracked_active_subscriber_deliveries,
            )
        finally:
            self._lock.release()

    def recent(self, limit: int = 100) -> List[Event]:
        with self._lock:
            if limit > 0:
                # Copy only what the caller requested. The old implementation
                # copied the whole ring on every poll and then sliced it.
                return list(islice(reversed(self._ring), limit))
            # Retain the historical zero/negative-limit semantics exactly.
            items = list(self._ring)
        return items[-limit:][::-1]  # newest first

    def recent_with_priority(self, limit: int) -> list[Event]:
        """Newest general tail plus older retained serious events, atomically.

        The general ring is a contiguous suffix of global revisions. A
        priority ring at least as large already indexes every HIGH/CRITICAL
        event in that suffix. No full history map or revision sort is needed.
        """
        count = max(1, int(limit))
        with self._lock:
            retained = len(self._ring)
            tail = min(count, retained)
            events = list(islice(reversed(self._ring), tail))
            if self._priority_ring.maxlen < retained:
                # A custom smaller priority lane may have evicted serious
                # events that are still present in the general ring.
                events.extend(event for event in islice(reversed(self._ring), tail, None)
                              if event.severity >= Severity.HIGH)
                tail = retained
            cutoff = self._revision - tail
            events.extend(event for revision, _, event in reversed(self._priority_ring)
                          if revision <= cutoff)
            return events

    def revision(self) -> int:
        """Return a monotonic token that changes after every publication.

        The token is process-local and intentionally carries no security
        meaning. It is only a low-cost change detector; authoritative event
        content still comes from :meth:`recent` and retains the existing HMAC
        verification contract.
        """
        with self._lock:
            return self._revision

    def priority_revision(self) -> int:
        """Return the HIGH/CRITICAL lane's monotonic change token.

        INFO/LOW/MEDIUM publications intentionally do not advance this token,
        allowing incident consumers to sleep through telemetry noise without
        weakening their view of serious evidence.
        """
        with self._lock:
            return self._priority_revision

    def verified_local_alert(self, revision: int, event: Event, producer: object) -> bool:
        """Check a retained priority publication for read-only review.

        In-process provenance is advisory and grants no response authority.
        Mesh installations still require the live, generation-bound receipt.
        """
        with self._lock:
            offset = self._priority_revision - revision
            if (producer is None or not 0 <= offset < len(self._priority_ring)
                    or self._priority_ring[-1 - offset][2] is not event
                    or is_remote_observe_only(event)):
                return False
            if self._mesh_required:
                if not event.mesh_sig:
                    return False
            else:
                origin = self._priority_origins.get(revision)
                if (self._authority is None or not event.hmac_sig
                        or origin is None or origin() is not producer):
                    return False
        return self.verify(event) is True

    def priority_since(self, revision: int) -> tuple[int, List[Event], bool]:
        """Atomically return HIGH/CRITICAL events after a priority revision.

        Results are newest-first. ``overflow`` means the requested priority
        delta exceeded this lane's own bounded capacity.  An overflow is a
        health/verification signal only; callers must never infer permission
        for a destructive response without a retained, verified event.
        """
        current, records, overflow = self.priority_records_since(revision)
        return current, [event for _item_revision, event in records], overflow

    def priority_records_since(
        self, revision: int
    ) -> tuple[int, List[tuple[int, Event]], bool]:
        """Return priority events with their exact per-lane commit revisions.

        Consumers which perform response work can advance only after each
        terminal disposition instead of acknowledging a whole batch up front.
        Results are newest-first, matching :meth:`priority_since`.
        """
        try:
            previous = int(revision)
        except (TypeError, ValueError):
            previous = -1
        with self._lock:
            current = self._priority_revision
            if previous == current:
                return current, [], False
            if previous < 0 or previous > current:
                return (
                    current,
                    [
                        (priority_revision, event)
                        for _global_revision, priority_revision, event
                        in reversed(self._priority_ring)
                    ],
                    True,
                )
            delta = current - previous
            retained = len(self._priority_ring)
            count = min(delta, retained)
            records = [
                (entry[1], entry[2])
                for entry in islice(reversed(self._priority_ring), count)
            ]
            return current, records, delta > retained

    def recent_since(self, revision: int) -> tuple[int, List[Event], bool]:
        """Atomically return events published after ``revision``.

        Results follow :meth:`recent` ordering (newest first). ``overflow`` is
        true when the requested delta exceeded the bounded ring, which tells a
        polling consumer that only the still-retained suffix is available.
        This prevents bursty INFO telemetry from hiding a security event simply
        because a UI poller guessed too small a fixed recent-event limit.
        """
        current, records, overflow = self.records_since(revision)
        return current, [event for _item_revision, event in records], overflow

    def records_since(
        self, revision: int
    ) -> tuple[int, List[tuple[int, Event]], bool]:
        """Return general events with exact global commit revisions."""
        try:
            previous = int(revision)
        except (TypeError, ValueError):
            previous = -1
        with self._lock:
            current = self._revision
            if previous == current:
                return current, [], False
            if previous < 0 or previous > current:
                events_by_revision = {
                    current - offset: event
                    for offset, event in enumerate(reversed(self._ring))
                }
                for global_revision, _priority_revision, event in self._priority_ring:
                    events_by_revision.setdefault(global_revision, event)
                records = [
                    (key, events_by_revision[key])
                    for key in sorted(events_by_revision, reverse=True)
                ]
                return current, records, True
            delta = current - previous
            retained = len(self._ring)
            count = min(delta, retained)
            records = [
                (current - offset, event)
                for offset, event in enumerate(
                    islice(reversed(self._ring), count)
                )
            ]
            overflow = delta > retained
            if not overflow:
                return current, records, False

            events_by_revision = {
                current - offset: event
                for offset, event in enumerate(reversed(self._ring))
                if current - offset > previous
            }
            for global_revision, _priority_revision, event in self._priority_ring:
                if global_revision > previous:
                    events_by_revision.setdefault(global_revision, event)
            records = [
                (key, events_by_revision[key])
                for key in sorted(events_by_revision, reverse=True)
            ]
            return current, records, True

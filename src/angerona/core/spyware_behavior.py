"""Bounded local telemetry heuristics for SpywareGuard.

This module consumes telemetry supplied by local collectors; it does not capture
traffic, hook APIs, inspect memory, or authorize a response. Heuristic findings
are review candidates and do not establish spyware identity or compromise.

Records use ``event_type`` and an optional Unix ``ts``. Process state requires
both ``pid`` and ``process_create_time``; counters are cumulative ``bytes_sent``.
Renderer correlation uses ``media_render`` with ``role=renderer|webview`` and a
``process_start`` with ``parent_pid``, ``parent_create_time``, ``process_name``.
Sensitive API/file telemetry requires the literal boolean ``authorized=False``.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import math
import re
import threading
import time
from collections import Counter, OrderedDict, deque
from dataclasses import dataclass, field
from urllib.parse import parse_qsl, urlsplit


_EVENTS = frozenset({
    "dns_query", "network_egress", "network_connection", "media_render",
    "process_start", "api_access", "file_read", "http_request",
})
_DDNS = ("duckdns.org", "no-ip.org", "ddns.net", "dynv6.net", "hopto.org", "dynu.net")
_COMMON_PORTS = frozenset({53, 80, 123, 443, 465, 587, 853, 993, 995})
_SHELLS = frozenset({
    "cmd", "powershell", "pwsh", "sh", "bash", "dash", "zsh", "csh",
    "wscript", "cscript", "mshta",
})
_APIS = {
    "bitblt": "screen_capture", "getasynckeystate": "keyboard_state",
    "camera": "camera", "microphone": "microphone",
}
_MULTIPART_SUFFIXES = frozenset({"co.uk", "com.au", "co.jp", "co.nz", "com.br"})
_MAX_AGE = 300.0
_MAX_FUTURE = 5.0

# Match complete field names, including common camelCase spellings. An
# unqualified advertising ID does not establish which platform generated it.
_AD_FIELDS = {
    spelling: kind
    for kind, aliases in {
        "idfa": ("idfa", "ios_idfa", "apple_idfa", "ios_advertising_id", "ios_advertising_identifier",
                 "apple_advertising_id", "identifier_for_advertising",
                 "identifier_for_advertisers"),
        "gaid": ("gaid", "aaid", "gps_adid", "android_ad_id", "google_ad_id",
                 "android_advertising_id", "google_advertising_id", "android_advertising_identifier",
                 "google_play_advertising_id"),
        "advertising_id": ("advertising_id", "advertising_identifier",
                           "mobile_advertising_id", "mobile_ad_id", "device_ad_id",
                           "device_advertising_id", "device_advertising_identifier"),
    }.items()
    for alias in aliases
    for spelling in (alias, alias.replace("_", ""))
}
_AMBIGUOUS_AD_FIELDS = frozenset({"maid", "ifa", "device.ifa", "device[ifa]"})
_AD_UUID = re.compile(r"(?:[0-9a-f]{32}|[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12})")
# Unexpanded SDK templates describe slots, not transmitted identifiers.
_AD_TEMPLATE = re.compile(r"(?:[$%]?\{\{?[^{}]+\}\}?|\[[^\[\]]+\]|%%?[^%]+%%?|<[^<>]+>)")
_EMPTY_AD_VALUES = frozenset({
    "", "null", "none", "undefined", "unknown", "n/a", "true", "false", "disabled",
    "1", "yes", "no", "on", "off", "optout", "opt-out", "unavailable", "unset",
    "redacted", "denied", "not_available", "not_set", "limited",
})


def _ad_key(name: str) -> str:
    return name.lower().removeprefix("x-").replace("-", "_") if name.isascii() else ""


def _typed_identifier(fields: list) -> str | None:
    # A generic ad_id may identify a campaign. Require an explicit device
    # identifier type in the same field collection and one nonzero UUID.
    kinds = [v for k, v in fields if _ad_key(k) in {"id_type", "identifier_type"}]
    values = [v for k, v in fields if _ad_key(k) in {"id", "identifier", "ad_id", "adid", "device_id"}]
    if len(kinds) == len(values) == 1 and isinstance(kinds[0], str) and isinstance(values[0], str):
        if _AD_UUID.fullmatch(values[0].lower()) and values[0].replace("-", "").strip("0"):
            return _AD_FIELDS.get(_ad_key(kinds[0]))
    return None


def _ad_type(name: str, value: object = None, *, names_only: bool = False) -> str | None:
    key = _ad_key(name)
    kind = _AD_FIELDS.get(key)
    if names_only:
        return kind
    if not kind and key not in _AMBIGUOUS_AD_FIELDS:
        return None
    # parse_qs-style mappings may carry repeated values. Inspect one level
    # only. Do not search arbitrary values or retain identifiers as evidence.
    for item in value if isinstance(value, (list, tuple)) else (value,):
        if not isinstance(item, str):
            continue
        token = item.strip().lower()
        if (token in _EMPTY_AD_VALUES or not token.replace("-", "").strip("0")
                or _AD_TEMPLATE.fullmatch(token) or not token.isprintable() or "\ufffd" in token):
            continue
        if kind:
            return kind
        # Short names also identify campaigns and unrelated non-device data.
        if _AD_UUID.fullmatch(token):
            return "advertising_id"
    return None


def _number(value: object, *, positive: bool = False) -> float | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    try:
        number = float(value)
    except (OverflowError, ValueError):
        return None
    if not math.isfinite(number) or (positive and number <= 0):
        return None
    return number


def _identity(record: dict, prefix: str = "") -> tuple[int, float] | None:
    pid = record.get(prefix + "pid")
    birth_key = "parent_create_time" if prefix else "process_create_time"
    birth = _number(record.get(birth_key), positive=True)
    if type(pid) is not int or not 0 < pid <= 2**32 - 1 or birth is None:
        return None
    return pid, birth


def _domain(value: object) -> str | None:
    if not isinstance(value, str) or not 1 <= len(value) <= 254:
        return None
    domain = value.lower().rstrip(".")
    if len(domain) > 253:
        return None
    labels = domain.split(".")
    if len(labels) < 2 or any(
        not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", item)
        for item in labels
    ):
        return None
    return domain


def _domain_group(domain: str) -> str:
    labels = domain.split(".")
    count = 3 if ".".join(labels[-2:]) in _MULTIPART_SUFFIXES else 2
    return ".".join(labels[-count:])


def _high_entropy_label(domain: str, group: str) -> bool:
    for label in domain[: -(len(group) + 1)].split("."):
        if len(label) < 24 or label.startswith("xn--") or not label.isalnum():
            continue
        counts = Counter(label)
        entropy = -sum((n / len(label)) * math.log2(n / len(label)) for n in counts.values())
        if entropy >= 3.6:
            return True
    return False


def _bounded_payload(record: dict) -> str | None:
    """Validate a small JSON-shaped input before canonical hashing.

    No raw payload, URL, advertising identifier, file path, or field value is
    retained in deduplication state. Structural budgets also bound hash work.
    """
    pending = [(record, 0)]
    nodes = chars = 0
    while pending:
        value, depth = pending.pop()
        nodes += 1
        if nodes > 512 or depth > 4:
            return None
        if isinstance(value, str):
            chars += len(value)
            if len(value) > 4096 or chars > 16384:
                return None
        elif type(value) is dict:
            if len(value) > 64 or any(not isinstance(key, str) for key in value):
                return None
            pending.extend((part, depth + 1) for item in value.items() for part in item)
        elif type(value) in (list, tuple):
            if len(value) > 64:
                return None
            pending.extend((part, depth + 1) for part in value)
        elif value is not None and type(value) not in (bool, int, float):
            return None
        elif type(value) is int and value.bit_length() > 128:
            return None
        elif type(value) is float and not math.isfinite(value):
            return None
    return json.dumps(record, sort_keys=True, separators=(",", ":"), allow_nan=False)


_EGRESS_WARMUP = 6
_EGRESS_BYTES = 5 * 1024 * 1024
_EGRESS_WINDOW = 120
_ACCESS_BYTES = 256 * 1024
_REPEAT_WINDOW = 30


@dataclass(frozen=True, slots=True)
class _EgressStart:
    ts: float
    sent: int
    intervals: int
    baseline: float


@dataclass(slots=True)
class _OrderedAccess:
    """A pre-read rate and the first full poll strictly after the read."""

    ts: float
    baseline: float
    warmup: int
    repeated: bool
    anchor_ts: float | None = None
    anchor_sent: int = 0
    intervals: int = 0
    nonempty: int = 0


@dataclass
class _Process:
    last_seen: float = 0.0
    # Last sample detects resets and stale inputs even within a rate window.
    last_sample_ts: float = 0.0
    last_sample_sent: int = 0
    egress_ts: float | None = None
    sent: int = 0
    intervals: int = 0
    rate: float = 0.0
    fast_start: _EgressStart | None = None
    sustained_start: _EgressStart | None = None
    sensitive_ts: float | None = None
    access_ts: float | None = None
    repeated_read: _EgressStart | None = None
    ordered_access: _OrderedAccess | None = None
    timed_since: float | None = None
    read_deadline: float = 0.0
    media_ts: float | None = None
    destinations: OrderedDict = field(default_factory=OrderedDict)

    def reset_egress(self, ts: float | None = None, sent: int = 0) -> None:
        self.sensitive_ts = self.access_ts = None
        self.repeated_read = None
        self.ordered_access = None
        self.timed_since = None
        self.egress_ts = ts
        self.sent = self.last_sample_sent = sent
        self.intervals, self.rate = 0, 0.0
        self.fast_start = self.sustained_start = None


def _ordered_access_evidence(state: _Process, ts: float, sent: int) -> dict | None:
    """Require independent observations on both sides of an unauthorized read."""
    read = state.ordered_access
    if read is None:
        return None
    if ts - read.ts > _EGRESS_WINDOW:
        state.ordered_access = None
        return None
    if read.anchor_ts is None:
        # A straddling interval or tied timestamp cannot prove byte ordering.
        if ts > read.ts:
            read.anchor_ts, read.anchor_sent = ts, sent
        return None
    read.intervals += 1
    if sent > state.sent:
        read.nonempty += 1
    delta = sent - read.anchor_sent
    elapsed = ts - read.anchor_ts
    # Keep idle time in the denominator. One read needs two independent
    # increases, while two distinct reads can corroborate a single increase.
    if (read.nonempty < (1 if read.repeated else 2) or delta < _ACCESS_BYTES
            or delta / elapsed <= max(read.baseline, 1024) * 8):
        return None
    return {"profile": "ordered_access", "bytes_delta": delta,
            "interval_seconds": round(elapsed, 3), "rate_bytes_per_second": round(delta / elapsed),
            "baseline_bytes_per_second": round(read.baseline), "warmup_intervals": read.warmup,
            "transfer_intervals": read.intervals, "nonempty_intervals": read.nonempty,
            "repeated_access": read.repeated, "access_age_seconds": round(ts - read.ts, 3)}


def _egress_start(state: _Process, start: _EgressStart | None, ts: float,
                  rate: float, minimum: float) -> _EgressStart | None:
    # Compare every complete interval to the same pre-transfer rate. Keep
    # learning the ordinary EWMA separately in case the run fails to qualify.
    if rate < minimum:
        return None
    if (start is not None and ts - start.ts <= _EGRESS_WINDOW
            and rate > max(start.baseline, 1024) * 8):
        return start
    if state.egress_ts is not None and rate > max(state.rate, 1024) * 8:
        return _EgressStart(state.egress_ts, state.sent, state.intervals, state.rate)
    return None


def _egress_evidence(state: _Process, ts: float, sent: int, rate: float) -> dict | None:
    if state.intervals < _EGRESS_WARMUP:
        return None
    # Preserve the single-interval rule independently of the correlation.
    # A series of smaller transfers is common in scheduled synchronizations.
    # Require an earlier unauthorized access on this exact process generation
    # before attributing any bytes to the new profiles.
    if (state.egress_ts is not None and sent - state.sent >= _EGRESS_BYTES
            and rate >= 1024 * 1024 and rate > max(state.rate, 1024) * 8):
        state.fast_start = state.sustained_start = None
        return {"bytes_delta": sent - state.sent, "interval_seconds": round(ts - state.egress_ts, 3),
                "rate_bytes_per_second": round(rate), "baseline_bytes_per_second": round(state.rate),
                "warmup_intervals": state.intervals}
    # Two independently timed unauthorized reads can corroborate a smaller
    # rise without a vendor-specific path or API list. Never count the
    # interval straddling the last read, or reuse the same evidence twice.
    anchor = state.repeated_read
    if anchor is not None and state.egress_ts is not None:
        if ts > state.read_deadline:
            state.repeated_read = None
        elif anchor.ts <= state.egress_ts:
            if anchor.sent < 0:
                anchor = state.repeated_read = _EgressStart(
                    state.egress_ts, state.sent, state.intervals, anchor.baseline)
            elapsed = ts - anchor.ts
            delta = sent - anchor.sent
            if (delta >= _ACCESS_BYTES and delta / elapsed > max(anchor.baseline, 1024) * 8):
                return {"profile": "repeated_unauthorized_access",
                        "bytes_delta": delta, "interval_seconds": round(elapsed, 3),
                        "rate_bytes_per_second": round(delta / elapsed),
                        "baseline_bytes_per_second": round(anchor.baseline),
                        "warmup_intervals": anchor.intervals,
                        "transfer_intervals": state.intervals + 1 - anchor.intervals}
    if (state.sensitive_ts is None or state.egress_ts is None
            or not ts - _EGRESS_WINDOW <= state.sensitive_ts <= state.egress_ts):
        state.fast_start = state.sustained_start = None
        return None
    state.fast_start = _egress_start(state, state.fast_start, ts, rate, 1024 * 1024)
    state.sustained_start = _egress_start(
        state, state.sustained_start, ts, rate, _EGRESS_BYTES / _EGRESS_WINDOW)
    for start, required, profile in ((state.fast_start, 2, "split_burst"),
                                     (state.sustained_start, _EGRESS_WARMUP, "sustained")):
        if start is None:
            continue
        count = state.intervals + 1 - start.intervals
        delta = sent - start.sent
        if count < required or delta < _EGRESS_BYTES:
            continue
        # Use wall time and the cumulative counter, including uneven samples.
        elapsed = ts - start.ts
        evidence = {"bytes_delta": delta, "interval_seconds": round(elapsed, 3),
                    "rate_bytes_per_second": round(delta / elapsed),
                    "baseline_bytes_per_second": round(start.baseline),
                    "warmup_intervals": start.intervals}
        evidence.update(profile=profile, transfer_intervals=count,
                        sensitive_access_age_seconds=round(ts - state.sensitive_ts, 3))
        state.sensitive_ts = None
        state.fast_start = state.sustained_start = None
        return evidence
    return None


class SpywareBehaviorEngine:
    """Pure, bounded telemetry analysis with no I/O or response side effects.

    ``observe`` returns no findings for malformed, stale, duplicate, forwarded,
    or drill records. Only explicit local observations belong in this adapter;
    locality is a collector trust boundary, not authenticated by this engine.
    Methods are synchronized for collector threads. ``max_processes`` bounds
    process identities and DNS buckets; each bucket and replay cache is bounded.
    """

    def __init__(self, clock=time.time, max_processes: int = 256) -> None:
        if type(max_processes) is not int or not 1 <= max_processes <= 4096:
            raise ValueError("max_processes must be an integer from 1 to 4096")
        if not callable(clock):
            raise ValueError("clock must be callable")
        self._clock = clock
        self.max_processes = max_processes
        self._processes: OrderedDict[tuple[int, float], _Process] = OrderedDict()
        self._dns: OrderedDict[tuple[tuple[int, float] | None, str], deque] = OrderedDict()
        self._seen: OrderedDict[str, float] = OrderedDict()
        self._alerts: OrderedDict[str, float] = OrderedDict()
        self._counts: Counter = Counter()
        self._lock = threading.RLock()

    def coverage(self) -> dict:
        # A cached process may outlive its last usable counter sample.
        with self._lock:
            now = _number(self._clock(), positive=True)
            intervals = [p.intervals for p in self._processes.values()
                         if p.egress_ts is not None and now is not None
                         and -_MAX_FUTURE <= now - p.egress_ts <= _EGRESS_WINDOW]
            ready = sum(i >= _EGRESS_WARMUP for i in intervals)
            samples = self._counts["encrypted_samples"]
        return {
            "mode": "local_telemetry_heuristics",
            "supported_events": sorted(_EVENTS),
            "requires_collectors": True,
            "api_interception": False,
            "memory_inspection": False,
            "packet_capture": False,
            "automatic_response": False,
            "vendor_attribution": False,
            "dns_grouping": "suffix heuristic; no public suffix database",
            "encrypted_egress": "explicit encrypted=True and six warmup intervals",
            "encrypted_process_counters": {
                "status": "ready" if ready else "warming" if intervals else "unobserved",
                "ready": ready, "warming": len(intervals) - ready,
                "samples_since_start": samples,
            },
        }

    def stats(self) -> dict:
        with self._lock:
            return {
                "accepted": self._counts["accepted"], "rejected": self._counts["rejected"],
                "duplicates": self._counts["duplicates"], "findings": self._counts["findings"],
                "processes": len(self._processes), "dns_buckets": len(self._dns),
                "replay_entries": len(self._seen), "alert_entries": len(self._alerts),
                "max_processes": self.max_processes,
            }

    def _trim(self, now: float) -> None:
        for mapping, ttl in ((self._seen, _MAX_AGE + _MAX_FUTURE), (self._alerts, 60.0)):
            for key in list(mapping):
                if now - mapping[key] > ttl:
                    del mapping[key]
        for key in list(self._processes):
            if now - self._processes[key].last_seen > _MAX_AGE:
                del self._processes[key]
        for key in list(self._dns):
            bucket = self._dns[key]
            while bucket and bucket[0][0] < now - 60:
                bucket.popleft()
            if not bucket:
                del self._dns[key]

    def _process(self, identity: tuple[int, float], ts: float) -> _Process:
        state = self._processes.setdefault(identity, _Process())
        state.last_seen = max(ts, state.last_seen)
        self._processes.move_to_end(identity)
        while len(self._processes) > self.max_processes:
            self._processes.popitem(last=False)
        return state

    def _finding(self, kind: str, summary: str, evidence: dict,
                 identity: tuple[int, float] | None, now: float, severity="Medium") -> list[dict]:
        key = hashlib.sha256(json.dumps([kind, identity, evidence], sort_keys=True).encode()).hexdigest()
        if key in self._alerts and now - self._alerts[key] < 60:
            return []
        self._alerts[key] = now
        while len(self._alerts) > self.max_processes * 8:
            self._alerts.popitem(last=False)
        finding = {"kind": kind, "severity": severity, "summary": summary,
                   "evidence": evidence, "response_authorized": False}
        if identity is not None:
            finding.update(pid=identity[0], process_create_time=identity[1])
        self._counts["findings"] += 1
        return [finding]

    def reset_egress_coverage(self, record: dict | None = None) -> None:
        """Invalidate transfer windows after a local loss, keeping replay and alert history."""
        with self._lock:
            identity = _identity(record) if type(record) is dict else None
            if identity is None:
                for state in self._processes.values():
                    state.reset_egress()
            elif (state := self._processes.get(identity)) is not None:
                state.reset_egress()

    def observe(self, record: dict) -> list[dict]:
        with self._lock:
            findings = self._observe(record)
            # A literal endpoint may support a separate caller's reviewed policy;
            # arbitrary report text and hostnames never become response targets.
            if findings and isinstance(record.get("remote_ip"), str):
                endpoint = self._ip_host(record["remote_ip"])
                if endpoint is not None:
                    for finding in findings:
                        # A cumulative process counter covers every connection.
                        # The last peer cannot own all bytes in the interval.
                        if finding["kind"] != "encrypted_egress_spike":
                            finding["remote_ip"] = endpoint
            return findings

    def _access_context(self, identity, ts, *, sensitive):
        # Only an established counter can be correlated. Keep timestamps
        # and rates, never names, paths, handles or private identifiers.
        state = self._processes.get(identity)
        if (state is None or state.egress_ts is None or ts < state.last_sample_ts
                or ts - state.egress_ts > _EGRESS_WINDOW
                or ts <= (state.access_ts or 0)):
            return
        # A short baseline is usable only with strict event ordering. Freeze
        # its rate before the read, never after the first transfer sample.
        previous = state.ordered_access
        state.ordered_access = None
        if (state.timed_since is not None and state.egress_ts > state.timed_since
                and ts > state.last_sample_ts):
            repeated = previous is not None and ts - previous.ts <= _REPEAT_WINDOW
            state.ordered_access = _OrderedAccess(ts, state.rate, state.intervals, repeated)
        if (state.access_ts is not None and ts - state.access_ts <= _REPEAT_WINDOW
                and state.intervals >= _EGRESS_WARMUP):
            state.repeated_read = _EgressStart(ts, -1, state.intervals, state.rate)
            state.read_deadline = ts + _EGRESS_WINDOW
        else:
            state.repeated_read = None
        state.access_ts = ts
        if sensitive:
            state.sensitive_ts = ts
            state.fast_start = state.sustained_start = None

    def _observe(self, record: dict) -> list[dict]:
        now = _number(self._clock(), positive=True)
        payload = _bounded_payload(record) if type(record) is dict else None
        if type(record) is not dict:
            self._counts["rejected"] += 1
            return []
        event = record.get("event_type")
        origin_flags = ("remote", "node_origin", "drill", "practice", "synthetic", "simulation")
        if (type(event) is not str or event not in _EVENTS
                or any(record.get(key) for key in origin_flags)
                or record.get("response_authority") == "remote-observe-only"
                or record.get("origin", "local") != "local"
                or record.get("source_host", "local") != "local"):
            self._counts["rejected"] += 1
            return []
        local_counter = event == "network_egress"
        ts = _number(record.get("ts", now), positive=True)
        if now is None or (ts is not None and not -_MAX_FUTURE <= now - ts <= _MAX_AGE):
            self._counts["rejected"] += 1
            return []
        identity = _identity(record)
        if (payload is None or ts is None or (identity is not None and identity[1] > ts)
                or (identity is None and (local_counter or "pid" in record or "process_create_time" in record))):
            if local_counter:
                self.reset_egress_coverage(record)
            self._counts["rejected"] += 1
            return []
        self._trim(now)
        event_id = record.get("event_id")
        if event_id is not None and (not isinstance(event_id, str) or not 1 <= len(event_id) <= 128):
            if local_counter:
                self.reset_egress_coverage(record)
            self._counts["rejected"] += 1
            return []
        # Even a producer that changes event_id cannot replay an identical body.
        body = dict(record)
        body.pop("event_id", None)
        body["ts"] = ts
        body_digest = hashlib.sha256(json.dumps(body, sort_keys=True).encode()).hexdigest()
        digests = ["body:" + body_digest]
        if event_id is not None:
            digests.append("id:" + hashlib.sha256(event_id.encode()).hexdigest())
        if any(digest in self._seen for digest in digests):
            self._counts["duplicates"] += 1
            return []
        for digest in digests:
            self._seen[digest] = now
        while len(self._seen) > self.max_processes * 32:
            self._seen.popitem(last=False)
        self._counts["accepted"] += 1
        if event == "dns_query":
            return self._observe_dns(record, identity, ts, now)
        if event in {"network_egress", "network_connection"}:
            findings = self._observe_connection(record, identity, ts, now)
            if event == "network_egress":
                findings.extend(self._observe_egress(record, identity, ts, now))
            return findings
        if event == "media_render":
            if identity is not None and record.get("role") in ("renderer", "webview"):
                state = self._process(identity, ts)
                state.media_ts = max(ts, state.media_ts or ts)
            return []
        if event == "process_start":
            return self._observe_child(record, identity, ts, now)
        # A denied attempt alone is insufficient. The adapter contract is
        # observed access with an explicit independent authorization decision.
        observed = ("ts" in record and ts <= now and record.get("success", True) is True
                    and record.get("outcome", "success") == "success"
                    and record.get("blocked", False) is False)
        if event == "api_access" and record.get("authorized") is False:
            api = record.get("api")
            category = _APIS.get(api.lower()) if isinstance(api, str) else None
            if observed and isinstance(api, str) and api.strip() and api.isprintable():
                self._access_context(identity, ts, sensitive=bool(category))
            if category:
                return self._finding("unauthorized_sensitive_api", "Collector reported an unauthorized sensitive API access.",
                                     {"api_category": category}, identity, now)
        if event == "file_read" and record.get("authorized") is False:
            path = record.get("path")
            category = self._sensitive_path(path)
            if (observed and isinstance(path, str) and path.isprintable()
                    and re.match(r"^(?:[A-Za-z]:)?[/\\].+", path)):
                self._access_context(identity, ts, sensitive=bool(category))
            if category:
                return self._finding("unauthorized_sensitive_file_read", "Collector reported an unauthorized credential or browser profile read.",
                                     {"target_category": category}, identity, now)
        if event == "http_request":
            return self._observe_http(record, identity, now)
        return []

    def _observe_dns(self, record, identity, ts, now):
        domain = _domain(record.get("domain"))
        if domain is None:
            return []
        group = _domain_group(domain)
        key = identity, group
        bucket = self._dns.setdefault(key, deque(maxlen=128))
        self._dns.move_to_end(key)
        while len(self._dns) > self.max_processes:
            self._dns.popitem(last=False)
        # Out-of-order samples cannot extend a live burst or revive older data.
        if bucket and ts < bucket[-1][0]:
            return []
        domain_hash = hashlib.sha256(domain.encode()).hexdigest()
        bucket.append((ts, domain_hash, _high_entropy_label(domain, group)))
        while bucket and bucket[0][0] < ts - 60:
            bucket.popleft()
        unique = {entry[1] for entry in bucket}
        high = {entry[1] for entry in bucket if entry[2]}
        if len(unique) >= 12 and len(high) >= 10:
            return self._finding("dns_tunneling_candidate", "Rapid unique DNS queries included many high entropy labels.",
                                 {"base_domain": group, "unique_queries": len(unique),
                                  "high_entropy_queries": len(high), "window_seconds": 60}, identity, now)
        return []

    def _observe_egress(self, record, identity, ts, now):
        sent = record.get("bytes_sent")
        if identity is None:
            return []
        valid = type(sent) is int and 0 <= sent <= 2**63 - 1
        state = self._process(identity, ts) if valid else self._processes.get(identity)
        if state is None or ts <= state.last_sample_ts:
            return []
        state.last_sample_ts = ts
        # Never credit bytes across a gap in counter or encryption evidence.
        # A missing counter can break a run but cannot allocate process state.
        if not valid or record.get("encrypted") is not True:
            state.reset_egress()
            return []
        self._counts["encrypted_samples"] += 1
        if (state.egress_ts is None or sent < state.last_sample_sent
                or ts - state.egress_ts > _EGRESS_WINDOW):
            state.reset_egress(ts, sent)
            if "ts" in record:
                state.timed_since = ts
            return []
        # Arrival time is usable for the original rate rule. The ordered
        # profile needs an interval with two explicit sample timestamps.
        if "ts" not in record:
            state.timed_since = None
            state.ordered_access = None
        elif state.ordered_access is not None and ts < state.ordered_access.ts:
            # A late pre-read poll makes the frozen baseline ambiguous.
            state.ordered_access = None
        state.last_sample_sent = sent
        interval = ts - state.egress_ts
        if interval < 1:
            # Retain the cumulative counter anchor until one full second
            # elapses. Faster collectors must not erase every byte delta.
            return []
        rate = (sent - state.sent) / interval
        evidence = _egress_evidence(state, ts, sent, rate)
        if evidence is None:
            # Keep the ordinary rate history identical even when an ordered
            # access independently supports review of this interval.
            state.rate = rate if state.intervals == 0 else state.rate * 0.8 + rate * 0.2
            if state.ordered_access is not None:
                evidence = _ordered_access_evidence(state, ts, sent)
        if state.timed_since is None and "ts" in record:
            state.timed_since = ts
        state.egress_ts, state.sent = ts, sent
        state.intervals += 1
        if evidence is None:
            return []
        state.fast_start = state.sustained_start = state.repeated_read = None
        state.ordered_access = None
        state.sensitive_ts = state.access_ts = None
        review = evidence.get("profile") in {"sustained", "repeated_unauthorized_access", "ordered_access"}
        return self._finding("encrypted_egress_spike",
                             "Explicitly encrypted outbound telemetry exceeded the process baseline.",
                             evidence, identity, now,
                             "Medium" if review else "High")

    def _observe_connection(self, record, identity, ts, now):
        domain = _domain(record.get("domain"))
        port = record.get("remote_port")
        if (identity is None or domain is None or type(port) is not int
                or not 1 <= port <= 65535 or port in _COMMON_PORTS):
            return []
        provider = next((suffix for suffix in _DDNS if domain.endswith("." + suffix)), None)
        if provider is None:
            return []
        state = self._process(identity, ts)
        key = hashlib.sha256(domain.encode()).hexdigest(), port
        stamps = state.destinations.setdefault(key, deque(maxlen=8))
        state.destinations.move_to_end(key)
        while len(state.destinations) > 16:
            state.destinations.popitem(last=False)
        if stamps and ts <= stamps[-1]:
            return []
        stamps.append(ts)
        while stamps and stamps[0] < ts - 120:
            stamps.popleft()
        if len(stamps) >= 3 and stamps[-1] - stamps[0] >= 30:
            return self._finding("ddns_unusual_port", "Repeated dynamic DNS connections used an uncommon destination port.",
                                 {"provider": provider, "remote_port": port,
                                  "observations": len(stamps)}, identity, now)
        return []

    def _observe_child(self, record, identity, ts, now):
        parent = _identity(record, "parent_")
        name = record.get("process_name")
        if identity is None or parent is None or not isinstance(name, str):
            return []
        state = self._processes.get(parent)
        if state is None or state.media_ts is None or not 0 <= ts - state.media_ts <= 15:
            return []
        leaf = name.replace("\\", "/").rsplit("/", 1)[-1].lower()
        leaf = leaf[:-4] if leaf.endswith(".exe") else leaf
        if leaf in _SHELLS:
            return self._finding("renderer_shell_child", "A renderer or WebView spawned a shell shortly after media rendering.",
                                 {"parent_pid": parent[0], "parent_create_time": parent[1],
                                  "child_category": "shell", "delay_seconds": round(ts - state.media_ts, 3)},
                                 identity, now, "High")
        return []

    @staticmethod
    def _sensitive_path(value):
        if not isinstance(value, str):
            return None
        path = "/" + value.replace("\\", "/").lower().strip("/") + "/"
        browser = ("/google/chrome/user data/", "/microsoft/edge/user data/",
                   "/mozilla/firefox/profiles/", "/.mozilla/firefox/", "/.config/chromium/",
                   "/application support/google/chrome/", "/application support/firefox/profiles/")
        vaults = ("/microsoft/credentials/", "/microsoft/vault/", "/keychains/", "/.ssh/", "/.gnupg/")
        if any(marker in path for marker in browser):
            return "browser_profile"
        if any(marker in path for marker in vaults):
            return "credential_store"
        return None

    def _observe_http(self, record, identity, now):
        url = record.get("url", "")
        if (not isinstance(url, str) or record.get("encrypted", False) is not False
                or any(char in url for char in "\r\n\t\x00")):
            return []
        # urlsplit caches its arguments. Exclude query values, fragments,
        # credentials and paths before handing it an authority to validate.
        path, _, query = url.partition("#")[0].partition("?")
        absolute = path[:7].lower() == "http://"
        scheme = record.get("scheme", "http" if absolute else "")
        if not isinstance(scheme, str) or scheme.lower() != "http":
            return []
        if absolute or path.startswith("//"):
            authority, _, path = path[7 if absolute else 2:].partition("/")
            host = authority.rsplit("@", 1)[-1]
        elif ":" in path.partition("/")[0] or "://" in path:
            return []
        else:
            host = record.get("host")
        if not isinstance(host, str) or not host or any(c in host for c in "/?#@%\r\n\t"):
            return []
        try:
            if ":" in host and not self._ip_host(host):
                parts = urlsplit("//" + host)
                if not parts.hostname or parts.port == 0:
                    return []
                host = parts.hostname
            host = self._ip_host(host) or (None if host.replace(".", "").isdigit() else _domain(host))
            if host is None:
                return []
            fields = parse_qsl(query, max_num_fields=64, keep_blank_values=True)
            types = {_typed_identifier(fields)}
            # Only adjacent, explicit device-advertising field/UUID pairs
            # in the path. Never search arbitrary text, redirects or fragments.
            segments = path.split("/", 64)
            for name, value in zip(segments, segments[1:]):
                if _AD_UUID.fullmatch(value.lower()):
                    types.add(_ad_type(name, value))
            for key in ("query", "query_string"):
                raw = record.get(key)
                if isinstance(raw, str):
                    extra = parse_qsl(raw.removeprefix("?").partition("#")[0],
                                      max_num_fields=64 - len(fields), keep_blank_values=True)
                    types.add(_typed_identifier(extra))
                    fields.extend(extra)
        except (ValueError, TypeError):
            return []
        for key in ("fields", "query", "headers"):
            mapping = record.get(key)
            if isinstance(mapping, dict):
                types.add(_typed_identifier(list(mapping.items())))
                fields.extend(mapping.items())
        types.update(_ad_type(name, value) for name, value in fields)
        field_names = record.get("field_names", [])
        if isinstance(field_names, (list, tuple)):
            # An explicit empty or opted-out value overrides a name-only hint.
            observed = {_ad_key(name) for name, _ in fields}
            types.update(_ad_type(name, names_only=True)
                         for name in field_names if isinstance(name, str) and _ad_key(name) not in observed)
        types.discard(None)
        if types:
            return self._finding("cleartext_advertising_identifier", "Advertising identifier fields were observed in cleartext HTTP telemetry.",
                                 {"identifier_types": sorted(types), "host": host}, identity, now)
        return []

    @staticmethod
    def _ip_host(host):
        try:
            return str(ipaddress.ip_address(host))
        except ValueError:
            return None

"""Bounded local transfer review. Imported records never become native events."""
from __future__ import annotations

from bisect import bisect_left, bisect_right
from collections import defaultdict
from contextlib import contextmanager, nullcontext
from dataclasses import dataclass, replace
import hashlib
import json
import math
import os
from pathlib import Path
import re
import stat
import sys
import time

from angerona.core.encrypted_transfers import (
    MAX_FLOWS, _address, _integer, _review_transfers, review_transfers,
)
from angerona.core.sysmon_fields import _event_utc, _guid, _positive_int
from angerona.core.security_interop import MAX_IMPORT_BYTES, _regular_local_file

_US = 1_000_000
_MAX_ZEEK_ROWS = 16384
_MAX_ZEEK_LINE = 64 * 1024
_SYSMON = "Sysmon Event Bridge"


def _unique(items):
    result = dict(items)
    if len(items) != len(result):
        raise ValueError("Duplicate JSON key")
    return result


def _invalid_number(_value):
    raise ValueError("Non-finite number")


def _decode(raw):
    value = json.loads(raw.decode("utf-8-sig"), object_pairs_hook=_unique,
                       parse_constant=_invalid_number)
    if type(value) is not dict:
        raise ValueError("Expected a JSON object")
    return value


@contextmanager
def _local(path, limit):
    source = _regular_local_file(Path(path))
    expected = source.stat()
    if expected.st_size > limit:
        raise ValueError("File exceeds review budget")
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NONBLOCK", 0)
    flags |= getattr(os, "O_NOFOLLOW", 0)
    with os.fdopen(os.open(source, flags), "rb") as stream:
        opened = os.fstat(stream.fileno())
        if (not stat.S_ISREG(opened.st_mode) or not os.path.samestat(expected, opened)
                or opened.st_size > limit):
            raise ValueError("File changed during open")
        yield stream
        after = os.fstat(stream.fileno())
        if (after.st_size != opened.st_size or after.st_mtime_ns != opened.st_mtime_ns
                or not os.path.samestat(after, source.stat())):
            raise ValueError("File changed during review")


@contextmanager
def _rows(path, *, zeek):
    line_limit = _MAX_ZEEK_LINE if zeek else 2048
    count_limit = _MAX_ZEEK_ROWS if zeek else MAX_FLOWS
    cap = MAX_IMPORT_BYTES if zeek else line_limit * count_limit
    with _local(path, cap) as stream:
        yield _read_rows(stream, line_limit, count_limit, cap)


def _read_rows(stream, line_limit, count_limit, cap):
    count = total = 0
    while raw := stream.readline(line_limit + 1):
        count += 1
        total += len(raw)
        if count > count_limit or len(raw) > line_limit or total > cap:
            raise ValueError("Record budget exceeded")
        yield count, _decode(raw)


def _micros(value, *, duration=False):
    if (type(value) not in (float, int) or not 0 <= value <= (604800 if duration else 253402300799)
            or not math.isfinite(value) or (not duration and value == 0)):
        raise ValueError("Invalid timestamp or duration")
    return round(value * _US)


def _tuple(row):
    return (_address(row.get("id.orig_h")), _integer(row.get("id.orig_p"), 65535),
            _address(row.get("id.resp_h")), _integer(row.get("id.resp_p"), 65535))


def _uid(row, seen, source):
    uid = row.get("uid")
    if (type(uid) is not str or not re.fullmatch("[a-zA-Z0-9_-]{1,80}", uid)
            or uid in seen or row.get("_path", source) != source):
        raise ValueError("Invalid, duplicate or conflicting Zeek identity")
    seen.add(uid)
    return uid


@dataclass(frozen=True, slots=True)
class _Flow:
    line: int
    start: int
    end: int
    socket: tuple
    sent: int

    def event(self):
        src, _, dst, port = self.socket
        return {"ts": self.end, "flow_id": self.line, "source_ip": str(src),
                "destination_ip": str(dst), "destination_port": port,
                "encrypted": True, "bytes_sent": self.sent}


def _zeek_flows(conn_rows, tls_rows):
    tls = {}
    identities = set()
    for _, row in tls_rows:
        uid = _uid(row, identities, "ssl")
        if (row.get("established") is True and row.get("version") in ("TLSv12", "TLSv13")
                and row.get("proto", "tcp") == "tcp"):
            tls[uid] = _tuple(row), _micros(row.get("ts"))

    seen = set()
    flows = []
    for line, row in conn_rows:
        uid = _uid(row, seen, "conn")
        if (uid not in tls or row.get("proto") != "tcp" or row.get("service") != "ssl"
                or row.get("conn_state") != "SF" or type(row.get("missed_bytes")) is not int
                or row["missed_bytes"] != 0):
            continue
        socket, handshake = tls[uid]
        start = _micros(row.get("ts"))
        end = start + _micros(row.get("duration"), duration=True)
        if socket != _tuple(row) or not start <= handshake <= end:
            continue
        # Zeek orig_bytes includes protocol overhead, not just application data.
        flows.append(_Flow(line, start, end, socket, _integer(row.get("orig_bytes"), minimum=0)))
    # Zeek writes records when sessions expire, which can differ from end order.
    flows.sort(key=lambda flow: (flow.end, flow.line))
    return flows, len(seen) - len(flows), len(identities) - len(flows)


def _generation(manager):
    # Never trigger a sensor import ahead of attested discovery.
    loaded = sys.modules.get("angerona.modules.sysmon_listener")
    modules = getattr(manager, "modules", None)
    producer = modules.get(_SYSMON) if type(modules) is dict else None
    if not loaded or type(producer) is not vars(loaded).get("SysmonListenerModule"):
        return None
    snapshot = producer.collection_snapshot()
    generation = snapshot.get("generation")
    if (snapshot.get("live") is True and snapshot.get("mode") == "native"
            and snapshot.get("source_module") == _SYSMON and type(generation) is str
            and re.fullmatch("[a-f0-9]{64}", generation)):
        return producer, generation
    return None


def _native_observation(event, generation, now):
    from angerona.core.eventbus import is_remote_observe_only

    d = event.details
    if (type(d) is not dict or is_remote_observe_only(event)
            or type(d.get("eid")) is not int or d["eid"] != 3
            or d.get("sensor_source") != "sysmon-native" or d.get("raw_sensor_evidence") is not True
            or d.get("collection_generation") != generation or d.get("initiated") is not True
            or d.get("protocol") not in ("tcp", "TCP")
            or d.get("origin", "local") != "local" or d.get("source_host", "local") != "local"
            or any(d.get(k) for k in ("node_origin", "remote", "synthetic", "simulation", "drill", "practice"))
            or not _guid(d.get("process_guid")) or not _positive_int(d.get("pid"), 0xFFFFFFFF)):
        return None
    stamp = _event_utc(d.get("source_utc_time"))
    if stamp is None or not -5 <= now - stamp <= 300 or not -5 <= now - event.ts <= 300:
        return None
    try:
        socket = (_address(d.get("source_ip")), _positive_int(d.get("source_port"), 65535),
                  _address(d.get("dest_ip")), _positive_int(d.get("dest_port"), 65535))
    except ValueError:
        # A multicast or incomplete record cannot match a unicast pair.
        return None
    if None in socket:
        return None
    return socket, round(stamp * _US)


def _native_matches(manager, flows, reviewed_lines, clock):
    """One-to-one recent connection context only. No PID, path or authority in output."""
    from angerona.core.eventbus import EventBus

    bus = getattr(manager, "bus", None)
    if (not reviewed_lines or type(bus) is not EventBus
            or not bus.mesh_required or not bus.integrity_enabled):
        return 0, "unavailable"
    try:
        source = _generation(manager)
        if source is None:
            return 0, "unavailable"
        index = defaultdict(list)
        receipts = []
        now = clock()
        for original in bus.recent(2048):
            if original.module != _SYSMON or not original.mesh_sig or type(original.details) is not dict:
                continue
            event = replace(original, details=original.details.copy())
            if bus.verify(event) is not True:
                continue
            observation = _native_observation(event, source[1], now)
            if observation:
                key, stamp = observation
                index[key].append(stamp)
                receipts.append(event)
        # Require uniqueness in both directions, including a competing
        # connection with no sent bytes. Keep lookup bounded for busy sockets.
        starts = defaultdict(list)
        for flow in flows:
            starts[flow.socket].append(flow.start)
        for table in (index, starts):
            for stamps in table.values():
                stamps.sort()
        matches = 0
        ambiguous = False
        tolerance = 2 * _US
        for i in reviewed_lines:
            flow = flows[i - 1]
            stamps = index.get(flow.socket, ())
            left = bisect_left(stamps, flow.start - tolerance)
            right = bisect_right(stamps, flow.start + tolerance)
            if left == right:
                continue
            stamp = stamps[left]
            peers = starts[flow.socket]
            if (right - left != 1 or bisect_right(peers, stamp + tolerance)
                    - bisect_left(peers, stamp - tolerance) != 1):
                ambiguous = True
                continue
            matches += 1
        if (_generation(manager) != source or manager.bus is not bus
                or any(bus.verify(event) is not True for event in receipts)):
            return 0, "unavailable"
    except (AttributeError, RuntimeError, OSError, ValueError, TypeError, OverflowError, RecursionError):
        return 0, "unavailable"
    if ambiguous:
        return matches, "ambiguous"
    return matches, "matched" if matches else "unmatched"


def review_files(policy_path, flows_path, *, tls_path=None, manager=None, clock=time.time):
    """Review local snapshots with a separate policy. No imported inputs reach the bus."""
    # Keep every file open until scoring and matching finish. A file can
    # change after its last row was read while another input is processed.
    zeek = tls_path is not None
    with (
        _local(policy_path, 524288) as stream,
        _rows(flows_path, zeek=zeek) as rows,
        (_rows(tls_path, zeek=True) if zeek else nullcontext()) as handshakes,
    ):
        raw = stream.read(524289)
        if len(raw) > 524288:
            raise ValueError("Oversized policy")
        policy = _decode(raw)
        if handshakes is None:
            report = review_transfers(policy, (row for _, row in rows))
            unmatched = orphan_tls = matches = 0
            status = "unavailable"
        else:
            flows, unmatched, orphan_tls = _zeek_flows(rows, handshakes)
            lines = []
            report = _review_transfers(policy, (f.event() for f in flows),
                                       ticks_per_second=_US, reviewed_lines=lines)
            for item in report["violations"]:
                item["line"] = flows[item["line"] - 1].line
            report["total"] += unmatched
            matches, status = _native_matches(manager, flows, lines, clock)
        report.update(unmatched=unmatched, unmatched_tls=orphan_tls, native_matches=matches,
                      native_status=status, policy_sha256=hashlib.sha256(raw).hexdigest())
    return report

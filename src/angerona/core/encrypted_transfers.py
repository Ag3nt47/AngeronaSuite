"""Read-only review of completed outbound flows against an operator's local policy.

The caller supplies one ordered interval of independently attested observations.
No socket access, trust changes, live response, address export or plaintext.
"""
from __future__ import annotations

from collections import Counter, deque
from dataclasses import dataclass
from ipaddress import IPv4Network, IPv6Network, ip_address, ip_network

SCHEMA = "angerona.transfer-policy.v1"
WINDOW = 300
MAX_FLOWS = 32_768
_NETWORK = IPv4Network | IPv6Network
_FLOW_FIELDS = {"ts", "flow_id", "source_ip", "destination_ip", "destination_port",
                "encrypted", "bytes_sent"}


def _fields(value, expected):
    if type(value) is not dict or value.keys() != expected:
        raise ValueError("Missing or unexpected fields")


def _integer(value, maximum=2**63 - 1, minimum=1):
    if type(value) is not int or not minimum <= value <= maximum:
        raise ValueError("Invalid integer")
    return value


def _address(value, *, network=False):
    if (type(value) is not str or not 1 <= len(value) <= 64 or "%" in value
            or (network and "/" not in value)):
        raise ValueError("Expected a literal IP or CIDR")
    try:
        result = ip_network(value, strict=True) if network else ip_address(value)
    except ValueError:
        raise ValueError("Invalid IP or CIDR") from None
    if not network and (result.is_multicast or result.is_unspecified
                        or getattr(result, "ipv4_mapped", None) is not None):
        raise ValueError("Expected a native unicast address")
    return result


@dataclass(frozen=True)
class _Grant:
    destination: _NETWORK
    port: int
    limit: int


def _policy(policy):
    _fields(policy, {"schema", "sources"})
    sources = policy["sources"]
    if (policy["schema"] != SCHEMA or type(sources) is not list
            or not 1 <= len(sources) <= 64):
        raise ValueError("Expected a v1 policy with 1 to 64 source networks")
    rules = {}
    for row in sources:
        _fields(row, {"network", "grants"})
        network = _address(row["network"], network=True)
        if any(network.overlaps(existing) for existing in rules):
            raise ValueError("Ambiguous source policy")
        if type(row["grants"]) is not list or len(row["grants"]) > 64:
            raise ValueError("Expected at most 64 grants per source")
        grants = rules[network] = []
        for entry in row["grants"]:
            _fields(entry, {"destination", "port", "max_bytes"})
            dest = _address(entry["destination"], network=True)
            port = _integer(entry["port"], 65535)
            if any(g.port == port and dest.overlaps(g.destination) for g in grants):
                raise ValueError("Ambiguous destination policy")
            grants.append(_Grant(dest, port, _integer(entry["max_bytes"])))
    return rules


def review_transfers(policy, events):
    """Assess a single bounded capture. Duplicate, invalid or unordered data fails the review.

    Counts are deltas for complete flows, never cumulative process counters.
    The rolling budget is per individual sender and grant across all its peers.
    Only input row numbers are returned to locate evidence in the private capture.
    """
    return _review_transfers(policy, events)


def _review_transfers(policy, events, *, ticks_per_second=1, reviewed_lines=None):
    """Also support subsecond log timestamps without truncating window boundaries."""
    rules = _policy(policy)
    seen = set()
    history = deque()
    totals = Counter()
    counts = Counter()
    violations = []
    previous = 0
    for line, row in enumerate(events, 1):
        if line > MAX_FLOWS:
            raise ValueError("Too many flows")
        _fields(row, _FLOW_FIELDS)
        ts = _integer(row["ts"])
        flow_id = _integer(row["flow_id"], 2**64 - 1)
        if ts < previous or flow_id in seen:
            raise ValueError("Out-of-order or duplicate flow")
        previous = ts
        seen.add(flow_id)
        sender = _address(row["source_ip"])
        peer = _address(row["destination_ip"])
        port = _integer(row["destination_port"], 65535)
        sent = _integer(row["bytes_sent"], minimum=0)
        if type(row["encrypted"]) is not bool:
            raise ValueError("Encryption observation required")
        if not row["encrypted"] or not sent:
            counts["ineligible"] += 1
            continue
        grants = next((grants for net, grants in rules.items() if sender in net), None)
        if grants is None:
            counts["out_of_scope"] += 1
            continue
        counts["reviewed"] += 1
        if reviewed_lines is not None:
            reviewed_lines.append(line)
        grant = next((g for g in grants if g.port == port and peer in g.destination), None)
        if grant is None:
            violations.append({"line": line, "reason": "outside_grant"})
            continue
        while history and history[0][0] <= ts - WINDOW * ticks_per_second:
            _, old_key, amount = history.popleft()
            totals[old_key] -= amount
            if not totals[old_key]:
                del totals[old_key]
        key = (sender, grant)
        totals[key] += sent
        history.append((ts, key, sent))
        if totals[key] > grant.limit:
            violations.append({"line": line, "reason": "over_budget",
                               "window_bytes": totals[key], "limit": grant.limit})
    return {
        "status": "review" if violations else "within_policy" if counts["reviewed"] else "unmeasured",
        "total": len(seen), "reviewed": counts["reviewed"], "ineligible": counts["ineligible"],
        "out_of_scope": counts["out_of_scope"], "violations": violations,
        "window_seconds": WINDOW, "response_authorized": False,
    }

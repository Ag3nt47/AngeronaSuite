"""Format regression on the published 1.17.5 synthetic policy cases."""
import hashlib
import json

from angerona.core.encrypted_transfers import review_transfers
from angerona.core.transfer_review import review_files
from tools.benchmark_transfer_policy import DATA


def _write_zeek_pair(events, conn_path, ssl_path):
    connections, handshakes = [], []
    for index, event in enumerate(events):
        assert event["encrypted"] is True
        # Only completion time is recorded. Vary synthetic durations so start
        # order can differ from end order, keeping each original end exact.
        duration = (1 + index % 8) / 4
        start = event["ts"] - duration
        identity = {
            "uid": str(event["flow_id"]),
            "id.orig_h": event["source_ip"], "id.orig_p": 49152 + index,
            "id.resp_h": event["destination_ip"], "id.resp_p": event["destination_port"],
        }
        connections.append(json.dumps({
            **identity, "_path": "conn", "ts": start, "duration": duration,
            "proto": "tcp", "service": "ssl", "conn_state": "SF",
            "missed_bytes": 0, "orig_bytes": event["bytes_sent"],
        }))
        handshakes.append(json.dumps({
            **identity, "_path": "ssl", "ts": start + duration / 2,
            "version": "TLSv13", "established": True,
        }))
    conn_path.write_text("\n".join(connections) + "\n", encoding="utf-8")
    # Require a join by identity even when the logs have different row orders.
    ssl_path.write_text("\n".join(reversed(handshakes)) + "\n", encoding="utf-8")


def test_zeek_roundtrip_preserves_each_normalized_policy_review(tmp_path):
    policy_path = DATA / "policy.json"
    raw_policy = policy_path.read_bytes()
    policy = json.loads(raw_policy)
    policy_hash = hashlib.sha256(raw_policy).hexdigest()
    original = json.loads((DATA / "report.json").read_text(encoding="utf-8"))
    cases = (DATA / "flows.jsonl").read_text(encoding="utf-8").splitlines()
    conn, ssl = tmp_path / "conn.jsonl", tmp_path / "ssl.jsonl"
    assert len(cases) == 160
    decisions = {}
    reviewed = 0
    for line in cases:
        case = json.loads(line)
        events = case["events"]
        expected = review_transfers(policy, events)
        _write_zeek_pair(events, conn, ssl)
        actual = review_files(policy_path, conn, tls_path=ssl)
        assert actual == {
            **expected, "policy_sha256": policy_hash,
            "unmatched": 0, "unmatched_tls": 0,
            "native_matches": 0, "native_status": "unavailable",
        }, case["id"]
        decisions[case["id"]] = bool(actual["violations"])
        reviewed += actual["reviewed"]

    assert decisions == original["predictions"]
    assert sum(decisions.values()) == 80
    assert reviewed == 2466

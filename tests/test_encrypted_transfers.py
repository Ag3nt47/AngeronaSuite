"""Offline review with synthetic completed-flow records. No network traffic."""
import json

import pytest

from angerona.core.encrypted_transfers import SCHEMA, review_transfers
from tools.review_encrypted_transfers import review_files


GRANT = dict(destination="192.0.2.0/24", port=8443, max_bytes=100)
SOURCE = dict(network="10.0.0.0/24", grants=[GRANT])
POLICY = dict(schema=SCHEMA, sources=[SOURCE])


def flow(num, **overrides):
    return dict({"ts": 1000, "flow_id": num, "source_ip": "10.0.0.1",
                 "destination_ip": "192.0.2.2", "destination_port": 8443,
                 "encrypted": True, "bytes_sent": 50}, **overrides)


def test_aggregate_across_peers_with_independent_hosts_and_exact_expiry():
    events = [flow(1), flow(2, destination_ip="192.0.2.3"),
              flow(3, source_ip="10.0.0.2", bytes_sent=100), flow(4, ts=1299, bytes_sent=1),
              flow(5, ts=1300, bytes_sent=99), flow(6, ts=1301, destination_port=443)]
    report = review_transfers(POLICY, events)
    assert report["violations"] == [
        {"line": 4, "reason": "over_budget", "window_bytes": 101, "limit": 100},
        {"line": 6, "reason": "outside_grant"},
    ]
    assert report["reviewed"] == len(events)
    assert report["status"] == "review" and report["response_authorized"] is False
    assert "192.0.2" not in repr(report) and "10.0." not in repr(report)


def test_no_eligible_flow_is_not_a_clean_bill_of_health():
    events = [flow(1, encrypted=False, destination_port=443), flow(2, bytes_sent=0),
              flow(3, source_ip="10.1.0.1")]
    report = review_transfers(POLICY, events)
    assert report["status"] == "unmeasured" and not report["violations"]
    assert (report["ineligible"], report["out_of_scope"]) == (2, 1)
    assert review_transfers(POLICY, [])["status"] == "unmeasured"


@pytest.mark.parametrize("overrides", [
    {"encrypted": 1}, {"bytes_sent": True}, {"bytes_sent": -1}, {"ts": 999},
    {"destination_port": 65536}, {"flow_id": 1}, {"grant": True},
    {"source_ip": "10.0.0.1%5"}, {"destination_ip": "::ffff:192.0.2.2"},
    {"destination_ip": "peer.invalid"},
])
def test_invalid_record_aborts_the_entire_review(overrides):
    with pytest.raises(ValueError):
        review_transfers(POLICY, [flow(1), flow(2, **overrides)])


@pytest.mark.parametrize("other", [
    {"network": "10.0.0.0/25", "grants": []},
    {"network": "10.1.0.0/24", "grants": [GRANT, dict(GRANT, destination="192.0.2.0/25")]},
])
def test_ambiguous_policy_is_an_error(other):
    with pytest.raises(ValueError):
        review_transfers(dict(POLICY, sources=[SOURCE, other]), [])


def test_offline_reader_limits_and_duplicate_keys(tmp_path):
    policy, data = tmp_path / "p.json", tmp_path / "f.jsonl"
    policy.write_text(json.dumps(POLICY))
    data.write_text(json.dumps(flow(1)))
    assert review_files(policy, data)["status"] == "within_policy"
    for invalid in ('{"ts":1,' + json.dumps(flow(1))[1:], " " * 2049 + json.dumps(flow(1))):
        data.write_text(invalid)
        with pytest.raises(ValueError):
            review_files(policy, data)


def test_policy_conformance_is_separate_from_behavioral_detection():
    from tools.benchmark_transfer_policy import DATA, benchmark
    result = benchmark()
    assert result == json.loads((DATA / "report.json").read_text(encoding="utf-8"))
    assert result["events"] == 2466
    assert (result["tp"], result["tn"], result["fp"], result["fn"]) == (80, 80, 0, 0)

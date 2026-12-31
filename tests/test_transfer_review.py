"""Inert Zeek snapshots and a local bus fixture. No packet or Windows access."""
from datetime import datetime, timezone
import hashlib
import json
from types import SimpleNamespace
import sys

import pytest

from angerona.core import enclave_mesh
from angerona.core.encrypted_transfers import SCHEMA
from angerona.core.eventbus import BusAuthority, Event, EventBus, Severity
from angerona.core.operations_center import LocalOperationsCenter
from angerona.core.transfer_review import review_files
from angerona.modules.sysmon_listener import SysmonListenerModule

NOW = 1710356000
PAIR = {"id.orig_h": "10.0.0.1", "id.orig_p": 51000,
        "id.resp_h": "192.0.2.8", "id.resp_p": 8443}
CONN = dict(PAIR, _path="conn", ts=NOW, uid="A", proto="tcp", service="ssl",
            conn_state="SF", missed_bytes=0, duration=2, orig_bytes=60, resp_bytes=10000)
SSL = dict(PAIR, _path="ssl", ts=NOW + 1, uid="A", established=True,
           version="TLSv13", server_name="private.invalid")
POLICY = {"schema": SCHEMA, "sources": [{"network": "10.0.0.0/24", "grants": [
    {"destination": "192.0.2.0/24", "port": 8443, "max_bytes": 100}]}]}


@pytest.fixture
def files(tmp_path):
    policy, conn, tls = (tmp_path / name for name in ("policy.json", "conn.log", "ssl.log"))
    policy.write_text(json.dumps(POLICY))

    def write(conns=(CONN,), handshakes=(SSL,)):
        for path, records in ((conn, conns), (tls, handshakes)):
            path.write_text("\n".join(map(json.dumps, records)))
        return dict(policy_path=policy, flows_path=conn, tls_path=tls)
    return write


@pytest.mark.parametrize("delta,expected", [(299.999999, True), (300, False), (300.000001, False)])
def test_window_uses_completion_times_and_reports_original_lines(files, delta, expected):
    other = dict(CONN, uid="B", ts=NOW + delta, duration=2.25)
    first = dict(CONN, duration=2.25)
    report = review_files(**files([other, first], [SSL, dict(SSL, uid="B", ts=NOW + delta + 1)]))
    assert report["reviewed"] == report["total"] == 2
    assert report["violations"] == ([{"line": 1, "reason": "over_budget",
                                      "window_bytes": 120, "limit": 100}] if expected else [])
    assert report["native_matches"] == 0 and report["native_status"] == "unavailable"
    assert report["response_authorized"] is False
    assert all(value not in repr(report) for value in ("private.invalid", "192.0.2", "10.0.0."))


@pytest.mark.parametrize("conn,ssl", [
    ({"missed_bytes": 1}, {}), ({"missed_bytes": False}, {}), ({"conn_state": "RSTO"}, {}),
    ({"proto": "udp"}, {}), ({"service": "http", "id.resp_p": 443}, {"id.resp_p": 443}),
    ({}, {"uid": "B"}), ({}, {"id.orig_h": "10.0.0.2"}), ({}, {"id.resp_p": 443}),
    ({}, {"id.orig_p": 51001}), ({}, {"id.resp_h": "192.0.2.9"}), ({}, {"proto": "udp"}),
    ({}, {"established": 1}), ({}, {"version": "unobserved"}), ({}, {"ts": NOW - .1}),
    ({}, {"ts": NOW + 2.1}),
])
def test_partial_or_contradictory_evidence_stays_unmeasured(files, conn, ssl):
    report = review_files(**files([dict(CONN, **conn)], [dict(SSL, **ssl)]))
    assert report["unmatched"] == report["unmatched_tls"] == report["total"] == 1
    assert report["status"] == "unmeasured" and not report["violations"]


def test_missing_tls_or_zero_counter_never_counts_inbound_data(files):
    report = review_files(**files(handshakes=[]))
    assert report["unmatched"] == 1 and report["unmatched_tls"] == 0
    report = review_files(**files([dict(CONN, orig_bytes=0)], [dict(SSL, version="TLSv12")]))
    assert report["ineligible"] == 1 and report["unmatched"] == 0
    assert report["status"] == "unmeasured"


@pytest.mark.parametrize("conns,tls", [
    ([CONN, CONN], [SSL]), ([CONN], [SSL, SSL]), ([dict(CONN, orig_bytes=True)], [SSL]),
    ([dict(CONN, _path="ssl")], [SSL]), ([dict(CONN, duration=-1)], [SSL]),
    ([dict(CONN, ts=float("nan"))], [SSL]), ([CONN], [dict(SSL, **{"id.orig_p": 65536})]),
    ([CONN], [dict(SSL, server_name="s" * 65536)]),
])
def test_invalid_capture_fails_instead_of_reporting_partial_pass(files, conns, tls):
    with pytest.raises(ValueError):
        review_files(**files(conns, tls))


def test_success_and_denial_audit_redact_private_inputs(files, tmp_path):
    paths = files([dict(CONN, orig_bytes=200)])
    service = LocalOperationsCenter(tmp_path, master_key=b"k" * 32)
    try:
        report = service.review_encrypted_flows(**paths)
        assert report["status"] == "review"
        ok = service.audit_records()[0].entry
        assert ok.action == "interop.transfer-review" and ok.details["violation_count"] == 1
        assert ok.details["policy_sha256"] == hashlib.sha256(paths["policy_path"].read_bytes()).hexdigest()
        paths["tls_path"].write_text('{"uid":"secret","uid":"A"}')
        with pytest.raises(ValueError, match="incomplete"):
            service.review_encrypted_flows(**paths)
        [failure] = [item.entry for item in service.audit_records() if item.entry.result == "failure"]
        assert failure.result == "failure" and failure.action == ok.action
        for value in ("private.invalid", "secret", "violations", str(tmp_path), "10.0.0.1", "192.0.2.8"):
            assert value not in repr((ok, failure))
    finally:
        service.close()


@pytest.fixture
def native(monkeypatch, request):
    bus = EventBus()
    bus.arm(BusAuthority(b"s" * 32))
    monkeypatch.setattr(enclave_mesh.MeshAuthority, "start_rotator", lambda _self: None)
    request.addfinalizer(bus.close_mesh)
    bus.activate_mesh()
    sensor = SysmonListenerModule()
    monkeypatch.setattr(sensor, "collection_snapshot", lambda: dict(
        mode="native", live=True, source_module=sensor.name, generation="a" * 64))
    manager = SimpleNamespace(bus=bus, modules={sensor.name: sensor})
    publish = bus.enroll_mesh_publisher(sensor.name, "b" * 64)

    def emit(stamp=NOW, **extra):
        utc = datetime.fromtimestamp(stamp, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S.000")
        d = dict(eid=3, sensor_source="sysmon-native", raw_sensor_evidence=True,
                 source_utc_time=utc, collection_generation="a" * 64, initiated=True,
                 protocol="tcp", pid="712", process_guid="{00000000-0000-0000-0000-000000000712}",
                 source_ip="10.0.0.1", source_port="51000", dest_ip="192.0.2.8", dest_port="8443")
        publish(Event(sensor.name, "Inert Sysmon record", Severity.INFO, stamp, d | extra))
    return manager, emit


def test_only_one_to_one_fresh_receipts_count_and_never_authorize(files, native):
    manager, emit = native
    emit()
    opts = dict(manager=manager, clock=lambda: NOW + 10)
    result = review_files(**files(), **opts)
    assert result["native_matches"] == 1 and result["native_status"] == "matched"
    assert result["response_authorized"] is False and "pid" not in result and "process_guid" not in result
    assert len(manager.bus.recent(50)) == 1
    stale = review_files(**files(), manager=manager, clock=lambda: NOW + 301)
    assert stale["native_matches"] == 0
    emit(NOW + 1)
    result = review_files(**files(), **opts)
    assert result["native_status"] == "ambiguous" and not result["native_matches"]


def test_reverse_ambiguity_excludes_shared_match_even_on_one_unique_candidate(files, native):
    manager, emit = native
    emit()
    emit(NOW + 4)
    paths = files([CONN, dict(CONN, ts=NOW + 2, uid="B")], [SSL, dict(SSL, ts=NOW + 3, uid="B")])
    result = review_files(**paths, manager=manager, clock=lambda: NOW + 10)
    assert result["native_matches"] == 0 and result["native_status"] == "ambiguous"


@pytest.mark.parametrize("extra", [
    {"eid": 1}, {"initiated": False}, {"protocol": "udp"}, {"dest_port": 443},
    {"process_guid": ""}, {"pid": True}, {"source_utc_time": "invalid"}, {"source_port": "1"},
    {"collection_generation": "d" * 64}, {"node_origin": "remote"}, {"simulation": True},
])
def test_irrelevant_local_evidence_cannot_supply_a_match(files, native, extra):
    manager, emit = native
    emit(**extra)
    assert review_files(**files(), manager=manager, clock=lambda: NOW)["native_matches"] == 0


def test_review_does_not_import_held_sensor(files, native, monkeypatch):
    manager, emit = native
    emit()
    monkeypatch.delitem(sys.modules, "angerona.modules.sysmon_listener")
    result = review_files(**files(), manager=manager, clock=lambda: NOW)
    assert result["native_status"] == "unavailable"
    assert "angerona.modules.sysmon_listener" not in sys.modules


def test_receipt_revocation_during_review_cancels_native_context(files, native, monkeypatch):
    manager, emit = native
    emit()
    verify = manager.bus.verify
    calls = []

    def verify_then_revoke(event):
        calls.append(event)
        return len(calls) == 1 and verify(event)
    monkeypatch.setattr(manager.bus, "verify", verify_then_revoke)
    result = review_files(**files(), manager=manager, clock=lambda: NOW)
    assert len(calls) == 2 and calls[0] is calls[1]
    assert result["native_status"] == "unavailable" and not result["native_matches"]
    assert result["reviewed"] == 1 and not result["response_authorized"]


def test_mesh_off_or_modified_receipt_has_no_native_credit(files, native):
    manager, emit = native
    emit()
    [event] = manager.bus.recent()
    event.details["pid"] = "713"
    result = review_files(**files(), manager=manager, clock=lambda: NOW)
    assert not result["native_matches"]
    manager.bus = EventBus()
    manager.bus.arm(BusAuthority(b"s" * 32))
    manager.bus.publish(event)
    result = review_files(**files(), manager=manager, clock=lambda: NOW)
    assert not result["native_matches"] and result["native_status"] == "unavailable"


def test_unrelated_non_unicast_observation_does_not_hide_a_unique_match(native, files):
    manager, emit = native
    emit()
    emit(NOW + 1, dest_ip="224.0.0.1")
    result = review_files(**files(), manager=manager, clock=lambda: NOW + 5)
    assert result["native_matches"] == 1 and result["native_status"] == "matched"


@pytest.mark.parametrize("changed", ["policy_path", "flows_path", "tls_path"])
def test_zeek_inputs_must_stay_stable_through_native_matching(files, native, changed):
    paths = files()
    manager, emit = native
    emit()

    def change_after_parsing():
        with paths[changed].open("ab") as writer:
            writer.write(b" ")
        return NOW

    with pytest.raises(ValueError, match="File changed during review"):
        review_files(**paths, manager=manager, clock=change_after_parsing)
    assert review_files(**paths)["status"] == "within_policy"


@pytest.mark.parametrize("changed", ["policy_path", "flows_path"])
def test_normalized_inputs_must_stay_stable_through_scoring(files, monkeypatch, changed):
    from angerona.core import transfer_review as review

    paths = files([dict(ts=NOW, flow_id=1, source_ip="10.0.0.1", destination_ip="192.0.2.8",
                        destination_port=8443, encrypted=True, bytes_sent=60)])
    paths.pop("tls_path")
    score = review.review_transfers

    def change_after_parsing(policy, rows):
        result = score(policy, rows)
        with paths[changed].open("ab") as writer:
            writer.write(b" ")
        return result

    with monkeypatch.context() as patch:
        patch.setattr(review, "review_transfers", change_after_parsing)
        with pytest.raises(ValueError, match="File changed during review"):
            review_files(**paths)
    assert review_files(**paths)["status"] == "within_policy"


def test_input_limits_and_file_identity(files, monkeypatch):
    from angerona.core import transfer_review as review

    paths = files()
    with pytest.raises(ValueError):
        review_files(**(paths | {"flows_path": "//untrusted.invalid/share/conn.log"}))
    with pytest.raises(ValueError, match="budget"):
        with monkeypatch.context() as limits:
            limits.setattr(review, "_MAX_ZEEK_ROWS", 1)
            review_files(**files([CONN, dict(CONN, uid="B")]))
    paths = files()
    with pytest.raises(ValueError, match="changed"):
        with review._local(paths["flows_path"], 1024) as stream:
            assert stream.read()
            with paths["flows_path"].open("ab") as other:
                other.write(b" ")
    paths["policy_path"].write_bytes(b" " * 524289)
    with pytest.raises(ValueError, match="budget"):
        review_files(**paths)

"""Exercise classic/modern record binding with an inert, in-memory Event Log."""
from datetime import datetime, timedelta, timezone
import json
from types import SimpleNamespace

import pytest

from angerona.modules import sysmon_listener as sensor


def _record():
    fields = {
        "RuleName": "-", "UtcTime": "2026-04-08 12:00:00.123",
        "ProcessGuid": "{00000000-0000-0000-0000-000000000123}", "ProcessId": "123",
        "Image": r"C:\fixture\client.exe", "User": "private-user", "Protocol": "tcp",
        "Initiated": "true", "SourceIsIpv6": "false", "SourceIp": "192.0.2.1",
        "SourceHostname": "-", "SourcePort": "51001", "SourcePortName": "-",
        "DestinationIsIpv6": "false", "DestinationIp": "198.51.100.2",
        "DestinationHostname": "-", "DestinationPort": "443", "DestinationPortName": "-",
    }
    record = SimpleNamespace(
        RecordNumber=7, SourceName=sensor._SYSMON_PROVIDER, EventID=3,
        TimeGenerated=datetime(2026, 4, 8, 14, 0, 1, tzinfo=timezone(timedelta(hours=2))),
        ComputerName="fixture.local", StringInserts=tuple(fields.values()),
    )
    data = "".join(f'<Data Name="{name}">{value}</Data>' for name, value in fields.items())
    return record, (
        f'<Event xmlns="{sensor._NS}"><System>'
        '<Provider Name="Microsoft-Windows-Sysmon" Guid="{5770385F-C22A-43E0-BF4C-06F5698FFBD9}"/>'
        '<EventID>3</EventID><TimeCreated SystemTime="2026-04-08T12:00:01.1234567Z"/>'
        '<EventRecordID>7</EventRecordID><Channel>Microsoft-Windows-Sysmon/Operational</Channel>'
        f'<Computer>fixture.local</Computer></System><EventData>{data}</EventData></Event>'
    )


class _Log:
    EvtQueryChannelPath, EvtQueryForwardDirection, EvtRenderEventXml = 1, 256, 1

    def __init__(self):
        self.record, self.xml = _record()
        self.first = SimpleNamespace(**(vars(self.record) | {"RecordNumber": 6}))
        self.poll = object()
        self.calls = []
        self.closed = []
        self.query = SimpleNamespace(Close=lambda: self.closed.append("query"))
        self.event = SimpleNamespace(Close=lambda: self.closed.append("event"))
        self.verifier = object()

    def EvtQuery(self, *args):
        self.calls.append(args)
        return self.query

    def EvtNext(self, *args):
        self.calls.append(args)
        return (self.event,)

    def EvtRender(self, *args):
        self.calls.append(args)
        return self.xml

    def OpenEventLog(self, server, channel):
        assert server is None and channel == sensor._SYSMON_CHANNEL
        return self.verifier

    def CloseEventLog(self, handle):
        assert handle is self.verifier
        self.closed.append("verifier")

    def GetOldestEventLogRecord(self, handle):
        return self.first.RecordNumber

    def GetNumberOfEventLogRecords(self, handle):
        return 2

    def ReadEventLog(self, handle, flags, offset, size=None):
        self.calls.append((handle, flags, offset, size))
        assert flags == sensor._EVTLOG_SEEK_FWD
        return [self.first if offset == 6 else self.record]


@pytest.fixture
def native(tmp_path, monkeypatch):
    api = _Log()
    module = sensor.SysmonListenerModule(data_root=tmp_path, cursor_key=b"x" * 32)
    module._evtlog_handle = api.poll
    module._channel_generation = module._generation("observed", 6, module._record_digest(api.first))
    emitted = []
    monkeypatch.setattr(module, "emit", lambda message, severity, **d: emitted.append(d))
    return module, api, emitted


def test_exact_native_lookup_keeps_original_checkpoint_and_does_not_move_poll_handle(native):
    module, api, emitted = native
    assert module._save_cursor(6, record_anchor=module._record_digest(api.first))
    anchor = module._record_digest(api.record)
    module._reseek_and_drain(api)
    assert module._load_cursor() == 7 and module._loaded_cursor_anchor == anchor
    assert module._record_digest(api.record) == anchor
    [row] = [item for item in emitted if item.get("eid") == 3]
    assert row["sensor_source"] == "sysmon-native" and row["response_authorized"] is False
    assert row["collection_generation"] == module.collection_snapshot()["generation"]
    assert row["source_utc_time"] == "2026-04-08 12:00:00.123" and row["initiated"] is True
    assert row["source_port"] == "51001" and row["dest_port"] == "443"
    assert row["pid"] == "123" and row["community_id"].startswith("1:")
    assert api.calls[-4:] == [
        (sensor._SYSMON_CHANNEL, 257,
         "*[System[EventRecordID=7 and EventID=3 and Provider[@Name='Microsoft-Windows-Sysmon']]]"),
        (api.query, 1, 100, 0), (api.event, 1), (api.verifier, sensor._EVTLOG_SEEK_FWD, 6, 65536),
    ]
    assert api.closed == ["event", "query", "verifier"]
    module._reseek_and_drain(api)
    assert len([item for item in emitted if item.get("eid") == 3]) == 1


def _rejected(module, api, emitted):
    with sensor._NetworkPoll(api, sensor.time.monotonic() + 1.0) as poll:
        module._network_poll = poll
        module._process_record(api.record)
        module._network_poll = None
    [row] = emitted
    assert row["coverage_state"] == "unavailable" and row["response_authorized"] is False
    assert row["error_type"] == "NetworkXmlUnverified"
    assert "sensor_source" not in row and "private-user" not in repr(row)
    assert not module._cursor_path.exists()


@pytest.mark.parametrize("old,new", [
    ('Name="Microsoft-Windows-Sysmon"', 'Name="Microsoft-Windows-Sysmon-Other"'),
    ("5770385F", "5770385E"), ("Operational", "Other"), ("fixture.local", "wrong.local"),
    ("<EventID>3", "<EventID>1"), ("<EventRecordID>7", "<EventRecordID>8"),
    ("12:00:01.", "12:00:00."), ("12:00:01.", "12:00:01x"),
    ("51001", "51002"), ('Name="ProcessGuid"', 'Name="ProcessId"'),
    ("</System>", "<EventID>3</EventID></System>"),
    ("</Event>", "<EventData/></Event>"), ("</Event>", ""),
    ("<Event ", "<!DOCTYPE Event><Event "), ("198.51.100.2", "<Data>198.51.100.2</Data>"),
    ("private-user", "X" * (1024 * 1024)),
], ids=["provider", "guid", "channel", "host", "eid", "record", "time", "invalid-time",
        "same-second-replacement", "duplicate-name", "duplicate-eid", "duplicate-data",
        "truncated", "dtd", "nested", "oversized"])
def test_invalid_or_substituted_xml_never_falls_back_to_insertion_text(native, old, new):
    module, api, emitted = native
    api.xml = api.xml.replace(old, new)
    _rejected(module, api, emitted)
    assert api.closed == ["event", "query"]


@pytest.mark.parametrize("fault", ["timeout", "missing", "render", "changed", "rollover", "reopen"])
def test_failures_and_reused_ids_retire_every_owned_handle(native, fault):
    module, api, emitted = native

    def fail(*args):
        raise OSError("private-user")

    if fault == "timeout":
        api.EvtNext = fail
    elif fault == "missing":
        api.EvtNext = lambda *args: ()
    elif fault == "render":
        api.EvtRender = fail
    elif fault == "changed":
        api.first.StringInserts = ("replacement",)
    elif fault == "rollover":
        api.first.RecordNumber += 1
    else:
        def reopen(*args):
            module._collection_session = "changed"
            return api.xml
        api.EvtRender = reopen
    _rejected(module, api, emitted)
    expected = ["query"]
    if fault not in {"missing", "timeout"}:
        expected.insert(0, "event")
    if fault in {"changed", "rollover", "reopen"}:
        expected.append("verifier")
    assert api.closed == expected


def test_unobserved_generation_cannot_promote_xml_shaped_rule_name(native):
    module, api, emitted = native
    api.record.StringInserts = (api.xml, "untrusted")
    module._channel_generation = module._generation("empty", 0, "0" * 64)
    _rejected(module, api, emitted)
    assert not api.calls


@pytest.mark.parametrize("timed_out", [False, True])
def test_deadline_defers_in_flight_event_without_checkpoint_or_partial_receipt(
    native, monkeypatch, timed_out
):
    module, api, emitted = native
    assert module._save_cursor(6, record_anchor=module._record_digest(api.first))
    clock = [10.0]
    monkeypatch.setattr(sensor, "time", SimpleNamespace(monotonic=lambda: clock[0], time=lambda: 100.0))

    def query(*_):
        clock[0] += 0.95
        return api.query

    def next_event(_handle, count, timeout, flags):
        assert count == 1 and flags == 0 and 0 < timeout <= 50
        clock[0] += 0.1
        if timed_out:
            raise OSError("private-user")
        return (api.event,)

    api.EvtQuery = query
    api.EvtNext = next_event
    module._reseek_and_drain(api)
    assert module._network_poll is None
    assert module._load_cursor() == 6 and module._continuity_state == "verified"
    assert not any("eid" in row for row in emitted)
    assert api.closed == (["query"] if timed_out else ["event", "query"])


def test_classic_anchor_reader_is_reused_and_rechecked_within_a_poll(native):
    module, api, emitted = native
    with sensor._NetworkPoll(api, sensor.time.monotonic() + 1.0) as poll:
        module._network_poll = poll
        module._process_record(api.record)
        api.first.StringInserts = ("replaced",)
        module._process_record(api.record)
    assert emitted[0]["sensor_source"] == "sysmon-native"
    assert emitted[1]["coverage_state"] == "unavailable"
    assert api.closed == ["event", "query", "event", "query", "verifier"]


def test_signed_native_render_joins_one_local_zeek_connection(tmp_path, monkeypatch, request):
    from angerona.core import enclave_mesh, module_base
    from angerona.core.encrypted_transfers import SCHEMA
    from angerona.core.eventbus import BusAuthority, EventBus
    from angerona.core.transfer_review import review_files

    api = _Log()
    stamp = datetime.fromisoformat(api.record.StringInserts[1]).replace(tzinfo=timezone.utc).timestamp()
    monkeypatch.setattr(module_base, "time", SimpleNamespace(time=lambda: stamp))
    monkeypatch.setattr(enclave_mesh.MeshAuthority, "start_rotator", lambda _self: None)
    bus = EventBus()
    bus.arm(BusAuthority(b"s" * 32))
    request.addfinalizer(bus.close_mesh)
    bus.activate_mesh()
    module = sensor.SysmonListenerModule(data_root=tmp_path, cursor_key=b"x" * 32)
    module.bind(bus)
    module._mesh_publishers = {module.name: bus.enroll_mesh_publisher(module.name, "b" * 64)}
    module._evtlog_handle = api.poll
    anchor = module._record_digest(api.first)
    assert module._save_cursor(6, record_anchor=anchor, generation=module._generation("observed", 6, anchor))
    module._reseek_and_drain(api)
    [event] = [e for e in bus.recent(10) if e.details.get("eid") == 3]
    assert event.ts == stamp and event.mesh_sig and bus.verify(event)
    assert event.details["response_authorized"] is False

    policy, conn, tls = (tmp_path / name for name in ("policy.json", "conn.log", "ssl.log"))
    policy.write_text(json.dumps({"schema": SCHEMA, "sources": [{"network": "192.0.2.0/24",
                      "grants": [{"destination": "198.51.100.2/32", "port": 443, "max_bytes": 100}]}]}))
    pair = {"uid": "A", "id.orig_h": "192.0.2.1", "id.orig_p": 51001,
            "id.resp_h": "198.51.100.2", "id.resp_p": 443}
    conn.write_text(json.dumps(dict(pair, ts=stamp, proto="tcp", service="ssl", conn_state="SF",
                                    missed_bytes=0, duration=2, orig_bytes=101)))
    tls.write_text(json.dumps(dict(pair, ts=stamp + 1, established=True, version="TLSv13")))
    manager = SimpleNamespace(bus=bus, modules={module.name: module})
    revision = bus.revision()
    report = review_files(policy, conn, tls_path=tls, manager=manager, clock=lambda: stamp + 10)
    assert report["native_status"] == "matched" and report["native_matches"] == 1
    assert report["status"] == "review" and report["response_authorized"] is False
    assert not {"pid", "process_guid", "response_contract"} & report.keys()
    assert bus.revision() == revision and "198.51.100.2" not in repr(report)

"""Offline regressions for repeated work in shared connection snapshot consumers."""
from types import SimpleNamespace

from angerona.modules import beacon_detector as beacon
from angerona.modules import network_monitor as network
from angerona.telemetry.sensors import ConnectionList, ConnectionSnapshot


def _socket(port, *, remote=443, status="ESTABLISHED", birth=1.0):
    return {
        "pid": 11, "process_create_time": birth, "status": status,
        "laddr": f"10.0.0.1:{port}", "raddr": f"8.8.8.8:{remote}",
    }


def _table(*rows):
    return ConnectionList(ConnectionSnapshot(rows, 100.0, True, len(rows), 0))


def _run_network(monkeypatch, *tables):
    monitor = network.NetworkMonitorModule()
    snapshots = iter(tables)
    polls = iter(range(len(tables) - 1))
    alerts = []

    def sleep(_period):
        if next(polls, None) is None:
            monitor._stop.set()

    monkeypatch.setattr(network, "list_connections", lambda **kwargs: next(snapshots))
    monkeypatch.setattr(network, "interface_type_for_local_ip", lambda ip: "Physical")
    monkeypatch.setattr(network, "is_ip_flagged", lambda ip: False)
    monkeypatch.setattr(monitor, "sleep", sleep)
    monkeypatch.setattr(monitor, "emit",
                        lambda msg, severity, **data: alerts.append((severity, data)))
    monitor.run()
    return [(severity.name, data) for severity, data in alerts if data]


def test_startup_pending_socket_is_not_an_established_baseline(monkeypatch):
    pending = _socket(40000, remote=4444, status="SYN_SENT")
    connected = _socket(40000, remote=4444)
    alerts = _run_network(monkeypatch, _table(pending), _table(connected), _table(connected))
    assert [level for level, _ in alerts] == ["HIGH"]
    assert alerts[0][1]["community_id"].startswith("1:")
    assert "response_authorized" not in alerts[0][1]


def test_repeat_peers_skip_unused_details_but_keep_process_and_port_checks(monkeypatch):
    classifications, flows = [], []
    classify, identify = network._is_local, network._native_community_id

    def classify_once(ip):
        classifications.append(ip)
        return classify(ip)

    def enrich(row):
        flows.append(row["laddr"])
        return identify(row)

    monkeypatch.setattr(network, "_is_local", classify_once)
    monkeypatch.setattr(network, "_native_community_id", enrich)
    first = _socket(40000)
    repeat = _socket(40001)
    reused_pid = _socket(40001, birth=2.0)
    suspicious = _socket(40002, birth=2.0, remote=4444)
    alerts = _run_network(monkeypatch, _table(first), _table(first, repeat),
                          _table(reused_pid, suspicious))
    assert [level for level, _ in alerts] == ["LOW", "HIGH"]
    assert all(data["process_create_time"] == 2.0 for _, data in alerts)
    assert flows == [reused_pid["laddr"], suspicious["laddr"]]
    assert classifications == ["8.8.8.8"]


def test_beacon_reuses_peer_parsing_but_refreshes_identity(monkeypatch):
    detector = beacon.BeaconDetectorModule()
    parsed, lookups = [], []
    parse = beacon._peer_ip

    def count_parse(endpoint):
        parsed.append(endpoint)
        return parse(endpoint)

    def process(pid):
        lookups.append(pid)
        birth = float(len(lookups))
        return SimpleNamespace(create_time=lambda: birth, name=lambda: "fixture")

    malformed = dict(_socket(40002), raddr=["not a string"])
    rows = _table(_socket(40000), _socket(40001), malformed)
    monkeypatch.setattr(beacon, "list_connections", lambda: rows)
    monkeypatch.setattr(beacon, "_peer_ip", count_parse)
    monkeypatch.setattr(beacon, "psutil", SimpleNamespace(Process=process))
    for birth in (1.0, 2.0):
        assert detector._poll_once().complete
        assert detector._seen_instances == {(11, birth, "8.8.8.8")}
    assert lookups == [11, 11]
    assert parsed == ["8.8.8.8:443"]


def test_incomplete_table_does_not_manufacture_a_reopened_socket(monkeypatch):
    connected = _socket(40000, remote=4444)
    gap = ConnectionList(ConnectionSnapshot((), 100.0, False, 0, 0, "unavailable"))
    partial = ConnectionList(ConnectionSnapshot((_socket(40001),), 100.0, False, 2, 1, "lost row"))
    alerts = _run_network(monkeypatch, _table(), _table(connected), gap, partial,
                          _table(connected), _table(), _table(connected))
    # The first contact and a real close/reopen remain distinct alerts.
    assert [level for level, _ in alerts] == ["HIGH", "HIGH"]


def test_cached_socket_does_not_inherit_a_recycled_pid(monkeypatch):
    import psutil

    socket = _socket(40000, birth=101.0)
    observed = _socket(40001)
    del observed["process_create_time"]
    monkeypatch.setattr(psutil, "Process", lambda pid: SimpleNamespace(create_time=lambda: 101.0))
    alerts = _run_network(monkeypatch, _table(), _table(socket, observed))
    assert len(alerts) == 2
    for _, details in alerts:
        assert details["process_identity_complete"] is False
        assert "process_create_time" not in details


def test_beacon_detects_pid_reuse_even_when_create_time_is_cached(monkeypatch):
    detector = beacon.BeaconDetectorModule()
    process = SimpleNamespace(create_time=lambda: 1.0, name=lambda: "fixture", is_running=lambda: False)
    monkeypatch.setattr(beacon, "psutil", SimpleNamespace(Process=lambda pid: process))
    monkeypatch.setattr(beacon, "list_connections", lambda: _table(_socket(40000)))
    result = detector._poll_once()
    assert not result.complete and result.identity_failures == 1
    assert detector._callbacks == {}

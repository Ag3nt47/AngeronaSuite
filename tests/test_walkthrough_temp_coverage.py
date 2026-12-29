"""The temporary-file handoff uses only inert text under private test roots."""
from __future__ import annotations

from collections import deque
from contextlib import nullcontext
import hashlib
from pathlib import Path
from types import SimpleNamespace

import pytest

from angerona.core.eventbus import EventBus
from angerona.modules import file_integrity as fim
from angerona.modules import yara_scanner as yara


@pytest.fixture
def sensors(tmp_path, monkeypatch):
    ordinary, temp, data = tmp_path / "ordinary", tmp_path / "temp", tmp_path / "data"
    for root in (ordinary, temp, data):
        root.mkdir()
    (data / "bus.key").write_text("ab" * 32, encoding="ascii")
    monkeypatch.setenv("ANGERONA_DATA", str(data))
    monkeypatch.setenv("ANGERONA_YARA_RULES", str(Path(__file__).resolve().parents[1] / "rules.yar"))
    monkeypatch.delenv("ANGERONA_FIM_WATCH_ONLY", raising=False)
    monkeypatch.setattr(yara, "data_dir", lambda: data)
    monkeypatch.setattr(yara, "scan_roots", lambda: (ordinary,))
    monkeypatch.setattr(fim, "watch_roots", lambda: [str(ordinary)])
    monkeypatch.setattr(fim, "temp_drop_roots", lambda: [str(temp)])
    monkeypatch.setattr(fim, "_TEMP_DROP_SEQUENCE", 0)
    monkeypatch.setattr(fim, "_TEMP_DROPS", deque(maxlen=32))
    monitor, scanner, bus = fim.FileIntegrityModule(), yara.YaraScannerModule(), EventBus()
    monitor.bind(bus)
    scanner.bind(bus)
    monitor._sweep_temp_executables()
    return monitor, scanner, bus, temp


@pytest.mark.parametrize("problem", ["none", "report_unavailable", "gone", "read_failure"])
def test_temp_file_handoff_health_and_recovery(sensors, monkeypatch, problem):
    monitor, scanner, bus, temp = sensors
    sample = temp / "walkthrough.exe"
    states = []
    get_reports, inspect_file = fim.temp_drops_since, scanner._scan_file

    def unavailable(_cursor):
        raise RuntimeError("private fixture error")

    def next_cycle():
        states.append((scanner.health, scanner.health_note))
        if len(states) == 1:
            sample.write_bytes(yara.DEMO_LOADER_STUB_PAYLOAD)
            monitor._sweep_temp_executables()
            if problem == "report_unavailable":
                monkeypatch.setattr(fim, "temp_drops_since", unavailable)
            elif problem == "gone":
                sample.unlink()
            elif problem == "read_failure":
                monkeypatch.setattr(scanner, "_scan_file", lambda *_args: "failed")
        elif len(states) == 2:
            if problem == "report_unavailable":
                assert scanner._temp_drop_sequence == 0
            monkeypatch.setattr(fim, "temp_drops_since", get_reports)
            monkeypatch.setattr(scanner, "_scan_file", inspect_file)
        else:
            scanner.stop()

    monkeypatch.setattr(scanner, "_sleep_for_scan", next_cycle)
    scanner.run()
    assert len(states) == 3 and states[0][0] == states[-1][0] == 100
    assert scanner._temp_drop_sequence == 1
    events = list(reversed(bus.recent(50)))
    evidence = [event for event in events if event.details.get("path") == str(sample)]
    assert evidence[0].module == "File Integrity Monitor"
    if problem == "gone":
        assert len(evidence) == 1
    else:
        assert len(evidence) == 2 and evidence[1].module == "YARA Scanner"
        digest = hashlib.sha256(yara.DEMO_LOADER_STUB_PAYLOAD).hexdigest()
        assert evidence[0].details["sha256"] == evidence[1].details["observed_content_sha256"] == digest
    gaps = [e for e in events if e.details.get("finding_code") == "yara.coverage.incomplete"]
    if problem == "none":
        assert states[1][0] == 100 and not gaps
        return
    assert states[1][0] < 100 and "complete YARA traversal" not in states[1][1]
    gap, = gaps
    assert gap.details["disposition"] == "health" and gap.details["response_authorized"] is False
    assert gap.details["temp_reports_unavailable"] is (problem == "report_unavailable")
    assert gap.details["temp_files_vanished"] == int(problem == "gone")
    assert "private fixture error" not in gap.message
    if problem == "report_unavailable":
        assert "temp reports unavailable" in states[1][1]
    if problem == "gone":
        assert "gone before signature inspection" in states[1][1]


@pytest.mark.parametrize("other_gap", ["none", "driver", "baseline", "file"])
def test_temp_inventory_gap_and_recovery_preserve_other_coverage(sensors, monkeypatch, other_gap):
    monitor, _, bus, temp = sensors
    monitor._baseline_status = "approval-required" if other_gap == "baseline" else "approved"
    monitor._driver_collection_ok = other_gap != "driver"
    monitor._last_scan_receipt = {"complete": other_gap != "file", "reason": "unavailable"}
    monitor._set_coverage_health()
    initial = monitor.health, monitor.health_note
    assert (initial[0] == 100) is (other_gap == "none")
    for name in ("first.exe", "second.exe"):
        (temp / name).write_bytes(b"ordinary inert text")
    with monkeypatch.context() as patch:
        patch.setattr(fim, "_TEMP_MAX_ENTRIES", 1)
        monitor._sweep_temp_executables()
        assert monitor.health < 100 and "entry-budget" in monitor.health_note
        monitor._set_coverage_health()
        assert monitor.health <= initial[0] and "entry-budget" in monitor.health_note
        monitor._sweep_temp_executables()
    gap, = [e for e in bus.recent(20) if e.details.get("event_type") == "temp_executable_watch_coverage"]
    assert gap.details["complete"] is False and gap.details["response_authorized"] is False
    monitor._sweep_temp_executables()
    assert (monitor.health, monitor.health_note) == initial


def test_unavailable_temp_root_is_distinct_from_explicit_watch_scope(sensors, monkeypatch):
    monitor, _, _, _ = sensors
    monitor._baseline_status = "approved"
    monitor._driver_collection_ok = True
    monitor._last_scan_receipt = {"complete": True}
    monkeypatch.setattr(fim, "temp_drop_roots", lambda: [])
    monitor._sweep_temp_executables()
    assert monitor.health < 100 and "root-unavailable" in monitor.health_note
    monkeypatch.setenv("ANGERONA_FIM_WATCH_ONLY", "1")
    monitor._sweep_temp_executables()
    assert monitor.health == 100 and monitor._temp_watch_receipt["enabled"] is False


def test_temp_inventory_reports_unreadable_entry_and_retries_metadata(sensors, monkeypatch):
    monitor, _, bus, temp = sensors
    monitor._baseline_status = "approved"
    monitor._driver_collection_ok = True
    monitor._last_scan_receipt = {"complete": True}
    sample = temp / "retry.exe"
    sample.write_bytes(b"ordinary inert text")

    def unavailable(*_args):
        raise PermissionError("private fixture error")

    entry = SimpleNamespace(is_symlink=unavailable)
    with monkeypatch.context() as patch:
        patch.setattr(fim.os, "scandir", lambda _path: nullcontext([entry]))
        monitor._sweep_temp_executables()
    assert "unreadable-entry" in monitor.health_note and monitor.health < 100
    lstat = fim.os.lstat
    with monkeypatch.context() as patch:
        patch.setattr(fim.os, "lstat", lambda path, **kw: unavailable()
                      if str(path) == str(sample) else lstat(path, **kw))
        monitor._sweep_temp_executables()
    assert "metadata-unavailable" in monitor.health_note and monitor.health < 100
    assert fim.temp_drop_sequence() == 0
    monitor._sweep_temp_executables()
    assert monitor.health == 100 and fim.temp_drop_sequence() == 1
    assert all("private fixture error" not in e.message for e in bus.recent(20))


@pytest.mark.parametrize("source", ["history", "pending"])
def test_temp_report_eviction_identifies_actual_gap(sensors, monkeypatch, source):
    monitor, scanner, bus, temp = sensors
    if source == "history":
        monkeypatch.setattr(fim, "_TEMP_DROPS", deque(maxlen=1))
    else:
        monkeypatch.setattr(yara, "MAX_TEMP_DROPS_PENDING", 1)
    cycles = []

    def next_cycle():
        cycles.append((scanner.health, scanner.health_note))
        if len(cycles) == 1:
            for name in ("first.exe", "second.exe"):
                (temp / name).write_bytes(b"ordinary inert text")
            monitor._sweep_temp_executables()
        elif len(cycles) == 3:
            scanner.stop()

    monkeypatch.setattr(scanner, "_sleep_for_scan", next_cycle)
    scanner.run()
    assert cycles[0][0] == cycles[2][0] == 100
    assert "1 temp report(s) expired before inspection" in cycles[1][1]
    assert cycles[1][0] < 70 and scanner._temp_drop_sequence == 2
    gap, = [e for e in bus.recent(20) if e.details.get("finding_code") == "yara.coverage.incomplete"]
    assert gap.details["temp_reports_expired"] == 1 and gap.details["response_authorized"] is False

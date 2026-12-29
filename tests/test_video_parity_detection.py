"""Promo-video parity: the first two breach stages are real detections.

The published walkthrough shows, in order, (1) WINWORD.EXE launching
``powershell.exe -NoProfile`` flagged by Process Monitor, (2) a payload
``upd-svc.exe`` dropped into the temp directory flagged by File Integrity
Monitor, and (3) a ``demo_loader_stub`` YARA match on that file which the
response stage can quarantine by exact hash. Every input here is synthetic:
typed process rows and inert marker files under the per-test temp root.
"""
from __future__ import annotations

import hashlib
import time
from pathlib import Path

import pytest

from angerona.core.eventbus import EventBus, Severity
from angerona.modules import file_integrity, process_monitor, yara_scanner
from angerona.modules.file_integrity import FileIntegrityModule
from angerona.modules.yara_scanner import DEMO_LOADER_STUB_PAYLOAD, YaraScannerModule
from angerona.telemetry import sensors

RULES = Path(__file__).resolve().parents[1] / "rules.yar"


# ── Stage 1: Process Monitor ─────────────────────────────────────────────────
def _row(pid, name, *, parent=None, command=None):
    return dict(pid=pid, ppid=parent, name=name, exe=rf"C:\Program Files\{name}",
                cmdline=[name] if command is None else command, create_time=10.0 + pid)


def _office_alerts(monkeypatch, rows):
    module = process_monitor.ProcessMonitorModule()
    bus = EventBus()
    module.bind(bus)
    monkeypatch.setattr("psutil.pids", lambda: [])
    snapshot = sensors.ProcessSnapshot(tuple(rows), time.time(), True, len(rows), 0)
    polls = []

    def collect(**_kwargs):
        polls.append(True)
        return snapshot

    monkeypatch.setattr(process_monitor, "process_snapshot", collect)
    monkeypatch.setattr(module, "sleep", lambda *_a, **_k: module.stop() if polls else None)
    module.run()
    return [event for event in reversed(bus.recent(50))
            if event.module == "Process Monitor" and "Office app" in event.message]


def test_stage1_office_document_launching_powershell_is_tagged_with_its_command(monkeypatch):
    alerts = _office_alerts(monkeypatch, [
        _row(4100, "WINWORD.EXE"),
        _row(4242, "powershell.exe", parent=4100, command=["powershell.exe", "-NoProfile"]),
    ])
    assert len(alerts) == 1
    alert = alerts[0]
    assert alert.severity is Severity.CRITICAL
    assert alert.message == (
        "Office app 'winword.exe' spawned 'powershell.exe -NoProfile' (pid 4242)"
        " — possible macro abuse.")
    details = alert.details
    assert details["pid"] == 4242 and details["parent"] == "winword.exe"
    assert details["cmdline"] == "powershell.exe -NoProfile"
    assert details["mitre"] == "T1566.001/T1059.001"
    assert details["mitre_tags"] == ["T1566.001", "T1059.001"]
    # The tag is a label: this finding still carries no response authority.
    assert "response_contract" not in details and "response_authorized" not in details

    # The slash form is what the existing timeline/graph readers split.
    from angerona.core.causal_incident_graph import _mitre_values
    from angerona.core.incident_timeline import _extract_tids
    assert _extract_tids(alert) == ["T1566.001", "T1059.001"]
    assert _mitre_values(details) == ["T1566.001", "T1059.001"]


@pytest.mark.parametrize("child,command,technique", [
    ("cmd.exe", ["cmd.exe", "/c", "whoami"], "T1059.003"),
    ("wscript.exe", ["wscript.exe", r"C:\Users\Public\a.vbs"], "T1059.005"),
    ("cscript.exe", r'cscript.exe //nologo "C:\Users\Public\my docs\a.js"', "T1059.007"),
    ("mshta.exe", ["mshta.exe", "about:blank"], "T1218.005"),
])
def test_stage1_each_script_host_gets_its_own_sub_technique(monkeypatch, child, command, technique):
    alerts = _office_alerts(monkeypatch, [
        _row(500, "EXCEL.EXE"), _row(501, child, parent=500, command=command)])
    assert len(alerts) == 1 and alerts[0].severity is Severity.CRITICAL
    assert alerts[0].details["mitre_tags"] == ["T1566.001", technique]


def test_stage1_command_text_is_bounded_and_single_line(monkeypatch):
    noisy = ["powershell.exe", "-enc", "A" * 5000, "line\r\nbreak\x00"]
    alert, = _office_alerts(monkeypatch, [
        _row(600, "outlook.exe"), _row(601, "powershell.exe", parent=600, command=noisy)])
    assert len(alert.message) < 260 and "…" in alert.message
    assert "\n" not in alert.message and "\x00" not in alert.details["cmdline"]
    assert len(alert.details["cmdline"]) <= 2048
    # No arguments: the alert names the image alone, exactly as before.
    bare, = _office_alerts(monkeypatch, [
        _row(700, "winword.exe"), _row(701, "cmd.exe", parent=700, command=[])])
    assert bare.message == "Office app 'winword.exe' spawned 'cmd.exe' (pid 701) — possible macro abuse."
    assert bare.details["cmdline"] == ""


def test_stage1_ordinary_parent_is_still_not_an_office_finding(monkeypatch):
    assert _office_alerts(monkeypatch, [
        _row(800, "explorer.exe"),
        _row(801, "powershell.exe", parent=800, command=["powershell.exe", "-NoProfile"]),
    ]) == []


# ── Stage 2: File Integrity Monitor ──────────────────────────────────────────
@pytest.fixture
def temp_root(tmp_path, monkeypatch):
    """A private temp directory and one unrelated, empty normal watch root."""
    temp = tmp_path / "Temp"
    watched = tmp_path / "watched"
    temp.mkdir()
    watched.mkdir()
    for name in ("TMPDIR", "TEMP", "TMP"):
        monkeypatch.setenv(name, str(temp))
    monkeypatch.delenv("ANGERONA_FIM_WATCH_ONLY", raising=False)
    monkeypatch.setattr(file_integrity, "watch_roots", lambda: [str(watched)])
    return temp


def _fim():
    module = FileIntegrityModule()
    bus = EventBus()
    module.bind(bus)
    return module, bus


def _temp_events(bus):
    return [event for event in reversed(bus.recent(100))
            if str(event.details.get("event_type", "")).startswith("temp_executable")]


def test_stage2_new_executable_in_temp_is_reported_once_with_hash_and_tag(temp_root):
    (temp_root / "already-here.exe").write_bytes(b"MZ pre-existing")
    module, bus = _fim()
    assert file_integrity.temp_drop_roots() == [str(temp_root)]
    module._sweep_temp_executables()          # first pass adopts what exists
    assert _temp_events(bus) == []

    payload = temp_root / "upd-svc.exe"
    payload.write_bytes(DEMO_LOADER_STUB_PAYLOAD)
    (temp_root / "notes.txt").write_text("not an executable", encoding="utf-8")
    (temp_root / "already-here.exe").write_bytes(b"MZ changed later")  # no "modified" noise
    module._sweep_temp_executables()
    module._sweep_temp_executables()          # an unchanged directory stays quiet

    events = _temp_events(bus)
    assert [event.message for event in events] == [
        f"New executable in temp directory: {payload}"]
    event = events[0]
    assert event.module == "File Integrity Monitor" and event.severity is Severity.MEDIUM
    assert event.details == {
        "path": str(payload), "event_type": "temp_executable_created", "mitre": "T1105",
        "size": len(DEMO_LOADER_STUB_PAYLOAD),
        "sha256": hashlib.sha256(DEMO_LOADER_STUB_PAYLOAD).hexdigest(),
    }
    assert module._temp_watch_receipt["complete"] is True

    payload.unlink()                           # deletion is silent ...
    module._sweep_temp_executables()
    assert len(_temp_events(bus)) == 1
    payload.write_bytes(b"dropped again")      # ... and a re-drop is new again
    module._sweep_temp_executables()
    assert len(_temp_events(bus)) == 2


def test_stage2_scripts_and_nested_drops_count_but_only_within_the_depth_bound(temp_root):
    module, bus = _fim()
    module._sweep_temp_executables()
    (temp_root / "stage.ps1").write_text("Write-Output inert", encoding="utf-8")
    nested = temp_root / "a" / "b"
    nested.mkdir(parents=True)
    (nested / "run.BAT").write_text("rem inert", encoding="utf-8")
    too_deep = nested / "c"
    too_deep.mkdir()
    (too_deep / "hidden.exe").write_bytes(b"MZ beyond the bounded depth")
    module._sweep_temp_executables()
    assert sorted(Path(event.details["path"]).name for event in _temp_events(bus)) == [
        "run.BAT", "stage.ps1"]


def test_stage2_temp_is_never_part_of_the_reviewed_baseline_or_normal_alerts(temp_root):
    module, bus = _fim()
    module._baseline = module._scan()
    module._sweep_temp_executables()
    (temp_root / "upd-svc.exe").write_bytes(b"MZ inert")
    current = module._scan()
    assert not any("upd-svc.exe" in path for path in current)
    module._evaluate_snapshot(current)
    module._sweep_temp_executables()
    messages = [event.message for event in bus.recent(100)]
    assert not any(message.startswith(("New file created", "Watched file")) for message in messages)
    assert sum(message.startswith("New executable in temp directory") for message in messages) == 1


def test_stage2_a_burst_is_bounded_and_the_remainder_is_summarized(temp_root, monkeypatch):
    monkeypatch.setattr(file_integrity, "_TEMP_MAX_ALERTS_PER_PASS", 3)
    module, bus = _fim()
    module._sweep_temp_executables()
    for index in range(7):
        (temp_root / f"lib{index}.dll").write_bytes(b"MZ inert %d" % index)
    module._sweep_temp_executables()
    events = _temp_events(bus)
    assert [event.details["event_type"] for event in events] == [
        "temp_executable_created"] * 3 + ["temp_executable_overflow"]
    summary = events[-1]
    assert summary.severity is Severity.MEDIUM and summary.details["count"] == 4
    assert summary.details["mitre"] == "T1105" and len(summary.details["examples"]) == 4
    module._sweep_temp_executables()
    assert len(_temp_events(bus)) == 4          # summarized files are not re-reported


def test_stage2_listing_budget_is_reported_once_and_never_as_a_clean_pass(temp_root, monkeypatch):
    for index in range(6):
        (temp_root / f"old{index}.exe").write_bytes(b"MZ old")
    monkeypatch.setattr(file_integrity, "_TEMP_MAX_ENTRIES", 3)
    module, bus = _fim()
    module._sweep_temp_executables()
    module._sweep_temp_executables()
    notices = [event for event in _temp_events(bus)
               if event.details["event_type"] == "temp_executable_watch_coverage"]
    assert len(notices) == 1 and notices[0].severity is Severity.INFO
    assert notices[0].message == "Temp executable watch is partial: entry-budget"
    assert notices[0].details["complete"] is False and notices[0].details["entry_limit"] == 3
    assert module._temp_watch_receipt["complete"] is False
    assert module._temp_watch_receipt["gaps"] == {"entry-budget": 1}
    assert len(module._temp_seen) == 3

    # A missing temp directory is a gap too, not an empty clean result.
    paths, gaps = file_integrity.scan_temp_executables([str(temp_root / "absent")])
    assert paths == [] and gaps == {"root-unavailable": 1}


def test_stage2_failed_pass_is_a_reported_gap_and_the_next_pass_still_detects(
        temp_root, monkeypatch):
    module, bus = _fim()
    module._sweep_temp_executables()
    listing = file_integrity.scan_temp_executables

    def broken(*_args, **_kwargs):
        raise RuntimeError("inert listing failure")

    monkeypatch.setattr(file_integrity, "scan_temp_executables", broken)
    module._sweep_temp_executables()
    module._sweep_temp_executables()
    notices = _temp_events(bus)
    assert [event.message for event in notices] == ["Temp executable watch is partial: sweep-error"]
    assert notices[0].severity is Severity.INFO and notices[0].details["error"] == "RuntimeError"
    assert module._temp_watch_receipt["complete"] is False

    monkeypatch.setattr(file_integrity, "scan_temp_executables", listing)
    (temp_root / "upd-svc.exe").write_bytes(b"MZ inert")
    module._sweep_temp_executables()
    assert _temp_events(bus)[-1].message == f"New executable in temp directory: {temp_root / 'upd-svc.exe'}"
    assert module._temp_watch_receipt["complete"] is True


def test_stage2_predating_files_seen_after_a_partial_pass_are_adopted_quietly(
        temp_root, monkeypatch):
    for index in range(6):
        (temp_root / f"old{index}.exe").write_bytes(b"MZ old")
    monkeypatch.setattr(file_integrity, "_TEMP_MAX_ENTRIES", 3)
    module, bus = _fim()
    module._sweep_temp_executables()
    module._temp_watch_started = time.time() + 3600   # every fixture file predates the watch
    monkeypatch.setattr(file_integrity, "_TEMP_MAX_ENTRIES", 20_000)
    module._sweep_temp_executables()
    assert [event for event in _temp_events(bus)
            if event.details["event_type"] == "temp_executable_created"] == []
    assert len(module._temp_seen) == 6


def test_stage2_explicit_watch_scope_turns_the_temp_watch_off(temp_root, monkeypatch):
    module, bus = _fim()
    module._sweep_temp_executables()
    monkeypatch.setenv("ANGERONA_FIM_WATCH_ONLY", str(temp_root.parent / "watched"))
    assert file_integrity.temp_drop_roots() == []
    (temp_root / "upd-svc.exe").write_bytes(b"MZ inert")
    module._sweep_temp_executables()
    assert _temp_events(bus) == []
    assert module._temp_watch_receipt == {"enabled": False, "reason": "explicit watch scope"}
    # Leaving the scoped session re-adopts instead of reporting the backlog.
    monkeypatch.delenv("ANGERONA_FIM_WATCH_ONLY")
    module._sweep_temp_executables()
    assert _temp_events(bus) == []


def test_stage2_a_normal_watch_root_inside_temp_keeps_its_own_alerts(temp_root, monkeypatch):
    drill = temp_root / "drill"
    drill.mkdir()
    monkeypatch.setattr(file_integrity, "watch_roots", lambda: [str(drill)])
    module, bus = _fim()
    module._sweep_temp_executables()
    (drill / "probe.exe").write_bytes(b"MZ inert")
    module._sweep_temp_executables()
    assert _temp_events(bus) == []


def test_stage2_links_are_not_followed_or_reported(temp_root, tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "real.exe").write_bytes(b"MZ inert")
    module, bus = _fim()
    module._sweep_temp_executables()
    try:
        (temp_root / "link.exe").symlink_to(outside / "real.exe")
        (temp_root / "linkdir").symlink_to(outside, target_is_directory=True)
    except OSError:
        pytest.skip("symbolic links are unavailable here")
    module._sweep_temp_executables()
    assert _temp_events(bus) == []


def test_stage2_run_loop_adopts_at_start_and_reports_on_the_file_cadence(temp_root, monkeypatch):
    (temp_root / "already-here.exe").write_bytes(b"MZ pre-existing")
    module, bus = _fim()
    monkeypatch.setattr(file_integrity, "_combat_intervals", lambda: (0.5, 1.0))
    monkeypatch.setattr(module, "_sweep_drivers", lambda: None)
    monkeypatch.setattr(module, "_publish_assurance_receipts", lambda: None)
    monkeypatch.setattr(module, "_list_driver_names", lambda: set())
    sweeps = []
    original = module._sweep_temp_executables

    def sweep(**kwargs):
        sweeps.append(kwargs)
        original(**kwargs)

    monkeypatch.setattr(module, "_sweep_temp_executables", sweep)
    waits = []

    def sleep(seconds):
        waits.append(seconds)
        if len(waits) == 1:
            (temp_root / "upd-svc.exe").write_bytes(DEMO_LOADER_STUB_PAYLOAD)
        if len(waits) == 4:
            module.stop()

    monkeypatch.setattr(module, "sleep", sleep)
    module.run()
    # One adopting pass at start, then one pass per file interval (two 0.5 s ticks).
    assert sweeps == [{"emit": False}, {}]
    assert [event.details["path"] for event in _temp_events(bus)] == [str(temp_root / "upd-svc.exe")]


# ── Stage 2 (cont.): YARA on the dropped payload ─────────────────────────────
def _yara(tmp_path, monkeypatch):
    # The scanner never lists temp itself: keep its ordinary roots elsewhere.
    monkeypatch.setattr(yara_scanner, "scan_roots", lambda: ())
    module = YaraScannerModule()
    bus = EventBus()
    module.bind(bus)
    return module, bus, module._make_scanner(module._compile_rules(RULES))


def _matches(bus):
    return [event for event in reversed(bus.recent(100)) if event.module == "YARA Scanner"]


def test_bundled_demo_rule_is_inert_and_high_by_default():
    text = RULES.read_text(encoding="utf-8")
    assert "rule demo_loader_stub" in text
    assert YaraScannerModule._severity_for("demo_loader_stub") is Severity.HIGH
    scanner = YaraScannerModule._make_scanner(YaraScannerModule._compile_rules(RULES))
    hit = [str(rule.identifier) for rule in scanner.scan(DEMO_LOADER_STUB_PAYLOAD).matching_rules]
    assert hit == ["demo_loader_stub"]
    assert not scanner.scan(b"MZ ordinary loader stub text, demo only").matching_rules
    # The controlled-validation compiler refuses these words anywhere in the source.
    assert not yara_scanner.re.search(r"\b(?:include|import)\b", text, yara_scanner.re.IGNORECASE)


def test_stage2_video_order_fim_alert_then_yara_match_bound_to_the_exact_hash(
        temp_root, tmp_path, monkeypatch):
    fim, fim_bus = _fim()
    yara, yara_bus, scanner = _yara(tmp_path, monkeypatch)
    fim._sweep_temp_executables()
    assert yara._scan_temp_drops(scanner) == (0, 0, 0)     # nothing reported yet

    payload = temp_root / "upd-svc.exe"
    payload.write_bytes(DEMO_LOADER_STUB_PAYLOAD)
    digest = hashlib.sha256(DEMO_LOADER_STUB_PAYLOAD).hexdigest()
    # Before the monitor reports it, the scanner has nothing to inspect there.
    assert yara._scan_temp_drops(scanner) == (0, 0, 0) and _matches(yara_bus) == []

    fim._sweep_temp_executables()
    fim_event, = _temp_events(fim_bus)
    assert yara._scan_temp_drops(scanner) == (1, 0, 0)
    match, = _matches(yara_bus)

    assert fim_event.ts <= match.ts
    assert fim_event.message == f"New executable in temp directory: {payload}"
    assert match.message == f"YARA match: demo_loader_stub {payload}"
    assert match.severity is Severity.HIGH
    details = match.details
    assert details["rule"] == "demo_loader_stub" and details["path"] == str(payload)
    assert details["observed_content_sha256"] == digest == fim_event.details["sha256"]
    assert details["mitre"] == "T1105"
    assert details["response_authorized"] is True
    assert details["response_classification"] == "standard-demo-loader-stub"
    assert details["response_contract"] == {
        "version": 1, "actions": ["quarantine_file"], "targets": {"path": str(payload)}}
    assert yara.verify_detection_event(match)

    # Each reported drop is inspected once.
    assert yara._scan_temp_drops(scanner) == (0, 0, 0) and len(_matches(yara_bus)) == 1


@pytest.mark.parametrize("content", [
    b"MZ\x90\x00" + DEMO_LOADER_STUB_PAYLOAD,
    DEMO_LOADER_STUB_PAYLOAD + b" plus appended bytes",
    DEMO_LOADER_STUB_PAYLOAD.replace(b"inert", b"INERT"),
    yara_scanner.DEMO_LOADER_STUB_MARKER,
])
def test_marker_among_other_bytes_matches_but_gains_no_quarantine_authority(
        temp_root, tmp_path, monkeypatch, content):
    fim, _fim_bus = _fim()
    yara, yara_bus, scanner = _yara(tmp_path, monkeypatch)
    fim._sweep_temp_executables()
    payload = temp_root / "upd-svc.exe"
    payload.write_bytes(content)
    fim._sweep_temp_executables()
    assert yara._scan_temp_drops(scanner) == (1, 0, 0)
    match, = _matches(yara_bus)
    assert match.details["rule"] == "demo_loader_stub" and match.severity is Severity.HIGH
    assert match.details["observed_content_sha256"] == hashlib.sha256(content).hexdigest()
    assert match.details["response_authorized"] is False
    assert "response_contract" not in match.details
    assert "response_classification" not in match.details
    assert match.details["response_withheld_reason"] == "heuristic signature requires corroboration"


def test_exact_demo_payload_tolerates_only_trailing_whitespace_and_never_an_archive_member(tmp_path):
    def classify(data, digest=None):
        return YaraScannerModule._response_classification(
            tmp_path / "upd-svc.exe", data,
            observed_content_sha256=digest or hashlib.sha256(data).hexdigest(),
            observed_file_identity={"device": 1, "inode": 1, "birthtime_ns": 0})

    assert classify(DEMO_LOADER_STUB_PAYLOAD) == "standard-demo-loader-stub"
    assert classify(DEMO_LOADER_STUB_PAYLOAD + b"\r\n") == "standard-demo-loader-stub"
    assert classify(b" " + DEMO_LOADER_STUB_PAYLOAD) == ""
    # A member's bytes are not the observed file: the outer digest differs.
    assert classify(DEMO_LOADER_STUB_PAYLOAD, digest="0" * 64) == ""


def test_exact_demo_payload_inside_a_zip_does_not_authorize_quarantining_the_archive(
        tmp_path, monkeypatch):
    import zipfile
    yara, yara_bus, scanner = _yara(tmp_path, monkeypatch)
    archive = tmp_path / "bundle.zip"
    with zipfile.ZipFile(archive, "w") as bundle:
        bundle.writestr("upd-svc.exe", DEMO_LOADER_STUB_PAYLOAD)
    assert yara._scan_file(scanner, archive) == "scanned"
    match, = _matches(yara_bus)
    assert match.details["rule"] == "demo_loader_stub"
    assert match.details["response_authorized"] is False and "response_contract" not in match.details
    assert "mitre" not in match.details          # not a monitor-reported temp drop


def test_ordinary_scan_root_match_is_not_tagged_as_a_temp_drop(tmp_path, monkeypatch):
    yara, yara_bus, scanner = _yara(tmp_path, monkeypatch)
    sample = tmp_path / "Downloads" / "upd-svc.exe"
    sample.parent.mkdir()
    sample.write_bytes(DEMO_LOADER_STUB_PAYLOAD)
    assert yara._scan_file(scanner, sample) == "scanned"
    match, = _matches(yara_bus)
    assert "mitre" not in match.details
    # The exact inert payload is the reviewed demo artifact wherever it sits.
    assert match.details["response_contract"]["actions"] == ["quarantine_file"]


def test_reported_drop_that_vanished_or_cannot_be_read_is_counted_not_hidden(
        temp_root, tmp_path, monkeypatch):
    fim, _fim_bus = _fim()
    yara, yara_bus, scanner = _yara(tmp_path, monkeypatch)
    fim._sweep_temp_executables()
    gone = temp_root / "gone.exe"
    gone.write_bytes(b"MZ inert")
    locked = temp_root / "locked.exe"
    locked.write_bytes(DEMO_LOADER_STUB_PAYLOAD)
    fim._sweep_temp_executables()
    gone.unlink()
    real_scan = yara._scan_file
    monkeypatch.setattr(yara, "_scan_file", lambda *_a, **_k: "failed")
    for attempt in range(yara_scanner.MAX_TEMP_DROP_ATTEMPTS):
        assert yara._scan_temp_drops(scanner) == (0, 1, 0)
        assert yara._temp_drops_vanished == (1 if attempt == 0 else 0)
    assert yara._temp_drops_pending == {}        # retried, then given up and counted
    monkeypatch.setattr(yara, "_scan_file", real_scan)
    assert yara._scan_temp_drops(scanner) == (0, 0, 0) and _matches(yara_bus) == []


def test_scanner_started_later_does_not_replay_older_reports(temp_root, tmp_path, monkeypatch):
    fim, _fim_bus = _fim()
    fim._sweep_temp_executables()
    (temp_root / "upd-svc.exe").write_bytes(DEMO_LOADER_STUB_PAYLOAD)
    fim._sweep_temp_executables()
    yara, yara_bus, scanner = _yara(tmp_path, monkeypatch)
    assert yara._scan_temp_drops(scanner) == (0, 0, 0) and _matches(yara_bus) == []


def test_stage2_scanner_run_cycle_inspects_the_reported_drop_after_the_fim_alert(
        temp_root, monkeypatch):
    monkeypatch.setenv("ANGERONA_YARA_RULES", str(RULES))
    monkeypatch.setattr(yara_scanner, "scan_roots", lambda: ())
    bus = EventBus()
    fim = FileIntegrityModule()
    yara = YaraScannerModule()
    fim.bind(bus)
    yara.bind(bus)
    fim._sweep_temp_executables()
    payload = temp_root / "upd-svc.exe"
    cycles = []

    def next_scan():
        cycles.append(True)
        if len(cycles) == 1:
            payload.write_bytes(DEMO_LOADER_STUB_PAYLOAD)
            fim._sweep_temp_executables()
        else:
            yara.stop()

    monkeypatch.setattr(yara, "_sleep_for_scan", next_scan)
    yara.run()
    ordered = [event for event in reversed(bus.recent(100))
               if event.details.get("path") == str(payload)]
    assert [(event.module, event.message) for event in ordered] == [
        ("File Integrity Monitor", f"New executable in temp directory: {payload}"),
        ("YARA Scanner", f"YARA match: demo_loader_stub {payload}"),
    ]
    assert ordered[1].details["mitre"] == "T1105"
    assert ordered[1].details["response_contract"]["actions"] == ["quarantine_file"]
    assert ordered[1].details["observed_content_sha256"] == ordered[0].details["sha256"]

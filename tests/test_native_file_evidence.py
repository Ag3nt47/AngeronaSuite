"""Isolated FIM evidence for inert files under controlled polling.

Run with python -m pytest -q -s tests/test_native_file_evidence.py.
No drill engine or responder runs. This test cannot score a campaign.
"""
from __future__ import annotations

import hashlib
import json
import threading
import time
from pathlib import Path

import psutil

from angerona.core import attack_coverage
from angerona.core.config import Config
from angerona.core.eventbus import BusAuthority, EventBus, Severity
from angerona.core.module_contract import build_capability_contract
from angerona.core.module_manager import ModuleManager
from angerona.core.storage import FlightRecorder
from angerona.modules import file_integrity, process_monitor, purple_guard
from angerona.shark import aar_report, red_team, run_manifest
from angerona.telemetry.sensors import ProcessSnapshot


# Fixed producer filenames. Expected techniques come from the plan, never
# from the detector, its signatures, or its returned event fields.
_BASE_FILES = {
    "initial_access": "invoice_macro", "credential_access": "lsass_dump",
    "privilege_escalation": "uac_bypass", "wmi_persistence": "wmi_subscription",
    "defense_evasion": "amsi_bypass", "scheduled_task": "schtask",
    "registry_runkey": "runkey", "lateral_movement": "psexec",
    "c2_beacon": "c2_beacon_cfg", "exfil_staging": "exfil_stage",
    "ransomware_canary": "README_DECRYPT", "data_destruction": "wiper",
}


def _file_plan(target):
    request = run_manifest.preflight_run(
        kind="red_team", cycles=2, campaign=True, comprehensive=True,
        jitter_range=(0, 0), noise_chance=0, target_dir=target,
    )
    assert request.accepted
    plan = run_manifest.expected_red_team_plan(request.as_dict())
    detection = [row for row in plan if row["category"] == "detection"]
    unmeasured = [row for row in detection if row["key"] == "random_processes"]
    files = [row for row in detection if row["key"] != "random_processes"]
    assert (len(plan), len(detection), len(files), len(unmeasured)) == (52, 50, 48, 2)
    assert len({row["plan_step_id"] for row in files}) == len(files)
    return files, unmeasured


def _isolate_runtime(monkeypatch, root, target):
    monkeypatch.setenv("ANGERONA_DATA", str(root))
    monkeypatch.setenv("ANGERONA_FIM_WATCH_ONLY", str(target))
    monkeypatch.setenv("ANGERONA_ADVERSARY_COMBAT_ENABLED", "0")
    monkeypatch.setattr(attack_coverage, "_readiness_ref", None)
    monkeypatch.setattr(file_integrity, "_RUNTIME_WATCH", set())
    monkeypatch.setattr(purple_guard, "_RUNTIME_TARGETS", set())
    drivers = root / "empty-drivers"
    drivers.mkdir()
    monkeypatch.setattr(file_integrity, "DRIVER_DIR", str(drivers))

    # The lease also requires a Process Monitor cycle. Supply only its
    # unrelated inventory input. No process probes, observations or credit.
    def empty_inventory(**_kwargs):
        return ProcessSnapshot(
            processes=(), collected_at=time.time(), complete=True, enumerated=0,
            skipped=0, unreadable=0, identity_incomplete=0, error="", enumeration_complete=True,
        )

    monkeypatch.setattr(psutil, "pids", lambda: [])
    monkeypatch.setattr(process_monitor, "process_snapshot", empty_inventory)


def _schedule_scans(monkeypatch, fim):
    # Shorten only the idle wait, after each entire scan has been evaluated.
    # Real baseline, hashing, coverage, receipt issuance and publication all
    # execute on the original producer thread. No fixture supplies a verdict.
    idle, wake = threading.Event(), threading.Event()
    sleep = fim.sleep

    def wait_for_changes(seconds):
        wake.clear()
        idle.set()
        sleep(seconds, _wake_event=wake)

    monkeypatch.setattr(file_integrity, "_combat_intervals", lambda: (120.0, 120.0))
    monkeypatch.setattr(fim, "sleep", wait_for_changes)

    def scan():
        assert idle.wait(10)
        generation = fim._scan_generation
        idle.clear()
        wake.set()
        assert idle.wait(30)
        receipt = fim._last_scan_receipt
        assert receipt["complete"] is True
        assert receipt["scan_generation"] == generation + 1
        return receipt["scan_generation"]

    return scan


def test_native_file_evidence(tmp_path: Path, monkeypatch):
    root = tmp_path.resolve()
    target = root / "drill-sandbox"
    target.mkdir()
    _isolate_runtime(monkeypatch, root, target)
    plan, unmeasured = _file_plan(target)
    ordinary = target / "minutes.txt"
    ordinary.write_bytes(b"draft 1")
    unchanged = target / "_redteam_invoice_macro_unchanged.txt"
    unchanged.write_bytes(b"unchanged")
    unenrolled = target / "_redteam_invoice_macro_unenrolled.txt"
    bus = EventBus(ring_size=512)
    recorder = FlightRecorder(root / "flight-recorder.db")
    bus.arm(recorder.authority)
    bus.subscribe(recorder.record_bus, delivery_budget_ms=60_000)
    manager = ModuleManager(bus, Config(data_dir=root), recorder=recorder)
    guard = purple_guard.PurpleGuard(root)
    fim = file_integrity.FileIntegrityModule()
    scan = _schedule_scans(monkeypatch, fim)
    for module, name in ((guard, "purple_guard"), (fim, "file_integrity"),
                         (process_monitor.ProcessMonitorModule(), "process_monitor")):
        module.bind(bus)
        module._angerona_contract = build_capability_contract(
            module, capability_id=f"angerona.builtin.{name}",
            origin="builtin", trust="release", publisher="Angerona",
        )
        manager.modules[module.name] = module
    lease = None
    try:
        fim.start()
        assert fim.wait_for_first_cycle(timeout=10)
        assert fim._last_scan_receipt["complete"] is True
        assert fim._baseline[str(ordinary)] == hashlib.sha256(b"draft 1").hexdigest()
        lease = purple_guard.acquire_redteam_validation_lease(
            manager, bus, recorder, root, target, comprehensive=True,
        )
        run_id = "native-file-evidence"
        lease.consume_for_run(run_id=run_id, target=target, data_root=root)
        started = time.time()
        lease.register_artifact_handle(unchanged, run_id=run_id)
        ordinary.write_bytes(b"draft 2")
        unenrolled.write_bytes(b"unenrolled")
        steps, digests = [], {}
        for i, item in enumerate(plan):
            token = item.get("marker_token") or _BASE_FILES[item["key"]]
            path = target / f"_redteam_{token}_{i:08x}.txt"
            content = f"Local file {i}.".encode("ascii")
            ts = time.time()
            path.write_bytes(content)
            lease.register_artifact_handle(path, run_id=run_id)
            steps.append({**item, "ts_start": ts, "ts_end": time.time(),
                          "description": "Inert local file", "artifact_paths": [str(path)]})
            digests[str(path)] = hashlib.sha256(content).hexdigest()

        # Let the separate simulation detector see even the unchanged file.
        # It is a genuine positive control for the distinction below.
        request = guard.request_fresh_observation(lease, run_id=run_id)
        assert request is not None
        deadline = time.monotonic() + 30
        while not guard.fresh_observation_complete(request, lease, run_id=run_id):
            assert time.monotonic() < deadline
            time.sleep(0.025)
        changed_generation = scan()
        assert scan() > changed_generation  # No duplicate claims from an unchanged rescan.
        events = recorder.events_in_window(started, time.time())

        def evaluate(rows, recorded):
            return aar_report.evaluate(
                {"steps": rows, "kind": "red_team", "run_id": run_id}, recorded,
                red_team.REDTEAM_STAGE_CATEGORY, require_authenticated=True,
                event_verifier=lambda e: BusAuthority.verify(recorder.authority, e)
                and EventBus.verify(bus, e),
                native_verifier=lambda e, step: purple_guard.verify_validation_native_event(
                    lease, e, manager, step,
                ),
                purple_verifier=lambda e, step: purple_guard.verify_validation_purple_event(
                    lease, e, step,
                ),
            )

        # Count only native_catch. The compatibility catch also accepts
        # simulation signatures, even when there is no native file change.
        verdicts = evaluate(steps, events)
        assert len(verdicts) == len(plan)
        serials = set()
        for step, verdict in zip(steps, verdicts, strict=True):
            event = verdict.native_catch
            assert event is not None and event.module == fim.name, step["plan_step_id"]
            details = event.details
            assert details["path"] == step["artifact_paths"][0]
            assert details["observed_content_sha256"] == digests[details["path"]]
            assert details["change_kind"] == "created"
            assert details["fim_scan_receipt"]["scan_generation"] == changed_generation
            assert details["fim_scan_receipt"]["complete"] is True
            assert not details.get("response_authorized")
            assert not verdict.remediation and not verdict.target_containment_verified
            serials.add(details["producer_observation_serial"])
        assert len(serials) == len(plan)
        file_events = [e for e in events if e.module == fim.name and e.details.get("path")]
        assert len(file_events) == len(plan) + 2

        controls = [{**steps[0], "ts_start": started, "artifact_paths": [str(path)]}
                    for path in (ordinary, unchanged, unenrolled)]
        modified, signature, raw = evaluate(controls, events)
        finding = modified.observation
        assert finding is not None and finding.module == fim.name
        assert finding.severity == Severity.HIGH
        assert finding.details["observed_content_sha256"] == hashlib.sha256(b"draft 2").hexdigest()
        assert signature.simulation_validation is not None
        assert raw.observation is not None and raw.observation.module == fim.name
        assert modified.catch is None and raw.catch is None
        assert not finding.details.get("detector_receipt_mac")
        assert not raw.observation.details.get("detector_receipt_mac")
        control_credits = sum(v.native_catch is not None for v in (modified, signature, raw))
        assert control_credits == 0
        assert not any(e.details["path"] == str(unchanged) for e in file_events)
        assert not any(v.remediation for v in (modified, signature, raw))

        # The same authenticated recorder row cannot earn native credit
        # for a different technique, or after the producer lease retires.
        first = verdicts[0].native_catch
        wrong = {**steps[1], "artifact_paths": steps[0]["artifact_paths"]}
        assert evaluate([wrong], [first])[0].native_catch is None
        lease.release()
        assert EventBus.verify(bus, first)
        assert evaluate([steps[0]], [first])[0].native_catch is None
    finally:
        modules = tuple(manager.modules.values())
        workers = [module._thread for module in modules if module._thread is not None]
        if lease is not None and lease.active:
            lease.release()
        for module in modules:
            module.stop()
        for worker in workers:
            worker.join(timeout=10)
        assert not any(worker.is_alive() for worker in workers)
        recorder.close()
    print("ANGERONA_NATIVE_FILE_EVIDENCE " + json.dumps({
        "planned_files": len(plan), "verified_native_file_creations": len(serials),
        "process_checks_unmeasured": len(unmeasured),
        "ordinary_modifications_observed": int(finding is not None),
        "native_credits_for_controls": control_credits,
    }, sort_keys=True))

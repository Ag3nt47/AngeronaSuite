"""Authenticated file-marker observations only, with no response consumer.

The input plan supplies the answer key. Only plain text reaches the scanner.
Production events may carry response metadata. The private bus has no action
handler. Strict AAR attribution here covers only simulation receipts.
"""
from __future__ import annotations

import socket
import subprocess
import time
import uuid
from functools import partial

import psutil

from angerona.core.eventbus import BusAuthority, EventBus
from angerona.core.storage import FlightRecorder
from angerona.modules import purple_guard
from angerona.shark import aar_report, red_team
from angerona.telemetry import sensors
from test_cycle27_redteam_validation_lease import _runtime, _supply_contract_inventory
from tools import benchmark_drill_observation as bench


def _scan(guard, lease, run_id):
    """Wait for a real, subsequent cycle of the enrolled worker."""
    ticket = guard.request_fresh_observation(lease, run_id=run_id)
    assert ticket is not None
    deadline = time.monotonic() + 10
    while not guard.fresh_observation_complete(ticket, lease, run_id=run_id):
        assert time.monotonic() < deadline, "leased scan did not finish"
        time.sleep(0.01)


def test_authenticated_file_markers_only(tmp_path, monkeypatch):
    blocked = []

    def forbidden(*args, **kwargs):
        blocked.append(True)
        raise AssertionError("Unexpected host activity in isolated file test")

    monkeypatch.setattr(socket, "socket", forbidden)
    monkeypatch.setattr(subprocess, "Popen", forbidden)
    monkeypatch.setattr(psutil, "Process", forbidden)
    monkeypatch.setattr(psutil, "process_iter", forbidden)
    monkeypatch.setattr(sensors, "process_snapshot", forbidden)
    # Supply both startup and fresh inventory, without observing any host PIDs.
    monkeypatch.setattr(psutil, "pids", lambda: [])
    inventory_ages = _supply_contract_inventory(monkeypatch)
    assert not purple_guard._runtime_targets_snapshot()

    plan, _ = bench.inventory._plans()
    # Match the guard's canonical path even under a symlinked temp root.
    target = tmp_path.resolve() / "drill-sandbox"
    # Preserve the original file numbering and shuffle. Discard all process
    # inputs and exclude those two unmeasured steps from the file denominator.
    rows, files, _, negatives = bench._inputs(plan, target)
    unmeasured = [row["cycle"] for row in rows if row["key"] == "random_processes"]
    assert unmeasured == [1, 2]
    steps = [row for row in rows if "artifact_paths" in row]
    expected = {step["artifact_paths"][0] for step in steps}
    controls = {path for path in negatives if isinstance(path, str)}
    assert len(steps) == len(expected) == len(controls) == 48
    assert len({step["key"] for step in steps}) == 36
    assert len(files) == len(expected | controls) == 96
    assert {str(path) for path in files} == expected | controls

    bus, recorder, worker, guard, manager = _runtime(
        tmp_path, monkeypatch, supplied_inventory=False,
    )
    lease = None
    owned = []
    try:
        lease = purple_guard.acquire_redteam_validation_lease(
            manager, bus, recorder, tmp_path, target, comprehensive=True,
        )
        owned = [
            (module, module._thread, module.lifecycle_generation)
            for module in manager.modules.values()
        ]
        assert set(manager.modules) == {guard.name, "Process Monitor"}
        assert 0.0 in inventory_ages
        run_id = uuid.uuid4().hex
        receipt = lease.consume_for_run(run_id=run_id, target=target, data_root=tmp_path)
        assert receipt["recorder"]["authenticated"] and receipt["recorder"]["persisted"]

        before, startup, overflow = bus.recent_since(0)
        assert not overflow and len(startup) == before
        assert any(event.module == "Red Team Validation"
                   and event.details.get("validation_nonce") == receipt["recorder"]["nonce"]
                   for event in startup)
        start = time.time()
        note = "Wednesday meeting notes.\n"
        for path in files:
            assert path.parent == target and path.suffix == ".txt"
            path.write_text(note, encoding="utf-8")
            # Enroll every eligible control too, so lack of custody cannot
            # hide a mistaken classification. Ordinary notes are out of scope.
            if path.name.startswith("_redteam_"):
                lease.register_artifact_handle(path, run_id=run_id)
        _scan(guard, lease, run_id)
        first, emitted, overflow = bus.recent_since(before)
        assert not overflow and len(emitted) == guard.detected == len(steps)
        _scan(guard, lease, run_id)
        assert bus.revision() == first
        assert all(path.read_text(encoding="utf-8") == note for path in files)

        deadline = time.monotonic() + 5
        while worker.metrics().persisted < first:
            assert time.monotonic() < deadline, "flight recorder did not persist all rows"
            time.sleep(0.01)
        end = time.time()

        def authenticated(event):
            return BusAuthority.verify(recorder.authority, event) and EventBus.verify(bus, event)

        # Windows can assign the same clock tick to readiness and the first
        # marker. Read the whole private run, then remove each exact signed
        # startup event once. A missing, extra or changed row still fails.
        events = FlightRecorder.events_in_window(recorder, min(e.ts for e in startup), end)
        assert len(events) == first and all(authenticated(event) for event in events)
        for event in startup:
            events.remove(event)
        assert len(events) == len(steps)
        assert all(event.ts >= start for event in events)
        assert {event.hmac_sig for event in events} == {event.hmac_sig for event in emitted}
        assert {event.details["path"] for event in events} == expected

        for step in steps:
            step.update(ts_start=start, ts_end=end)
        evaluate = partial(
            aar_report.evaluate,
            {"run_id": run_id, "steps": steps}, events, red_team.REDTEAM_STAGE_CATEGORY,
            require_authenticated=True, event_verifier=authenticated,
            purple_verifier=partial(purple_guard.verify_validation_purple_event, lease),
        )
        for step, verdict in zip(steps, evaluate(), strict=True):
            event = verdict.simulation_validation
            assert event is not None and verdict.category == "detection"
            assert verdict.observation is verdict.catch is event
            assert event.details["path"] == step["artifact_paths"][0]
            assert event.details["mitre"] == event.details["technique"] in step["attack_ids"]
            assert event.details["evidence_kind"] == "inert_file_marker"
            assert verdict.native_catch is verdict.remediation is None
            assert not verdict.response_action_reported and not verdict.response_action_applied
            assert not verdict.target_containment_verified
    finally:
        try:
            if lease is not None:
                lease.release()
            for module, thread, generation in owned:
                thread.join(5)
                assert module._thread is thread and module.lifecycle_generation == generation
                assert not thread.is_alive()
            assert target.resolve() not in purple_guard._runtime_targets_snapshot()
        finally:
            try:
                assert worker.stop(timeout=5)
            finally:
                recorder.close()
    # Stored signatures remain valid, but the released lease can no longer
    # establish simulation credit. Reuse the exact same unmodified ledger rows.
    after_release = evaluate()
    assert len(after_release) == len(steps)
    assert all(v.observation is not None and v.catch is None for v in after_release)
    assert not blocked

"""Late beacon review uses signed, inert signals and never expands a response."""
from __future__ import annotations

import time
from types import SimpleNamespace

import pytest

from angerona.core import breach_state, incidents, module_base
from angerona.core.eventbus import Event, Severity
import test_video_parity_end_to_end as video
from test_video_parity_case_response import case_graph, decide, publish_chain, rows
from test_video_parity_detection import temp_root  # noqa: F401


def test_fourth_callback_three_minutes_later_updates_only_the_saved_review(
    tmp_path, monkeypatch, temp_root,  # noqa: F811
):
    now = [time.time()]
    with case_graph(tmp_path, clock=lambda: now[0]) as graph:
        # Use all six real detector classes with supplied process identities.
        # No process is started, queried or signalled.
        with monkeypatch.context() as patch:
            patch.setattr(video, "psutil", SimpleNamespace(
                Process=lambda pid: SimpleNamespace(create_time=lambda: now[0] - 15)))
            stages = video.Walkthrough(graph, monkeypatch, temp_root,
                                       SimpleNamespace(pid=4011), SimpleNamespace(pid=4012))
        stages.process_monitor()
        stages.payload_drop()
        stages.persistence()
        access = stages.credential_access()
        now[0] = access.ts
        graph.controller.process_once()
        snapshot = graph.controller.snapshot()
        assert "4 leads · 4 detector modules" in dict(snapshot.details)["Case"]
        case = graph.controller._cases[snapshot.case_id]
        original = case["case"]
        assert incidents.verify_case(original, graph.bus, graph.manager.modules)
        decide(graph, "kill_process", "approve")
        before = rows(graph)
        approvals = graph.controller._row_approvals.copy()

        # Advance both the detector's last callback and its signed event time.
        now[0] += 180
        clock = SimpleNamespace(time=lambda: now[0], monotonic=time.monotonic, sleep=time.sleep)
        monkeypatch.setattr(module_base, "time", clock)
        monkeypatch.setattr(video, "time", clock)
        beacon = stages.beacon()
        assert beacon.ts - access.ts == 180
        graph.controller.process_once()
        updated = graph.controller.snapshot()
        details = dict(updated.details)
        assert updated.active and updated.case_id == snapshot.case_id
        assert "5 leads · 5 detector modules" in details["Case"]
        assert "later corroboration only" in details["Lead 5 · C2 Beacon Detector"]
        assert "60 s" in dict(updated.trace)["Network context"]
        assert "later corroboration only" in updated.timeline[-1][1]
        assert case["case"] is original and len(original.leads) == 4
        assert not incidents.case_qualifies((*original.leads, incidents.make_lead(beacon)))[0]
        assert rows(graph) == before and graph.controller._row_approvals == approvals
        assert graph.combat._queue.empty()
        graph.controller.close()
        restarted = breach_state.BreachStateController(graph.manager, start=False, clock=lambda: now[0])
        try:
            restarted.process_once()
            assert restarted._cases[snapshot.case_id]["case"] is None
            saved = restarted.snapshot()
            assert "later corroboration only" in dict(saved.details)["Lead 5 · C2 Beacon Detector"]
            assert saved.timeline == updated.timeline
            assert all(row["details"]["leads"] == 4 for row in restarted.response_rows())
            assert restarted.request_action(saved.case_id, "review_resolved")
            restarted.process_once()
            report, = restarted.retained_reports()
            assert "later corroboration only" in dict(report.details)["Lead 5 · C2 Beacon Detector"]
            assert not report.active and not report.actions
        finally:
            restarted.close()


@pytest.mark.parametrize("fault", [
    "pid", "name", "birth", "missing-generation", "unverified", "late", "stale",
    "policy", "unlisted", "simulated", "foreign", "changed-original", "resolved", "no-case",
])
def test_beacon_never_repairs_missing_evidence_or_reopens_a_case(tmp_path, fault):
    initial = time.time()
    now = [initial]
    with case_graph(tmp_path, clock=lambda: now[0]) as graph:
        skipped = ["File Integrity Monitor", "C2 Beacon Detector", "LSASS Credential-Access Guard"]
        if fault == "no-case":
            skipped.append("Persistence Sweep")
        chain = publish_chain(graph, start=initial - 3, skip=skipped)
        guard = graph.manager.modules["LSASS Credential-Access Guard"]
        guard.publish_event(Event(guard.name, "handle request", Severity.CRITICAL, initial, dict(
            pid=chain.pid, process_create_time=chain.born, name="upd-svc.exe",
            process_identity="unverified" if fault == "unverified" else "exact",
            mitre="T1003.001", active_attack=False, disposition="observation",
            detector_policy="lsass-handle-request-alert-only", response_authorized=False)))
        graph.controller.process_once()
        opened = graph.controller.snapshot()
        assert opened.active == (fault != "no-case")
        if fault == "changed-original":
            graph.controller._cases[opened.case_id]["case"].leads[0].event.details["changed"] = True
        if fault == "resolved":
            assert graph.controller.request_action(opened.case_id, "review_resolved")
            graph.controller.process_once()
        before = graph.controller.snapshot()
        now[0] += 241 if fault == "late" else 180
        details = dict(pid=chain.pid, name="upd-svc.exe", process_create_time=chain.born,
                       mitre="T1071.001", active_attack=True, disposition="active", remote=video.PEER,
                       interval_s=60.0, detector_policy="cadence-plus-threat-intel",
                       threat_intel_corroborated=True)
        details.update({
            "pid": {"pid": chain.pid + 1}, "name": {"name": "unrelated.exe"},
            "birth": {"process_create_time": chain.born + 0.0005},
            "missing-generation": {"process_create_time": None},
            "policy": {"detector_policy": "cadence-indicator-alert-only"},
            "unlisted": {"threat_intel_corroborated": False}, "simulated": {"simulated": True},
        }.get(fault, {}))
        detector = graph.manager.modules["C2 Beacon Detector"]
        event = Event(detector.name, "callback", Severity.HIGH, now[0] - (31 if fault == "stale" else 0), details)
        (graph.bus.publish if fault == "foreign" else detector.publish_event)(event)
        graph.controller.process_once()
        after = graph.controller.snapshot()
        assert after.active == before.active and after.case_id == before.case_id
        assert after.timeline == before.timeline and "Later corroboration" not in dict(after.details)
        assert graph.combat._queue.empty()

"""Queue and report evidence for the walkthrough, without a host response.

Real signed test events drive case admission. The response worker never runs.
Its queue receives the actual operator requests, and the fixture supplies
completion records and an in-memory journal view at the read boundary.
"""
from __future__ import annotations

import time

import pytest

from angerona.core import breach_state as breach
from test_video_parity_case_response import case_graph, decide, publish_chain, rows


@pytest.fixture
def review(tmp_path, monkeypatch):
    now = [time.time()]
    with case_graph(tmp_path, clock=lambda: now[0]) as graph:
        graph.now = now
        graph.receipts = []
        monkeypatch.setattr(graph.combat, "list_actions", lambda limit=100: graph.receipts[:limit])
        monkeypatch.setattr(graph.combat, "_execute_breach_command",
                            lambda *_: pytest.fail("The evidence replay must never execute a command"))
        # Model the installed UI gate only. Completion is injected explicitly
        # and the worker cannot launch, signal a process or touch a firewall.
        monkeypatch.setattr(breach, "protect_authority", lambda: (True, "Inert installed UI fixture"))
        graph.chain = publish_chain(graph, start=now[0] - 4, skip=("File Integrity Monitor",))
        graph.controller.process_once()
        assert graph.controller.snapshot().active
        assert graph.combat._queue.empty()
        try:
            yield graph
            assert graph.combat._queue.empty()
        finally:
            # The restart scenario replaces the controller owned by case_graph.
            assert graph.controller.close()


def _submit(graph, kind):
    decide(graph, kind, "approve")
    assert rows(graph)[kind]["status"] == breach.ROW_APPROVED
    assert graph.combat._queue.empty()
    decide(graph, kind, "execute")
    assert rows(graph)[kind]["status"] == breach.ROW_SUBMITTED
    commands = []
    while not graph.combat._queue.empty():
        command = graph.combat._queue.get_nowait()
        graph.combat._queue.task_done()
        assert command.case_id == graph.controller.snapshot().case_id
        assert command.automatic is False
        commands.append(command)
    return commands


def _complete(graph, command, state, message, **fields):
    graph.combat._finish_breach_command(command, state, message, **fields)
    graph.controller.process_once()


def _timeline(graph):
    return [text for _when, text in graph.controller.snapshot().timeline]


def test_stop_dismissal_is_a_review_decision_without_a_process_receipt(review):
    graph = review
    snapshot = graph.controller.snapshot()
    assert "5 leads" in dict(snapshot.details)["Case"]
    assert "winword.exe" in dict(snapshot.trace)["Process lineage"]
    assert "203.0.113.50" in dict(snapshot.trace)["Network context"]
    assert "manual removal" in dict(snapshot.details)["Persistence entries"]
    assert any("CurrentVersion\\Run\\Updater" in text for text in _timeline(graph))
    decide(graph, "kill_process", "approve")
    decide(graph, "kill_process", "dismiss")
    decide(graph, "kill_process", "execute")
    row = rows(graph)["kill_process"]
    assert row["status"] == breach.ROW_DISMISSED and row["receipts"] == []
    assert graph.controller.snapshot().active and graph.combat._queue.empty()
    assert sum("kill_process dismissed by operator" in entry for entry in _timeline(graph)) == 1
    assert not any("kill_process executed" in entry for entry in _timeline(graph))


def test_remove_retry_needs_new_approval_and_preserves_the_failed_attempt(review):
    graph = review
    kind = "quarantine_file"
    first, = _submit(graph, kind)
    assert first.target == (graph.chain.path, graph.chain.digest)
    _complete(graph, first, "held", "Saved policy denied the request.", action_id="act-" + "e" * 16)
    held = rows(graph)[kind]
    assert held["status"].startswith(breach.ROW_HELD) and held["receipts"] == []
    assert held["details"]["targets"][0]["reason"] == "Saved policy denied the request."
    decide(graph, kind, "execute")
    assert graph.combat._queue.empty()
    # A stale UI object cannot grant authority or retarget the retry.
    held["action"]["targets"].clear()
    held["receipts"].append({"label": "A-9999", "action_id": "act-" + "e" * 16})
    retry, = _submit(graph, kind)
    assert retry.request_id != first.request_id and retry.target == first.target
    assert rows(graph)[kind]["receipts"] == []
    _complete(graph, retry, "absent", "The observed file is no longer present.")
    row = rows(graph)[kind]
    assert row["status"].startswith(breach.ROW_FAILED) and row["receipts"] == []
    timeline = _timeline(graph)
    decisions = [index for index, text in enumerate(timeline) if "quarantine_file approved" in text]
    assert len(decisions) == 2
    assert decisions[0] < next(i for i, text in enumerate(timeline) if "Saved policy denied" in text) < decisions[1]
    assert "no longer present" in timeline[-1] and "undo available" not in row["status"]


def test_recover_unknown_scope_never_allows_review_or_infers_lockdown(review):
    graph = review
    command, = _submit(graph, "isolate_host")
    _complete(graph, command, "unknown", "Network readback unavailable.", scope_verified=False)
    snapshot = graph.controller.snapshot()
    assert snapshot.active and snapshot.containment_state == "unknown"
    assert not graph.controller.request_action(snapshot.case_id, "review_resolved")
    row = rows(graph)["isolate_host"]
    assert row["status"].startswith(breach.ROW_FAILED) and row["receipts"] == []
    assert "LOCKED DOWN" not in row["status"]
    assert "outcome unverified" in _timeline(graph)[-1]


def test_interrupted_remove_cannot_resume_from_the_saved_report(review):
    graph = review
    command, = _submit(graph, "quarantine_file")
    saved = graph.controller.snapshot()
    assert graph.controller.close()
    restarted = breach.BreachStateController(graph.manager, start=False)
    try:
        restarted.process_once()
        snapshot = restarted.snapshot()
        assert snapshot.active and snapshot.case_id == command.case_id
        assert snapshot.trace == saved.trace and snapshot.timeline == saved.timeline
        row = next(r for r in restarted.response_rows() if r["action"]["kind"] == "quarantine_file")
        assert row["details"]["evidence_live"] is False
        assert row["status"].startswith(breach.ROW_FAILED) and "unverified" in row["status"]
        assert row["receipts"] == []
        target, = row["details"]["targets"]
        assert target["state"] == "unknown" and "after restart" in target["reason"]
        for decision in ("approve", "execute"):
            assert restarted.request_response(row["request_id"], decision)
            restarted.process_once()
            assert graph.combat._queue.empty()
    finally:
        assert restarted.close()


def _receipt(graph, action, number, **details):
    row = dict(record_type="commit", integrity_status="verified", sequence=number,
               action=action, action_id=f"act-{number:016x}", status="applied",
               reversible=action != "terminate_process", undone=False, details=details)
    graph.receipts.insert(0, row)
    return row


def test_interrupted_stop_retains_the_completed_sibling_in_the_saved_report(review):
    graph = review
    completed, pending = _submit(graph, "kill_process")
    receipt = _receipt(graph, "terminate_process", 1)
    _complete(graph, completed, "applied", "Retirement verified.", action_id=receipt["action_id"])
    assert graph.controller.close()
    graph.controller = breach.BreachStateController(graph.manager, start=False)
    graph.controller.process_once()
    row = rows(graph)["kill_process"]
    assert row["status"].startswith(breach.ROW_FAILED)
    assert [item["state"] for item in row["details"]["targets"]] == ["applied", "unknown"]
    assert row["receipts"] == [{"label": "A-0001", "action_id": receipt["action_id"]}]
    snapshot = graph.controller.snapshot()
    assert snapshot.case_id == pending.case_id
    assert receipt["action_id"] in dict(snapshot.details)["Response row · kill_process"]
    # Late delivery to the former controller cannot revive an interrupted job.
    _complete(graph, pending, "applied", "Stale delivery.", action_id="act-" + "c" * 16)
    assert rows(graph)["kill_process"] == row


@pytest.mark.parametrize("second_result", ["unknown", "missing", "invalid", "duplicate"])
def test_stop_distinguishes_verified_receipts_from_unconfirmed_siblings(review, second_result):
    graph = review
    first, second = _submit(graph, "kill_process")
    assert first.target != second.target
    receipt = _receipt(graph, "terminate_process", 1)
    _complete(graph, first, "applied", "First retirement confirmed.", action_id=receipt["action_id"])
    assert rows(graph)["kill_process"]["status"] == breach.ROW_SUBMITTED
    state = "unknown" if second_result == "unknown" else "applied"
    metadata = {"invalid": {"action_id": "bad"}, "duplicate": {"action_id": receipt["action_id"]}}
    _complete(graph, second, state, "Second retirement reported.", **metadata.get(second_result, {}))
    row = rows(graph)["kill_process"]
    assert [item["state"] for item in row["details"]["targets"]] == ["applied", "unknown"]
    assert row["receipts"] == [{"label": "A-0001", "action_id": receipt["action_id"]}]
    for text in (row["status"], _timeline(graph)[-1],
                 dict(graph.controller.snapshot().details)["Response row · kill_process"]):
        assert "unverified" in text and "unchanged" not in text
        assert "A-0001" in text and receipt["action_id"] in text
    decide(graph, "kill_process", "approve")
    decide(graph, "kill_process", "execute")
    assert graph.combat._queue.empty()


@pytest.mark.parametrize("metadata", [{"scope_verified": True}, {"action_id": "act-" + "d" * 16}])
def test_lockdown_requires_both_verified_scope_and_receipt_before_claiming_success(review, metadata):
    graph = review
    command, = _submit(graph, "isolate_host")
    _complete(graph, command, "applied", "Incomplete worker result.", **metadata)
    snapshot = graph.controller.snapshot()
    assert snapshot.active and snapshot.containment_state == "unknown"
    assert not graph.controller.request_action(snapshot.case_id, "review_resolved")
    assert not graph.controller.request_action(snapshot.case_id, "lift_lockdown")
    row = rows(graph)["isolate_host"]
    assert row["status"].startswith(breach.ROW_FAILED) and row["receipts"] == []


@pytest.mark.parametrize("restart_before_undo", [False, True])
@pytest.mark.parametrize("already_reviewed", [False, True])
def test_verified_quarantine_undo_is_reported_once_with_the_original_receipt(
    review, restart_before_undo, already_reviewed,
):
    graph = review
    command, = _submit(graph, "quarantine_file")
    receipt = _receipt(graph, "quarantine_file", 1, original=graph.chain.path,
                       sha256=graph.chain.digest, postcondition_verified=True)
    _complete(graph, command, "applied", "Quarantine verified.", action_id=receipt["action_id"],
              undo_available=True)
    current = rows(graph)["quarantine_file"]
    assert "undo available" in current["status"]
    if already_reviewed:
        assert graph.controller.request_action(command.case_id, "review_resolved")
        graph.controller.process_once()
        assert len(graph.controller.retained_reports()) == 1
    if restart_before_undo:
        assert graph.controller.close()
        graph.controller = breach.BreachStateController(graph.manager, start=False, clock=lambda: graph.now[0])
        graph.controller.process_once()

    def refresh():
        graph.now[0] += 3
        graph.controller.process_once()
        return rows(graph)["quarantine_file"]

    # Neither an identical file in a different action nor a display label
    # proves which receipt was undone. Legacy and incomplete records are inert.
    for change in ({"action_id": "act-" + "e" * 16}, {"integrity_status": "legacy-untrusted"},
                   {"action": "isolate_host"}, {"record_type": "recovery_required"},
                   {"details": dict(receipt["details"], sha256="d" * 64)}):
        graph.receipts[:] = [dict(receipt, undone=True, **change)]
        assert refresh()["status"] == current["status"]
    graph.receipts[:] = [dict(receipt, undone=True)]
    restored = refresh()
    assert restored["receipts"] == current["receipts"]
    assert restored["details"]["targets"][0]["state"] == "restored"
    assert "RESTORED" in restored["status"] and "undo available" not in restored["status"]
    assert graph.controller.snapshot().active is not already_reviewed
    refresh()
    if already_reviewed:
        report, = graph.controller.retained_reports()
        assert report.actions == () and report.state == "resolved"
    else:
        report = graph.controller.snapshot()
    assert "RESTORED" in dict(report.details)["Response row · quarantine_file"]
    undo_events = [text for _, text in report.timeline if "quarantine_file restored" in text]
    assert len(undo_events) == 1 and receipt["action_id"] in undo_events[0] and "A-0001" in undo_events[0]
    for operation in ("approve", "execute"):
        if already_reviewed:
            assert not graph.controller.request_response(restored["request_id"], operation)
        else:
            decide(graph, "quarantine_file", operation)
    assert rows(graph)["quarantine_file"] == restored
    assert graph.combat._queue.empty()

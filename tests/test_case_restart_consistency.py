"""Reconcile saved case reviews without executing a response or querying the host."""
from __future__ import annotations

import pytest

from angerona.core import breach_state as breach
from test_video_parity_case_response import publish_chain
from test_walkthrough_recovery_evidence import _complete, _receipt, _submit, review  # noqa: F401


def _restart(graph):
    assert graph.controller.close()
    graph.controller = breach.BreachStateController(graph.manager, start=False, clock=lambda: graph.now[0])
    graph.controller.process_once()


def _check_containment(graph, expected):
    snapshot = graph.controller.snapshot()
    assert snapshot.active and snapshot.containment_state == expected
    rows = [row for row in graph.controller.response_rows() if row["case_id"] == snapshot.case_id]
    assert rows and all(row["details"]["containment"] == expected for row in rows)
    assert all(not row["details"]["evidence_live"] for row in rows)
    assert graph.combat._queue.empty()


@pytest.mark.parametrize("worker", ["missing", "no-record", "initializing"])
def test_recovered_queue_and_display_agree_when_lockdown_cannot_be_confirmed(review, worker):
    graph = review
    command, = _submit(graph, "isolate_host")
    _complete(graph, command, "unknown", "Readback unavailable.", scope_verified=False)
    before = graph.controller.snapshot()
    assert before.containment_state == "unknown"
    if worker == "missing":
        graph.manager.modules.pop(graph.combat.name)
    elif worker == "initializing":
        graph.combat._response_initialized = False

    _restart(graph)
    if worker == "initializing":
        _check_containment(graph, "unknown")
        assert not graph.controller.request_action(command.case_id, "lift_lockdown")
        graph.combat._response_initialized = True
        graph.now[0] += 3
        graph.controller.process_once()

    _check_containment(graph, "held")
    after = graph.controller.snapshot()
    assert after.case_id == command.case_id and after.timeline == before.timeline
    assert not graph.controller.request_action(command.case_id, "lift_lockdown")
    assert "unverified" in dict(after.details)["Response row · isolate_host"]


def test_late_unverified_scope_refreshes_queue_once_and_does_not_invent_a_receipt(review, monkeypatch):
    graph = review
    _restart(graph)
    _check_containment(graph, "not-requested")
    before = graph.controller.snapshot()
    _receipt(graph, "isolate_host", 1, lockdown_scope_version=1,
             breach_case_id=before.case_id, lockdown_scope_verified=False)
    graph.now[0] += 3
    graph.controller.process_once()
    _check_containment(graph, "unknown")
    assert graph.controller.snapshot().timeline == before.timeline
    assert all(not row["receipts"] for row in graph.controller.response_rows())
    assert not graph.controller.request_action(before.case_id, "review_resolved")

    def unexpected():
        pytest.fail("An unchanged receipt must not rebuild the SOAR Queue")

    monkeypatch.setattr(graph.controller, "_refresh_rows", unexpected)
    graph.now[0] += 3
    graph.controller.process_once()
    _check_containment(graph, "unknown")
    assert graph.controller.snapshot().timeline == before.timeline


def test_restart_never_offers_lift_while_waiting_for_a_signed_receipt(review, monkeypatch):
    graph = review
    command, = _submit(graph, "isolate_host")
    _complete(graph, command, "unknown", "Readback unavailable.", scope_verified=False)
    observed = []

    def read_journal(limit):
        # A UI poll may occur after loading the saved case but before the
        # response worker has returned any evidence of a managed restriction.
        snapshot = graph.controller.snapshot()
        assert snapshot.containment_state == "unknown"
        observed.append(next(item.enabled for item in snapshot.actions if item.action == "lift_lockdown"))
        return []

    monkeypatch.setattr(graph.combat, "list_actions", read_journal)
    _restart(graph)
    assert observed == [False]
    _check_containment(graph, "held")


def test_held_action_review_switch_preserves_first_case_after_restart(review):
    graph = review
    command, = _submit(graph, "quarantine_file")
    _complete(graph, command, "held", "Saved policy denied the request.")
    first = graph.controller.snapshot()
    assert "HELD" in dict(first.details)["Response row · quarantine_file"]
    graph.now[0] += 900
    publish_chain(graph, start=graph.now[0] - 4, tag=" (second case)")
    graph.controller.process_once()
    second = graph.controller.snapshot()
    assert second.active and second.case_id != first.case_id
    assert graph.controller.request_action(second.case_id, "review_resolved")
    graph.controller.process_once()
    assert graph.controller.snapshot().case_id == first.case_id
    _restart(graph)
    assert graph.controller.snapshot().case_id == first.case_id
    assert [case.case_id for case in graph.controller.retained_reports()] == [second.case_id]
    assert any("Saved policy denied" in text for _, text in graph.controller.snapshot().timeline)
    assert graph.combat._queue.empty()

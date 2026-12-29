"""Reviewed reports are bounded immutable displays, including after restart."""
from __future__ import annotations

from dataclasses import FrozenInstanceError
import time

import pytest

from angerona.core import breach_state
from test_video_parity_case_response import case_graph, publish_chain


def _open(graph, now, index):
    publish_chain(graph, start=now[0] - 4, tag=f" (case {index})")
    graph.controller.process_once()
    snapshot = graph.controller.snapshot()
    assert snapshot.active
    return snapshot.case_id


def _review(graph, case_id):
    assert graph.controller.request_action(case_id, "review_resolved")
    graph.controller.process_once()


def test_history_preserves_review_order_without_live_actions_or_host_queries(tmp_path, monkeypatch):
    now = [time.time()]
    with case_graph(tmp_path, clock=lambda: now[0]) as graph:
        review = graph.controller
        first = _open(graph, now, 1)
        now[0] += 900
        second = _open(graph, now, 2)
        assert not review.retained_reports()
        _review(graph, second)
        assert review.snapshot().active and review.snapshot().case_id == first
        assert [item.case_id for item in review.retained_reports()] == [second]
        now[0] += 10
        _review(graph, first)
        reports = review.retained_reports()
        assert tuple(item.case_id for item in reports) == (first, second)
        assert reports[0].timeline == review.snapshot().timeline
        for item in reports:
            assert item.state == "resolved" and not item.active and not item.actions
            details = dict(item.details)
            assert "Read-only" in details["Authority"] and "Reviewed" in details
            assert "6 leads" in details["Case"] and "Lead 5 · LSASS Credential-Access Guard" in details
            assert "upd-svc.exe" in dict(item.trace)["Network context"]
            assert "reviewed / resolved" in item.timeline[-1][1]
            with pytest.raises(FrozenInstanceError):
                item.active = True
        review.close()
        restarted = breach_state.BreachStateController(graph.manager, start=False, clock=lambda: now[0])
        try:
            restarted.process_once()
            saved = restarted.retained_reports()
            assert [item.case_id for item in saved] == [first, second]
            assert [item.trace for item in saved] == [item.trace for item in reports]
            assert [item.timeline for item in saved] == [item.timeline for item in reports]
            for before, after in zip(reports, saved):
                key = "Response row · quarantine_file"
                assert dict(before.details)[key] == dict(after.details)[key]
            for row in restarted.response_rows():
                assert not restarted.request_response(row["request_id"], "dismiss")
                assert not restarted.request_response(row["request_id"], "execute")
            assert not restarted.snapshot().active and not restarted.snapshot().case_id
            assert not restarted.request_action(first, "isolate")
            assert not restarted.request_action(second, "kill")
            def unexpected(*_args, **_kwargs):
                pytest.fail("reading an immutable report must not query providers or rebuild state")
            monkeypatch.setattr(restarted, "_refresh_reports", unexpected)
            monkeypatch.setattr(restarted._store, "load", unexpected)
            monkeypatch.setattr(breach_state, "protect_authority", unexpected)
            restarted.process_once()
            assert restarted.retained_reports() is saved
            assert graph.combat._queue.empty()
        finally:
            restarted.close()


def test_history_tracks_case_eviction_and_rejects_an_unauthenticated_store(tmp_path):
    now = [time.time()]
    with case_graph(tmp_path, clock=lambda: now[0]) as graph:
        case_ids = []
        for index in range(33):
            case_ids.append(_open(graph, now, index))
            _review(graph, case_ids[-1])
            now[0] += 300
        reports = graph.controller.retained_reports()
        assert [item.case_id for item in reports] == list(reversed(case_ids[1:]))
        graph.controller.close()
        (graph.data / "breach_cases.json").write_bytes(b"not a verified review")
        restarted = breach_state.BreachStateController(graph.manager, start=False, clock=lambda: now[0])
        try:
            restarted.process_once()
            assert restarted.snapshot().active and not restarted.retained_reports()
            assert restarted.request_action(restarted.snapshot().case_id, "review_resolved")
            restarted.process_once()
            assert not restarted.retained_reports()
        finally:
            restarted.close()

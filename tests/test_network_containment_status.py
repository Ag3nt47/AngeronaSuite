"""Only inert results and in-memory case displays. No host controls or network."""
from types import SimpleNamespace

import pytest

from angerona.core import breach_state as breach
from angerona.core.eventbus import EventBus
from angerona.core.status_report import StatusReporter
from angerona.gui.flow_window import FlowWindow


def test_source_status_and_respond_show_the_same_gap_without_host_checks(monkeypatch, tmp_path):
    def forbidden(*args):
        pytest.fail("a display attempted to obtain authority or start a controller")

    monkeypatch.setattr(breach, "protect_authority", forbidden)
    monkeypatch.setattr(breach, "ensure_breach_controller", forbidden)
    monkeypatch.setattr(breach, "sys", SimpleNamespace(frozen=False))
    manager = SimpleNamespace(modules={}, is_enabled=lambda name: False)
    reporter = StatusReporter(
        EventBus(), SimpleNamespace(count_since=lambda since: 0), manager,
        SimpleNamespace(data_dir=tmp_path, ollama_host="local", ollama_model="test"),
    )
    snapshot = reporter._snapshot()
    status = snapshot["network_containment"]
    assert status["state"] == "source-observe"
    assert status["response_authorized"] is status["host_wide_verified"] is False
    assert "Source Observe" in status["reason"]
    assert status["reason"] in reporter._render_text(snapshot)
    lines = []
    window = SimpleNamespace(manager=manager, _meta={}, detail=SimpleNamespace(setPlainText=lines.append))
    FlowWindow._render_detail(window, "respond")
    assert status["reason"] in lines[0] and "Host-wide traffic blocking unverified" in lines[0]
    assert not hasattr(manager, "_breach_state_controller")


@pytest.mark.parametrize("case, expected", [
    ("requested", "pending"), ("locked-down", "managed-receipt"), ("unknown", "unknown"),
    ("held", "held"), ("lifted", "lifted"), ("not-requested", "not-requested"),
    ("invented", "unavailable"),
])
def test_cached_case_never_proves_packet_containment(monkeypatch, case, expected):
    manager = SimpleNamespace(modules={})
    controller = breach.BreachStateController(manager, start=False)
    manager._breach_state_controller = controller
    controller._snapshot = breach.BreachDisplaySnapshot(
        active=True, containment_state=case, summary="private case text",
    )
    monkeypatch.setattr(breach, "protect_authority", lambda: pytest.fail("host check"))
    monkeypatch.setattr(breach, "sys", SimpleNamespace(frozen=True))
    monkeypatch.setattr(breach, "os", SimpleNamespace(name="nt"))
    try:
        status = breach.network_containment_snapshot(manager)
        assert status["state"] == expected
        assert status["response_authorized"] is status["host_wide_verified"] is False
        assert "private case text" not in str(status)
        monkeypatch.setattr(breach.os, "name", "posix")
        assert breach.network_containment_snapshot(manager)["state"] == "unsupported"
        monkeypatch.setattr(breach.sys, "frozen", False)
        assert breach.network_containment_snapshot(manager)["state"] == "source-observe"
    finally:
        controller.close()


@pytest.mark.parametrize("authorized, scope, expected", [
    (True, True, "locked-down"), (False, True, "unknown"), (True, False, "unknown"),
])
def test_pending_isolation_receipt_needs_current_authority_and_scope(
    monkeypatch, authorized, scope, expected,
):
    # Simulate loss of authority between the worker returning and display review.
    result = dict(state="applied", action_id="act-" + "a" * 16,
                  scope_verified=scope, message="Reported success")
    combat = SimpleNamespace(breach_action_result=lambda request_id: result)
    controller = breach.BreachStateController(SimpleNamespace(modules={}), start=False)
    controller._combat = lambda: combat
    monkeypatch.setattr(breach, "protect_authority", lambda: (authorized, "fixture"))
    case = dict(kind="correlated", case_id="fixture", evidence=None, containment="requested")
    controller._cases["fixture"] = case
    controller._pending["request"] = ("fixture", "isolate")
    correlated = []
    controller._row_result = lambda case, rid, action, receipt, worker: correlated.append(receipt)
    controller._publish = lambda case: None
    try:
        controller._sync_results()
        assert not controller._pending
        assert case["containment"] == expected
        assert case["receipt_available"] == (expected == "locked-down")
        assert result["state"] == "applied"
        if expected == "unknown":
            assert "unverified" in case["message"]
            assert correlated[0]["state"] == "unknown"
            assert not breach._applied_receipt("isolate", correlated[0])
        else:
            assert correlated == [result]
    finally:
        controller.close()

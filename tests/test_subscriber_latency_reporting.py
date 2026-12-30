"""Latency summaries are bounded, advisory and independent of event payloads."""
from dataclasses import replace
from types import SimpleNamespace

from PySide6.QtCore import Qt
import pytest

from angerona.core.eventbus import Event, EventBus, SubscriberActivity, SubscriberMetrics
from angerona.core.module_manager import ModuleManager
from angerona.core.status_report import StatusReporter
from angerona.core.subscriber_diagnostics import (
    BYTE_LIMIT, ROW_LIMIT, encoded_projection_bytes, project_subscribers, recent_latency_lines,
)
from angerona.gui.pages import ModulesStatusWindow


def _sample(**changes):
    return replace(SubscriberMetrics("fixture", 10.0, 300, 0, 0, 1.0, 7.0, 400.0,
                                     256, 5.0, 7.0), **changes)


@pytest.mark.parametrize("changes", [
    {"latency_samples": False}, {"latency_samples": 257}, {"latency_samples": 0},
    {"deliveries": 255}, {"p95_delivery_ms": -1}, {"p95_delivery_ms": None},
    {"p95_delivery_ms": float("nan")}, {"p99_delivery_ms": float("inf")},
    {"p99_delivery_ms": 8}, {"p99_delivery_ms": 3},
])
def test_invalid_window_is_reported_as_missing(changes):
    rows = (_sample(**changes),)
    report = project_subscribers(rows, SubscriberActivity((), 0))
    assert report["completed"]["unavailable_rows"] == 1
    assert report["completed"]["rows"] == []
    assert not recent_latency_lines(rows)


def test_windows_remain_bounded_and_exclude_in_flight_observations():
    rows = tuple(_sample(name=f"Callback {index}") for index in range(ROW_LIMIT + 1))
    report = project_subscribers(rows, SubscriberActivity((), 0))
    assert encoded_projection_bytes(report) <= BYTE_LIMIT
    assert report["completed"]["row_limit_omitted_rows"] == 1
    assert report["completed"]["byte_budget_omitted_rows"] > 0
    assert len(recent_latency_lines(rows)) == 8


def test_status_reports_only_completed_callback_timings(tmp_path):
    bus = EventBus()
    reporter = StatusReporter(
        bus, SimpleNamespace(count_since=lambda since: 0),
        SimpleNamespace(modules={}, is_enabled=lambda name: False),
        SimpleNamespace(data_dir=tmp_path, ollama_host="local", ollama_model="test"),
    )
    bus.subscribe(lambda event: None)
    first = reporter._snapshot()["event_bus_subscribers"]["completed"]["rows"][0]
    assert first["latency_samples"] == 0
    assert first["p95_delivery_ms"] is first["p99_delivery_ms"] is None
    bus.publish(Event("fixture", "private event text"))
    snapshot = reporter._snapshot()
    report = snapshot["event_bus_subscribers"]
    assert "SUBSCRIBER LATENCY" in reporter._render_text(snapshot)
    assert "n=1" in reporter._render_text(snapshot)
    assert "private event text" not in str(report)
    row = report["completed"]["rows"][0]
    assert row["latency_samples"] == 1
    assert row["p95_delivery_ms"] == row["p99_delivery_ms"] == row["last_delivery_ms"]
    assert recent_latency_lines((_sample(name="Queue.Queue.submit"),))[0].endswith("· Queue.submit")


def test_capability_center_ranks_samples_and_escapes_tooltip():
    bus = EventBus()
    manager = ModuleManager(bus, SimpleNamespace(module_states={}), target_platform="windows")
    bus.subscriber_metrics = lambda: (_sample(name="fast", p95_delivery_ms=1),
                                     _sample(name="<b>slow</b>"))
    window = ModulesStatusWindow(manager, bus)
    try:
        window._timer.stop()
        window._refresh()
        assert window.summary.textFormat() == Qt.PlainText
        assert "p95 5 ms · p99 7 ms · n=256 · <b>slow</b>" in window.summary.text()
        assert "&lt;b&gt;slow&lt;/b&gt;" in window.summary.toolTip()
        assert "fast" in window.summary.toolTip()
        bus.subscriber_metrics = lambda: ()
        window._refresh()
        assert "p95" not in window.summary.text()
        assert not window.summary.toolTip()
    finally:
        window.close()
        window.deleteLater()

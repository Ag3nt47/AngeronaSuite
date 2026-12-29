"""In-memory publication counters and display-only Flow projections."""
from __future__ import annotations

import json
import threading
import time
from types import SimpleNamespace

import pytest

from angerona.core import flow_metrics
from tools import serve_canvas


@pytest.fixture
def sample(tmp_path, monkeypatch):
    monkeypatch.setattr(flow_metrics, "_hw_cache", {"tier": "test"})
    monkeypatch.setattr(flow_metrics, "data_dir", lambda: tmp_path)
    manager = SimpleNamespace(
        modules={},
        flow_recorder_status=lambda: {
            "queue_depth": 8, "overflow_queue_depth": 2, "admission_rejected": 6,
            "other": "private",
        },
    )
    # Retained history can be empty even when thousands were published.
    bus = SimpleNamespace(recent=lambda _: [], flow_counts=lambda: (10_000, 1_500, 35))
    return manager, bus, SimpleNamespace(ollama_model="test")


def test_flow_real_bus_sustained_load_and_expiration(sample, monkeypatch):
    from angerona.core import blood_telemetry
    from angerona.core.eventbus import Event, EventBus, Severity

    manager, _, config = sample
    bus = EventBus(ring_size=4)
    tick = 10_000
    monkeypatch.setattr(blood_telemetry, "_tick", lambda: tick)
    info = Event("fixture", "display", ts=0)
    alert = Event("fixture", "display", Severity.HIGH, ts=0)
    for tick in range(10_000, 11_000):
        bus.publish(alert)
        for _ in range(9):
            bus.publish(info)
    assert len(bus.recent(400)) == 4
    metrics = flow_metrics.build_metrics(manager, bus, config)
    assert metrics["nodes"]["capture"]["metrics"]["Events/sec"] == 1_000
    assert metrics["pipeline"]["events_1s"] == 1_000
    assert metrics["pipeline"]["priority_10s"] == 1_000
    tick += 1_000
    assert flow_metrics.build_metrics(manager, bus, config)["pipeline"]["events_10s"] == 0


def test_flow_reports_true_counts_instead_of_ring_or_refresh_estimates(sample):
    first = flow_metrics.build_metrics(*sample)
    second = flow_metrics.build_metrics(*sample)
    assert first["schema_version"] == 2
    assert first["pipeline"] == second["pipeline"] == {
        "events_10s": 10_000, "events_1s": 1_500, "priority_10s": 35,
        "queue_depth": 8, "overflow_queue_depth": 2, "admission_rejected": 6,
    }
    capture = first["nodes"]["capture"]["metrics"]
    assert capture["Events/sec"] == 1_000
    assert capture["Last second"] == 1_500
    assert first["nodes"]["detect"]["metrics"]["High/critical per sec"] == 3.5
    assert serve_canvas._valid_metrics(json.dumps(first).encode())


@pytest.mark.parametrize("counts", [(0, 1, 0), (3, 0, 4), (4, 0, True), (-1, 0, 0), None])
def test_invalid_or_missing_rates_leave_recorder_available(sample, counts):
    manager, bus, _ = sample
    bus.flow_counts = lambda: counts
    data = flow_metrics.build_metrics(*sample)
    assert data["nodes"]["capture"]["metrics"]["Events/sec"] == "unavailable"
    assert data["pipeline"]["events_1s"] is None
    assert data["pipeline"]["admission_rejected"] == 6
    assert serve_canvas._valid_metrics(json.dumps(data).encode())


def test_contended_recorder_does_not_hide_observed_quiet_period(sample):
    manager, bus, _ = sample
    manager.flow_recorder_status = lambda: None
    bus.flow_counts = lambda: (0, 0, 0)
    data = flow_metrics.build_metrics(*sample)
    assert data["pipeline"]["queue_depth"] is None
    assert data["pipeline"]["admission_rejected"] is None
    assert data["nodes"]["capture"]["metrics"]["Events/sec"] == 0
    assert serve_canvas._valid_metrics(json.dumps(data).encode())


def test_canvas_requires_exact_versioned_and_numeric_counters(sample):
    doc = flow_metrics.build_metrics(*sample)
    for bad in (True, "7", -1, 1.5, 2**53):
        doc["pipeline"]["admission_rejected"] = bad
        assert not serve_canvas._valid_metrics(json.dumps(doc).encode())
    doc["pipeline"]["admission_rejected"] = 7
    doc["pipeline"]["extra"] = "no"
    assert not serve_canvas._valid_metrics(json.dumps(doc).encode())
    del doc["pipeline"]["extra"]
    doc["schema_version"] = 1
    assert not serve_canvas._valid_metrics(json.dumps(doc).encode())


def test_live_view_uses_revision_baseline_and_detached_snapshot(sample, monkeypatch):
    from PySide6.QtCore import QCoreApplication, QEvent
    from angerona.gui import flow_window

    manager, bus, config = sample
    observed, counters = [], []
    done = threading.Event()
    original = bus.flow_counts
    revisions = iter((12_000, 12_125))

    def read_counts():
        observed.append(threading.get_ident())
        done.set()
        return original()

    def gauge(n):
        counters.append(n)
        return dict(internal_eps=62.5, host_ctx_switch_rate=0, host_active=False)

    monkeypatch.setattr(flow_window, "_WorldViewEngine", lambda: SimpleNamespace(
        host_vs_suite_matrix=lambda: {"available": False}, eps_gauge=gauge,
    ))
    bus.revision = lambda: next(revisions)
    bus.flow_counts = read_counts
    window = flow_window.FlowWindow(bus, None, manager, config)
    reader = window._metrics_reader
    try:
        window._ollama_initial_timer.stop()
        assert done.wait(5)
        assert observed == [reader.thread.ident]
        assert observed[0] != threading.get_ident()
        window._refresh_tele_fast()
        assert counters == [0, 125]
        assert "62.5 EPS" in window._tele_eps.text()
        deadline = time.monotonic() + 5
        while reader.busy and time.monotonic() < deadline:
            reader._poll()
            time.sleep(0.001)
        assert not reader.busy
        for node_id, item in window._items.items():
            text = {child.toPlainText() for child in item.childItems() if hasattr(child, "toPlainText")}
            assert set(window._meta[node_id]["label"].splitlines()) <= text
        assert "1,000.0/s" in window._intake.toPlainText()
        assert "1,500" in window._intake.toPlainText()
        assert "3.5/s" in window._intake.toPlainText()
        assert "Rejected  6" in window._recorder.toPlainText()
        window._metrics_status("unavailable")
        assert "—" in window._recorder.toPlainText()
        assert "1,000" not in window._intake.toPlainText()
    finally:
        window.close()
        if reader.thread:
            reader.thread.join(5)
            assert not reader.thread.is_alive()
        QCoreApplication.sendPostedEvents(None, QEvent.DeferredDelete)

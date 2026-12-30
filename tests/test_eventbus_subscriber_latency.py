"""Deterministic checks for the per-registration callback timing window."""
from __future__ import annotations

from types import SimpleNamespace
import threading

import pytest

from angerona.core import eventbus
from angerona.core.eventbus import (
    SUBSCRIBER_LATENCY_WINDOW, BusAuthority, Event, EventBus, Severity,
)


@pytest.fixture
def advance_ms(monkeypatch):
    # Replace only the eventbus module's clock, never the process clock.
    milliseconds = 0

    def advance(duration):
        nonlocal milliseconds
        milliseconds += duration

    monkeypatch.setattr(eventbus, "time", SimpleNamespace(perf_counter=lambda: milliseconds / 1000))
    return advance


def test_nearest_rank_includes_failures_and_keeps_lifetime_counters(advance_ms):
    bus = EventBus()

    def callback(event):
        advance_ms(event.details["duration"])
        if event.details["duration"] == 99:
            raise RuntimeError("fixture")

    bus.subscribe(callback, delivery_budget_ms=95.5)
    empty, = bus.subscriber_metrics()
    assert empty.latency_samples == 0
    assert empty.p95_delivery_ms is empty.p99_delivery_ms is None

    for duration in range(100, 0, -1):
        bus.publish(Event("fixture", "private", details={"duration": duration}))
    first, = bus.subscriber_metrics()
    assert first.latency_samples == first.deliveries == 100
    assert first.p95_delivery_ms == pytest.approx(95)
    assert first.p99_delivery_ms == pytest.approx(99)
    assert first.failures == 1 and first.budget_violations == 5
    assert first.last_delivery_ms == pytest.approx(1)
    assert first.total_delivery_ms == pytest.approx(5050)

    bus.subscribe(callback)
    for _ in range(SUBSCRIBER_LATENCY_WINDOW):
        bus.publish(Event("fixture", "private", details={"duration": 0}))
    latest, = bus.subscriber_metrics()
    assert latest.deliveries == 100 + SUBSCRIBER_LATENCY_WINDOW
    assert latest.latency_samples == SUBSCRIBER_LATENCY_WINDOW == 256
    assert latest.p95_delivery_ms == latest.p99_delivery_ms == 0
    assert latest.max_delivery_ms == pytest.approx(100)
    assert latest.failures == 1 and latest.budget_violations == 5
    assert first.p99_delivery_ms == pytest.approx(99)


def test_same_label_callbacks_have_separate_windows_and_signed_inline_order(advance_ms):
    bus = EventBus(ring_size=1)
    bus.arm(BusAuthority(b"k" * 32))
    seen = []

    def make_callback(duration):
        def callback(event):
            seen.append((duration, event.severity, bus.verify(event)))
            advance_ms(duration)
        return callback

    bus.subscribe(make_callback(2))
    bus.subscribe(make_callback(85))
    bus.publish(Event("fixture", "critical", Severity.CRITICAL))
    assert seen == [(2, Severity.CRITICAL, True), (85, Severity.CRITICAL, True)]
    fast, slow = bus.subscriber_metrics()
    assert fast.name == slow.name
    assert fast.latency_samples == slow.latency_samples == 1
    assert fast.p95_delivery_ms == fast.p99_delivery_ms == pytest.approx(2)
    assert slow.p95_delivery_ms == slow.p99_delivery_ms == pytest.approx(85)
    assert fast.budget_violations == 0 and slow.budget_violations == 1


def test_old_dispatch_cannot_charge_replacement_registrations(advance_ms):
    bus = EventBus()
    seen = []

    def replace(event):
        if event.message == "old":
            for fn in (replace, later):
                bus.unsubscribe(fn)
                bus.subscribe(fn)
            advance_ms(500)
        seen.append(event.message)

    def later(event):
        advance_ms(50 if event.message == "old" else 3)
        seen.append(event.message)

    bus.subscribe(replace)
    bus.subscribe(later)
    bus.publish(Event("fixture", "old"))
    assert seen == ["old", "old"]
    assert all(row.deliveries == row.latency_samples == 0 for row in bus.subscriber_metrics())
    bus.publish(Event("fixture", "new"))
    assert seen == ["old", "old", "new", "new"]
    rows = bus.subscriber_metrics()
    assert all(row.deliveries == row.latency_samples == 1 for row in rows)
    assert max(row.p99_delivery_ms for row in rows) == pytest.approx(3)


def test_percentile_read_does_not_hold_publisher_lock(monkeypatch):
    bus = EventBus()
    bus.subscribe(lambda event: None)
    bus.publish(Event("fixture", "seed"))
    sorting, release = threading.Event(), threading.Event()
    original = eventbus._with_percentiles
    snapshots = []

    def paused(row, samples):
        sorting.set()
        if not release.wait(5):
            return None
        return original(row, samples)

    monkeypatch.setattr(eventbus, "_with_percentiles", paused)
    reader = threading.Thread(target=lambda: snapshots.append(bus.subscriber_metrics()))
    reader.start()
    try:
        assert sorting.wait(2)
        assert bus.subscriber_activity() is not None  # non-blocking lock probe
        bus.publish(Event("fixture", "concurrent", Severity.HIGH))
    finally:
        release.set()
        reader.join(timeout=5)
    assert not reader.is_alive()
    assert snapshots[0][0].latency_samples == snapshots[0][0].deliveries == 1
    latest = bus.subscriber_metrics()
    assert latest[0].latency_samples == 2
    assert bus.subscriber_metrics() is latest


def test_quiet_snapshot_is_invalidated_when_registrations_change():
    bus = EventBus()

    def callback(event):
        pass

    bus.subscribe(callback)
    bus.publish(Event("fixture", "sample"))
    assert bus.subscriber_metrics()[0].latency_samples == 1
    bus.unsubscribe(callback)
    assert bus.subscriber_metrics() == ()
    bus.subscribe(callback)
    assert bus.subscriber_metrics()[0].p95_delivery_ms is None

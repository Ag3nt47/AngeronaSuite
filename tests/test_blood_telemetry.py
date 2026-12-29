"""Blood is a display-only reducer. Tests use inert counters and fresh keys."""
from __future__ import annotations

import ctypes
import hashlib
import random
import threading
from array import array
from concurrent.futures import ThreadPoolExecutor
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from angerona.core import blood_telemetry as flow
from angerona.core.eventbus import BusAuthority, Event, EventBus, Severity
from angerona.core.storage import AsyncFlightRecorder, RecorderAdmissionRejected


@pytest.fixture(autouse=True)
def reset_engine():
    flow.set_enabled(False)
    yield
    flow.set_enabled(False)


def test_packaged_guest_integrity_and_damage(monkeypatch, tmp_path):
    assert hashlib.sha256(flow._module_bytes()).hexdigest() == flow._SHA256
    monkeypatch.setattr(flow, "__file__", str(tmp_path / "blood_telemetry.py"))
    (tmp_path / "flow_counts.wasm").write_bytes(b"wrong build")
    with pytest.raises(ValueError, match="unexpected Flow module"):
        flow._module_bytes()


@pytest.mark.parametrize("error", [ImportError, RuntimeError, OSError, ValueError])
def test_guest_load_failure_keeps_python_available(error, monkeypatch):
    monkeypatch.setattr(flow, "_Blood", Mock(side_effect=error("sensitive path")))
    monkeypatch.setattr(flow, "_runtime_hold", lambda: "")
    state = flow.set_enabled(True)
    assert state.enabled and not state.active and "sensitive" not in state.reason
    assert EventBus().flow_counts() == (0, 0, 0)
    assert not flow.set_enabled(False).enabled


@pytest.mark.parametrize("flags,ok,allowed", [(0, 1, True), (1, 1, False), (3, 1, False), (0, 0, False)])
def test_windows_policy_is_read_only_and_fails_closed(monkeypatch, flags, ok, allowed):
    def policy(handle, kind, output, length):
        assert (handle, kind, length) == (456, 2, 4)
        ctypes.cast(output, ctypes.POINTER(ctypes.c_uint32))[0] = flags
        return ok

    kernel = SimpleNamespace(
        GetCurrentProcess=Mock(return_value=456),
        GetProcessMitigationPolicy=Mock(side_effect=policy),
    )
    monkeypatch.setattr(ctypes, "WinDLL", lambda *a, **k: kernel, raising=False)
    monkeypatch.setattr(flow, "sys", SimpleNamespace(platform="win32", maxsize=2**63-1))
    monkeypatch.delenv("ANGERONA_HARDEN_AGGRESSIVE", raising=False)
    assert flow._windows_allows_jit() is allowed


@pytest.mark.parametrize("restricted", ["aggressive", "32-bit", "unknown", "frozen"])
def test_unsupported_windows_source_uses_python_before_loading_guest(monkeypatch, restricted):
    monkeypatch.setattr(flow, "sys", SimpleNamespace(
        platform="win32", maxsize=2**31 if restricted == "32-bit" else 2**63 - 1,
        frozen=restricted == "frozen",
    ))
    monkeypatch.setenv("ANGERONA_HARDEN_AGGRESSIVE", "1" if restricted == "aggressive" else "0")
    monkeypatch.setattr(ctypes, "WinDLL", Mock(side_effect=OSError), raising=False)
    constructor = Mock()
    monkeypatch.setattr(flow, "_Blood", constructor)
    state = flow.set_enabled(True)
    assert state.enabled and not state.active
    constructor.assert_not_called()


def test_guest_trap_retries_identical_snapshot_once_then_stays_on_python(monkeypatch):
    monkeypatch.setattr(flow, "_runtime_hold", lambda: "")
    monkeypatch.setattr(flow, "_tick", lambda: 9000)
    fake = SimpleNamespace(count=Mock(side_effect=RuntimeError("private")))
    monkeypatch.setattr(flow, "_Blood", lambda: fake)
    bus = EventBus()
    bus.arm(BusAuthority(b"x" * 32))
    delivered = []
    bus.subscribe(delivered.append)
    assert flow.set_enabled(True).active
    bus.publish(Event("fixture", "private", Severity.CRITICAL, details={"sample": "hidden"}))
    fake.count.assert_not_called()
    assert bus.flow_counts() == (1, 1, 1)
    assert bus.flow_counts() == (1, 1, 1)
    rows, now = fake.count.call_args.args
    assert isinstance(rows, array) and now == 9000 and len(rows) == 3000
    assert set(rows) == {0, 9000, 1}
    fake.count.assert_called_once()
    assert bus.verify(delivered[0]) and bus.revision() == 1
    assert flow.status().enabled and not flow.status().active
    assert "private" not in flow.status().reason


def test_slow_reducer_does_not_hold_publication_lock(monkeypatch):
    entered, release = threading.Event(), threading.Event()
    bus = EventBus()

    def block(*_):
        entered.set()
        assert release.wait(5)
        return 0, 0, 0

    monkeypatch.setattr(flow, "reduce_counts", block)
    with ThreadPoolExecutor(max_workers=2) as pool:
        reader = pool.submit(bus.flow_counts)
        try:
            assert entered.wait(5)
            pool.submit(bus.publish, Event("inert", "sample")).result(timeout=2)
        finally:
            release.set()
        assert reader.result(timeout=2) == (0, 0, 0)


def test_count_window_wrap_concurrent_publish_and_isolation(monkeypatch):
    tick = 1000
    monkeypatch.setattr(flow, "_tick", lambda: tick)
    first, other = EventBus(ring_size=1), EventBus()
    event = Event("inert", "sample", Severity.HIGH, ts=-100)
    with ThreadPoolExecutor(max_workers=4) as pool:
        list(pool.map(first.publish, [event] * 2000))
    tick += 99
    assert first.flow_counts() == (2000, 2000, 2000)
    tick += 1
    assert first.flow_counts() == (2000, 0, 2000)
    tick += 899
    assert first.flow_counts() == (2000, 0, 2000)
    tick += 1
    first.publish(Event("inert", "fresh"))
    assert first.flow_counts() == (1, 1, 0)
    assert other.flow_counts() == (0, 0, 0)


def test_recorder_snapshot_reads_memory_only_and_reports_busy():
    recorder = SimpleNamespace(authority=BusAuthority(b"r" * 32), dlq_status=Mock())
    worker = AsyncFlightRecorder(recorder)
    with pytest.raises(RecorderAdmissionRejected):
        worker.submit(Event("fixture", "before startup"))
    worker._queue.put_nowait(Event("fixture", "queued"))
    worker._overflow_queue.put_nowait(Event("fixture", "overflow"))
    assert worker.flow_snapshot() == {
        "queue_depth": 1, "overflow_queue_depth": 1, "admission_rejected": 1,
    }
    with worker._metrics_lock:
        assert worker.flow_snapshot() is None
    recorder.dlq_status.assert_not_called()


def test_real_blood_matches_reference_with_rollover_and_parallel_reads(monkeypatch):
    pytest.importorskip("wasmtime")
    if hold := flow._runtime_hold():
        pytest.skip(hold)
    rng = random.Random(1217)
    assert flow.set_enabled(True).active
    bus = EventBus(ring_size=1)
    tick = 1000
    monkeypatch.setattr(flow, "_tick", lambda: tick)
    samples = []
    for _ in range(250):
        tick += rng.randrange(0, 160)
        for _ in range(rng.randrange(0, 20)):
            severity = Severity(rng.randrange(5))
            samples.append((tick, severity >= Severity.HIGH))
            bus.publish(Event("fixture", "inert", severity))
        retained = [(t, p) for t, p in samples if t > tick - 1000]
        expected = (len(retained), sum(t > tick - 100 for t, _ in retained),
                    sum(p for _, p in retained))
        assert bus.flow_counts() == expected
        assert flow.status().active
    with ThreadPoolExecutor(max_workers=4) as pool:
        assert all(row == expected for row in pool.map(lambda _: bus.flow_counts(), range(100)))
    assert flow.status().active
    assert not flow.set_enabled(False).active
    assert bus.flow_counts() == expected


def test_guest_fuel_exhaustion_falls_back(monkeypatch):
    pytest.importorskip("wasmtime")
    if hold := flow._runtime_hold():
        pytest.skip(hold)
    bus = EventBus()
    bus.publish(Event("inert", "example"))
    assert flow.set_enabled(True).active
    monkeypatch.setattr(flow, "_FUEL", 1)
    assert bus.flow_counts() == (1, 1, 0)
    assert not flow.status().active


def test_counter_failure_cannot_suppress_priority_delivery(monkeypatch):
    bus = EventBus()
    bus.arm(BusAuthority(b"a" * 32))
    received = []
    bus.subscribe(received.append)
    monkeypatch.setattr(flow, "_tick", Mock(side_effect=OSError()))
    bus.publish(Event("inert", "first", Severity.CRITICAL))
    bus.publish(Event("inert", "second", Severity.HIGH))
    assert [e.message for e in received] == ["first", "second"]
    assert all(bus.verify(e) for e in received)
    assert bus.priority_revision() == bus.revision() == 2
    with pytest.raises(RuntimeError, match="unavailable"):
        bus.flow_counts()

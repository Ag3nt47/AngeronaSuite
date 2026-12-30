"""Inert signed bus traces for SpywareGuard transfer coverage gaps."""
import pytest

from angerona.core.eventbus import BusAuthority, Event, EventBus, Severity
from angerona.modules.spyware_guard import SpywareGuardModule


MIB = 1024 * 1024
BIRTH = 1800000000.0
PID = 45001


class Trace:
    def __init__(self, *, signed=True):
        self.now = BIRTH + 10
        self.bus = EventBus(ring_size=4)
        if signed:
            self.bus.arm(BusAuthority(b"s" * 32))
        self.guard = SpywareGuardModule(clock=lambda: self.now)
        self.guard.bind(self.bus)

    def sample(self, sent, *, poll=True, severity=Severity.INFO, **extra):
        self.now += 1
        self.bus.publish(Event("Network Monitor", "counter", severity, self.now, {
            "event_type": "network_egress", "pid": PID, "process_create_time": BIRTH,
            "raddr": "192.0.2.10:443", "bytes_sent": sent, "encrypted": True, **extra,
        }))
        if poll:
            self.guard._consume_events()

    def warm(self, start=0, **options):
        for i in range(7):
            self.sample(start + i * 1024, **options)

    def gap(self):
        for _ in range(5):
            self.bus.publish(Event("Fixture", "unrelated", ts=self.now))

    def counters(self):
        return self.guard.dashboard_snapshot()["coverage"]["behavior_adapters"]["encrypted_process_counters"]

    def transfers(self):
        return [hit for hit in self.guard.dashboard_snapshot()["hits"]
                if hit["kind"] == "encrypted_egress_spike"]


def test_overflow_interrupts_split_upload_and_requires_fresh_access_context():
    trace = Trace()
    trace.warm()
    trace.bus.publish(Event("ETW Core Listener", "read", ts=trace.now, details={
        "event_type": "file_read", "pid": PID, "process_create_time": BIRTH,
        "path": "C:/Users/private/.ssh/config", "authorized": False,
    }))
    trace.sample(3 * MIB + 6144)
    assert trace.counters()["ready"] == 1
    trace.gap()
    trace.sample(6 * MIB + 6144)
    snapshot = trace.guard.dashboard_snapshot()
    assert snapshot["coverage"]["event_bus"] == "loss-detected"
    assert trace.counters()["status"] == "unobserved"
    assert [hit["kind"] for hit in snapshot["hits"]] == ["unauthorized_sensitive_file_read"]
    assert not snapshot["stats"]["response_requests"]

    trace.warm(7 * MIB)
    assert trace.counters()["ready"] == 1
    trace.sample(10 * MIB + 6144)
    trace.sample(13 * MIB + 6144)
    assert not trace.transfers()
    trace.sample(40 * MIB)
    hit, = trace.transfers()
    assert hit["response_requested"] is False
    event = next(e for e in trace.bus.recent(4) if e.module == trace.guard.name)
    assert trace.bus.verify(event) and event.details["response_authorized"] is False
    assert "response_contract" not in event.details


def test_priority_records_cannot_rebuild_a_baseline_across_an_internal_gap():
    trace = Trace()
    trace.warm(poll=False, severity=Severity.HIGH)
    trace.gap()
    trace.bus.publish(Event("ETW Core Listener", "access", ts=trace.now, details={
        "event_type": "api_access", "pid": PID, "process_create_time": BIRTH,
        "api": "BitBlt", "authorized": False,
    }))
    trace.sample(6 * MIB)
    assert trace.counters()["status"] == "unobserved"
    assert [hit["kind"] for hit in trace.guard.dashboard_snapshot()["hits"]] == [
        "unauthorized_sensitive_api"]
    trace.sample(12 * MIB)
    assert trace.counters()["status"] == "warming"
    assert not trace.transfers()


@pytest.mark.parametrize("extra", [
    {"remote_port": 80}, {"remote_ip": "192.0.2.11"}, {"raddr": "invalid"},
])
def test_rejected_signed_counter_breaks_only_its_process_baseline(extra):
    trace = Trace()
    trace.warm()
    trace.warm(pid=PID + 1)
    assert trace.counters()["ready"] == 2
    trace.sample(10240, **extra)
    assert trace.counters()["ready"] == 1
    trace.sample(40 * MIB)
    trace.sample(40 * MIB, pid=PID + 1)
    hit, = trace.transfers()
    assert hit["pid"] == PID + 1 and hit["response_requested"] is False


def test_rejected_counter_with_unknown_generation_cannot_preserve_a_baseline():
    trace = Trace()
    trace.warm()
    trace.sample(10240, raddr=None, process_create_time=None)
    assert trace.counters()["status"] == "unobserved"
    trace.sample(40 * MIB)
    assert not trace.transfers()


@pytest.mark.parametrize("stamp", [None, "unknown", True, float("nan"), float("inf")])
def test_invalid_counter_time_breaks_the_window_without_losing_the_next_record(stamp):
    trace = Trace()
    trace.warm()
    trace.bus.publish(Event("Network Monitor", "bad time", ts=stamp, details={
        "event_type": "network_egress", "pid": PID, "process_create_time": BIRTH,
        "bytes_sent": 10240, "encrypted": True,
    }))
    trace.sample(40 * MIB)
    assert trace.counters()["status"] == "warming"
    assert not trace.transfers()


@pytest.mark.parametrize("flags", [{"synthetic": True}, {"remote": True}, {"origin": "remote"}])
def test_untrusted_endpoint_conflict_cannot_reset_a_signed_baseline(flags):
    trace = Trace()
    trace.warm()
    trace.sample(10240, remote_port=80, **flags)
    assert trace.counters()["ready"] == 1
    trace.sample(40 * MIB)
    assert len(trace.transfers()) == 1


def test_unsigned_and_stale_conflicts_cannot_invalidate_a_current_counter(monkeypatch):
    trace = Trace()
    trace.warm()
    details = {"event_type": "network_egress", "pid": PID, "process_create_time": BIRTH,
               "raddr": "192.0.2.10:443", "remote_port": 80}
    unsigned = Event("Network Monitor", "unsigned", ts=trace.now, details=details)
    with monkeypatch.context() as patch:
        patch.setattr(trace.guard, "poll_bus_events", lambda: ([unsigned], False))
        trace.guard._consume_events()
    trace.bus.publish(Event("Network Monitor", "stale", ts=trace.now - 301, details=details))
    trace.sample(40 * MIB)
    assert len(trace.transfers()) == 1


def test_unarmed_bus_cannot_establish_an_encrypted_baseline():
    trace = Trace(signed=False)
    trace.warm()
    trace.sample(40 * MIB)
    assert trace.counters()["status"] == "unobserved"
    assert not trace.transfers()

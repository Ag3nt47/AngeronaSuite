"""Inert, explicitly timed process counters and independent access records."""
import pytest

from angerona.core.spyware_behavior import SpywareBehaviorEngine


KIB = 1024


class Trace:
    def __init__(self):
        self.now = 1000
        self.engine = SpywareBehaviorEngine(clock=lambda: self.now)

    def emit(self, second, sent=None, *, timed=True, **fields):
        self.now = 1000 + second
        event = dict(pid=7, process_create_time=990)
        if timed:
            event["ts"] = self.now
        if sent is None:
            event.update(event_type="file_read", authorized=False, path="/private/user-data")
        else:
            event.update(event_type="network_egress", encrypted=True, bytes_sent=sent)
        return self.engine.observe({**event, **fields})


@pytest.fixture
def trace():
    stream = Trace()
    assert not stream.emit(0, 0)
    assert not stream.emit(2, 2 * KIB)
    return stream


def test_short_transfer_excludes_straddling_bytes_and_consumes_evidence(trace):
    assert not trace.emit(3)
    anchor = 32 * 1024 * KIB
    assert not trace.emit(5, anchor)
    assert not trace.emit(6, anchor + 160 * KIB, remote_ip="192.0.2.10")
    hit, = trace.emit(10, anchor + 288 * KIB, remote_ip="192.0.2.11")
    assert hit["kind"] == "encrypted_egress_spike"
    assert hit["severity"] == "Medium" and hit["response_authorized"] is False
    assert "remote_ip" not in hit and "user-data" not in repr(trace.engine.__dict__) + repr(hit)
    assert hit["evidence"] == {
        "profile": "ordered_access", "warmup_intervals": 1,
        "bytes_delta": 288 * KIB, "interval_seconds": 5,
        "baseline_bytes_per_second": 1024, "rate_bytes_per_second": round(288 * KIB / 5),
        "transfer_intervals": 2, "nonempty_intervals": 2,
        "access_age_seconds": 7, "repeated_access": False,
    }
    assert not trace.emit(11, anchor + 576 * KIB)
    assert not trace.emit(12, anchor + 864 * KIB)


@pytest.mark.parametrize("extra", [
    {"timed": False}, {"ts": 1001}, {"ts": 1002}, {"ts": 1004}, {"ts": None},
    {"pid": 9}, {"process_create_time": 991}, {"remote": True}, {"synthetic": True},
    {"authorized": True}, {"authorized": 0}, {"authorized": None}, {"path": ""},
    {"blocked": True}, {"success": False}, {"outcome": "denied"},
])
def test_short_transfer_requires_ordered_successful_local_access(trace, extra):
    assert not trace.emit(3, **extra)
    assert not trace.emit(4, 2 * KIB)
    assert not trace.emit(5, 256 * KIB)
    assert not trace.emit(6, 512 * KIB)


@pytest.mark.parametrize("delay", [0, 1, 30, 31])
def test_only_two_independently_timed_reads_can_confirm_one_increase(trace, delay):
    assert not trace.emit(3)
    assert not trace.emit(3 + delay, event_type="api_access", api="Local.Read")
    assert not trace.emit(4 + delay, 2 * KIB)
    result = trace.emit(5 + delay, 258 * KIB)
    if 0 < delay <= 30:
        assert result[0]["evidence"]["repeated_access"] is True
        assert result[0]["evidence"]["nonempty_intervals"] == 1
    else:
        assert not result
        assert not trace.emit(6 + delay, 258 * KIB)


@pytest.mark.parametrize("extra", [
    {"bytes_sent": 0}, {"bytes_sent": None}, {"encrypted": 1}, {"encrypted": False},
    {"timed": False},
])
def test_partial_sample_losing_counter_evidence_clears_context(trace, extra):
    assert not trace.emit(3)
    assert not trace.emit(4, 2 * KIB)
    assert not trace.emit(4.5, 3 * KIB, **extra)
    assert not trace.emit(5, 200 * KIB)
    assert not trace.emit(6, 500 * KIB)


@pytest.mark.parametrize("missing", [0, 2])
def test_one_full_explicit_pre_read_interval_is_required(missing):
    stream = Trace()
    assert not stream.emit(0, 0, timed=missing != 0)
    assert not stream.emit(2, 2 * KIB, timed=missing != 2)
    assert not stream.emit(3)
    assert not stream.emit(4, 2 * KIB)
    assert not stream.emit(5, 256 * KIB)
    assert not stream.emit(6, 512 * KIB)


def test_interval_tied_to_read_is_not_a_post_read_anchor(trace):
    assert not trace.emit(3)
    assert not trace.emit(3, 2 * KIB)
    assert not trace.emit(4, 512 * KIB)
    assert not trace.emit(5, 1024 * KIB)
    assert trace.emit(6, 1536 * KIB)[0]["evidence"]["bytes_delta"] == 1024 * KIB


def test_reordered_pre_read_poll_invalidates_frozen_rate(trace):
    assert not trace.emit(4)
    assert not trace.emit(5, 6 * KIB, ts=1003)
    assert not trace.emit(6, 8 * KIB)
    assert not trace.emit(7, 256 * KIB)
    assert not trace.emit(8, 512 * KIB)


def test_reused_pid_does_not_supply_missing_bytes(trace):
    assert not trace.emit(3)
    assert not trace.emit(4, 2 * KIB)
    assert not trace.emit(5, 129 * KIB)
    assert not trace.emit(6, 512 * KIB, process_create_time=1005)
    assert not trace.emit(7, 258 * KIB - 1)
    assert trace.emit(8, 258 * KIB)[0]["evidence"]["bytes_delta"] == 256 * KIB


def test_idle_time_counts_and_eight_times_the_baseline_is_insufficient(trace):
    assert not trace.emit(3)
    assert not trace.emit(4, 2 * KIB)
    assert not trace.emit(5, 130 * KIB)
    assert not trace.emit(35, 130 * KIB)
    assert not trace.emit(36, 258 * KIB)
    evidence = trace.emit(37, 274 * KIB)[0]["evidence"]
    assert evidence["interval_seconds"] == 33
    assert evidence["transfer_intervals"] == 4 and evidence["nonempty_intervals"] == 3


@pytest.mark.parametrize("age", [120, 121])
def test_deadline_runs_from_read_not_next_poll(trace, age):
    assert not trace.emit(3)
    assert not trace.emit(100, 2 * KIB)
    assert not trace.emit(110, 256 * KIB)
    assert bool(trace.emit(3 + age, 512 * KIB)) is (age == 120)

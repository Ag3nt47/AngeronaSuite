"""Offline process-counter traces for multi-interval encrypted transfers."""
import pytest

from angerona.core.spyware_behavior import SpywareBehaviorEngine


MIB = 1024 * 1024


@pytest.fixture
def sample():
    now, sent = 2000.0, 0
    engine = SpywareBehaviorEngine(clock=lambda: now)

    def observe(delta, seconds=1, **overrides):
        nonlocal now, sent
        now += seconds
        sent += delta
        return engine.observe({
            "event_type": "network_egress", "pid": 73, "process_create_time": 1900.0,
            "ts": now, "encrypted": True, "bytes_sent": sent, **overrides,
        })

    def sensitive(**overrides):
        return engine.observe({
            "event_type": "file_read", "authorized": False, "pid": 73,
            "process_create_time": 1900.0, "ts": now,
            "path": "C:/Users/private/.ssh/config", **overrides,
        })

    observe.sensitive = sensitive
    assert not observe(0)
    return observe


def warmup(sample, rate=1024, *, corroborate=True):
    for _ in range(6):
        assert not sample(rate)
    if corroborate:
        assert sample.sensitive()[0]["kind"] == "unauthorized_sensitive_file_read"


def test_split_burst_uses_elapsed_time_and_pre_transfer_rate(sample):
    warmup(sample)
    assert not sample(3 * MIB)
    hit, = sample(2 * MIB, seconds=2)
    assert hit["kind"] == "encrypted_egress_spike"
    assert hit["severity"] == "High"
    assert hit["response_authorized"] is False
    assert hit["evidence"] == {
        "bytes_delta": 5 * MIB, "interval_seconds": 3,
        "rate_bytes_per_second": round(5 * MIB / 3), "baseline_bytes_per_second": 1024,
        "warmup_intervals": 6, "profile": "split_burst", "transfer_intervals": 2, "sensitive_access_age_seconds": 3,
    }


@pytest.mark.parametrize("seconds", [2, 20])
def test_slower_run_requires_six_consecutive_elevated_intervals(sample, seconds):
    warmup(sample)
    for _ in range(5):
        assert not sample(MIB, seconds)
    hit, = sample(MIB, seconds)
    assert hit["kind"] == "encrypted_egress_spike"
    assert hit["severity"] == "Medium"
    assert hit["response_authorized"] is False
    assert hit["evidence"] == {
        "bytes_delta": 6 * MIB, "interval_seconds": 6 * seconds,
        "rate_bytes_per_second": round(MIB / seconds), "baseline_bytes_per_second": 1024,
        "warmup_intervals": 6, "profile": "sustained", "transfer_intervals": 6, "sensitive_access_age_seconds": 6 * seconds,
    }


def test_sustained_run_still_needs_total_volume(sample):
    warmup(sample)
    for _ in range(9):
        assert not sample(MIB // 2)
    hit, = sample(MIB // 2)
    assert hit["evidence"]["transfer_intervals"] == 10
    assert hit["evidence"]["bytes_delta"] == 5 * MIB


def test_warmup_cannot_contribute_to_a_burst(sample):
    for _ in range(5):
        assert not sample(1024)
    assert not sample(4 * MIB)
    assert not sample(2 * MIB)


@pytest.mark.parametrize("seconds", [1, 2])
def test_eight_times_baseline_is_insufficient(sample, seconds):
    warmup(sample, MIB // (8 * seconds))
    for _ in range(10):
        assert not sample(MIB, seconds)


def test_steady_backup_at_uneven_cadence_does_not_trigger(sample):
    for elapsed in (1, 2, 4, 3, 8, 1, 30, 60, 1, 3, 120, 2):
        assert not sample(2 * MIB * elapsed, elapsed)


def test_low_interval_cannot_bridge_separate_transfers(sample):
    warmup(sample)
    assert not sample(3 * MIB)
    assert not sample(0)
    assert not sample(3 * MIB)


def test_sustained_run_cannot_span_more_than_two_minutes(sample):
    warmup(sample)
    for _ in range(10):
        assert not sample(MIB, seconds=21)


@pytest.mark.parametrize("encrypted", [False, 1, "true", None])
def test_partial_unconfirmed_sample_restarts_warmup(sample, encrypted):
    warmup(sample)
    assert not sample(4 * MIB)
    assert not sample(0, seconds=0.25, encrypted=encrypted, remote_port=443)
    assert not sample(MIB)
    assert not sample(10 * MIB)


@pytest.mark.parametrize("counter", [None, True, -1, 2**63])
def test_unknown_counter_cannot_bridge_a_transfer(sample, counter):
    warmup(sample)
    assert not sample(3 * MIB)
    assert not sample(0, bytes_sent=counter, encrypted=False)
    assert not sample(2 * MIB)
    assert not sample(10 * MIB)


def test_counter_rollback_within_partial_sample_clears_pending_burst(sample):
    warmup(sample)
    assert not sample(4 * MIB)
    assert not sample(4096, seconds=0.25)
    assert not sample(-100, seconds=0.25)
    assert not sample(20 * MIB)


def test_reused_pid_cannot_continue_pending_transfer(sample):
    warmup(sample)
    assert not sample(4 * MIB)
    assert not sample(MIB, process_create_time=2008.5)
    assert not sample(20 * MIB, process_create_time=2008.5)


def test_reordered_and_forwarded_samples_do_not_advance_burst(sample):
    warmup(sample)
    assert not sample(4 * MIB)
    assert not sample(0, seconds=0, ts=2007.5, bytes_sent=50 * MIB)
    assert not sample(0, seconds=0, remote=True, ts=2009.0, bytes_sent=50 * MIB)
    hit, = sample(MIB)
    assert hit["evidence"]["bytes_delta"] == 5 * MIB
    assert hit["evidence"]["transfer_intervals"] == 2

@pytest.mark.parametrize("context", [
    None, {"pid": 70}, {"process_create_time": 1899.0}, {"authorized": True},
    {"authorized": 0}, {"remote": True}, {"path": "/tmp/ordinary"}, {"drill": True},
    {"ts": 1990},
])
def test_split_and_sustained_profiles_require_local_corroboration(sample, context):
    warmup(sample, corroborate=False)
    if context is not None:
        sample.sensitive(**context)
    for _ in range(8):
        assert not sample(3 * MIB)
    for _ in range(8):
        assert not sample(MIB, seconds=2)


def test_access_cannot_retroactively_label_a_transfer(sample):
    warmup(sample, corroborate=False)
    assert not sample(4 * MIB)
    assert sample.sensitive()
    assert not sample(2 * MIB)


def test_api_access_precedes_burst_and_is_consumed(sample):
    warmup(sample, corroborate=False)
    assert sample.sensitive(event_type="api_access", api="camera")
    assert not sample(3 * MIB)
    hit, = sample(3 * MIB)
    assert hit["evidence"]["sensitive_access_age_seconds"] == 2
    assert "private" not in repr(hit)
    for _ in range(24):
        assert not sample(1024)
    assert not sample(3 * MIB)
    assert not sample(3 * MIB)


def test_two_distinct_unauthorized_reads_can_correlate_a_smaller_rise(sample):
    warmup(sample, corroborate=False)
    assert not sample.sensitive(path="/local/document")
    assert not sample(1024)
    assert not sample.sensitive(event_type="api_access", api="Records.Read")
    assert not sample(192 * 1024)
    hit, = sample(96 * 1024)
    assert hit["evidence"]["profile"] == "repeated_unauthorized_access"
    assert hit["evidence"]["transfer_intervals"] == 2
    assert hit["severity"] == "Medium" and hit["response_authorized"] is False
    assert "document" not in repr(hit)
    assert not sample(MIB)


@pytest.mark.parametrize("invalid", [
    {"success": False}, {"outcome": "denied"}, {"blocked": True}, {"authorized": True},
    {"authorized": None}, {"remote": True}, {"process_create_time": 1901.0}, {"path": ""},
])
def test_denied_or_unrelated_second_read_does_not_supply_context(sample, invalid):
    warmup(sample, corroborate=False)
    assert not sample.sensitive(path="/local/document")
    assert not sample(1024)
    sample.sensitive(**{"path": "/local/record", **invalid})
    assert not sample(MIB)


def test_access_window_does_not_extend_to_the_next_poll(sample):
    warmup(sample, corroborate=False)
    assert not sample.sensitive(path="/local/document")
    assert not sample.sensitive(path="/local/record", ts=2008)
    assert not sample(MIB, seconds=60)
    assert not sample(2 * MIB, seconds=62)

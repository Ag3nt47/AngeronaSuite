"""Cache-only process evidence never waits, collects, or hides coverage loss."""
from __future__ import annotations

import inspect
import sys
import threading
import time

import pytest

from angerona.telemetry import sensors


def _receipt(*, complete: bool = True, error: str = "") -> sensors.ProcessSnapshot:
    return sensors.ProcessSnapshot(
        (), time.time(), complete, 0, 0, error=error,
        enumeration_complete=complete,
    )


@pytest.fixture
def isolated_cache(monkeypatch):
    monkeypatch.setattr(sensors, "_proc_cache_lock", threading.Lock())
    monkeypatch.setattr(sensors, "_process_snapshot_state_lock", threading.Lock())
    monkeypatch.setattr(sensors, "_proc_cache", (0.0, None))
    monkeypatch.setattr(sensors, "_process_snapshot_provider", None)
    monkeypatch.setattr(sensors, "_process_snapshot_provider_generation", 0)
    monkeypatch.setattr(sensors, "_process_snapshot_provider_retired", False)
    monkeypatch.setattr(
        sensors,
        "_collect_process_snapshot",
        lambda: pytest.fail("cache-only read collected locally"),
    )


@pytest.mark.parametrize("max_age", [0, -1, float("nan"), float("inf"), True, "1"])
def test_requires_a_finite_positive_max_age(isolated_cache, max_age):
    with pytest.raises(ValueError, match="finite positive"):
        sensors.cached_process_snapshot(max_age)


@pytest.mark.parametrize(
    ("receipt", "expected_complete", "expected_error"),
    [
        (_receipt(), True, ""),
        (_receipt(complete=False, error="partial native table"), False,
         "partial native table"),
    ],
)
def test_returns_the_exact_fresh_receipt_without_provider_io(
        monkeypatch, isolated_cache, receipt, expected_complete, expected_error):
    class Provider:
        def snapshot(self):
            pytest.fail("cache-only read called the provider")

    provider = Provider()
    monkeypatch.setattr(sensors, "_process_snapshot_provider", provider)
    monkeypatch.setattr(sensors, "_process_snapshot_provider_generation", 7)
    monkeypatch.setattr(sensors.time, "monotonic", lambda: 102.0)
    sensors._proc_cache = (100.0, receipt)

    observed = sensors.cached_process_snapshot(3.0)

    assert observed is receipt
    assert observed.complete is expected_complete
    assert observed.error == expected_error


def test_blocked_provider_request_returns_immediately_without_joining_it(
        monkeypatch, isolated_cache):
    entered = threading.Event()
    release = threading.Event()

    class Provider:
        def snapshot(self):
            entered.set()
            assert release.wait(5)
            return _receipt()

    sensors.configure_process_snapshot_provider(Provider())
    owner = threading.Thread(
        target=lambda: sensors.process_snapshot(max_age=0),
        name="blocked-process-snapshot-fixture",
    )
    owner.start()
    try:
        assert entered.wait(2)
        started = time.monotonic()
        observed = sensors.cached_process_snapshot(60.0)
        elapsed = time.monotonic() - started
        assert elapsed < 0.1
        assert not observed.complete and not observed.enumeration_complete
        assert observed.error.endswith("process cache read busy")
        assert owner.is_alive()
    finally:
        release.set()
        owner.join(5)
    assert not owner.is_alive()


@pytest.mark.parametrize(
    ("cache", "clock", "reason"),
    [
        ((0.0, None), 100.0, "process cache empty"),
        ((90.0, _receipt()), 100.0, "process cache stale"),
        ((101.0, _receipt()), 100.0, "process cache stale"),
        ((100.0, object()), 100.0, "process cache receipt invalid"),
        (("100", _receipt()), 100.0, "process cache receipt invalid"),
        ((100.0,), 100.0, "process cache receipt invalid"),
    ],
)
def test_missing_stale_future_and_malformed_cache_are_explicit(
        monkeypatch, isolated_cache, cache, clock, reason):
    monkeypatch.setattr(sensors.time, "monotonic", lambda: clock)
    sensors._proc_cache = cache

    observed = sensors.cached_process_snapshot(5.0)

    assert not observed.complete and not observed.enumeration_complete
    assert observed.error.endswith(reason)


def test_provider_replacement_during_nonblocking_admission_is_rejected(
        monkeypatch, isolated_cache):
    original = object()
    replacement = object()
    sensors._process_snapshot_provider = original
    sensors._process_snapshot_provider_generation = 3
    sensors._proc_cache = (100.0, _receipt())
    monkeypatch.setattr(sensors.time, "monotonic", lambda: 101.0)

    class ReplacingLock:
        def acquire(self, *, blocking):
            assert blocking is False
            sensors.configure_process_snapshot_provider(replacement)
            return True

        def release(self):
            pass

    monkeypatch.setattr(sensors, "_proc_cache_lock", ReplacingLock())

    observed = sensors.cached_process_snapshot(5.0)

    assert not observed.complete and not observed.enumeration_complete
    assert observed.error.endswith("provider lifecycle changed")
    assert sensors._proc_cache == (0.0, None)


def test_retirement_keeps_provider_registered_and_refuses_all_evidence(
        monkeypatch, isolated_cache):
    calls = []

    class Provider:
        def snapshot(self):
            calls.append(True)
            return _receipt()

    provider = Provider()
    sensors.configure_process_snapshot_provider(provider)
    sensors._proc_cache = (time.monotonic(), _receipt())
    generation = sensors._process_snapshot_provider_generation

    assert sensors.retire_process_snapshot_provider(object()) is False
    assert sensors.retire_process_snapshot_provider(provider) is True
    assert sensors._process_snapshot_provider is provider
    assert sensors._process_snapshot_provider_generation == generation + 1
    assert sensors._proc_cache == (0.0, None)

    cached = sensors.cached_process_snapshot(60.0)
    collected = sensors.process_snapshot(max_age=0)
    assert not cached.complete and not cached.enumeration_complete
    assert not collected.complete and not collected.enumeration_complete
    assert cached.error.endswith("process snapshot provider retired")
    assert collected.error.endswith("process snapshot provider retired")
    assert calls == []

    sensors.configure_process_snapshot_provider(provider)
    receipts = []
    errors = []

    def collect():
        try:
            receipts.append(sensors.process_snapshot(max_age=0))
        except BaseException as exc:
            errors.append(exc)

    worker = threading.Thread(
        target=collect,
        name="reconfigured-process-snapshot-fixture",
        daemon=True,
    )
    worker.start()
    worker.join(5)
    assert not worker.is_alive(), "reconfigured collection did not finish"
    if errors:
        raise errors[0]
    assert len(receipts) == 1
    assert receipts[0].complete
    assert calls == [True]


def test_retirement_fences_a_request_that_started_before_shutdown(
        isolated_cache):
    entered = threading.Event()
    release = threading.Event()
    results = []

    class Provider:
        def snapshot(self):
            entered.set()
            assert release.wait(5)
            return _receipt()

    provider = Provider()
    sensors.configure_process_snapshot_provider(provider)
    owner = threading.Thread(
        target=lambda: results.append(sensors.process_snapshot(max_age=0)),
        name="retiring-process-snapshot-fixture",
    )
    owner.start()
    try:
        assert entered.wait(2)
        assert sensors.retire_process_snapshot_provider(provider) is True
    finally:
        release.set()
        owner.join(5)

    assert not owner.is_alive()
    assert len(results) == 1
    assert not results[0].complete and not results[0].enumeration_complete
    assert results[0].error.endswith("provider lifecycle changed")
    assert sensors._proc_cache == (0.0, None)
    assert sensors._process_snapshot_provider is provider
    assert not sensors.cached_process_snapshot(60.0).complete


def _configure_during_paused_write(
        monkeypatch, writer, statement, invoke, replacement):
    """Pause after validation but before a state write and attempt a new registration."""
    lines, start = inspect.getsourcelines(writer)
    write_line = next(start + index for index, line in enumerate(lines)
                      if line.strip() == statement)
    paused = threading.Event()
    release = threading.Event()
    replacement_waiting = threading.Event()
    replacement_done = threading.Event()
    results = []
    generations = []
    errors = []

    class ObservedLock:
        def __init__(self):
            self.lock = threading.Lock()

        def acquire(self, *args, **kwargs):
            if threading.current_thread().name == "replacement-registration-fixture":
                replacement_waiting.set()
            return self.lock.acquire(*args, **kwargs)

        def release(self):
            self.lock.release()

        def __enter__(self):
            self.acquire()
            return self

        def __exit__(self, *_args):
            self.release()

    monkeypatch.setattr(sensors, "_process_snapshot_state_lock", ObservedLock())

    def trace(frame, event, _argument):
        if (frame.f_code is writer.__code__ and event == "line"
                and frame.f_lineno == write_line):
            paused.set()
            assert release.wait(5), "fixture did not release the paused writer"
        return trace

    def write():
        sys.settrace(trace)
        try:
            results.append(invoke())
        except BaseException as exc:
            errors.append(exc)
        finally:
            sys.settrace(None)

    def replace():
        try:
            generations.append(sensors.configure_process_snapshot_provider(replacement))
        except BaseException as exc:
            errors.append(exc)
        finally:
            replacement_done.set()

    writing = threading.Thread(target=write, daemon=True)
    replacing = threading.Thread(
        target=replace, name="replacement-registration-fixture", daemon=True,
    )
    writing.start()
    try:
        assert paused.wait(2), "writer never reached its validated mutation"
        replacing.start()
        assert replacement_waiting.wait(2), "replacement did not try the state lock"
        assert not replacement_done.is_set(), "replacement crossed an active state write"
    finally:
        release.set()
        writing.join(5)
        if replacing.ident is not None:
            replacing.join(5)
    assert not writing.is_alive() and not replacing.is_alive()
    assert not errors
    assert len(results) == len(generations) == 1
    return results[0], generations[0]


def test_stale_retirement_cannot_poison_replacement_registration(monkeypatch, isolated_cache):
    old = object()
    replacement = object()
    generation = sensors.configure_process_snapshot_provider(old)
    retired, new_generation = _configure_during_paused_write(
        monkeypatch, sensors.retire_process_snapshot_provider,
        "_process_snapshot_provider_generation += 1",
        lambda: sensors.retire_process_snapshot_provider(old, generation=generation),
        replacement,
    )
    assert retired is True
    assert sensors._process_snapshot_provider is replacement
    assert sensors._process_snapshot_provider_generation == new_generation
    assert not sensors._process_snapshot_provider_retired
    assert sensors._proc_cache == (0.0, None)
    assert sensors.retire_process_snapshot_provider(old, generation=generation) is False


def test_old_publication_cannot_escape_into_replacement_cache(monkeypatch, isolated_cache):
    class Provider:
        def __init__(self, receipt):
            self.receipt = receipt

        def snapshot(self):
            return self.receipt

    old_receipt = _receipt(error="old provider fixture")
    new_receipt = _receipt(error="replacement fixture")
    old = Provider(old_receipt)
    replacement = Provider(new_receipt)
    sensors.configure_process_snapshot_provider(old)
    observed, generation = _configure_during_paused_write(
        monkeypatch, sensors._process_snapshot, "_proc_cache = (now, receipt)",
        lambda: sensors.process_snapshot(max_age=0), replacement,
    )
    assert observed is old_receipt, "the old publication finished before replacement"
    assert sensors._process_snapshot_provider is replacement
    assert sensors._process_snapshot_provider_generation == generation
    assert sensors._proc_cache == (0.0, None)
    assert sensors.cached_process_snapshot(60.0).error.endswith("process cache empty")
    results = []
    collector = threading.Thread(
        target=lambda: results.append(sensors.process_snapshot(max_age=0)), daemon=True,
    )
    collector.start()
    collector.join(5)
    assert not collector.is_alive()
    assert len(results) == 1 and results[0] is new_receipt
    assert sensors.cached_process_snapshot(60.0) is new_receipt


def test_cache_only_read_also_never_waits_for_registration_lock(isolated_cache):
    with sensors._process_snapshot_state_lock:
        receipt = sensors.cached_process_snapshot(5.0)
    assert not receipt.complete
    assert receipt.error.endswith("process registration read busy")

"""Inert scheduling fixtures with a real asynchronous SQLite recorder."""
from __future__ import annotations

import threading
from types import SimpleNamespace

import pytest

from angerona.core.eventbus import BusAuthority, Event, EventBus
from angerona.core.storage import AsyncFlightRecorder, FlightRecorder
from angerona.modules.adversary_combat import AdversaryCombat
from angerona.shark import simulation_session as sessions


@pytest.fixture
def recording(tmp_path, monkeypatch):
    monkeypatch.setattr(BusAuthority, "_key_path", staticmethod(lambda: tmp_path / "bus.key"))
    ledger = FlightRecorder(tmp_path / "flight-recorder.db")
    bus = EventBus()
    bus.arm(ledger.authority)
    writer = AsyncFlightRecorder(ledger, batch_size=1)
    entered = [threading.Event(), threading.Event()]
    release = [threading.Event(), threading.Event()]
    write = ledger.record_batch_bus
    calls = []

    def hold_before_sqlite(events):
        index = len(calls)
        calls.append(tuple(events))
        if index < len(entered):
            entered[index].set()
            assert release[index].wait(10)
        return write(calls[index])

    monkeypatch.setattr(ledger, "record_batch_bus", hold_before_sqlite)
    assert writer.start()
    bus.subscribe(writer.submit)
    combat = object.__new__(AdversaryCombat)
    combat._lifecycle_generation = 1
    session = sessions.SimulationSession(manager=SimpleNamespace(modules={combat.name: combat}),
        bus=bus, recorder=ledger, data_root=tmp_path, red_team_engine=None, shark_engine=None)
    monkeypatch.setattr(session, "_begin_final_producer_observation", lambda _run: object())
    monkeypatch.setattr(session, "_final_producer_observation_state", lambda _token: "complete")
    monkeypatch.setattr(AdversaryCombat, "response_snapshot", lambda _: {"queue_pending": 0})
    session._workflow_recorder = sessions._RecorderSettlement(ledger)
    session._run_deadline = 101.0
    try:
        yield session, writer, entered, release
    finally:
        for signal in release:
            signal.set()
        assert writer.stop(timeout=5)
        assert writer.retirement_snapshot()["drained"]
        ledger.close()


def test_dequeued_last_publication_must_commit_without_chasing_later_traffic(recording, monkeypatch):
    session, writer, entered, release = recording
    session.bus.publish(Event("Fixture", "final publication"))
    assert entered[0].wait(5) and writer.flow_snapshot()["queue_depth"] == 0
    assert session.recorder.recent(2) == []
    clock = [100.0]

    def wait(seconds):
        assert clock[0] == 100.0
        clock[0] += seconds
        session.bus.publish(Event("Fixture", "unrelated later telemetry"))
        release[0].set()
        assert entered[1].wait(5)

    monkeypatch.setattr(sessions, "time", SimpleNamespace(monotonic=lambda: clock[0], sleep=wait))
    assert session._settle_admitted_responses() is True
    assert entered[1].is_set() and not release[1].is_set()
    rows = session.recorder.recent(2)
    assert len(rows) == 1 and rows[0].message == "final publication"
    assert session.bus.verify(rows[0])
    record = session.workflow_settlement_snapshot("")
    assert record["recorder_state"] == "complete" and record["response_authorized"] is False


def test_inflight_write_expires_at_the_existing_deadline_even_on_stop(recording, monkeypatch):
    session, _writer, entered, _release = recording
    session.bus.publish(Event("Fixture", "not committed yet"))
    assert entered[0].wait(5)
    session.cancelled.set()
    clock = [100.0]
    session._run_deadline = 100.25

    def wait(seconds):
        assert 0 < seconds <= 0.1
        clock[0] = round(clock[0] + seconds, 8)

    monkeypatch.setattr(sessions, "time", SimpleNamespace(monotonic=lambda: clock[0], sleep=wait))
    assert session._settle_admitted_responses() is False
    record = session.workflow_settlement_snapshot("")
    assert clock[0] == session._run_deadline == 100.25
    assert record["pending"] == 0 and record["recorder_state"] == "pending"
    assert record["outcome"] == "expired" and record["responses_drained"] is False


def test_resumed_combat_work_requires_a_new_commit_before_settlement(recording, monkeypatch):
    session, _writer, entered, release = recording
    session.bus.publish(Event("Fixture", "first publication"))
    assert entered[0].wait(5)
    clock = [100.0]
    session._run_deadline = 100.35

    def wait(seconds):
        if clock[0] == 100.0:
            session.bus.publish(Event("Fixture", "response to newly admitted work"))
            release[0].set()
            assert entered[1].wait(5)
        clock[0] = round(clock[0] + seconds, 8)

    monkeypatch.setattr(AdversaryCombat, "response_snapshot",
                        lambda _: {"queue_pending": int(clock[0] == 100.1)})
    monkeypatch.setattr(sessions, "time", SimpleNamespace(monotonic=lambda: clock[0], sleep=wait))
    assert session._settle_admitted_responses() is False
    record = session.workflow_settlement_snapshot("")
    assert record["outcome"] == "expired" and record["recorder_state"] == "pending"
    assert record["pending"] == 0


@pytest.mark.parametrize("change", [
    "restart", "_overflow_queued", "_storage_dlq", "_admission_rejected",
    "_dlq_failures", "_storage_user_discarded",
])
def test_lost_recorder_continuity_cannot_confirm_drain(recording, monkeypatch, change):
    session, writer, _, _ = recording
    monkeypatch.setattr(sessions, "time", SimpleNamespace(monotonic=lambda: 100.0))
    with monkeypatch.context() as fault:
        if change == "restart":
            assert writer.stop(timeout=5)
            assert writer.start()
        else:
            # Counter-only fault injection. No receipt or detection is fabricated.
            fault.setattr(writer, change, 1)
        assert session._settle_admitted_responses() is False
    record = session.workflow_settlement_snapshot("")
    assert record["outcome"] == record["recorder_state"] == "unavailable"


def test_old_loss_does_not_hold_later_clean_run_or_acknowledge_pending_input(recording, monkeypatch):
    session, writer, entered, _release = recording
    with monkeypatch.context() as old:
        old.setattr(writer, "_overflow_queued", 1)
        old.setattr(writer, "_dlq_failures", 1)
        old.setattr(writer, "_admission_rejected", 1)
        barrier = sessions._RecorderSettlement(session.recorder)
        assert barrier.poll(session.recorder) == "complete"
        session._workflow_recorder = sessions._RecorderSettlement(session.recorder)
        session.bus.publish(Event("Fixture", "pending after prior loss"))
        assert entered[0].wait(5)
        assert session._workflow_recorder.poll(session.recorder) == "pending"

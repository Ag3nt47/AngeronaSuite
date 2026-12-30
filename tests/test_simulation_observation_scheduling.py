"""Inert scheduling tests. No workers, real leases, files or scans are needed."""
from dataclasses import dataclass
import threading
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from angerona.modules import purple_guard
from angerona.shark import red_team, run_manifest
from angerona.shark.simulation_session import RedTeamRunObserver


class _Lease:
    def __init__(self):
        self.readiness = {}


@dataclass(frozen=True)
class _Row:
    plan_step_id: str
    ok: bool = True
    artifact_paths: tuple[str, ...] = ("inert",)


class _Publisher:
    def __init__(self, lease):
        self._thread = threading.current_thread()
        self._validation_lease = lease
        self.run_id = "inert"

    def _run_playbook(self, observer, rows):
        observer.capture_completed_steps(self, rows, 0)


@pytest.fixture
def scheduling(tmp_path, monkeypatch):
    monkeypatch.setattr(purple_guard, "RedTeamValidationLease", _Lease)
    monkeypatch.setattr(red_team, "RedTeamEngine", _Publisher)
    monkeypatch.setattr(red_team, "_COMPLETED_STEP_SITE_CODE", _Publisher._run_playbook.__code__)
    plan = [{"plan_step_id": key, "category": "detection"} for key in ("a", "b")]
    monkeypatch.setattr(run_manifest, "expected_red_team_plan", lambda _: plan)
    guard = purple_guard.PurpleGuard(tmp_path)
    guard.status = "running"
    guard._lifecycle_generation = 1
    lease = guard._validation_lease = _Lease()
    owner = SimpleNamespace(
        manager=SimpleNamespace(modules={guard.name: guard}),
        cancelled=threading.Event(),
        bus=SimpleNamespace(subscribe=lambda callback: None),
        _active_lease=lease,
    )
    publisher = _Publisher(lease)
    prepared = SimpleNamespace(run_id=publisher.run_id, preflight_json="{}")
    observer = RedTeamRunObserver(owner, prepared, lease, publisher)
    owner._active_redteam_observer = observer
    return guard, observer


def test_file_batch_wakes_once_without_credit(scheduling, monkeypatch):
    guard, observer = scheduling
    cycle = guard.validation_cycle_snapshot()
    request = guard._pending_observation_request = (1, 1)
    wake = Mock(wraps=guard._process_wake.set)
    monkeypatch.setattr(guard._process_wake, "set", wake)

    observer.engine._run_playbook(observer, (_Row("a"), _Row("b")))

    wake.assert_called_once_with()
    assert guard._process_wake.is_set()
    assert not observer._loss
    assert [item[0] for item in observer._pending] == ["a", "b"]
    assert not observer._verified_detection_types
    assert not observer._response_checked
    assert guard.detected == 0
    assert guard.validation_cycle_snapshot() == cycle
    assert guard._pending_observation_request == request
    assert guard._completed_observation_request is None


def test_failed_and_non_file_rows_do_not_wake(scheduling):
    guard, observer = scheduling
    observer.engine._run_playbook(observer, (_Row("a", ok=False), _Row("b", artifact_paths=())))
    assert len(observer._pending) == 2
    assert not observer._loss
    assert not guard._process_wake.is_set()


@pytest.mark.parametrize("reason", [
    "cancelled", "disabled", "loss", "observer", "owner-lease", "guard-lease",
    "replaced", "stale", "unstarted", "stopping", "stopped",
])
def test_inactive_binding_does_not_wake(scheduling, reason):
    guard, observer = scheduling
    owner = observer.owner
    if reason == "cancelled":
        owner.cancelled.set()
    elif reason == "disabled":
        observer._disabled = True
    elif reason == "loss":
        observer._loss = True
    elif reason == "observer":
        owner._active_redteam_observer = object()
    elif reason == "owner-lease":
        owner._active_lease = _Lease()
    elif reason == "guard-lease":
        guard._validation_lease = _Lease()
    elif reason == "replaced":
        owner.manager.modules[guard.name] = object()
    elif reason == "stale":
        guard._lifecycle_generation += 1
    elif reason == "unstarted":
        guard._lifecycle_generation = 0
        observer._generations[guard.name] = (guard, 0)
    elif reason == "stopping":
        guard.generation_stop_event().set()
    elif reason == "stopped":
        guard.status = "stopped"

    observer._wake_file_observer()
    assert not guard._process_wake.is_set()


def test_preflight_reservation_wakes_without_completing_cycle(tmp_path, monkeypatch):
    guard = purple_guard.PurpleGuard(tmp_path)
    guard.status = "running"
    guard._lifecycle_generation = 1
    lease = _Lease()
    state = SimpleNamespace(target=object())
    monkeypatch.setattr(purple_guard, "_RUNTIME_TARGETS", set())
    monkeypatch.setattr(purple_guard, "_lease_authority", lambda _: state)
    cycle = guard.validation_cycle_snapshot()

    guard._reserve_validation_lease(lease)

    assert guard._validation_lease is lease
    assert guard._process_wake.is_set()
    assert guard.validation_cycle_snapshot() == cycle
    assert guard._pending_observation_request is None
    assert guard._completed_observation_request is None

"""A process inventory provider has exactly one lifetime owner."""
from __future__ import annotations

import threading

import pytest

from angerona.core.process_snapshot_lifecycle import ProcessSnapshotLifecycle


class _Provider:
    def lifecycle_snapshot(self):
        return {"ready": False, "retired": False, "advisory_only": True}


def test_duplicate_owner_is_rejected_before_second_registration():
    provider = _Provider()
    configured = []
    owner = ProcessSnapshotLifecycle(provider, configure=configured.append)

    try:
        with pytest.raises(RuntimeError, match="lifecycle owner"):
            ProcessSnapshotLifecycle(provider, configure=configured.append)
    finally:
        owner.request_stop()

    assert configured == [provider]


def test_concurrent_constructors_admit_exactly_one_lifecycle_owner():
    provider = _Provider()
    configured = []
    configured_lock = threading.Lock()
    barrier = threading.Barrier(9)
    owners = []
    errors = []

    def configure(candidate):
        with configured_lock:
            configured.append(candidate)

    def construct():
        barrier.wait()
        try:
            owners.append(ProcessSnapshotLifecycle(provider, configure=configure))
        except BaseException as exc:
            errors.append(exc)

    threads = [threading.Thread(target=construct) for _ in range(8)]
    for thread in threads:
        thread.start()
    barrier.wait()
    for thread in threads:
        thread.join(3)

    try:
        assert all(not thread.is_alive() for thread in threads)
        assert len(owners) == 1
        assert len(errors) == 7
        assert all(
            isinstance(error, RuntimeError)
            and "lifecycle owner" in str(error)
            for error in errors
        )
        assert configured == [provider]
    finally:
        for owner in owners:
            owner.request_stop()


def test_retired_owner_does_not_release_same_provider_for_reuse():
    provider = _Provider()
    configured = []
    owner = ProcessSnapshotLifecycle(provider, configure=configured.append)
    owner.request_stop()

    assert owner.lifecycle_snapshot()["retired"] is True
    with pytest.raises(RuntimeError, match="lifecycle owner"):
        ProcessSnapshotLifecycle(provider, configure=configured.append)
    assert configured == [provider]


def test_non_weak_referenceable_provider_is_rejected_before_registration():
    from angerona.core import process_snapshot_lifecycle as lifecycle

    class SlottedProvider:
        __slots__ = ()

    provider = SlottedProvider()
    configured = []

    for _ in range(2):
        with pytest.raises(
            TypeError,
            match=r"^process snapshot provider must support weak references$",
        ):
            ProcessSnapshotLifecycle(provider, configure=configured.append)

        assert configured == []
        assert id(provider) not in lifecycle._provider_ownership_claims

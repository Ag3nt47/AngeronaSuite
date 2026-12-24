"""Opt-in automatic update cadence, install gate and candidate ledger (Qt-free)."""
from __future__ import annotations

import json
from types import SimpleNamespace

import pytest

from angerona.core.config import Config
from angerona.updater import auto_update as policy
from angerona.updater import github_updater as updates

BASE, TARGET, NEWER = "a" * 40, "b" * 40, "c" * 40


def metadata(path):
    if path == "branches/main":
        return {"name": "main", "commit": {"sha": TARGET}}
    if path == "releases/latest":
        return {"draft": False, "prerelease": False, "tag_name": "v0.0.1"}
    raise AssertionError(path)


def stage(stage_id="source-" + "1" * 32, *, conflicts=(), status="prepared"):
    return SimpleNamespace(stage_id=stage_id, manifest_sha256="d" * 64, status=status,
                           conflicts=tuple(conflicts), preserved_changes=4)


def preparer(tmp_path, outcomes, calls):
    def prepare(source, staging, target, *, cancelled):
        calls.append((source, staging, target))
        outcome = outcomes.pop(0)
        if isinstance(outcome, Exception):
            raise outcome
        (staging / outcome.stage_id).mkdir(parents=True)
        return outcome
    return prepare


def test_cadence_is_thirty_minutes_only_when_opted_in():
    assert policy.check_interval(True) == 30 * 60 == policy.AUTO_CHECK_SECONDS
    assert policy.check_interval(False) == updates.DAILY_SECONDS
    assert policy.check_interval("yes") == updates.DAILY_SECONDS  # never truth-coerced
    assert policy.valid_interval(policy.AUTO_CHECK_SECONDS)
    assert not policy.valid_interval(updates.MANUAL_MIN_SECONDS - 1)
    assert not policy.valid_interval(True) and not policy.valid_interval(1800.0)


@pytest.mark.parametrize("next_at,now,expected", [
    (1000 + 1800, 1000, 1800.0),      # just attempted: one full interval
    (1000 + 1800, 2500, 300.0),       # part way through
    (2800, 2799.9, 1.0),              # never a busy loop
    (2800, 2800, 1800.0),             # overdue (failed, wrote nothing): wait a full interval
    (0.0, 5000, 1800.0),              # no schedule recorded
    (90000, 1000, 1800.0),            # clock moved backwards / foreign daily schedule
    (float("nan"), 1000, 1800.0),
])
def test_next_check_delay_waits_at_least_a_second_and_at_most_one_interval(next_at, now, expected):
    assert policy.next_check_delay(next_at, now, policy.AUTO_CHECK_SECONDS) == pytest.approx(expected)


def reader(state_dir, clock, fetch):
    """The unchanged shared reader, on a test clock and transport."""
    def check(state, root, *, force=False):
        assert state == state_dir
        return updates.daily_update_check(state, force=force, now=clock[0], fetch=fetch)
    return check


def test_invalid_interval_is_refused_before_any_state_or_request(tmp_path):
    with pytest.raises(ValueError):
        policy.next_check_delay(0, 0, 5)
    for bad in (59, updates.DAILY_SECONDS + 1, True, 1800.0, None):
        with pytest.raises(ValueError):
            policy.automatic_update_check(
                tmp_path, tmp_path, interval=bad,
                check=lambda *args, **kwargs: pytest.fail("no check for an invalid interval"))
    assert not (tmp_path / "check.json").exists()


def test_opted_in_interval_shortens_only_the_unattended_floor(tmp_path):
    calls = []

    def fetch(path):
        calls.append(path)
        return metadata(path)

    auto = policy.AUTO_CHECK_SECONDS
    clock = [1000.0]
    check = reader(tmp_path, clock, fetch)
    ask = lambda: policy.automatic_update_check(
        tmp_path, tmp_path, check=check, clock=lambda: clock[0])
    first = ask()
    assert first.status == "checked" and first.next_check_at == 1000 + auto and len(calls) == 2
    clock[0] = 1000 + auto - 1
    early = ask()
    assert early.status == "not_due" and early.next_check_at == 1000 + auto and len(calls) == 2
    clock[0] = 1000 + auto
    # The daily preference still sees the same attempt as recent.
    assert check(tmp_path, tmp_path).status == "not_due" and len(calls) == 2
    due = ask()
    assert due.status == "checked" and due.next_check_at == clock[0] + auto and len(calls) == 4
    # The manual retry floor is unchanged, and a rollback still holds.
    clock[0] += 59
    assert check(tmp_path, tmp_path, force=True).status == "not_due"
    clock[0] = 10.0
    assert ask().status == "clock_rollback" and len(calls) == 4


def test_failed_attempts_count_against_the_opted_in_interval(tmp_path):
    def offline(_path):
        raise OSError("offline")

    clock = [100.0]
    ask = lambda fetch: policy.automatic_update_check(
        tmp_path, tmp_path, check=reader(tmp_path, clock, fetch), clock=lambda: clock[0])
    failed = ask(offline)
    assert failed.status == "partial" and failed.next_check_at == 100 + policy.AUTO_CHECK_SECONDS
    clock[0] = 101.0
    again = ask(lambda path: pytest.fail("duplicate network request"))
    assert again.status == "not_due"
    assert again.next_check_at == 100 + policy.AUTO_CHECK_SECONDS


def test_cadence_wrapper_never_bypasses_the_readers_own_retry_floor(tmp_path):
    forced = []

    def check(state, root, *, force=False):
        forced.append(force)
        if force:           # e.g. a manual check ran seconds ago in another process
            return updates.UpdateReport("not_due", 5000.0, "1.16.1", next_check_at=5030.0)
        return updates.UpdateReport("not_due", 5000.0, "1.16.1",
                                    next_check_at=3000.0 + updates.DAILY_SECONDS)

    report = policy.automatic_update_check(tmp_path, tmp_path, check=check, clock=lambda: 5000.0)
    assert forced == [False, True] and report.status == "not_due" and report.next_check_at == 5030.0
    forced.clear()
    # A clock the wrapper cannot trust makes no second request.
    report = policy.automatic_update_check(tmp_path, tmp_path, check=check,
                                           clock=lambda: float("nan"))
    assert forced == [False] and report.status == "not_due"


def test_pinned_recovery_reader_is_not_modified_by_the_automatic_cadence():
    import inspect
    assert "interval" not in inspect.signature(updates.daily_update_check).parameters
    assert "interval" not in inspect.signature(updates.check_installed_updates).parameters


def test_gate_installs_only_when_enabled_staged_idle_and_not_recently_failed():
    gate = policy.AutoInstallGate()
    ask = lambda **kw: gate.decide(**{"enabled": True, "staged": TARGET, "busy": "", "now": 1000.0, **kw})
    assert ask(enabled=False).action == "idle" and not ask(enabled=False).install
    assert ask(enabled="yes").action == "idle"
    assert ask(staged="").action == "idle"
    waiting = ask(busy="A scan is running.")
    assert waiting.action == "wait" and waiting.reason == "A scan is running." and not waiting.install
    assert ask().install

    gate.record_failure(TARGET, 1000.0)
    assert gate.retry_at(TARGET) == 1000.0 + policy.INSTALL_RETRY_SECONDS
    assert ask(now=1000.0 + policy.INSTALL_RETRY_SECONDS - 1).action == "wait"
    assert ask(now=900.0).action == "wait"          # clock rollback never shortens the wait
    assert ask(now=1000.0 + policy.INSTALL_RETRY_SECONDS).install
    assert ask(staged=NEWER).install                # a different update is not held back
    assert gate.retry_at(NEWER) is None
    gate.clear()
    assert ask().install
    with pytest.raises(ValueError):
        policy.AutoInstallGate(0)


def test_one_candidate_is_prepared_per_revision_and_reused_after_a_restart(tmp_path):
    calls, state = [], tmp_path / "github-updates"
    prepare = preparer(tmp_path, [stage()], calls)
    first = policy.prepare_automatic_candidate(tmp_path / "source", state, TARGET, now=100, prepare=prepare)
    assert first["ok"] and first["reused"] is False and first["result"].stage_id == "source-" + "1" * 32
    assert calls == [(tmp_path / "source", state / "stages", TARGET)]
    ledger = json.loads((state / "auto-update.json").read_bytes())
    assert ledger["target_revision"] == TARGET and ledger["status"] == "prepared" and ledger["attempts"] == 1

    # A restart finds the recorded candidate: no second stage is created.
    again = policy.prepare_automatic_candidate(tmp_path / "source", state, TARGET, now=200,
                                               prepare=lambda *a, **k: pytest.fail("prepared twice"))
    assert again["ok"] and again["reused"] is True
    reused = again["result"]
    assert (reused.stage_id, reused.manifest_sha256, reused.target_revision) == (
        "source-" + "1" * 32, "d" * 64, TARGET)
    assert reused.preserved_changes == 4 and policy.conflict_count(reused) == 0


def test_a_deleted_candidate_or_a_newer_revision_is_prepared_afresh(tmp_path):
    calls, state = [], tmp_path / "github-updates"
    outcomes = [stage(), stage("source-" + "2" * 32), stage("source-" + "3" * 32)]
    prepare = preparer(tmp_path, outcomes, calls)
    policy.prepare_automatic_candidate(tmp_path / "source", state, TARGET, now=100, prepare=prepare)
    (state / "stages" / ("source-" + "1" * 32)).rmdir()   # reviewed and removed by the operator
    again = policy.prepare_automatic_candidate(tmp_path / "source", state, TARGET, now=200, prepare=prepare)
    assert again["ok"] and again["reused"] is False and again["result"].stage_id == "source-" + "2" * 32
    newer = policy.prepare_automatic_candidate(tmp_path / "source", state, NEWER, now=300, prepare=prepare)
    assert newer["ok"] and newer["result"].stage_id == "source-" + "3" * 32
    assert [call[2] for call in calls] == [TARGET, TARGET, NEWER]


def test_conflicts_wait_for_the_operator_and_are_never_retried_automatically(tmp_path):
    calls, state = [], tmp_path / "github-updates"
    prepare = preparer(tmp_path, [stage(conflicts=("src/a.py", "src/b.py"), status="conflicts")], calls)
    first = policy.prepare_automatic_candidate(tmp_path / "source", state, TARGET, now=100, prepare=prepare)
    assert first["ok"] is False and first["retry"] is False and "conflicts" in first["error"]
    assert policy.conflict_count(first["result"]) == 2
    again = policy.prepare_automatic_candidate(tmp_path / "source", state, TARGET, now=10_000_000,
                                               prepare=lambda *a, **k: pytest.fail("conflicts retried"))
    assert again["ok"] is False and again["retry"] is False and again["reused"] is True
    assert policy.conflict_count(again["result"]) == 2


def test_failed_preparation_backs_off_and_stops_after_bounded_attempts(tmp_path):
    calls, state = [], tmp_path / "github-updates"
    outcomes = [RuntimeError("offline: secret-token-in-url")] * policy.MAX_PREPARE_ATTEMPTS
    prepare = preparer(tmp_path, outcomes, calls)
    run = lambda now, fn=prepare: policy.prepare_automatic_candidate(
        tmp_path / "source", state, TARGET, now=now, prepare=fn)
    never = lambda *a, **k: pytest.fail("retried too early or too often")

    first = run(1000)
    assert first["ok"] is False and first["retry"] is True and first["error_type"] == "RuntimeError"
    assert run(1000 + policy.INSTALL_RETRY_SECONDS - 1, never)["retry"] is True
    assert run(500, never)["retry"] is True                      # clock rollback
    assert len(calls) == 1
    second = run(1000 + policy.INSTALL_RETRY_SECONDS)
    assert second["retry"] is True and len(calls) == 2
    third = run(1000 + 2 * policy.INSTALL_RETRY_SECONDS)
    assert third["retry"] is False and len(calls) == 3
    final = run(10_000_000, never)
    assert final["ok"] is False and final["retry"] is False and "repeatedly" in final["error"]


def test_cancellation_and_malformed_input_prepare_nothing(tmp_path):
    state = tmp_path / "github-updates"
    never = lambda *a, **k: pytest.fail("prepared despite refusal")
    cancelled = policy.prepare_automatic_candidate(tmp_path / "source", state, TARGET,
                                                   cancelled=lambda: True, prepare=never)
    assert cancelled["ok"] is False and cancelled["retry"] is True
    for bad in ("", "main", "B" * 40, None, TARGET + "0"):
        refused = policy.prepare_automatic_candidate(tmp_path / "source", state, bad, prepare=never)
        assert refused["ok"] is False and refused["retry"] is False
    assert not (state / "auto-update.json").exists()


@pytest.mark.parametrize("document", [
    b"not json", b"[]", b'{"schema":"other"}',
    json.dumps({"schema": "angerona.auto-update/v1", "repository": "someone/else",
                "target_revision": TARGET, "status": "prepared", "attempts": 1, "updated_at": 1,
                "stage_id": "source-x", "manifest_sha256": "d" * 64}).encode(),
    json.dumps({"schema": "angerona.auto-update/v1", "repository": updates.CANONICAL_REPOSITORY,
                "target_revision": TARGET, "status": "prepared", "attempts": 1, "updated_at": 1,
                "stage_id": "../escape", "manifest_sha256": "d" * 64}).encode(),
    json.dumps({"schema": "angerona.auto-update/v1", "repository": updates.CANONICAL_REPOSITORY,
                "target_revision": TARGET, "status": "installed", "attempts": 1, "updated_at": 1,
                "stage_id": "source-x", "manifest_sha256": "d" * 64}).encode(),
])
def test_an_unreadable_or_foreign_ledger_is_never_reused(tmp_path, document):
    calls, state = [], tmp_path / "github-updates"
    state.mkdir()
    (state / "stages").mkdir()
    (state / "stages" / "source-x").mkdir()
    (state / "auto-update.json").write_bytes(document)
    result = policy.prepare_automatic_candidate(tmp_path / "source", state, TARGET, now=100,
                                                prepare=preparer(tmp_path, [stage()], calls))
    assert result["ok"] and result["reused"] is False and len(calls) == 1


def test_settings_default_off_and_install_requires_automatic_updates(tmp_path):
    fresh = Config(data_dir=tmp_path)
    assert fresh.github_auto_update_enabled is False and fresh.github_auto_install_enabled is False


def test_settings_round_trip_and_reject_non_boolean_or_orphaned_install():
    config = Config.load()
    config.github_auto_update_enabled = True
    config.github_auto_install_enabled = True
    config.save()
    loaded = Config.load()
    assert loaded.github_auto_update_enabled is True and loaded.github_auto_install_enabled is True

    loaded.github_auto_update_enabled = False      # install alone is never stored or honored
    loaded.save()
    saved = json.loads(loaded.settings_path.read_text(encoding="utf-8"))
    assert saved["github_auto_update_enabled"] is False and saved["github_auto_install_enabled"] is False
    assert Config.load().github_auto_install_enabled is False

    # A hand-edited file cannot switch unattended installation on with a
    # truthy string, or with install set while automatic updates are off.
    for update, install in (("true", True), (1, True), (False, True), (True, "true")):
        saved.update(github_auto_update_enabled=update, github_auto_install_enabled=install)
        loaded.settings_path.write_text(json.dumps(saved), encoding="utf-8")
        edited = Config.load()
        assert edited.github_auto_install_enabled is False
        assert edited.github_auto_update_enabled is (update is True)

"""Disconnected GitHub responses, private stages and real Qt worker delivery."""
from __future__ import annotations

import io
from functools import partial
from types import SimpleNamespace

import pytest

from angerona.core import source_activation as activation
from angerona.core import source_activation_broker as broker
from angerona.core import source_activation_storage as storage
from angerona.core.startup_recovery import MAX_PROMO_BYTES, SOURCE_PROMO_PATH
from angerona.gui import update_controller as updates
from angerona.updater import auto_update as policy
from angerona.updater import source_stage as stage
from angerona.updater.github_updater import UpdateReport

from source_archive_fixture import SourceArchiveFetch
from test_source_update_activation_ui import (
    app as app, owner as owner, install_review, start_review, until,
)
from test_source_update_staging import BASE, TARGET, archive, fixture


@pytest.mark.parametrize("length,data,valid", [
    (None, b"1234", True), ("4", b"1234", True), ("5", b"1234", False),
    ("4", b"123", False), ("2", b"123", False), ("-1", b"1", False),
    (None, b"12345", False), (None, b"", False),
])
def test_codeload_caps_declared_and_chunked_downloads(monkeypatch, length, data, valid):
    response = io.BytesIO(data)
    response.headers = {} if length is None else {"Content-Length": length}
    monkeypatch.setattr(stage, "safe_urlopen", lambda *a, **kw: response)
    monkeypatch.setattr(stage, "MAX_ARCHIVE_BYTES", 4)
    if valid:
        assert stage.download_source_archive(TARGET) == data
    else:
        with pytest.raises(stage.SourceStageError):
            stage.download_source_archive(TARGET)
    assert response.closed


def test_real_release_size_is_allowed_only_for_the_exact_video():
    # v1.17.2 codeload ZIP and uncompressed video lengths, respectively.
    assert 126_533_563 <= stage.MAX_ARCHIVE_BYTES <= 128 * 1024**2
    for api in (activation, broker):
        row = {"sha256": "0" * 64, "bytes": 76_235_237}
        api._file_manifest({SOURCE_PROMO_PATH: row})
        for name in ("other.mp4", SOURCE_PROMO_PATH.upper(), "nested/" + SOURCE_PROMO_PATH):
            with pytest.raises(api.SourceActivationError):
                api._file_manifest({name: row})
        with pytest.raises(api.SourceActivationError):
            api._file_manifest({SOURCE_PROMO_PATH: dict(row, bytes=MAX_PROMO_BYTES + 1)})


def test_large_video_is_still_bound_to_git_tree_and_aggregate_budget(monkeypatch):
    monkeypatch.setattr(stage, "MAX_FILE_BYTES", 3)
    original = archive({SOURCE_PROMO_PATH: b"1234"}, TARGET)
    fetch = SourceArchiveFetch({TARGET: original}, {})
    assert stage.read_verified_source_archive(original, TARGET, fetch=fetch)[SOURCE_PROMO_PATH] == b"1234"
    with pytest.raises(stage.SourceStageError, match="differs"):
        changed = archive({SOURCE_PROMO_PATH: b"1235"}, TARGET)
        stage.read_verified_source_archive(changed, TARGET, fetch=fetch)
    with pytest.raises(stage.SourceStageError, match="expands"):
        stage.read_verified_source_archive(original, TARGET, fetch=fetch, remaining_bytes=3)
    with pytest.raises(stage.SourceStageError, match="oversized"):
        stage.read_source_archive(archive({"another.mp4": b"1234"}, TARGET), TARGET)


def test_managed_staging_counts_own_ledger_and_reuses_verified_candidate(tmp_path, monkeypatch):
    # Exercise the physical storage admission path with the real lock held.
    # Scale the ordinary file cap down so the same exception is used on CI.
    media = {SOURCE_PROMO_PATH: b"v" * (1024**2 + 1)}
    root, _, archives, fetch = fixture(tmp_path, monkeypatch, dict(media), dict(media),
                                        dict(media, change=b"updated"))
    state = tmp_path / "github-updates"
    monkeypatch.setattr(stage, "MAX_FILE_BYTES", 1024**2)
    monkeypatch.setattr(storage.shutil, "disk_usage", lambda _: SimpleNamespace(free=8 * 1024**3))
    prepare = partial(stage.prepare_source_update, fetch=fetch, download=archives.__getitem__)
    first = policy.prepare_automatic_candidate(root, state, TARGET, prepare=prepare)
    assert first["ok"], first
    result = first["result"]
    directory = state / "stages" / result.stage_id
    manifest = stage._stage_manifest(directory, result.manifest_sha256)
    row = next(row for row in manifest["files"] if row["path"] == SOURCE_PROMO_PATH)
    assert stage._read_blob(directory, row["user"], name=SOURCE_PROMO_PATH) == media[SOURCE_PROMO_PATH]
    with pytest.raises(stage.SourceStageError):
        stage._read_blob(directory, row["user"], name="other.mp4")
    again = policy.prepare_automatic_candidate(root, state, TARGET, prepare=prepare)
    assert again["reused"] and again["result"].stage_id == result.stage_id
    assert storage.review_source_update_storage(root, state)["retained_bytes"] >= 2 * len(media[SOURCE_PROMO_PATH])
    unknown = state / "auto-update.json.extra"
    unknown.write_bytes(b"unknown")
    with pytest.raises(storage.SourceActivationStorageHeld, match="unrecognized"):
        storage.review_source_update_storage(root, state)
    unknown.unlink()
    (state / "auto-update.json.lock").write_bytes(b"too large")
    with pytest.raises(storage.SourceActivationStorageHeld, match="bounded"):
        storage.review_source_update_storage(root, state)


def _offer():
    return UpdateReport("checked", 100, "1.17.2", BASE, TARGET, "", "none", "different",
                        next_check_at=100 + policy.DAILY_SECONDS)


def test_cooldown_keeps_same_offer_and_rechecks_identity_on_manual_retry(app, owner, monkeypatch):
    controller = owner.controller
    owner.config.github_daily_check_enabled = True
    controller.set_daily_preference(True)
    offer, seen = _offer(), []
    controller.update_available.connect(seen.append)
    results = iter([offer, UpdateReport("not_due", 120, offer.local_version, next_check_at=offer.next_check_at),
                    UpdateReport("not_due", 125, offer.local_version, next_check_at=160)])
    monkeypatch.setattr(updates, "check_installed_updates", lambda *a, **kw: next(results))
    recalls = []
    monkeypatch.setattr(updates, "recall_installed_update", lambda *a: recalls.append(a) or offer)
    for _ in range(2):
        controller.check_daily()
        until(app, lambda: not controller._check.busy)
        assert seen == [offer] and controller.prompt_eligible(offer) and not recalls
    controller.check_now()
    until(app, lambda: not controller._check.busy)
    assert len(recalls) == 1 and len(seen) == 2 and controller.manual_report(seen[-1])
    assert not controller.prompt_eligible(offer) and "No new request" in seen[-1].summary()


def _failure(*_a, **_kw):
    raise RuntimeError("private failure")


@pytest.mark.parametrize("raised", [True, False])
def test_stage_failure_delivered_once_and_no_checks_replace_target(app, owner, monkeypatch, raised):
    controller = owner.controller
    owner.config.github_auto_update_enabled = True
    controller.set_daily_preference(True)
    controller._last_report, controller._last_origin, controller._last_serial = _offer(), "manual", controller._serial
    seen = []
    controller.candidate_ready.connect(seen.append)
    monkeypatch.setattr(policy, "prepare_automatic_candidate", _failure if raised else
                        lambda *a, **kw: {"ok": False, "error": "held", "retry": False})
    assert controller.download_source_candidate(TARGET, automatic=True)
    controller.check_daily()
    controller.check_now()
    assert not controller._check.busy
    until(app, lambda: not controller._download.busy)
    assert len(seen) == 1 and seen[0]["automatic"] and seen[0]["target"] == TARGET
    assert not seen[0]["ok"] and "private" not in seen[0]["error"]
    monkeypatch.setattr(controller._download, "_prepare", _failure)
    assert not controller.download_source_candidate(TARGET, automatic=True)
    assert len(seen) == 1


def test_unexpected_check_and_review_failures_have_terminal_states(app, owner, monkeypatch):
    checks, reviews = [], []
    controller = owner.controller
    controller.check_failed.connect(checks.append)
    controller.activation_held.connect(reviews.append)
    monkeypatch.setattr(updates, "_read_check", _failure)
    monkeypatch.setattr(updates, "_read_activation_review", _failure)
    controller.check_now()
    assert controller.review_source_candidate(SimpleNamespace(stage_id="source-test", manifest_sha256="a" * 64))
    until(app, lambda: checks and reviews)
    assert len(checks) == len(reviews) == 1 and "private" not in checks[0] + reviews[0]


@pytest.mark.parametrize("outcome", ["queued", "mismatched", "raised", "rejected", "no-handoff"])
def test_approval_results_are_bound_to_the_current_serial(app, owner, monkeypatch, outcome):
    install_review(monkeypatch, owner, supervised=outcome == "no-handoff")
    controller, results = owner.controller, []
    controller.activation_request_status.connect(lambda *args: results.append(args))
    observed = start_review(app, owner)
    # The fixture has no native state root or persistent approval.
    monkeypatch.setattr(activation, "cancel_source_activation_approval", lambda *a: {"status": "absent"})
    if outcome == "raised":
        monkeypatch.setattr(updates, "_read_activation_request", _failure)
    elif outcome == "rejected":
        monkeypatch.setattr(activation, "queue_source_activation_proposal", _failure)
    elif outcome == "no-handoff":
        monkeypatch.setattr(activation, "approve_source_activation", lambda state, identifier, sha, *a, **kw:
                            {"status": "requested", "activation_id": identifier,
                             "plan_sha256": sha, "request_sha256": "f" * 64})
        monkeypatch.setattr(activation, "cancel_source_activation_approval", lambda *a: {"status": "cancelled"})
    else:
        monkeypatch.setattr(activation, "queue_source_activation_proposal", lambda state, identifier, sha, **kw:
                            {"status": "queued-reconfirm", "activation_id": identifier,
                             "plan_sha256": sha if outcome == "queued" else "f" * 64})
    assert controller.approve_activation(observed["serial"], accepted=True)
    until(app, lambda: results and controller.activation_custody_released())
    assert len(results) == 1
    serial, status, message = results[0]
    assert serial == observed["serial"] and status == ("queued" if outcome == "queued" else "held")
    assert message and "private" not in message

"""Opt-in automatic update sequencing: inert producers, real Qt delivery.

The pilot answers only the questions the operator pre-answered by turning the
settings on. These tests grant no source publication or native STOP authority.
"""
from __future__ import annotations

import threading
import time
from types import MethodType, SimpleNamespace

import pytest
from PySide6.QtCore import QCoreApplication, QEvent
from PySide6.QtWidgets import QApplication, QWidget
from shiboken6 import delete, isValid

from angerona.gui import update_controller as updates
from angerona.gui.auto_update_pilot import MAX_INSTALL_ATTEMPTS, NOTICE_KEY, AutoUpdatePilot
from angerona.gui.main_window import MainWindow
from angerona.gui.notification_inbox import NotificationInbox
from angerona.gui.update_emblem import UpdateEmblem, update_emblem_label
from angerona.updater import auto_update as policy
from angerona.updater.github_updater import DAILY_SECONDS, UpdateReport

BASE, TARGET, NEWER = "a" * 40, "b" * 40, "c" * 40


@pytest.fixture
def app():
    return QApplication.instance() or QApplication([])


def until(app, predicate, timeout=5):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        app.processEvents()
        if predicate():
            return
        time.sleep(.005)
    assert predicate()


def report(target=TARGET, *, source="different", release="none"):
    return UpdateReport("checked", 10, "1.16.1", BASE, target, "", release, source)


def staged(stage_id="source-fixture"):
    return SimpleNamespace(stage_id=stage_id, manifest_sha256="d" * 64, status="prepared",
                           conflicts=(), preserved_changes=2)


class Controller:
    """Records every request; the pilot must never reach past this surface."""

    def __init__(self):
        self.updates = self.install = True
        self.manual = False
        self.downloads, self.reviews, self.approvals = [], [], []
        self.activation_serial = 0
        self.pending = set()
        self.accept_download = self.accept_review = self.accept_approval = True
        self.live = True

    def alive(self):
        return self.live

    def automatic_updates(self):
        return self.updates

    def automatic_install(self):
        return self.updates and self.install

    def manual_report(self, _report):
        return self.manual

    def download_source_candidate(self, revision, *, automatic=False):
        if not self.accept_download:
            return False
        self.downloads.append((revision, automatic))
        return True

    def review_source_candidate(self, candidate):
        if not self.accept_review:
            return False
        self.activation_serial += 1
        self.pending = {self.activation_serial}
        self.reviews.append((candidate.stage_id, candidate.manifest_sha256))
        return True

    def activation_pending(self, serial):
        return serial in self.pending

    def approve_activation(self, serial, *, accepted):
        self.approvals.append((serial, accepted))
        return self.accept_approval


@pytest.fixture
def rig(app):
    owner = QWidget()
    inbox = NotificationInbox(owner)
    controller = Controller()
    world = SimpleNamespace(owner=owner, inbox=inbox, controller=controller, busy="", now=1000.0,
                            confirmed=[], explained=[], stopping=False, states=[], answer=None)

    def confirm(preview):
        world.confirmed.append(preview)
        if world.answer is not None:
            return world.answer(preview)
        return True

    pilot = AutoUpdatePilot(
        controller, inbox, busy=lambda: world.busy, confirm=confirm,
        explain=lambda title, text: world.explained.append((title, text)),
        stopping=lambda: world.stopping, parent=owner, clock=lambda: world.now)
    pilot.state_changed.connect(world.states.append)
    world.pilot = pilot
    try:
        yield world
    finally:
        pilot.close()
        inbox.shutdown()
        if isValid(owner):
            delete(owner)
        QCoreApplication.sendPostedEvents(None, QEvent.DeferredDelete)


def preview(serial, *, supervised=True, target=TARGET):
    return {"serial": serial, "supervised": supervised, "target_revision": target,
            "activation_id": "1" * 32, "plan_sha256": "2" * 64, "changed_paths": ("src/x.py",)}


def to_ready(world, *, supervised=True, target=TARGET):
    assert world.pilot.offer(report(target))
    assert world.pilot.candidate({"ok": True, "automatic": True, "target": target, "result": staged()})
    assert world.pilot.activation(preview(world.controller.activation_serial, supervised=supervised,
                                          target=target))


def notice(world):
    return world.inbox._entries.get(NOTICE_KEY)


# ── opt-in boundary ──────────────────────────────────────────────────────
def test_nothing_is_automatic_until_the_operator_opts_in(rig):
    rig.controller.updates = False
    assert rig.pilot.offer(report()) is False
    assert rig.controller.downloads == [] and rig.states == [] and rig.inbox.count == 0
    # An unrelated manual candidate, plan or hold keeps its explicit dialogs.
    assert rig.pilot.candidate({"ok": True, "result": staged()}) is False
    assert rig.pilot.activation(preview(1)) is False
    assert rig.pilot.held("held") is False
    assert rig.pilot.update_now() is False
    assert rig.controller.reviews == [] and rig.controller.approvals == []


def test_a_release_only_notice_and_a_busy_download_keep_the_usual_review_path(rig):
    assert rig.pilot.offer(report(source="same", release="newer")) is False
    rig.controller.accept_download = False
    assert rig.pilot.offer(report()) is False
    assert rig.pilot.state.phase == "idle" and rig.controller.downloads == []


# ── background download and verification ─────────────────────────────────
def test_opted_in_update_downloads_and_verifies_without_any_question(rig):
    rig.inbox.upsert("update-available", "old", "old", lambda: None)
    assert rig.pilot.offer(report())
    assert rig.controller.downloads == [(TARGET, True)]
    assert rig.inbox.count == 0, "the usual review notice is replaced by background work"
    assert rig.pilot.state.phase == "downloading" and rig.pilot.state.label == TARGET[:10]
    assert rig.pilot.offer(report()) is True and rig.controller.downloads == [(TARGET, True)]

    assert rig.pilot.candidate({"ok": True, "automatic": True, "target": TARGET, "result": staged()})
    assert rig.controller.reviews == [("source-fixture", "d" * 64)]
    assert rig.pilot.state.phase == "reviewing"
    assert rig.confirmed == [] and rig.explained == []


def test_a_superseded_or_foreign_result_is_dropped_without_review(rig):
    rig.pilot.offer(report())
    assert rig.pilot.candidate({"ok": True, "automatic": True, "target": NEWER, "result": staged()}) is True
    assert rig.controller.reviews == [] and rig.pilot.state.phase == "downloading"
    assert rig.pilot.activation(preview(99)) is False  # not the pilot's review generation


def test_conflicts_stop_the_automation_and_ask_the_operator(rig):
    rig.pilot.offer(report())
    conflicted = SimpleNamespace(stage_id="source-c", manifest_sha256="d" * 64, status="conflicts",
                                 conflicts=("a.py", "b.py"), preserved_changes=5)
    assert rig.pilot.candidate({"ok": False, "automatic": True, "target": TARGET, "retry": False,
                                "result": conflicted, "error": "The prepared candidate has conflicts."})
    assert rig.pilot.state.phase == "held" and rig.controller.reviews == []
    entry = notice(rig)
    assert entry.title == "Angerona update needs your review"
    assert "Conflicts: 2" in entry.description and "running installation is unchanged" in entry.description
    entry.review()
    assert rig.explained and rig.explained[0][0] == "Automatic update held"
    # The same revision is not downloaded again by the schedule…
    assert rig.pilot.offer(report()) is True and len(rig.controller.downloads) == 1
    # …but an explicit Check now may still use the reviewed manual flow.
    rig.controller.manual = True
    assert rig.pilot.offer(report()) is False


def test_a_retryable_failure_stays_quiet_and_is_offered_again_by_the_next_check(rig):
    rig.pilot.offer(report())
    assert rig.pilot.candidate({"ok": False, "automatic": True, "target": TARGET, "retry": True,
                                "error": "The last automatic preparation failed; it is retried later."})
    assert rig.pilot.state.phase == "retry" and rig.inbox.count == 0
    assert rig.pilot.offer(report()) and len(rig.controller.downloads) == 2


def test_a_held_review_of_the_pilots_candidate_is_reported_not_interrupting(rig):
    rig.pilot.offer(report())
    rig.pilot.candidate({"ok": True, "automatic": True, "target": TARGET, "result": staged()})
    assert rig.pilot.held("Source changed since the candidate was prepared.")
    assert rig.pilot.state.phase == "held"
    assert "Source changed since" in notice(rig).description
    assert rig.pilot.held("another review") is False  # no longer reviewing


# ── installation gate ────────────────────────────────────────────────────
def test_automatic_install_waits_for_running_work_then_requests_exactly_once(rig):
    rig.busy = "Waiting for running work to finish: Quick scan"
    to_ready(rig)
    assert rig.pilot.state.phase == "waiting" and "Quick scan" in rig.pilot.state.detail
    assert rig.controller.approvals == [] and rig.pilot._timer.isActive()
    rig.pilot.evaluate()
    assert rig.controller.approvals == []

    rig.busy = ""
    rig.pilot.evaluate()
    serial = rig.controller.activation_serial
    assert rig.controller.approvals == [(serial, True)]
    assert rig.pilot.state.phase == "installing"
    entry = notice(rig)
    assert entry.title == "Requesting automatic installation"
    assert "require a normal STOP" in entry.description and "Settings" in entry.description
    rig.pilot.evaluate()
    assert rig.controller.approvals == [(serial, True)], "a pending approval is never requested twice"
    assert rig.confirmed == []


def test_install_off_lights_update_now_once_and_never_installs_unasked(rig):
    rig.controller.install = False
    to_ready(rig)
    assert rig.pilot.state.phase == "ready" and rig.pilot.state.staged
    assert rig.controller.approvals == [] and not rig.pilot._timer.isActive()
    entry = notice(rig)
    assert entry.title == "Angerona update ready" and entry.review_label == "Update Now"
    entry.dismiss()
    rig.pilot.evaluate()
    assert rig.inbox.count == 0, "a dismissed notice stays dismissed"
    assert rig.controller.approvals == []

    # Turning automatic install on later uses the already verified plan.
    rig.controller.install = True
    rig.pilot.preferences_changed()
    assert rig.controller.approvals == [(rig.controller.activation_serial, True)]


def test_update_now_asks_the_existing_explicit_question(rig):
    rig.controller.install = False
    to_ready(rig)
    serial = rig.controller.activation_serial

    def decline(_preview):
        assert rig.pilot.activation(preview(serial)) is False, "the question is not swallowed"
        rig.controller.pending.clear()          # what decline_activation does

    rig.answer = decline
    assert rig.pilot.update_now() is True
    assert len(rig.confirmed) == 1 and rig.confirmed[0]["serial"] == serial
    assert rig.pilot.state.phase == "idle" and rig.inbox.count == 0

    to_ready(rig)
    rig.answer = None                            # Yes leaves the consent pending
    assert rig.pilot.update_now() is True
    assert rig.pilot.state.phase == "installing" and rig.pilot._timer.isActive()
    assert rig.controller.approvals == [], "the explicit question, not the pilot, records consent"


def test_a_launch_without_the_external_controller_is_never_applied_automatically(rig):
    to_ready(rig, supervised=False)
    assert rig.pilot.state.phase == "unsupervised" and rig.pilot.state.staged
    rig.pilot.evaluate()
    assert rig.controller.approvals == []
    entry = notice(rig)
    assert "no verified external update controller" in entry.description
    assert entry.review_label == "Queue update"
    entry.review()
    assert len(rig.confirmed) == 1 and rig.pilot.state.phase == "queueing"
    assert rig.pilot.approval_result(rig.controller.activation_serial, "queued", "Request recorded.")
    assert rig.pilot.state.phase == "queued" and rig.inbox.count == 0
    assert rig.pilot.offer(report()) is True and len(rig.controller.downloads) == 1


def test_a_failed_install_is_retried_after_thirty_minutes_then_held(rig):
    to_ready(rig)
    first = rig.controller.activation_serial
    assert rig.controller.approvals == [(first, True)]
    rig.controller.pending.clear()               # STOP was held; the approval was returned
    rig.pilot.evaluate()
    assert rig.pilot.state.phase == "retry"
    entry = notice(rig)
    assert entry.title == "Angerona update not installed"
    assert "retry after 30 minutes" in entry.description and "Update Now" in entry.description

    rig.now += policy.INSTALL_RETRY_SECONDS - 1
    rig.pilot.evaluate()
    assert len(rig.controller.reviews) == 1, "no retry before the interval"
    rig.now += 1
    rig.pilot.evaluate()
    assert len(rig.controller.reviews) == 2, "the recorded candidate is reviewed again, not re-downloaded"
    assert len(rig.controller.downloads) == 1

    for attempt in range(2, MAX_INSTALL_ATTEMPTS + 1):
        rig.now += policy.INSTALL_RETRY_SECONDS
        assert rig.pilot.activation(preview(rig.controller.activation_serial))
        assert len(rig.controller.approvals) == attempt
        rig.controller.pending.clear()
        rig.pilot.evaluate()
        if attempt < MAX_INSTALL_ATTEMPTS:
            rig.now += policy.INSTALL_RETRY_SECONDS
            rig.pilot.evaluate()
    assert rig.pilot.state.phase == "held" and not rig.pilot._timer.isActive()
    assert "Use Update Now to retry" in notice(rig).description


def test_refused_approval_admission_counts_as_a_failed_attempt(rig):
    rig.controller.accept_approval = False
    to_ready(rig)
    assert rig.pilot.state.phase == "retry" and len(rig.controller.approvals) == 1


def test_a_replaced_consent_or_an_opt_out_forgets_the_prepared_plan(rig):
    rig.busy = "busy"
    to_ready(rig)
    rig.controller.pending.clear()               # another review replaced this consent
    rig.pilot.evaluate()
    assert rig.pilot.state.phase == "idle" and rig.controller.approvals == []

    to_ready(rig)
    rig.controller.updates = False
    rig.pilot.preferences_changed()
    assert rig.pilot.state.phase == "idle" and rig.inbox.count == 0 and not rig.pilot._timer.isActive()
    rig.busy = ""
    rig.pilot.evaluate()
    assert rig.controller.approvals == []


def test_a_newer_revision_replaces_a_prepared_one_but_never_an_approved_handoff(rig):
    rig.controller.install = False
    to_ready(rig)
    assert rig.pilot.offer(report(NEWER)) and rig.controller.downloads[-1] == (NEWER, True)
    assert rig.pilot.state.phase == "downloading" and rig.pilot.state.target == NEWER

    rig.controller.install = True
    rig.pilot.candidate({"ok": True, "automatic": True, "target": NEWER, "result": staged("source-n")})
    assert rig.pilot.activation(preview(rig.controller.activation_serial, target=NEWER))
    assert rig.pilot.state.phase == "installing"
    assert rig.pilot.offer(report(TARGET)) is True
    assert rig.controller.downloads[-1] == (NEWER, True), "nothing new starts during a handoff"


def test_stopping_or_a_closed_controller_ends_polling_without_requests(rig):
    rig.busy = "busy"
    to_ready(rig)
    rig.stopping = True
    rig.busy = ""
    rig.pilot.evaluate()
    assert rig.controller.approvals == [] and not rig.pilot._timer.isActive()
    rig.stopping = False
    rig.controller.live = False
    assert rig.pilot.offer(report(NEWER)) is False and rig.pilot.update_now() is False


# ── emblem ───────────────────────────────────────────────────────────────
def test_emblem_is_hidden_at_rest_and_animates_only_while_work_is_visible(app, monkeypatch):
    monkeypatch.setattr("angerona.gui.update_emblem.motion_allowed", lambda config: True)
    host = QWidget()
    emblem = UpdateEmblem(host)
    host.show()
    clicks = []
    emblem.clicked.connect(lambda: clicks.append(True))
    try:
        assert emblem.isHidden() and not emblem._timer.isActive()
        emblem.set_phase("downloading", "Downloading Angerona bbbbbbbbbb from GitHub")
        assert emblem.isVisible() and emblem._timer.isActive()
        assert "Downloading the Angerona update" in emblem.toolTip()
        assert emblem.accessibleName() == update_emblem_label("downloading")
        assert not emblem.grab().isNull()
        emblem.set_phase("ready")
        assert emblem.isVisible() and not emblem._timer.isActive(), "a resting mark needs no timer"
        emblem.set_phase("nonsense")
        assert emblem.isHidden() and emblem.phase == "idle"
        for phase in ("checking", "reviewing", "waiting", "unsupervised", "queued", "installing",
                      "retry", "held"):
            emblem.set_phase(phase)
            assert update_emblem_label(phase) and not emblem.grab().isNull()
    finally:
        emblem._timer.stop()
        delete(host)


# ── real controller: opt-in cadence and background preparation ───────────
@pytest.fixture
def real(app, tmp_path):
    owner = QWidget()
    config = SimpleNamespace(data_dir=tmp_path / "data", github_daily_check_enabled=False,
                             github_auto_update_enabled=True, github_auto_install_enabled=False)
    controller = updates.UpdateController(config, tmp_path / "source", owner)
    for timer in (controller._timer, controller._initial, controller._activation_initial):
        timer.stop()
    try:
        yield SimpleNamespace(owner=owner, config=config, controller=controller, tmp=tmp_path)
    finally:
        controller.close()
        until(app, lambda: all(not thread.is_alive() for thread in controller.owned_workers()))
        if isValid(owner):
            delete(owner)
        QCoreApplication.sendPostedEvents(None, QEvent.DeferredDelete)


def test_opted_in_checks_use_the_thirty_minute_floor_and_reschedule_from_the_report(app, real, monkeypatch):
    seen = []

    last = time.time() - 20 * 60          # the last attempt was 20 minutes ago

    def check(state, root, *, force):
        seen.append(force)
        return UpdateReport("not_due", time.time(), "1.16.1", message="recent",
                            next_check_at=last + DAILY_SECONDS)

    monkeypatch.setattr(updates, "check_installed_updates", check)
    monkeypatch.setattr(updates, "recall_installed_update", lambda state, root: None)
    controller = real.controller
    assert controller.automatic_updates() and not controller.automatic_install()
    controller.check_daily()
    until(app, lambda: bool(seen) and not controller._check.busy)
    assert seen == [False]                 # inside 30 minutes: no forced attempt
    assert controller._timer.isActive()
    assert 597_000 < controller._timer.interval() <= 603_000

    last = time.time() - 31 * 60           # 30 minutes have passed: one real attempt
    seen.clear()
    controller.check_daily()
    until(app, lambda: len(seen) == 2 and not controller._check.busy)
    assert seen == [False, True]
    seen.clear()

    real.config.github_auto_update_enabled = False
    real.config.github_daily_check_enabled = True
    controller.preferences_changed(check_due=False)
    assert controller._timer.interval() == 60 * 60 * 1000
    controller.check_daily()
    until(app, lambda: len(seen) == 1 and not controller._check.busy)
    assert seen == [False]                 # the daily preference never forces
    controller._timer.stop()


def test_automatic_install_is_never_reported_without_automatic_updates(real):
    real.config.github_auto_update_enabled = False
    real.config.github_auto_install_enabled = True
    assert not real.controller.automatic_updates() and not real.controller.automatic_install()
    real.config.github_auto_update_enabled = "true"
    assert not real.controller.automatic_updates()


def test_background_preparation_requires_the_opt_in_and_uses_the_reusable_ledger(app, real, monkeypatch):
    controller = real.controller
    controller._last_report = seen = report()
    controller._last_origin, controller._last_serial = "manual", controller._serial
    assert controller.prompt_eligible(seen)
    prepared, delivered = [], []

    def prepare(root, state, target, *, cancelled):
        assert threading.current_thread() is not threading.main_thread()
        prepared.append((root, state, target))
        return {"ok": True, "result": staged(), "reused": False}

    monkeypatch.setattr(updates.auto_policy, "prepare_automatic_candidate", prepare)
    monkeypatch.setattr(updates, "prepare_source_update",
                        lambda *a, **k: pytest.fail("the manual producer was used for background work"))
    controller.candidate_ready.connect(delivered.append)

    real.config.github_auto_update_enabled = False
    assert controller.download_source_candidate(TARGET, automatic=True) is False
    assert prepared == []

    real.config.github_auto_update_enabled = True
    assert controller.download_source_candidate(NEWER, automatic=True) is False  # not the observed revision
    assert controller.download_source_candidate(TARGET, automatic=True) is True
    until(app, lambda: bool(delivered))
    assert prepared == [(real.tmp / "source", real.tmp / "data" / "github-updates", TARGET)]
    assert delivered[0]["automatic"] is True and delivered[0]["target"] == TARGET
    assert delivered[0]["result"].stage_id == "source-fixture"


# ── approved STOP handoff (STOP authorization is prepared on a worker) ────
@pytest.fixture
def stopping_window(app):
    owner = QWidget()
    release = threading.Event()
    owner._termination_started = False
    owner._termination_preparing = False
    owner._stop_confirmation_dialog = None
    owner._source_activation_stop_binding = None
    owner._outcome = {"ok": True}

    def prepare():
        assert release.wait(5)
        if not owner._outcome["ok"]:
            raise RuntimeError("authorization held")

    owner._shutdown_prepare = prepare
    owner._completed, owner._shown = [], []
    owner._complete_prepared_stop = lambda: (owner._completed.append(
        dict(owner._source_activation_stop_binding or {})), setattr(owner, "_termination_started", True))
    owner._full_shutdown = lambda: owner._shown.append(True)
    binding = {"launch_id": "1" * 32, "activation_id": "2" * 32, "request_sha256": "3" * 64,
               "core_pid": 1, "core_birth": "1"}
    accepted, rejected = [], []
    owner._update_controller = SimpleNamespace(
        alive=lambda: True,
        accept_activation_handoff=lambda value: accepted.append(value) or dict(binding),
        reject_activation_handoff=rejected.append)
    for name in ("_on_source_activation_requested", "_terminate", "_poll_stop_preparation"):
        setattr(owner, name, MethodType(getattr(MainWindow, name), owner))

    class Dialog:
        def set_busy(self, _text):
            pass

        def set_failure(self, _text):
            pass

    owner._stop_confirmation_dialog = None
    world = SimpleNamespace(owner=owner, release=release, binding=binding, accepted=accepted,
                            rejected=rejected, dialog=Dialog)
    try:
        yield world
    finally:
        release.set()
        preparation = getattr(owner, "_operator_stop_preparation", None)
        if preparation is not None:
            preparation.thread.join(3)
        timer = getattr(owner, "_operator_stop_prepare_timer", None)
        if timer is not None:
            timer.stop()
        if isValid(owner):
            delete(owner)
        QCoreApplication.sendPostedEvents(None, QEvent.DeferredDelete)


def test_an_approved_update_keeps_its_binding_while_stop_authorization_is_prepared(app, stopping_window):
    world, owner = stopping_window, stopping_window.owner
    value = {"serial": 1, "activation_id": "2" * 32, "plan_sha256": "4" * 64, "request_sha256": "3" * 64}
    owner._on_source_activation_requested(value)
    # The authorization worker is still running: the approval must not be
    # returned merely because STOP has not started yet.
    assert owner._termination_preparing and not owner._termination_started
    assert world.accepted == [value] and world.rejected == []
    assert owner._source_activation_stop_binding == world.binding

    world.release.set()
    until(app, lambda: bool(owner._completed))
    assert owner._completed == [world.binding], "STOP carries the exact approved activation"
    assert world.rejected == []


def test_a_failed_stop_authorization_returns_the_approval_unapplied(app, stopping_window):
    world, owner = stopping_window, stopping_window.owner
    owner._outcome["ok"] = False
    owner._stop_confirmation_dialog = world.dialog()
    owner._full_shutdown = lambda: owner._shown.append(True)
    value = {"serial": 1, "activation_id": "2" * 32, "plan_sha256": "4" * 64, "request_sha256": "3" * 64}
    owner._on_source_activation_requested(value)
    assert world.rejected == []
    world.release.set()
    until(app, lambda: bool(owner._shown))
    assert world.rejected == [value] and owner._source_activation_stop_binding is None
    assert owner._completed == [] and not owner._termination_started


def test_a_stop_already_being_prepared_never_adopts_a_later_approval(app, stopping_window):
    world, owner = stopping_window, stopping_window.owner
    owner._terminate()                           # the operator's own STOP, unrelated to an update
    assert owner._termination_preparing
    owner._on_source_activation_requested(
        {"serial": 1, "activation_id": "2" * 32, "plan_sha256": "4" * 64, "request_sha256": "3" * 64})
    assert world.accepted == [] and owner._source_activation_stop_binding is None
    world.release.set()
    until(app, lambda: bool(owner._completed))
    assert owner._completed == [{}]


def test_plan_revision_mismatch_cannot_reach_install(rig):
    assert rig.pilot.offer(report())
    assert rig.pilot.candidate({"ok": True, "automatic": True, "target": TARGET, "result": staged()})
    assert rig.pilot.activation(preview(rig.controller.activation_serial, target=NEWER))
    rig.pilot.evaluate()
    assert rig.pilot.state.phase == "held" and not rig.controller.approvals and not rig.confirmed


def test_reentrant_timer_cannot_approve_while_operator_is_deciding(rig):
    rig.controller.install = False
    to_ready(rig)

    def answer(preview):
        rig.controller.install = True
        rig.pilot.evaluate()
        assert not rig.pilot.update_now()
        rig.controller.pending.remove(preview["serial"])
        return False

    rig.answer = answer
    assert rig.pilot.update_now()
    assert rig.pilot.state.phase == "idle" and not rig.controller.approvals

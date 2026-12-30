"""Real Qt STOP controls: modeless consent, session lock and thread retirement."""
from __future__ import annotations

import os
import socket
import subprocess
import threading
import time
from types import MethodType, SimpleNamespace

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

import pytest
from PySide6.QtCore import QCoreApplication, QEvent, QTimer, Qt
from PySide6.QtGui import QCloseEvent
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QApplication, QPushButton, QWidget
from shiboken6 import delete, isValid

from angerona.gui.main_window import MainWindow
from angerona.gui.stop_controls import StopControlsDialog, StopPreparation
from angerona.resilience import shutdown_token


@pytest.fixture(scope="module")
def app():
    application = QApplication.instance()
    owns = application is None
    if owns:
        application = QApplication([])
    previous = application.quitOnLastWindowClosed()
    application.setQuitOnLastWindowClosed(False)
    try:
        yield application
    finally:
        if owns:
            application.shutdown()
            assert QApplication.instance() is None
        else:
            application.setQuitOnLastWindowClosed(previous)


def wait_for(app, predicate, timeout=5):
    deadline = time.monotonic() + timeout
    while not predicate() and time.monotonic() < deadline:
        app.processEvents()
        time.sleep(.005)
    assert predicate()


@pytest.fixture
def control(app, monkeypatch):
    def forbidden(*_args, **_kwargs):
        raise AssertionError("STOP UI fixture grants no host or shutdown authority")

    monkeypatch.setattr(subprocess, "Popen", forbidden)
    monkeypatch.setattr(socket.socket, "connect", forbidden)
    monkeypatch.setattr(socket.socket, "connect_ex", forbidden)
    for name in ("request_operator_stop", "request_standdown", "signal_external_watchdog_stop"):
        monkeypatch.setattr(shutdown_token, name, forbidden)
    owner = QWidget()
    owner._operator_stop_locked = False
    owner._termination_started = False
    owner._termination_preparing = False
    owner._operator_stop_preparation = None
    owner._shutdown_prepare = lambda: None
    owner._stop_confirmation_dialog = None
    owner._prepared_calls = []
    owner._complete_prepared_stop = lambda: owner._prepared_calls.append("accepted")
    for name in ("_quit", "_full_shutdown", "_set_operator_stop_locked", "_confirm_operator_stop",
                 "_terminate", "_poll_stop_preparation"):
        setattr(owner, name, MethodType(getattr(MainWindow, name), owner))
    owner.resize(420, 200)
    unrelated = QPushButton("Other controls", owner)
    unrelated.resize(150, 35)
    owner.show()
    try:
        yield owner, unrelated
    finally:
        preparation = getattr(owner, "_operator_stop_preparation", None)
        if preparation is not None:
            preparation.thread.join(3)
            assert not preparation.thread.is_alive(), "Exact inert authorization worker did not retire"
        finalization = getattr(owner, "_operator_stop_finalize_job", None)
        if finalization is not None:
            finalization.thread.join(3)
            assert not finalization.thread.is_alive(), "Exact finalization worker did not retire"
        final_timer = getattr(owner, "_operator_stop_finalize_timer", None)
        if final_timer is not None:
            final_timer.stop()
        timer = getattr(owner, "_operator_stop_prepare_timer", None)
        if timer is not None:
            timer.stop()
        question = owner._stop_confirmation_dialog
        if question is not None and isValid(question):
            question._busy = False
            question.close()
        if isValid(owner):
            delete(owner)
        QCoreApplication.sendPostedEvents(None, QEvent.DeferredDelete)
        app.processEvents()


def unlock_stop(question):
    assert not question.confirm_stop.isChecked()
    assert not question.unlock_button.isEnabled() and not question.stop_button.isEnabled()
    question.confirm_stop.click()
    assert question.unlock_button.isEnabled() and not question.stop_button.isEnabled()
    question.unlock_button.click()
    assert not question.unlock_button.isEnabled() and question.stop_button.isEnabled()


def test_header_and_tray_reuse_modeless_question_without_blocking_other_controls(app, control):
    owner, unrelated = control
    other_calls = []
    unrelated.clicked.connect(lambda: other_calls.append(True))
    owner._full_shutdown()
    question = owner._stop_confirmation_dialog
    assert isinstance(question, StopControlsDialog) and question.isVisible()
    assert question.windowModality() == Qt.NonModal
    assert QApplication.activeModalWidget() is None
    assert question.property("_angerona_no_reveal") is True
    assert question.property("_angerona_security_prompt") is True
    assert question.mask().isEmpty()
    assert "Unrelated Python" in question.detail_label.text()
    assert "same Windows user" in question.scope_label.text()
    assert "Locked" in question.state_label.text() and not question.phrase.isVisible()
    assert not question.unlock_button.isEnabled() and not question.stop_button.isEnabled()
    unrelated.click()
    assert other_calls == [True]
    unlock_stop(question)
    owner._quit()
    assert not question.stop_button.isEnabled() and not question.confirm_stop.isChecked()
    unlock_stop(question)
    owner._full_shutdown()
    assert not question.stop_button.isEnabled() and not question.confirm_stop.isChecked()
    assert owner._stop_confirmation_dialog is question
    assert owner.findChildren(StopControlsDialog) == [question]
    assert owner._prepared_calls == []


def test_fresh_checkbox_unlock_and_final_button_are_each_required(app, control):
    owner, _ = control
    owner._quit()
    question = owner._stop_confirmation_dialog
    question.unlock_button.click()
    question.confirm_stop.click()
    question._unlock()  # A callback without an Unlock activation is insufficient.
    question.stop_button.click()
    assert not question.stop_button.isEnabled() and owner._operator_stop_preparation is None
    question.unlock_button.click()
    assert "Unlocked" in question.state_label.text() and question.stop_button.isEnabled()
    # A queued stop notification, even one received while ready, has no press.
    QTimer.singleShot(0, question.stop_requested.emit)
    QTimer.singleShot(0, question._request_stop)
    app.processEvents()
    owner._confirm_operator_stop()
    assert owner._operator_stop_preparation is None
    question.confirm_stop.click()
    assert "Locked" in question.state_label.text()
    question.confirm_stop.click()
    assert not question.stop_button.isEnabled()
    question.unlock_button.click()
    question.stop_button.click()
    wait_for(app, lambda: owner._prepared_calls == ["accepted"])
    assert not question.confirm_stop.isChecked() and not question.stop_button.isEnabled()


def test_keyboard_only_stop_uses_separate_activations_and_cancel_is_default(app, control):
    owner, _ = control
    owner._full_shutdown()
    question = owner._stop_confirmation_dialog
    app.processEvents()
    assert question.cancel_button.isDefault()
    assert "Unlock" in question.confirm_stop.accessibleDescription()
    assert question.unlock_button.accessibleName() == "Unlock STOP"
    assert not question.stop_button.isDefault() and not question.unlock_button.isDefault()
    assert question.focusWidget() is question.confirm_stop
    QTest.keyClick(question.confirm_stop, Qt.Key_Space)
    QTest.keyClick(question.confirm_stop, Qt.Key_Tab)
    assert question.focusWidget() is question.unlock_button
    QTest.keyClick(question.unlock_button, Qt.Key_Space)
    assert question.focusWidget() is question.confirm_stop and not owner._termination_preparing
    QTest.keyClick(question.confirm_stop, Qt.Key_Tab)
    assert question.focusWidget() is question.stop_button
    QTest.keyClick(question.stop_button, Qt.Key_Space)
    wait_for(app, lambda: owner._prepared_calls == ["accepted"])


def test_display_recovery_stop_uses_same_controls_and_dashboard_close_relocks(control):
    owner, _ = control
    owner._request_display_restore = lambda: None
    owner.tray = SimpleNamespace(showMessage=lambda *_: None)
    MainWindow._display_restore_failed(owner, ())
    notice = owner._display_recovery_notice
    next(b for b in notice.findChildren(QPushButton) if b.text() == "Safe STOP").click()
    question = owner._stop_confirmation_dialog
    assert question.isVisible() and not question.stop_button.isEnabled()
    unlock_stop(question)
    MainWindow.closeEvent(owner, QCloseEvent())
    assert not question.isVisible() and owner._operator_stop_preparation is None
    owner._quit()
    assert owner._stop_confirmation_dialog is question and not question.stop_button.isEnabled()
    assert not question.confirm_stop.isChecked()


@pytest.mark.parametrize("dismiss", ["cancel", "escape", "close", "hide", "return"])
def test_dismiss_never_stops_and_reopening_requires_fresh_consent(app, control, dismiss):
    owner, _ = control
    owner._full_shutdown()
    question = owner._stop_confirmation_dialog
    unlock_stop(question)
    if dismiss == "cancel":
        question.cancel_button.click()
    elif dismiss == "escape":
        QTest.keyClick(question, Qt.Key_Escape)
    elif dismiss == "hide":
        question.hide()
    elif dismiss == "return":
        QTest.keyClick(question, Qt.Key_Return)
    else:
        question.close()
    assert not question.isVisible()
    assert owner._prepared_calls == [] and not owner._termination_preparing
    owner._quit()
    assert owner._stop_confirmation_dialog is question and question.isVisible()
    assert "Locked" in question.state_label.text() and not question.unlock_button.isEnabled()
    assert not question.confirm_stop.isChecked()
    assert not question.stop_button.isEnabled()


def set_session_lock(app, owner, phrase="local test phrase"):
    question = owner._stop_confirmation_dialog
    question.lock_button.click()
    assert question.phrase.isVisible() and question.repeat_phrase.isVisible()
    assert not question.stop_button.isEnabled()
    question.phrase.setText(phrase)
    question.repeat_phrase.setText(phrase)
    question.lock_button.click()
    assert not question.phrase.text() and not question.repeat_phrase.text()
    wait_for(app, lambda: owner._operator_stop_locked)
    assert question._guard.locked and not question._poll.isActive()


def unlock_session(app, owner, phrase="local test phrase"):
    question = owner._stop_confirmation_dialog
    question.phrase.setText(phrase)
    question.confirm_unlock.setChecked(True)
    question.unlock_button.click()
    wait_for(app, lambda: question._check is None)
    assert not question.phrase.text()


def test_lock_then_confirmed_unlock_never_implicitly_stops_and_stale_stop_is_rejected(app, control):
    owner, _ = control
    bridge_calls = []
    owner._consilium_dialog = SimpleNamespace(
        revoke=lambda: bridge_calls.append("revoke"), hide=lambda: bridge_calls.append("hide"))
    owner._full_shutdown()
    question = owner._stop_confirmation_dialog
    unlock_stop(question)
    assert not bridge_calls
    set_session_lock(app, owner)
    assert bridge_calls == ["revoke", "hide"]
    assert owner._operator_stop_locked and "Locked" in question.state_label.text()
    assert question.unlock_button.accessibleName() == "Unlock session controls"
    assert not question.stop_button.isEnabled() and not question.confirm_stop.isChecked()
    question.unlock_button.click()  # Disabled: affirmative unlock was not given.
    assert owner._operator_stop_locked
    unlock_session(app, owner)
    assert not owner._operator_stop_locked
    assert not question.confirm_stop.isChecked() and not question.stop_button.isEnabled()
    assert owner._prepared_calls == []
    question.confirm_stop.setChecked(True)
    assert question.stop_button.isEnabled()
    # Simulate a stale queued stop signal racing an owner's newer lock state.
    owner._operator_stop_locked = True
    question.stop_button.click()
    assert not owner._termination_preparing and owner._prepared_calls == []
    assert not question.stop_button.isEnabled() and not question.confirm_stop.isChecked()
    owner._set_operator_stop_locked(False)
    unlock_stop(question)
    question.stop_button.click()
    wait_for(app, lambda: owner._prepared_calls == ["accepted"])


def test_authenticated_stop_bypasses_only_the_ui_lock(app, control):
    owner, _ = control
    owner._full_shutdown()
    set_session_lock(app, owner)
    assert owner._operator_stop_locked
    owner._terminate()  # Exact authenticated peer path never consults UI consent.
    wait_for(app, lambda: owner._prepared_calls == ["accepted"])
    assert owner._operator_stop_locked


def test_preparation_is_one_responsive_worker_and_success_waits_for_actual_thread_exit(app, control, monkeypatch):
    owner, unrelated = control
    result_ready, release_thread = threading.Event(), threading.Event()
    original = StopPreparation._run

    def result_before_exit(preparation):
        original(preparation)
        result_ready.set()
        assert release_thread.wait(5), "Fixture did not release its exact preparation thread"

    monkeypatch.setattr(StopPreparation, "_run", result_before_exit)
    calls = []
    owner._shutdown_prepare = lambda: calls.append("prepare")
    owner._full_shutdown()
    question = owner._stop_confirmation_dialog
    unlock_stop(question)
    question.stop_button.click()
    try:
        assert result_ready.wait(1)
        worker = owner._operator_stop_preparation
        assert worker.succeeded and worker.thread.is_alive()
        owner._terminate()
        owner._quit()
        question.close()
        question.reject()
        assert question.isVisible() and not question.cancel_button.isEnabled()
        unrelated.clicked.connect(lambda: calls.append("other-control"))
        unrelated.click()
        pulses = []
        timer = QTimer(owner)
        timer.setInterval(5)
        timer.timeout.connect(lambda: pulses.append(True))
        timer.start()
        wait_for(app, lambda: len(pulses) >= 3)
        timer.stop()
        assert owner._operator_stop_preparation is worker
        assert calls == ["prepare", "other-control"]
        assert owner._prepared_calls == [] and owner._termination_preparing
    finally:
        release_thread.set()
    wait_for(app, lambda: owner._prepared_calls == ["accepted"])
    assert worker.retired() and not owner._termination_preparing


def test_authorization_failure_keeps_controls_open_and_dialog_can_retry(app, control):
    owner, unrelated = control
    class AdminApprovalRequired(RuntimeError):
        pass

    def held():
        raise AdminApprovalRequired("inert protected authority unavailable")

    owner._shutdown_prepare = held
    owner._full_shutdown()
    question = owner._stop_confirmation_dialog
    unlock_stop(question)
    question.stop_button.click()
    wait_for(app, lambda: not owner._termination_preparing)
    assert not owner._termination_started and owner._prepared_calls == []
    assert owner.isEnabled() and unrelated.isEnabled()
    assert "authorization is held" in question.message_label.text()
    assert question.isVisible() and question.cancel_button.isEnabled()
    assert not question.confirm_stop.isChecked()
    assert not question.stop_button.isEnabled() and not question.unlock_button.isEnabled()
    set_session_lock(app, owner)
    assert owner._operator_stop_locked
    unlock_session(app, owner)
    assert not owner._operator_stop_locked and owner._prepared_calls == []
    owner._shutdown_prepare = lambda: None
    question.confirm_stop.setChecked(True)
    question.stop_button.click()
    wait_for(app, lambda: owner._prepared_calls == ["accepted"])


@pytest.mark.parametrize("receipt_error", [False, True])
def test_source_receipt_finalization_waits_for_actual_worker_exit(app, control, monkeypatch, receipt_error):
    owner, _ = control
    result_ready, release = threading.Event(), threading.Event()
    original = StopPreparation._run
    exits = []
    def delayed_thread_exit(preparation):
        original(preparation)
        result_ready.set()
        assert release.wait(5)
    monkeypatch.setattr(StopPreparation, "_run", delayed_thread_exit)
    def finalize(result):
        assert result["state"] == "retired" and not result["pending_workers"]
        if receipt_error:
            raise OSError("inert epoch receipt unavailable")
    owner._shutdown_retired_callback = finalize
    owner._poll_stop_finalization = MethodType(MainWindow._poll_stop_finalization, owner)
    owner._operator_stop_exit_after_retirement = lambda result: exits.append(result)
    result = dict(state="retired", forced=False, pending_workers=[], pending_custody=[])
    MainWindow._operator_stop_finish(owner, result)
    try:
        assert result_ready.wait(1)
        assert owner._operator_stop_finalize_job.thread.is_alive()
        owner._poll_stop_finalization()
        assert exits == []
    finally:
        release.set()
    wait_for(app, lambda: len(exits) == 1)
    assert exits[0]["retirement_callback_completed"] is (not receipt_error)
    if receipt_error:
        assert exits[0]["retirement_callback_error_type"] == "OSError"
    assert owner._operator_stop_finalize_job.retired()


def test_pending_finalization_is_explicit_forced_incomplete(app, control):
    owner, _ = control
    entered, release = threading.Event(), threading.Event()
    exits = []
    def finalize(_result):
        entered.set()
        assert release.wait(5)
    owner._shutdown_retired_callback = finalize
    owner._poll_stop_finalization = MethodType(MainWindow._poll_stop_finalization, owner)
    owner._operator_stop_exit_after_retirement = lambda result: exits.append(result)
    result = dict(state="retired", forced=False, pending_workers=[], pending_custody=[])
    MainWindow._operator_stop_finish(owner, result)
    try:
        assert entered.wait(1)
        owner._operator_stop_finalize_deadline = 0.0
        owner._poll_stop_finalization()
        assert len(exits) == 1
        assert exits[0]["state"] == "forced-incomplete" and exits[0]["forced"] is True
        assert exits[0]["pending_workers"] == ["source-stop-finalization"]
        assert exits[0]["retirement_callback_completed"] is False
    finally:
        release.set()


def test_unlock_requires_session_phrase_across_reopen_and_dialog_rebuild(app, control):
    owner, _ = control
    owner._full_shutdown()
    set_session_lock(app, owner)
    question = owner._stop_confirmation_dialog
    question.confirm_unlock.setChecked(True)
    assert not question.unlock_button.isEnabled()
    question.phrase.setText("local test phrase")
    owner._quit()
    assert not question.phrase.text() and not question.confirm_unlock.isChecked()
    assert not question.unlock_button.isEnabled()
    question.lock_changed.emit(False)
    question.set_locked(False)
    question.confirm_stop.setChecked(True)
    question.stop_requested.emit()
    assert owner._operator_stop_locked and not owner._termination_preparing
    question.reject()
    owner._quit()
    unlock_session(app, owner, "wrong phrase")
    assert "Incorrect" in question.message_label.text()
    assert owner._operator_stop_locked and not question.stop_confirmed()
    delete(question)
    owner._quit()
    rebuilt = owner._stop_confirmation_dialog
    assert rebuilt is not question and rebuilt._guard.locked
    assert not rebuilt.confirm_stop.isChecked() and rebuilt.phrase.isVisible()
    unlock_session(app, owner)
    assert not owner._operator_stop_locked
    assert not rebuilt.stop_confirmed() and owner._prepared_calls == []


def test_setup_cancel_and_mismatch_leave_no_new_lock_or_confirmation(app, control):
    owner, _ = control
    owner._quit()
    dialog = owner._stop_confirmation_dialog
    dialog.confirm_stop.setChecked(True)
    dialog.lock_button.click()
    for first, second in (("small", "small"), ("long phrase", "different phrase")):
        dialog.phrase.setText(first)
        dialog.repeat_phrase.setText(second)
        dialog.lock_button.click()
        assert not dialog.phrase.text() and not dialog.repeat_phrase.text()
        assert not owner._operator_stop_locked and not dialog.stop_confirmed()
        assert first not in dialog.message_label.text()
    dialog.phrase.setText("uncommitted phrase")
    dialog.reject()
    owner._quit()
    assert not dialog.phrase.text() and not dialog.confirm_stop.isChecked()
    assert not owner._operator_stop_locked and owner._prepared_calls == []


def test_cancel_pending_unlock_discards_success_and_keeps_gui_responsive(app, control, monkeypatch):
    from angerona.gui import session_lock
    owner, unrelated = control
    owner._full_shutdown()
    set_session_lock(app, owner)
    dialog = owner._stop_confirmation_dialog
    entered, release = threading.Event(), threading.Event()
    original = session_lock._Check.run
    def delayed(check):
        entered.set()
        release.wait(3)
        original(check)
    monkeypatch.setattr(session_lock._Check, "run", delayed)
    dialog.phrase.setText("local test phrase")
    dialog.confirm_unlock.setChecked(True)
    dialog.unlock_button.click()
    job = dialog._check
    try:
        assert entered.wait(1)
        assert unrelated.isEnabled() and dialog.cancel_button.isEnabled()
        assert not dialog.unlock_button.isEnabled()
        dialog.reject()
        owner._quit()
    finally:
        release.set()
        job.join(4)
    app.processEvents()
    assert not job.is_alive() and not dialog._poll.isActive()
    with pytest.raises(ValueError):
        dialog._guard.finish(job)
    assert owner._operator_stop_locked and not dialog.stop_confirmed()
    assert owner._prepared_calls == []


def test_unlocked_padlock_animation_is_visual_only_and_respects_reduced_motion(app, control, monkeypatch):
    from angerona.gui import stop_controls
    owner, _ = control
    owner._quit()
    dialog = owner._stop_confirmation_dialog
    button = dialog.unlock_button
    monkeypatch.setattr(stop_controls, "motion_allowed", lambda *_: True)
    frames = []
    button._animation.valueChanged.connect(frames.append)
    unlock_stop(dialog)
    wait_for(app, lambda: button._progress == 0.0)
    assert any(0 < v < 1 for v in frames)
    frames.clear()
    set_session_lock(app, owner)
    wait_for(app, lambda: button._progress == 1.0)
    assert any(0 < v < 1 for v in frames)
    frames.clear()
    unlock_session(app, owner)
    wait_for(app, lambda: button._progress == 0.0)
    assert any(0 < v < 1 for v in frames)
    assert not dialog.stop_confirmed() and owner._prepared_calls == []
    monkeypatch.setattr(stop_controls, "motion_allowed", lambda *_: False)
    frames.clear()
    set_session_lock(app, owner)
    assert button._progress == 1.0 and not frames
    unlock_session(app, owner)
    assert button._progress == 0.0 and not frames


def test_passphrase_enter_moves_focus_without_cancelling_or_stopping(app, control):
    owner, _ = control
    owner._full_shutdown()
    question = owner._stop_confirmation_dialog
    question.lock_button.click()
    app.processEvents()
    QTest.keyClick(question.phrase, Qt.Key_Return)
    assert question.isVisible() and question.focusWidget() is question.repeat_phrase
    QTest.keyClick(question.repeat_phrase, Qt.Key_Enter)
    assert question.isVisible() and question.focusWidget() is question.lock_button
    assert not owner._termination_preparing


def test_unlock_cooldown_stays_with_session(monkeypatch):
    from angerona.gui import session_lock
    now = [100.0]
    monkeypatch.setattr(session_lock, "time", SimpleNamespace(monotonic=lambda: now[0]))
    guard = session_lock.SessionLock()
    def attempt(phrase):
        check = guard.begin(phrase, unlocking=guard.locked)
        check.join(5)
        guard.finish(check)
    attempt("test passphrase")
    for _ in range(3):
        with pytest.raises(ValueError, match="Incorrect"):
            attempt("wrong passphrase")
    with pytest.raises(ValueError, match="wait"):
        attempt("test passphrase")
    assert guard.locked
    now[0] += 3
    attempt("test passphrase")
    assert not guard.locked

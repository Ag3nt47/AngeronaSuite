"""Modeless operator STOP controls and exact preparation-thread ownership.

Each local request starts locked, with an optional session passphrase.
These controls prevent accidental clicks and grant no shutdown authority.
"""
from __future__ import annotations

import threading

from PySide6.QtCore import QEvent, Qt, QTimer, Signal
from PySide6.QtWidgets import (
    QCheckBox, QDialog, QHBoxLayout, QLabel, QLineEdit, QPushButton, QVBoxLayout,
)

from angerona.gui.header_controls import motion_allowed
from angerona.gui.session_lock import SessionLock, UnlockButton


class StopPreparation:
    """Retain one exact authorization worker until its thread actually exits."""

    def __init__(self, prepare, *, name="OperatorStopPreparation"):
        self._prepare = prepare
        self.succeeded = False
        self.error_name = ""
        self.authorization_held = False
        self.thread = threading.Thread(
            target=self._run, name=name, daemon=True)

    def _run(self):
        try:
            self._prepare()
        except BaseException as error:
            # A callback raising SystemExit is not an accepted STOP. Preserve a
            # bounded type, not an exception/traceback containing private state.
            self.error_name = type(error).__name__
            self.authorization_held = self.error_name == "AdminApprovalRequired"
        else:
            self.succeeded = True

    def start(self):
        try:
            self.thread.start()
        except Exception as error:
            self.error_name = type(error).__name__

    def retired(self):
        # A success flag or callback result is insufficient: its finally blocks
        # and the actual thread must have returned before UI teardown begins.
        return not self.thread.is_alive()


class StopControlsDialog(QDialog):
    """One retained, modeless question; unlock and STOP are distinct actions."""

    stop_requested = Signal()
    lock_changed = Signal(bool)

    def __init__(self, parent=None, *, guard=None, engine_only=False):
        super().__init__(parent)
        self.setObjectName("OperatorStopConfirmation")
        self.setWindowTitle("Stop protection" if engine_only else "Stop Angerona")
        self.setWindowModality(Qt.NonModal)
        self.setModal(False)
        self.setProperty("_angerona_no_reveal", True)
        self.setProperty("_angerona_security_prompt", True)
        self._guard = guard if guard is not None else SessionLock()
        # The optional session verifier outlives the dialog. The local
        # confirmation applies only to this attempt and starts closed.
        self._session_locked = self._guard.locked
        self._stop_unlocked = False
        self._requesting_stop = False
        self._setting = False
        self._check = None
        self._poll = QTimer(self)
        self._poll.setInterval(40)
        self._poll.timeout.connect(self._finish_check)
        self._busy = False
        self.resize(570, 388)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(20, 16, 20, 18)
        layout.setSpacing(10)
        self.state_label = QLabel()
        self.state_label.setTextFormat(Qt.PlainText)
        self.state_label.setWordWrap(True)
        self.state_label.setStyleSheet("font-weight: bold; font-size: 17px;")
        heading = QHBoxLayout()
        self.unlock_button = UnlockButton(self)
        self.unlock_button.set_locked(True, animate=False)
        heading.addWidget(self.state_label, 1)
        heading.addWidget(self.unlock_button)
        layout.addLayout(heading)
        self.scope_label = QLabel(
            "Closing this console alone leaves the protection engine running."
            if engine_only else
            "This lock covers dashboard STOP, tray Quit and Safe STOP. It cannot prevent "
            "the same Windows user or an administrator from ending the process. "
            "Authenticated supervisor STOP remains available.")
        self.scope_label.setTextFormat(Qt.PlainText)
        self.scope_label.setWordWrap(True)
        layout.addWidget(self.scope_label)
        self.detail_label = QLabel(
            "Stopping the protection engine ends its monitoring. "
            "The console will stay open." if engine_only else
            "Stop protection, unload Angerona's local AI models, stop its owned "
            "AI services, scanners and watchdogs, and exit. Automatic recovery stays "
            "stopped until you launch Angerona again.\n\n"
            "Unrelated Python applications and a shared Ollama server stay running. "
            "Unloading a shared model also releases its residency for other apps. "
            "Downloaded model files are kept.")
        self.detail_label.setTextFormat(Qt.PlainText)
        self.detail_label.setWordWrap(True)
        layout.addWidget(self.detail_label)
        self.pending_label = QLabel()
        self.pending_label.hide()
        self.pending_label.setTextFormat(Qt.PlainText)
        self.pending_label.setWordWrap(True)
        layout.addWidget(self.pending_label)
        self.message_label = QLabel()
        self.message_label.setTextFormat(Qt.PlainText)
        self.message_label.setWordWrap(True)
        self.message_label.setTextInteractionFlags(Qt.TextSelectableByMouse)
        layout.addWidget(self.message_label)
        self.lock_hint = QLabel()
        self.lock_hint.setWordWrap(True)
        self.lock_hint.setTextFormat(Qt.PlainText)
        layout.addWidget(self.lock_hint)
        self.phrase = QLineEdit()
        self.repeat_phrase = QLineEdit()
        for field, label in ((self.phrase, "Session passphrase"),
                             (self.repeat_phrase, "Repeat session passphrase")):
            field.setEchoMode(QLineEdit.Password)
            field.setInputMethodHints(Qt.ImhHiddenText | Qt.ImhNoPredictiveText | Qt.ImhSensitiveData)
            field.setMaxLength(256)
            field.setAccessibleName(label)
            field.setPlaceholderText(label)
            field.installEventFilter(self)
            layout.addWidget(field)
        self.phrase.textChanged.connect(self._sync_unlock)
        self.confirm_unlock = QCheckBox(
            "Unlock the controls and keep Angerona running.")
        self.confirm_stop = QCheckBox(
            "I confirm stopping the protection engine." if engine_only else
            "I confirm stopping Angerona and its owned components.")
        layout.addWidget(self.confirm_unlock)
        layout.addWidget(self.confirm_stop)
        buttons = QHBoxLayout()
        self.lock_button = QPushButton()
        self.stop_button = QPushButton(self.windowTitle())
        self.stop_button.setObjectName("Danger")
        self.stop_button.setStyleSheet("QPushButton#Danger:disabled { background: #352126; color: #b49aa0; border: 1px solid #70424c; }")
        self.cancel_button = QPushButton("Cancel")
        self.cancel_button.setDefault(True)
        for button in (self.lock_button, self.stop_button, self.cancel_button):
            button.setAutoDefault(False)
            buttons.addWidget(button)
        layout.addLayout(buttons)
        if engine_only:
            self.lock_button.hide()
        self.confirm_unlock.toggled.connect(self._sync_unlock)
        self.confirm_stop.toggled.connect(self._confirmation_changed)
        self.lock_button.clicked.connect(self._lock)
        self.unlock_button.clicked.connect(self._unlock)
        self.stop_button.clicked.connect(self._request_stop)
        self.cancel_button.clicked.connect(self.reject)
        self.setTabOrder(self.phrase, self.repeat_phrase)
        self.setTabOrder(self.repeat_phrase, self.confirm_unlock)
        self.setTabOrder(self.confirm_unlock, self.confirm_stop)
        self.setTabOrder(self.confirm_stop, self.unlock_button)
        self.setTabOrder(self.unlock_button, self.stop_button)
        self.setTabOrder(self.stop_button, self.lock_button)
        self._sync()

    def present(self):
        """Reusing a visible question must never reuse STOP consent."""
        if self._stop_unlocked or self.confirm_stop.isChecked() or self.confirm_unlock.isChecked():
            self.reset_confirmation()
        self.show()
        self.raise_()
        self.activateWindow()
        if not self._busy and self._check is None and not self._setting:
            (self.phrase if self._session_locked else self.confirm_stop).setFocus()

    def eventFilter(self, watched, event):  # noqa: N802
        # Do not let Enter from a masked field activate the default Cancel button.
        if (event.type() == QEvent.KeyPress and event.key() in (Qt.Key_Return, Qt.Key_Enter)
                and watched in (self.phrase, self.repeat_phrase)):
            if self._session_locked:
                self.confirm_unlock.setFocus()
            elif self._setting:
                (self.repeat_phrase if watched is self.phrase else self.lock_button).setFocus()
            return True
        return super().eventFilter(watched, event)

    def _can_unlock(self):
        if self._busy or self._setting or self._stop_unlocked or self._check is not None:
            return False
        if self._session_locked:
            return self.confirm_unlock.isChecked() and bool(self.phrase.text())
        return not self._guard.locked and self.confirm_stop.isChecked()

    def _sync_unlock(self, *_args):
        self.unlock_button.setEnabled(self._can_unlock())

    def _set_stop_unlocked(self, unlocked):
        if self._stop_unlocked != unlocked:
            self._stop_unlocked = unlocked
            self.unlock_button.set_locked(
                not unlocked, animate=self.isVisible() and
                motion_allowed(getattr(self.parent(), "config", None)))

    def _confirmation_changed(self, checked):
        if not checked:
            self._set_stop_unlocked(False)
        self._sync()

    def _guidance(self):
        if self._busy:
            return "STOP in progress", ""
        if self._session_locked:
            return "Session controls · Locked", (
                "Enter your session passphrase, confirm below and select Unlock. "
                "Stopping still requires separate confirmation.")
        if self._setting:
            return "Set a session lock", (
                "Choose 8 to 128 characters for this session only. Use a unique passphrase. "
                "It cannot be recovered or reset from these controls.")
        action = self.stop_button.text()
        if not self._stop_unlocked:
            return "STOP · Locked", f"Check the box, select Unlock, then select {action}."
        if not self.confirm_stop.isChecked():
            return "STOP · Unlocked", f"Check the box, then select {action}."
        return "STOP · Unlocked", f"Select {action} to proceed or Cancel to keep running."

    def _sync(self):
        ready = not self._busy and self._check is None
        stop_controls = not self._session_locked and not self._setting
        state, hint = self._guidance()
        self.state_label.setText(state)
        self.detail_label.setVisible(stop_controls)
        self.lock_hint.setVisible(not self._busy)
        self.lock_hint.setText(hint)
        self.confirm_stop.setAccessibleDescription(hint)
        self.unlock_button.setAccessibleName(
            "Unlock session controls" if self._session_locked else
            "STOP unlocked" if self._stop_unlocked else "Unlock STOP")
        self.unlock_button.setAccessibleDescription(hint)
        self.phrase.setVisible(not stop_controls)
        self.repeat_phrase.setVisible(self._setting)
        self.phrase.setEnabled(ready)
        self.repeat_phrase.setEnabled(ready)
        self.confirm_unlock.setVisible(self._session_locked)
        self.confirm_stop.setVisible(stop_controls)
        self.confirm_unlock.setEnabled(ready)
        self.confirm_stop.setEnabled(ready and stop_controls)
        self.lock_button.setText("Set lock" if self._setting else "Set passphrase…")
        self.lock_button.setEnabled(ready and not self._session_locked)
        self._sync_unlock()
        self.stop_button.setEnabled(self._can_stop())
        self.stop_button.setToolTip(
            "STOP preparation is in progress." if self._busy else
            self.stop_button.text() if self.stop_button.isEnabled() else hint)
        self.cancel_button.setEnabled(not self._busy)

    def reset_confirmation(self):
        self._discard_check()
        self._requesting_stop = False
        self._set_stop_unlocked(False)
        self._setting = False
        self.phrase.clear()
        self.repeat_phrase.clear()
        self.confirm_unlock.setChecked(False)
        self.confirm_stop.setChecked(False)
        self._sync()

    def set_locked(self, locked):
        if self._busy:
            return
        self._session_locked = bool(locked or self._guard.locked)
        self.reset_confirmation()

    def set_pending_text(self, text):
        self.pending_label.setText(text)
        self.pending_label.setVisible(bool(text))

    def _lock(self):
        if self._busy or self._session_locked or self._check is not None or not self.isVisible():
            return
        if not self._setting:
            self.reset_confirmation()
            self._setting = True
            self.message_label.clear()
            self._sync()
            self.phrase.setFocus()
            return
        if self.phrase.text() != self.repeat_phrase.text():
            self.message_label.setText("Passphrases differ. Enter both again.")
            self.phrase.clear()
            self.repeat_phrase.clear()
            self.phrase.setFocus()
            return
        self._begin_check()

    def _unlock(self):
        if self.sender() is not self.unlock_button or not self.isVisible() or not self._can_unlock():
            return
        if self._session_locked:
            self._begin_check()
        else:
            self._unlock_stop()

    def _unlock_stop(self):
        self._set_stop_unlocked(True)
        self._sync()
        # Do not move focus from Unlock straight to a destructive action.
        self.confirm_stop.setFocus()

    def _begin_check(self):
        try:
            self._check = self._guard.begin(self.phrase.text(), unlocking=self._session_locked)
        except ValueError as error:
            self.message_label.setText(str(error))
        except (OSError, RuntimeError):
            self.message_label.setText("The passphrase check could not start. Please try again.")
        else:
            self.message_label.setText("Checking session passphrase…")
            self._poll.start()
        self.phrase.clear()
        self.repeat_phrase.clear()
        self.confirm_unlock.setChecked(False)
        self._sync()

    def _discard_check(self):
        self._poll.stop()
        if self._check is not None:
            self._guard.discard(self._check)
            self._check = None
            self.message_label.clear()

    def _finish_check(self):
        check = self._check
        if check is None or check.is_alive():
            return
        if not self.isVisible() or self._busy:
            self._discard_check()
            return
        self._poll.stop()
        self._check = None
        try:
            self._guard.finish(check)
        except ValueError as error:
            self.message_label.setText(str(error))
            self._sync()
            self.phrase.setFocus()
            return
        self.message_label.clear()
        self.set_locked(self._guard.locked)
        self.lock_changed.emit(self._guard.locked)
        if not self._session_locked and not self._guard.locked and self.isVisible() and not self._busy:
            # Successful session Unlock still needs a fresh STOP checkbox.
            self._unlock_stop()

    def _can_stop(self):
        return (not self._busy and not self._session_locked and not self._guard.locked
                and not self._setting and self._check is None
                and self._stop_unlocked and self.confirm_stop.isChecked())

    def stop_confirmed(self):
        """Only the synchronous final press can authorize this dialog's request."""
        return self._requesting_stop and self.isVisible() and self._can_stop()

    def _request_stop(self):
        if (self.sender() is not self.stop_button or self._requesting_stop
                or not self.isVisible() or not self._can_stop()):
            return
        self._requesting_stop = True
        try:
            self.stop_requested.emit()
        finally:
            # A rejected or undelivered request cannot leave the dialog armed.
            if self._requesting_stop:
                self.reset_confirmation()

    def set_busy(self, message):
        self.reset_confirmation()
        self._busy = True
        self.message_label.setText(message)
        self._sync()

    def set_failure(self, message):
        self._busy = False
        self.message_label.setText(message)
        self.reset_confirmation()

    def reject(self):
        if self._busy:
            return
        self.reset_confirmation()
        super().reject()

    def hideEvent(self, event):  # noqa: N802
        self.reset_confirmation()
        super().hideEvent(event)

    def closeEvent(self, event):  # noqa: N802 - Qt signature
        if self._busy:
            event.ignore()
            return
        self.reset_confirmation()
        super().closeEvent(event)

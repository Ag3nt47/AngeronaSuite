"""One presentation for the dashboard badge and Updates menu.

Only the update controller owns checks, candidates and activation approvals.
A caption, a cached report or a button press never proves installation.
"""
from __future__ import annotations

from PySide6.QtCore import QEvent, QObject, Qt
from PySide6.QtWidgets import QGridLayout, QWidget
from shiboken6 import isValid

from angerona.gui.update_emblem import UpdateEmblem

_BUSY = frozenset({"checking", "downloading", "reviewing", "approving", "queueing",
                   "installing", "restarting"})
_STAGED = frozenset({"ready", "waiting", "unsupervised"})
_DETAILS = frozenset({"unavailable", "held", "retry", "queued"})


class UpdateTitle(QWidget):
    """Keep the version on the left and center the title even at large zoom."""

    def __init__(self, brand):
        super().__init__()
        self.badge = UpdateEmblem(self, always_visible=True)
        self.brand = brand
        self._stacked = False
        grid = QGridLayout(self)
        grid.setContentsMargins(0, 0, 0, 0)
        grid.setSpacing(0)
        grid.setColumnStretch(0, 1)
        grid.setColumnStretch(2, 1)
        grid.addWidget(self.badge, 0, 0, Qt.AlignLeft | Qt.AlignVCenter)
        grid.addWidget(brand, 0, 1, Qt.AlignCenter)

    def event(self, event):
        if event.type() in (QEvent.Resize, QEvent.LayoutRequest) and hasattr(self, "_stacked"):
            grid = self.layout()
            side = self.badge.sizeHint().width() + 6
            stack = self.width() < self.brand.sizeHint().width() + 2 * side
            if stack != self._stacked:
                self._stacked = stack
                grid.removeWidget(self.brand)
                if stack:
                    grid.addWidget(self.brand, 1, 0, 1, 3, Qt.AlignCenter)
                else:
                    grid.addWidget(self.brand, 0, 1, Qt.AlignCenter)
        return super().event(event)


class UpdateControl(QObject):
    """Combine manual and automatic events without parsing worker messages."""

    def __init__(self, window):
        super().__init__(window)
        self.window = window
        self.controller = window._update_controller
        self.pilot = window._auto_update_pilot
        self.badge = window._update_emblem
        self.detail = ""
        self.report = None
        self._checking = False
        self._before_check = ("idle", "")
        self._opening = False
        self.controller.check_busy_changed.connect(self.checking)
        self.controller.check_failed.connect(self.check_failed)
        self.controller.report_ready.connect(self.checked)
        self.controller.activation_request_status.connect(self.approval_result)
        self.pilot.state_changed.connect(self.automatic)
        self.badge.clicked.connect(self.click)

    def show(self, phase: str, detail: str = "") -> None:
        if not isValid(self) or not isValid(self.badge):
            return
        self.detail = detail[:2048]
        self.badge.set_phase(phase, self.detail)
        action = self.window._update_now_action
        action.setEnabled(phase == "available" or phase in _STAGED or phase in _DETAILS)
        if phase in _DETAILS:
            label = "Update details"
        elif phase == "available":
            label = "Review new update"
        elif phase == "unsupervised":
            label = "Review prepared update"
        else:
            label = "Update Now"
        action.setText(label)
        action.setToolTip(self.badge.accessibleDescription())
        self.window._check_update_action.setEnabled(not self._checking and phase not in _BUSY)
        self.window._header_attention(action, "READY" if phase in _STAGED or phase == "available" else "")

    def checking(self, busy: bool) -> None:
        self._checking = busy
        if busy and self.badge.phase in {"idle", "current", "available", "unavailable", "held", "retry"}:
            self._before_check = self.badge.phase, self.detail
            self.show("checking")
        elif not busy and self.badge.phase == "checking":
            self.show(*self._before_check)
        else:
            self.window._check_update_action.setEnabled(not busy and self.badge.phase not in _BUSY)

    def check_failed(self, reason: str) -> None:
        if self.badge.phase not in _BUSY | _STAGED | {"queued"}:
            self.report = None
            self.show("unavailable", reason)

    def checked(self, report) -> None:
        if not self.controller.prompt_eligible(report):
            return
        if report.source_status == "same":
            self.pilot.source_current()
        if self.badge.phase in _BUSY | _STAGED | {"queued"}:
            return
        self.report = None
        if report.available:
            state = self.pilot.state
            if (report.source_status == "different" and state.target == report.remote_revision
                    and state.phase in {"retry", "held"} and not self.controller.manual_report(report)):
                self.show(state.phase, state.detail)
                return
            self.report = report
            self.show("available", report.summary())
        else:
            self.window._notifications.remove("update-available")
            self.window._update_prompt_revision = ""
            if report.status == "not_due":
                # A throttled check is not a new verdict on this checkout.
                if self.badge.phase in {"available", "checking"}:
                    self.show("idle", report.summary())
            elif report.source_status == "same" and report.release_status in {"none", "current"}:
                self.show("current", report.summary())
            else:
                self.show("unavailable", report.summary())

    def automatic(self, state) -> None:
        if self.badge.phase in {"installing", "restarting"}:
            return
        if state.phase == "downloading":
            self.report = None
        # Pilot admission starts the approval writer. Installation needs a
        # verified handoff, and restarting needs a successful STOP decision.
        phase = "approving" if state.phase == "installing" else state.phase
        self.show(phase, state.detail)
        if state.detail:
            self.window._on_update_status(state.detail)

    def approval_result(self, serial: int, status: str, reason: str) -> None:
        if serial != self.controller.activation_serial:
            return
        if not self.pilot.approval_result(serial, status, reason):
            self.show(status, reason)

    def handoff_failed(self, serial: int) -> None:
        reason = "STOP was not authorized. The source update was not applied."
        self.show("held", reason)
        self.approval_result(serial, "held", reason)

    def click(self) -> None:
        if self._opening or not self.controller.alive() or self.badge.phase in _BUSY:
            return
        self._opening = True
        try:
            phase = self.badge.phase
            if phase == "unsupervised" and not self.pilot.can_queue:
                self.window._update_message("Angerona update prepared", self.detail)
            elif phase in _STAGED:
                if not self.pilot.update_now():
                    self.show("held", "The prepared update needs a fresh check. Use Check GitHub now.")
            elif phase in _DETAILS:
                retry = phase != "queued"
                text = self.detail or self.badge.accessibleDescription()
                if retry:
                    text += ("\n\nRetry the update review?" if phase in {"retry", "held"}
                             else "\n\nCheck GitHub again now?")
                if self.window._update_message("Angerona update", text, question=retry) and retry:
                    if self.controller.alive():
                        if phase not in {"retry", "held"} or not self.pilot.update_now():
                            self.controller.check_now()
            elif phase == "available" and self.report is not None and self.controller.prompt_eligible(self.report):
                self.window._review_update_notice(self.report)
            else:
                self.controller.check_now()
        finally:
            self._opening = False

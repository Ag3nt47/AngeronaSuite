"""Opt-in automatic update pilot.

With **automatic updates** on, a newer canonical source revision is downloaded
into an isolated candidate and verified in the background, with no questions.
With **automatic install** also on, the reviewed activation is requested at a
safe moment and Angerona restarts into it; otherwise **Update Now** lights up.

The pilot only sequences phases that already exist and answers the questions
the operator pre-answered by turning these settings on. It owns no worker and
no authority: preparation, plan verification, exact consent recording, normal
STOP and supervised publication stay with ``UpdateController`` and
``core.source_activation``. Conflicts, incompatible dependencies, a changed
checkout or a launch without the verified external controller all stop the
automation and ask the operator instead.
"""
from __future__ import annotations

import time
from dataclasses import dataclass
from types import SimpleNamespace
from typing import Callable

from PySide6.QtCore import QObject, QTimer, Signal
from shiboken6 import isValid

from angerona.updater import auto_update as policy

NOTICE_KEY = "auto-update"
MAX_INSTALL_ATTEMPTS = 3
_STAGED = frozenset({"ready", "waiting", "unsupervised"})
_ACTIVE = frozenset({"downloading", "reviewing", "installing", "queueing", "queued"}) | _STAGED
_SETTINGS = "Turn this off in Settings → General."
MANUAL_INSTALL = (
    "Automatic installation and restart need the supervised Windows launcher. "
    "On macOS and Linux, close Angerona, preserve your local changes, update "
    "the clean source checkout manually and rerun native setup. See docs/github-updates.md."
)


@dataclass(frozen=True)
class AutoUpdateState:
    """What the update emblem, menu and Settings show; never an authority."""
    phase: str = "idle"
    target: str = ""
    detail: str = ""

    @property
    def staged(self) -> bool:
        return self.phase in _STAGED

    @property
    def label(self) -> str:
        return policy.short_revision(self.target) if self.target else ""


class AutoUpdatePilot(QObject):
    state_changed = Signal(object)

    def __init__(self, controller, notifications, *, busy: Callable[[], str],
                 confirm: Callable[[dict], bool | None], explain: Callable[[str, str], None],
                 stopping: Callable[[], bool], parent=None, can_queue: bool = True,
                 clock: Callable[[], float] = time.time) -> None:
        super().__init__(parent)
        self._controller = controller
        self._notifications = notifications
        self._busy = busy
        self._confirm = confirm
        self._explain = explain
        self._stopping = stopping
        self._clock = clock
        self.can_queue = can_queue
        self._gate = policy.AutoInstallGate()
        self._state = AutoUpdateState()
        self._candidate = None
        self._preview: dict | None = None
        self._serial = -1
        self._failures = 0
        self._manual_review = False
        self._prompting = False
        self._ready_notice = ""
        self._automatic_request = False
        self._closed = False
        self._timer = QTimer(self)
        self._timer.setInterval(policy.INSTALL_POLL_SECONDS * 1000)
        self._timer.timeout.connect(self.evaluate)

    # ── state ────────────────────────────────────────────────────────────
    @property
    def state(self) -> AutoUpdateState:
        return self._state

    def alive(self) -> bool:
        return not self._closed and isValid(self) and self._controller.alive()

    def _set(self, phase: str, detail: str = "", *, target: str | None = None) -> None:
        state = AutoUpdateState(phase, self._state.target if target is None else target, detail[:2048])
        if state != self._state:
            self._state = state
            self.state_changed.emit(state)

    def _notice(self, title: str, text: str, review: Callable[[], None], label: str) -> None:
        self._notifications.upsert(NOTICE_KEY, title, text, review, review_label=label,
                                   dismiss=lambda: self._notifications.remove(NOTICE_KEY))

    def _forget(self) -> None:
        self._timer.stop()
        self._candidate = self._preview = None
        self._serial = -1
        self._failures = 0
        self._manual_review = False
        self._ready_notice = ""
        self._automatic_request = False
        self._gate.clear()

    def _reset(self, detail: str = "") -> None:
        self._forget()
        self._notifications.remove(NOTICE_KEY)
        self._set("idle", detail, target="")

    # ── phase 1: a newer revision was observed ───────────────────────────
    def offer(self, report) -> bool:
        """Take over an available source update; False keeps the usual notice."""
        controller = self._controller
        if (not self.alive() or not controller.automatic_updates()
                or getattr(report, "source_status", "") != "different"):
            return False
        target = report.remote_revision
        phase = self._state.phase
        if target == self._state.target:
            if phase in _ACTIVE:
                return True
            if phase == "retry" and self._candidate is not None:
                # A fresh metadata check must not reset the retry budget or
                # download another copy of a candidate we already own.
                self.evaluate()
                return True
            if phase == "held":
                # An explicit Check now may still use the reviewed manual flow.
                return not controller.manual_report(report)
        elif phase in {"installing", "queueing", "queued"} or self._prompting:
            return True  # An approved handoff is settling; never start another.
        if not controller.download_source_candidate(target, automatic=True):
            return False
        self._forget()
        self._notifications.remove("update-available")
        self._notifications.remove(NOTICE_KEY)
        self._set("downloading", f"Downloading Angerona {policy.short_revision(target)} from GitHub",
                  target=target)
        return True

    def source_current(self) -> None:
        """A fresh matching base invalidates a stale unsubmitted offer."""
        if self._state.phase in {"installing", "queueing", "queued", "idle"} or self._prompting:
            return
        if self._controller.activation_pending(self._serial):
            self._controller.decline_activation(self._serial)
        self._reset()

    # ── phase 2: the isolated candidate is prepared ──────────────────────
    def candidate(self, value) -> bool:
        """Consume an automatic preparation result; never shows a dialog."""
        if type(value) is not dict or value.get("automatic") is not True:
            return False
        if (not self.alive() or self._state.phase != "downloading"
                or value.get("target") != self._state.target):
            return True  # A superseded background result needs no report.
        result = value.get("result")
        if value.get("ok") is True and result is not None:
            self._candidate = SimpleNamespace(stage_id=result.stage_id,
                                              manifest_sha256=result.manifest_sha256)
            self._start_review()
            return True
        reason = str(value.get("error", "Preparation failed."))[:2048]
        if value.get("retry") is True:
            self._set("retry", reason)
            return True
        if result is not None:
            reason += (f"\n\nConflicts: {policy.conflict_count(result)}"
                       f"\nPreserved local changes: {getattr(result, 'preserved_changes', 0)}"
                       f"\nCandidate: {getattr(result, 'stage_id', '')}"
                       "\n\nResolve the conflicts with tools/check_github_updates.py "
                       "(--resolve / --choose), then use Check GitHub now.")
        self._hold(reason)
        return True

    def _start_review(self) -> None:
        if self._candidate is not None and self._controller.review_source_candidate(self._candidate):
            self._serial = self._controller.activation_serial
            self._preview = None
            self._set("reviewing", "Verifying the downloaded update")
        else:
            self._manual_review = False
            self._hold("Verification could not start. Close other update dialogs and try again.")

    # ── phase 3: the immutable plan was verified ─────────────────────────
    def activation(self, preview) -> bool:
        """Take a verified plan the pilot asked for; False shows the question."""
        if (self._prompting or not self.alive() or self._state.phase != "reviewing"
                or type(preview) is not dict or preview.get("serial") != self._serial):
            return False
        if preview.get("target_revision") != self._state.target:
            self._hold("The verified revision differs from the requested update. Check GitHub again.")
            return True
        self._preview = dict(preview)
        manual, self._manual_review = self._manual_review, False
        if preview.get("supervised") is not True:
            self._timer.stop()
            if not self.can_queue:
                self._set("unsupervised", MANUAL_INSTALL)
                self._notice("Angerona update prepared", MANUAL_INSTALL, self.update_now, "Details")
                if manual:
                    self.update_now()
                return True
            self._set("unsupervised", "Prepared; applying it needs Angerona's canonical launcher.")
            self._notice(
                "Angerona update prepared",
                f"Angerona {self._state.label} is downloaded and verified. This launch has no verified "
                "external update controller, so it cannot be applied automatically. Start Angerona from "
                "its canonical launcher, or queue the update for confirmation on the next canonical launch.",
                self.update_now, "Queue update")
        else:
            self._set("ready", "Downloaded and verified.")
            self._timer.start()
        if manual:
            self.update_now()
        else:
            self.evaluate()
        return True

    def held(self, reason) -> bool:
        """Take a held review of the pilot's own candidate."""
        if (not self.alive() or self._state.phase != "reviewing"
                or self._controller.activation_serial != self._serial):
            return False
        self._hold(str(reason)[:2048])
        return True

    def _hold(self, reason: str) -> None:
        self._timer.stop()
        self._manual_review = False
        self._set("held", reason)
        text = (f"Automatic update to Angerona {self._state.label} is held; the running installation "
                f"is unchanged.\n\n{reason}")
        self._notice("Angerona update needs your review", text,
                     lambda: self._explain("Automatic update held", text), "Details")

    # ── phase 4: a safe moment ───────────────────────────────────────────
    def evaluate(self) -> None:
        """One look at whether to request installation now; cheap and idempotent."""
        if not self.alive() or self._stopping():
            self._timer.stop()
            return
        if self._prompting:
            return
        controller, phase = self._controller, self._state.phase
        if phase in {"ready", "waiting"}:
            if not controller.activation_pending(self._serial):
                # Another review replaced this consent. The next check offers
                # the same recorded candidate again; nothing is re-downloaded.
                self._reset("The prepared update was replaced by another review.")
                return
            decision = self._gate.decide(enabled=controller.automatic_install(),
                                         staged=self._state.target, busy=self._busy(),
                                         now=self._clock())
            if decision.install:
                self._install()
            elif decision.action == "wait":
                self._set("waiting", decision.reason)
            else:
                # Automatic install is off: say so once and stop polling. A
                # dismissed notice stays dismissed; Update Now stays available.
                self._timer.stop()
                if phase != "ready" or self._ready_notice != self._state.target:
                    self._ready_notice = self._state.target
                    self._notice(
                        "Angerona update ready",
                        f"Angerona {self._state.label} is downloaded and verified. Update Now applies it "
                        "and restarts Angerona after a normal STOP.",
                        self.update_now, "Update Now")
                self._set("ready", "Downloaded and verified.")
        elif phase == "installing":
            if not controller.activation_pending(self._serial):
                self.approval_result(self._serial, "held", "Source approval was held. No restart was requested.")
        elif phase == "retry" and self._candidate is not None:
            retry_at = self._gate.retry_at(self._state.target)
            now = self._clock()
            if controller.automatic_install() and retry_at is not None and now >= retry_at:
                self._start_review()
        else:
            self._timer.stop()

    def _install(self) -> None:
        label = self._state.label
        self._automatic_request = True
        self._notice(
            "Requesting automatic installation",
            f"Recording approval for Angerona {label}. Installation and restart require a normal STOP. "
            f"Settings, local edits and data are preserved. {_SETTINGS}",
            lambda: None, "OK")
        if not self._controller.approve_activation(self._serial, accepted=True):
            self._install_failed("Source approval admission is held.")
            return
        self._set("installing", f"Recording approval for Angerona {label}.")

    def approval_result(self, serial: int, status: str, reason: str) -> bool:
        """Display the writer's actual result for this approval generation."""
        if (not self.alive() or serial != self._serial
                or self._state.phase not in {"installing", "queueing"}):
            return False
        if status == "queued" and self._state.phase == "queueing":
            self._timer.stop()
            self._notifications.remove(NOTICE_KEY)
            self._set("queued", reason)
        elif status == "held":
            if self._automatic_request and self._controller.automatic_install():
                self._install_failed(reason)
            else:
                self._hold(reason)
        else:
            return False
        return True

    def _install_failed(self, reason: str) -> None:
        label = self._state.label
        self._failures += 1
        self._gate.record_failure(self._state.target, self._clock())
        if self._failures >= MAX_INSTALL_ATTEMPTS:
            self._hold(f"The automatic install of Angerona {label} didn't start: {reason} "
                       "Use Update Now to retry.")
            return
        text = (f"The automatic install of Angerona {label} didn't start: {reason} "
                "Automatic install will retry after 30 minutes. You can also use Update Now.")
        self._set("retry", text)
        self._timer.start()
        self._notice("Angerona update not installed", text, self.update_now, "Update Now")

    # ── operator controls ────────────────────────────────────────────────
    def update_now(self) -> bool:
        """Ask the existing explicit question for the prepared update."""
        if not self.alive() or self._prompting:
            return False
        phase = self._state.phase
        if phase in _STAGED and self._preview is not None and self._controller.activation_pending(self._serial):
            if phase == "unsupervised" and not self.can_queue:
                self._explain("Angerona update prepared", f"Verified revision {self._state.target}\n\n{MANUAL_INSTALL}")
                return True
            self._prompting = True
            try:
                admitted = self._confirm(dict(self._preview))
            finally:
                self._prompting = False
            if not self.alive():
                return False
            self._automatic_request = False
            if not self._controller.activation_pending(self._serial):
                self._reset("The prepared update was declined; it is offered again at the next check.")
            elif admitted is not True:
                self._hold("Approval did not start. Check the update again before continuing.")
            elif phase == "unsupervised":
                self._set("queueing", "Saving the request for confirmation on the next canonical launch.")
            else:
                self._set("installing", f"Recording approval for Angerona {self._state.label}.")
                self._timer.start()
            return True
        if self._candidate is not None and phase in {"retry", "held", "ready", "waiting", "unsupervised"}:
            self._manual_review = True
            self._start_review()
            return self._state.phase == "reviewing"
        return False

    def preferences_changed(self) -> None:
        """Apply a saved opt-in or opt-out at once."""
        if not self.alive():
            return
        if not self._controller.automatic_updates():
            if self._state.phase not in {"installing", "queueing", "queued"}:
                self._reset()
            return
        if self._state.phase in {"ready", "waiting"}:
            self._timer.start()
            self.evaluate()

    def close(self, *_args) -> None:
        if self._closed:
            return
        self._closed = True
        if isValid(self._timer):
            self._timer.stop()

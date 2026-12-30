"""Real Qt controls, controller workers and STOP decisions with inert I/O."""
from __future__ import annotations

from types import SimpleNamespace

import pytest
from PySide6.QtGui import QAction
from PySide6.QtWidgets import QApplication, QMainWindow, QMessageBox, QWidget
from shiboken6 import delete

from angerona.core import source_activation as activation
from angerona.gui import shutdown_retirement, update_controller as updates
from angerona.gui.auto_update_pilot import AutoUpdatePilot
from angerona.gui.main_window import MainWindow, _release_source_activation_handoff
from angerona.gui.notification_inbox import NotificationInbox
from angerona.gui.update_control import UpdateControl
from angerona.gui.update_emblem import UpdateEmblem
from test_auto_update_pilot import report, staged, until
from test_source_update_activation_ui import install_review


class Window(QMainWindow):
    _auto_update_busy = MainWindow._auto_update_busy
    _on_daily_update_report = MainWindow._on_daily_update_report
    _review_update_notice = MainWindow._review_update_notice
    _on_source_activation_ready = MainWindow._on_source_activation_ready
    _on_source_activation_requested = MainWindow._on_source_activation_requested
    _on_source_candidate_ready = MainWindow._on_source_candidate_ready
    _update_now = MainWindow._update_now

    def _header_attention(self, action, text):
        self.attention = text

    def _update_message(self, title, text, *, question=False):
        self.messages.append((title, text, question))
        return self.yes and question

    def _on_update_status(self, text):
        self.status = text

    def _terminate(self):
        self._termination_preparing = True


@pytest.fixture
def gui(monkeypatch, tmp_path):
    app = QApplication.instance() or QApplication([])
    win = Window()
    win.messages, win.yes, win._update_prompt_revision = [], False, ""
    win._notifications = NotificationInbox(win)
    win.config = SimpleNamespace(data_dir=tmp_path / "data", github_daily_check_enabled=True,
                                 github_auto_update_enabled=False, github_auto_install_enabled=False)
    root = tmp_path / "checkout"
    c = win._update_controller = updates.UpdateController(win.config, root, win)
    for timer in (c._initial, c._timer, c._activation_initial):
        timer.stop()
    win._update_emblem = badge = UpdateEmblem(win, always_visible=True)
    win._check_update_action, win._update_now_action = QAction(win), QAction(win)
    win._update_now_action.triggered.connect(win._update_now)
    win._check_update_action.triggered.connect(c.check_now)
    c.update_available.connect(win._on_daily_update_report)
    c.candidate_ready.connect(win._on_source_candidate_ready)
    c.activation_ready.connect(win._on_source_activation_ready)
    c.activation_request_ready.connect(win._on_source_activation_requested)
    pilot = win._auto_update_pilot = AutoUpdatePilot(c, win._notifications, busy=win._auto_update_busy,
        confirm=win._on_source_activation_ready, explain=win._update_message, stopping=lambda: False, parent=win)
    control = win._update_control = UpdateControl(win)
    obj = SimpleNamespace(app=app, window=win, config=win.config, controller=c, root=root, pilot=pilot,
        badge=badge, control=control, seen=[], checks=[], approvals=[], questions=[], answer=QMessageBox.No,
        result=report("2" * 40), wait=lambda phase: until(app, lambda: badge.phase == phase))
    original = badge.set_phase

    def show(phase, detail=""):
        obj.seen.append(phase)
        original(phase, detail)

    def check(*args, force):
        obj.checks.append(force)
        return obj.result

    def approve(state, identity, plan, ctx, **kwargs):
        obj.approvals.append(identity)
        return {"status": "requested", "activation_id": identity, "plan_sha256": plan, "request_sha256": "f" * 64}

    def answer(box):
        # macOS returns an empty native dialog title. Inspect the actual
        # question, revision and default decision on every platform.
        obj.questions.append((box.objectName(), box.text(), box.defaultButton() == box.button(QMessageBox.No)))
        return obj.answer

    monkeypatch.setattr(badge, "set_phase", show)
    monkeypatch.setattr(QMessageBox, "exec", answer)
    monkeypatch.setattr(updates, "check_installed_updates", check)
    monkeypatch.setattr(updates, "prepare_source_update", lambda *a, **kw: staged())
    monkeypatch.setattr(updates.auto_policy, "prepare_automatic_candidate",
                        lambda *a, **kw: {"ok": True, "result": staged()})
    install_review(monkeypatch, obj)
    monkeypatch.setattr(activation, "approve_source_activation", approve)
    monkeypatch.setattr(activation, "cancel_source_activation_approval", lambda *a, **kw: True)
    try:
        yield obj
    finally:
        pilot.close()
        c.close()
        until(app, lambda: all(not thread.is_alive() for thread in c.owned_workers()))
        delete(win)


def test_manual_offer_can_be_reopened_then_declined_and_rechecked(gui):
    g = gui
    g.controller.check_daily()
    g.wait("available")
    assert not g.window.messages and g.window._update_now_action.isEnabled()
    g.badge.click()
    assert g.window.messages[-1][2] and not g.questions
    g.window.yes = True
    g.window._update_now_action.trigger()
    g.wait("idle")
    assert "downloading" in g.seen and "reviewing" in g.seen
    assert len(g.questions) == 1 and not g.approvals
    name, question, defaults_no = g.questions[0]
    assert name == "SourceActivationConfirmation" and defaults_no
    assert question.startswith("Apply the reviewed source update and restart Angerona?")
    assert f"Target: {g.result.remote_revision}" in question
    assert "installing" not in g.seen
    g.result = report(source="same")
    g.badge.click()
    g.badge.click()
    g.wait("current")
    assert g.checks == [False, True] and not g.window._update_now_action.isEnabled()
    g.result = report(source="unknown")
    g.window._check_update_action.trigger()
    g.wait("unavailable")
    assert g.checks == [False, True, True]


@pytest.mark.parametrize("accepted", [False, True])
def test_automatic_handoff_requires_idle_then_authorized_stop(gui, monkeypatch, accepted):
    g, w = gui, gui.window
    g.config.github_auto_update_enabled = g.config.github_auto_install_enabled = True
    w._settings_dialog = QWidget(w)
    w.show()
    w._settings_dialog.show()
    g.controller.check_daily()
    g.wait("waiting")
    assert "Settings" in g.control.detail and not g.approvals
    w._settings_dialog.hide()
    w._ugcap_workspace_locked = True
    g.pilot.evaluate()
    assert "workspace" in g.control.detail and not g.approvals
    w._ugcap_workspace_locked = False
    g.pilot.evaluate()
    assert g.badge.phase == "approving"
    g.wait("installing")
    assert g.approvals == ["a" * 32] and not g.questions and not w.messages
    assert "restarting" not in g.seen and w._termination_preparing
    w._termination_preparing = False
    if not accepted:
        _release_source_activation_handoff(w)
        assert w._source_activation_stop_binding is None
        assert g.badge.phase == "retry" and "restarting" not in g.seen
        g.controller.check_daily()
        until(g.app, lambda: len(g.checks) == 2 and not g.controller._check.busy)
        assert g.badge.phase == "retry" and len(g.approvals) == 1
        return
    bindings = []
    monkeypatch.setattr(shutdown_retirement, "ShutdownRetirement",
        lambda owner, **kw: SimpleNamespace(start=lambda: bindings.append(kw["activation_binding"])))
    for name in ("_shutdown_critical", "_hold_shutdown_views", "_retained_shutdown_workers",
                 "_retained_shutdown_custody", "_operator_stop_cleanup", "_operator_stop_finish",
                 "_operator_stop_progress"):
        setattr(w, name, lambda: None)
    MainWindow._complete_prepared_stop(w)
    assert g.badge.phase == "restarting" and bindings[0]["activation_id"] == g.approvals[0]


@pytest.mark.parametrize("phase", ["held", "queued", "unsupervised"])
def test_queue_state_requires_durable_writer_ack_and_supported_launcher(gui, monkeypatch, phase):
    g = gui
    install_review(monkeypatch, g, supervised=False)
    g.config.github_auto_update_enabled = True
    g.pilot.can_queue = phase != "unsupervised"
    proposals = []

    def queue(state, identity, plan, **kw):
        proposals.append(identity)
        if phase == "held":
            raise activation.SourceActivationError("Review was held.")
        return {"status": "queued-reconfirm", "activation_id": identity, "plan_sha256": plan}

    monkeypatch.setattr(activation, "queue_source_activation_proposal", queue)
    g.controller.check_daily()
    g.wait("unsupervised")
    g.answer = QMessageBox.Yes
    g.badge.click()
    if phase == "unsupervised":
        assert "macOS" in g.window.messages[-1][1] and not g.questions and not proposals
    else:
        assert g.badge.phase == "queueing"
        assert len(g.questions) == 1 and g.questions[0][2]
        assert g.questions[0][1].startswith("Queue this reviewed source update for confirmation")
        g.wait(phase)
        assert len(proposals) == 1 and ("queued" in g.seen) == (phase == "queued")
    assert not g.approvals and "installing" not in g.seen


def test_current_revision_retires_the_old_review(gui):
    gui.config.github_auto_update_enabled = True
    gui.controller.check_daily()
    gui.wait("ready")
    serial = gui.controller.activation_serial
    gui.result = report(source="same")
    gui.controller.check_daily()
    gui.wait("current")
    assert not gui.controller.activation_pending(serial) and not gui.pilot.update_now()
    assert not gui.questions and not gui.approvals


def test_check_reader_failure_does_not_claim_running_version_is_current(gui, monkeypatch):
    def failed(*args, **kwargs):
        raise OSError("offline")

    monkeypatch.setattr(updates, "check_installed_updates", failed)
    gui.badge.click()
    gui.wait("unavailable")
    assert "current" not in gui.seen and gui.window._check_update_action.isEnabled()


def test_title_wraps_on_narrow_screens_and_recenters_when_space_returns():
    from PySide6.QtWidgets import QLabel
    from angerona.gui.update_control import UpdateTitle

    app = QApplication.instance() or QApplication([])
    title = UpdateTitle(QLabel("ANGERONA"))
    title.badge.set_phase("held")
    try:
        title.resize(title.badge.width() + 12, 100)
        title.show()
        for width, stacked in [(title.badge.width() + 12, True), (1100, False)]:
            title.resize(width, 100)
            for _ in range(3):
                app.processEvents()
            brand, badge = title.brand.geometry(), title.badge.geometry()
            assert not brand.intersects(badge)
            assert (brand.top() > badge.bottom()) == stacked
            assert abs(title.rect().center().x() - brand.center().x()) <= 1
    finally:
        delete(title)

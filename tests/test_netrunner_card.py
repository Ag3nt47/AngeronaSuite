"""Netrunner message card: clock-driven reveal, folding and hover intent."""

from __future__ import annotations

from types import SimpleNamespace

import pytest
from PySide6.QtCore import QEvent, QPointF
from PySide6.QtGui import QEnterEvent
from PySide6.QtWidgets import QApplication, QListWidget, QPlainTextEdit, QVBoxLayout, QWidget

from angerona.core.background_pacing import get_pacing_controller
from angerona.gui import netrunner_card as card_module
from angerona.gui.netrunner_card import (
    BOX_MS, CONTENT_START_MS, HOVER_CLOSE_MS, HOVER_OPEN_MS, LINE_MS, MAX_WRITING_FRAMES,
    REVEAL_ACTIVE_MS, WRITING_STEP_MS, HoverIntent, NetrunnerCard, ease_out, reveal_frame,
    writing_ms, writing_step, written_length,
)
from angerona.gui.notification_inbox import NotificationInbox


TEXT = "Angerona downloaded and verified an update.\n\nChoose Update Now to review it."


def test_writing_finishes_any_message_within_the_frame_budget():
    assert writing_step(0) == writing_step(1) == writing_step(MAX_WRITING_FRAMES) == 1
    for length in (1, 17, 18, 19, 400, 12_000):
        step = writing_step(length)
        assert step * MAX_WRITING_FRAMES >= length
        assert writing_ms(length) <= MAX_WRITING_FRAMES * WRITING_STEP_MS
        assert written_length(length, 0) == min(length, step)
        assert written_length(length, writing_ms(length)) == length
    assert written_length(400, -1) == written_length(0, 500) == 0
    assert written_length(400, float("nan")) == 0


def test_a_late_frame_writes_everything_it_missed():
    length = 360
    on_time = written_length(length, WRITING_STEP_MS * 3)
    assert on_time == 4 * writing_step(length)
    # A stalled timer that fires once, late, lands exactly where the clock is.
    assert written_length(length, WRITING_STEP_MS * 9.4) == 10 * writing_step(length)
    assert written_length(length, 60_000) == length


def test_reveal_runs_line_then_box_then_writing_and_always_ends():
    assert CONTENT_START_MS == LINE_MS + BOX_MS == 800
    start = reveal_frame(0, 200)
    assert (start.line, start.box, start.written, start.done) == (0.0, 0.0, 0, False)
    mid_line = reveal_frame(LINE_MS / 2, 200)
    assert 0.5 < mid_line.line < 1.0 and mid_line.box == 0.0 and mid_line.written == 0
    mid_box = reveal_frame(LINE_MS + BOX_MS / 2, 200)
    assert mid_box.line == 1.0 and 0.5 < mid_box.box < 1.0 and mid_box.written == 0
    writing = reveal_frame(CONTENT_START_MS + WRITING_STEP_MS * 2, 200)
    assert writing.box == 1.0 and 0 < writing.written < 200 and not writing.done
    done = reveal_frame(CONTENT_START_MS + writing_ms(200), 200)
    assert done == reveal_frame(REVEAL_ACTIVE_MS * 5, 200)
    assert done.done and done.written == 200
    assert reveal_frame(CONTENT_START_MS, 0).done
    assert not reveal_frame(float("nan"), 10).done
    assert ease_out(-1) == ease_out(float("nan")) == 0.0 and ease_out(7) == 1.0


def test_hover_opens_after_a_rest_closes_after_leaving_and_a_click_pins():
    intent = HoverIntent()
    assert not intent.is_open
    assert intent.enter(10.0) == HOVER_OPEN_MS
    assert not intent.due(10.1) and not intent.is_open      # swept across: too early
    assert intent.due(10.0 + HOVER_OPEN_MS / 1000) and intent.is_open
    assert intent.enter(11.0) is None                      # already open
    assert intent.leave(12.0) == HOVER_CLOSE_MS
    assert intent.enter(12.1) is None and not intent.due(13.0)   # came back in time
    assert intent.is_open
    intent.leave(14.0)
    assert intent.due(14.0 + HOVER_CLOSE_MS / 1000) and not intent.is_open

    intent.enter(20.0)
    assert intent.leave(20.1) is None and not intent.due(21.0)   # left before it opened
    assert not intent.is_open

    intent.enter(30.0)
    intent.due(31.0)
    assert not intent.activate() and intent.pinned and intent.is_open   # click keeps it open
    assert intent.leave(32.0) is None and not intent.due(40.0) and intent.is_open
    assert intent.activate() and not intent.is_open                     # second click folds
    assert intent.activate() and intent.pinned


def test_another_card_taking_the_hover_slot_closes_only_a_hover_opened_card():
    hovered, pinned = HoverIntent(), HoverIntent()
    hovered.enter(0.0)
    hovered.due(1.0)
    pinned.activate()
    assert hovered.release() and not hovered.is_open
    assert not pinned.release() and pinned.is_open


@pytest.fixture(autouse=True)
def os_animations(monkeypatch):
    """Pin the operating system's animation preference, which CI runners turn off."""
    from angerona.gui import header_controls

    state = [True]
    monkeypatch.delenv("ANGERONA_REDUCE_MOTION", raising=False)
    monkeypatch.setattr(header_controls, "_windows_client_animations_enabled", lambda: state[0])
    return state


@pytest.fixture
def stage():
    app = QApplication.instance() or QApplication([])
    get_pacing_controller().set_chill_active(False)
    host = QWidget()
    host.config = SimpleNamespace(ui_motion_enabled=True)
    layout = QVBoxLayout(host)
    listing = QListWidget(host)
    layout.addWidget(listing, 1)
    now = [100.0]
    card = NetrunnerCard(host, title="Update ready", clock=lambda: now[0])
    body = QPlainTextEdit(card)
    body.setReadOnly(True)
    body.setPlainText(TEXT)
    card.set_body(body)
    layout.addWidget(card, 1)
    host.resize(520, 420)
    host.show()
    app.processEvents()
    try:
        yield SimpleNamespace(app=app, host=host, card=card, body=body, now=now)
    finally:
        get_pacing_controller().set_chill_active(False)
        host.close()
        host.deleteLater()
        app.sendPostedEvents(host, QEvent.DeferredDelete)


def advance(stage, milliseconds):
    stage.now[0] += milliseconds / 1000.0
    stage.card._advance()
    stage.app.processEvents()


def test_reveal_clips_painting_only_and_never_edits_or_resizes_the_body(stage):
    card, body = stage.card, stage.body
    edits = []
    body.textChanged.connect(lambda: edits.append(body.toPlainText()))
    geometry = body.geometry()
    card.reveal()
    assert card.animating() and card._frames.isActive()
    assert body.toPlainText() == TEXT                  # complete at the first frame
    holder = card._holder
    assert holder.mask().boundingRect().height() <= 1  # box still closed
    advance(stage, LINE_MS + BOX_MS / 2)
    half = holder.mask().boundingRect().height()
    assert 1 < half < holder.height()
    advance(stage, BOX_MS / 2 + WRITING_STEP_MS)
    writing = holder.mask()
    assert writing.boundingRect().height() == holder.height()
    assert writing != holder.rect()                    # unwritten text still clipped
    advance(stage, REVEAL_ACTIVE_MS)
    assert not card.animating() and holder.mask().isEmpty()
    assert not card._frames.isActive() and not card._deadline.isActive()
    assert edits == [] and body.geometry() == geometry and body.toPlainText() == TEXT


def test_reduced_motion_chill_and_hidden_windows_show_the_final_state_at_once(
        stage, monkeypatch, os_animations):
    card = stage.card
    stage.host.config.ui_motion_enabled = False
    card.reveal()
    assert not card.animating() and card._holder.mask().isEmpty()
    stage.host.config.ui_motion_enabled = True
    os_animations[0] = False                             # the system preference alone is enough
    card.reveal()
    assert not card.animating() and card._holder.mask().isEmpty()
    os_animations[0] = True
    monkeypatch.setenv("ANGERONA_REDUCE_MOTION", "1")
    card.reveal()
    assert not card.animating()
    monkeypatch.delenv("ANGERONA_REDUCE_MOTION")

    get_pacing_controller().set_chill_active(True)
    card.reveal()
    card.set_open(False)
    assert not card.animating() and not card.is_open() and card._holder.isHidden()
    card.set_open(True)
    assert not card.animating() and card.is_open() and not card._holder.isHidden()
    get_pacing_controller().set_chill_active(False)

    card.reveal()
    assert card.animating()
    stage.host.hide()                                   # hiding lands the reveal
    assert not card.animating() and card._holder.mask().isEmpty()
    card.reveal()
    assert not card.animating()


def test_the_deadline_lands_a_reveal_whose_frames_stopped_arriving(stage):
    card = stage.card
    card.reveal()
    card._frames.stop()                                 # e.g. Chill switched on mid-reveal
    assert card.animating() and card._deadline.isActive()
    card._deadline.timeout.emit()
    assert not card.animating() and card._holder.mask().isEmpty()


def test_folding_keeps_the_text_and_gives_the_room_back(stage):
    card, body = stage.card, stage.body
    opened = []
    card.open_changed.connect(opened.append)
    open_height = card.height()
    body_size = body.size()
    card._heading.click()
    assert not card.is_open() and card.animating() and opened == [False]
    advance(stage, card_module.EXPAND_MS / 2)
    assert card._folded_height() < card.maximumHeight() < open_height
    assert body.size() == body_size                     # covered, not squeezed or rewrapped
    advance(stage, card_module.EXPAND_MS)
    assert not card.animating() and card._holder.isHidden()
    assert card.height() == card._folded_height() < open_height
    assert body.toPlainText() == TEXT
    assert "folded" in card._heading.accessibleName()

    card._heading.click()
    advance(stage, card_module.EXPAND_MS * 2)
    assert card.is_open() and card.is_pinned() and opened == [False, True]
    assert not card._holder.isHidden() and card.height() == open_height
    assert body.size() == body_size


def test_a_folded_card_opens_on_hover_and_closes_again_unless_clicked(stage):
    card = stage.card
    card.set_open(False, animate=False)
    stage.app.processEvents()
    card.enterEvent(QEnterEvent(QPointF(4, 4), QPointF(4, 4), QPointF(4, 4)))
    assert card._hover.isActive() and card._hover.interval() == HOVER_OPEN_MS
    stage.now[0] += HOVER_OPEN_MS / 1000
    card._hover_due()
    assert card.is_open() and not card.is_pinned()
    advance(stage, card_module.EXPAND_MS * 2)
    card.leaveEvent(QEvent(QEvent.Leave))
    assert card._hover.interval() == HOVER_CLOSE_MS
    stage.now[0] += HOVER_CLOSE_MS / 1000
    card._hover_due()
    assert not card.is_open()
    advance(stage, card_module.EXPAND_MS * 2)

    card.enterEvent(QEnterEvent(QPointF(4, 4), QPointF(4, 4), QPointF(4, 4)))
    stage.now[0] += HOVER_OPEN_MS / 1000
    card._hover_due()
    card._heading.click()                               # "keep it open"
    assert card.is_open() and card.is_pinned()
    card.leaveEvent(QEvent(QEvent.Leave))
    assert not card._hover.isActive()


def test_inbox_reveals_a_newly_selected_message_but_not_a_repeated_delivery():
    app = QApplication.instance() or QApplication([])
    get_pacing_controller().set_chill_active(False)
    owner = QWidget()
    owner.config = SimpleNamespace(ui_motion_enabled=True)
    inbox = NotificationInbox(owner)
    try:
        inbox.upsert("update", "Update ready", TEXT, lambda: None)
        inbox.upsert("usb", "Removable media", "Waiting for PIN approval.", lambda: None)
        dialog = inbox.show()
        card = dialog.findChild(NetrunnerCard)
        details = dialog.findChild(QPlainTextEdit)
        assert details.toPlainText() == TEXT and card._heading.title() == "Update ready"
        app.processEvents()
        app.processEvents()
        assert card.animating()
        card._finish()
        inbox.upsert("update", "Update ready", TEXT, lambda: None)      # same notice again
        inbox.upsert("update", "Update ready", TEXT + " More.", lambda: None)   # edited in place
        assert not card.animating() and details.toPlainText() == TEXT + " More."
        dialog.findChild(QListWidget).setCurrentRow(1)
        assert card.animating() and card._heading.title() == "Removable media"
        assert details.toPlainText() == "Waiting for PIN approval."
        card._finish()
        inbox.remove("usb")
        inbox.remove("update")
        assert card._heading.title() == "No message selected" and not card.animating()
    finally:
        inbox.shutdown()
        owner.deleteLater()
        app.sendPostedEvents(owner, QEvent.DeferredDelete)

"""Render and activate the dashboard version control without any update service."""
from __future__ import annotations

import pytest
from PySide6.QtCore import Qt
from PySide6.QtGui import QFontMetrics
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QApplication, QHBoxLayout, QWidget
from shiboken6 import delete

from angerona import __version__
from angerona.gui import update_emblem
from angerona.gui.netrunner_tip import describe_at
from angerona.gui.theme import build_qss


@pytest.fixture
def badge():
    host = QWidget()
    host.resize(400, 60)
    pill = update_emblem.UpdateEmblem(host, always_visible=True)
    QHBoxLayout(host).addWidget(pill, 0, Qt.AlignLeft)
    host.show()
    QApplication.processEvents()
    try:
        yield pill
    finally:
        delete(host)


def test_version_is_visible_at_rest_and_activation_requires_an_enabled_button(badge):
    assert badge.isVisible() and badge.text() == f"v{__version__}"
    assert __version__ in badge.accessibleName()
    assert "Check GitHub" in badge.accessibleDescription()
    assert badge.focusPolicy() == Qt.StrongFocus and not badge._timer.isActive()
    clicks = []
    badge.clicked.connect(lambda: clicks.append(badge.phase))
    QTest.mouseClick(badge, Qt.LeftButton)
    QTest.keyClick(badge, Qt.Key_Return)
    QTest.keyClick(badge, Qt.Key_Space)
    QTest.mouseClick(badge, Qt.RightButton)
    badge.setEnabled(False)
    QTest.mouseClick(badge, Qt.LeftButton)
    QTest.keyClick(badge, Qt.Key_Return)
    assert clicks == ["idle"] * 3


@pytest.mark.parametrize("theme, scale", [("cyber", .75), ("slate", 1), ("crt", 1.35), ("light", 1)])
def test_live_captions_fit_with_the_running_version_in_every_phase(badge, theme, scale):
    qss = "QWidget {background:#f4f8fa;}" if theme == "light" else build_qss(theme, scale=scale)
    badge.window().setStyleSheet(qss)
    snapshots = set()
    for phase, caption in (
        ("checking", "Checking"), ("available", "New Update"),
        ("downloading", "Downloading"), ("reviewing", "Verifying"),
        ("ready", "Update ready"), ("waiting", "Waiting"),
        ("approving", "Approving"), ("installing", "Installing"),
        ("restarting", "Restarting"), ("current", "Up to date"),
        ("unsupervised", "Prepared"), ("queueing", "Queueing"),
        ("queued", "Queued"), ("retry", "Retry pending"), ("held", "Review needed"),
        ("unavailable", "Unavailable"), ("idle", ""),
    ):
        badge.set_phase(phase)
        QApplication.processEvents()
        assert badge.isVisible() and badge.phase == phase
        assert badge.text().startswith(f"v{__version__}") and caption in badge.text()
        assert caption in badge.accessibleName()
        metrics = QFontMetrics(badge._label_font)
        assert badge.width() >= metrics.horizontalAdvance(badge.text()) + 38
        assert badge.height() >= metrics.height() + 6
        assert badge.window().rect().contains(badge.geometry())
        image = badge.grab().toImage()
        assert not image.isNull()
        snapshots.add(bytes(image.constBits()))
    assert len(snapshots) == 17
    assert badge.isVisible() and not badge._timer.isActive()


def test_hover_and_accessibility_refresh_even_when_phase_is_unchanged(badge):
    badge.set_phase("held", "Review the first candidate")
    size = badge.size()
    detail = "Check <b>local changes</b> & try again."
    badge.set_phase("held", detail)
    owner, text, _ = describe_at(badge, badge.mapToGlobal(badge.rect().center()))
    assert owner is badge and __version__ in text and detail in text
    assert "first candidate" not in text and detail in badge.accessibleDescription()
    assert "&lt;b&gt;" in badge.toolTip() and "<b>" not in badge.toolTip()
    badge.set_phase("held", "x" * 20000)
    assert len(badge.accessibleDescription()) < 2200
    assert badge.size() == size and "xxx" not in badge.text()
    badge.set_phase("unknown")
    assert badge.isVisible() and badge.phase == "idle" and __version__ in badge.text()


def test_badge_suspends_animation_when_hidden_and_honors_reduced_motion(badge, monkeypatch):
    monkeypatch.setattr(update_emblem, "motion_allowed", lambda config: True)
    badge.set_phase("checking")
    assert badge._timer.isActive()
    badge.window().hide()
    assert not badge._timer.isActive()
    badge.window().show()
    assert badge._timer.isActive()
    badge.set_phase("ready")
    assert not badge._timer.isActive()
    monkeypatch.setattr(update_emblem, "motion_allowed", lambda config: False)
    badge.set_phase("downloading")
    assert "Downloading" in badge.text() and not badge._timer.isActive()


def test_wide_system_spaces_reserve_room_for_the_divider(badge):
    font = badge.font()
    font.setWordSpacing(14)
    badge.setFont(font)
    badge.set_phase("checking")
    QApplication.processEvents()
    metrics = QFontMetrics(badge._label_font)
    assert badge.width() >= metrics.horizontalAdvance(badge.text()) + 41
    assert badge.width() >= badge._version_width + badge._caption_width + 58


def test_each_state_has_a_distinct_glyph_even_without_text_or_motion(badge, monkeypatch):
    monkeypatch.setattr(update_emblem, "motion_allowed", lambda _config: False)
    seen = {}
    for phase in update_emblem._STATES:
        badge.set_phase(phase)
        QApplication.processEvents()
        # Only the fixed 14x14 glyph region. The caption, divider and
        # label width cannot distinguish states on behalf of the icon.
        image = badge.grab().toImage()
        scale = image.devicePixelRatio()
        icon = image.copy(round(9 * scale), round(image.height() / 2 - 7 * scale),
                          round(14 * scale), round(14 * scale))
        pixels = bytes(icon.constBits())
        assert pixels not in seen, (phase, seen.get(pixels))
        seen[pixels] = phase
    assert len(seen) == 17

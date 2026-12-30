"""Live theme changes on inert Qt windows, without starting the suite."""
from types import SimpleNamespace

import pytest
from PySide6.QtCore import QTimer
from PySide6.QtGui import QPalette
from PySide6.QtWidgets import QDialog, QMainWindow

from angerona.gui import main_window, setup_wizard
from angerona.gui.main_window import MainWindow
from angerona.gui.theme import THEMES, build_qss


class _ThemeOwner(QMainWindow):
    _qss = MainWindow._qss
    _refresh_theme_styles = MainWindow._refresh_theme_styles
    _compute_ui_scale = MainWindow._compute_ui_scale
    _maybe_rescale_ui = MainWindow._maybe_rescale_ui
    _apply_dashboard_display = MainWindow._apply_dashboard_display
    apply_theme = MainWindow.apply_theme
    _open_setup = MainWindow._open_setup
    _show_settings = MainWindow._show_settings


@pytest.fixture
def owner():
    window = _ThemeOwner()
    window.config = SimpleNamespace(theme="cyber", accent="", ui_scale_mode="fixed", ui_scale_fixed=1.0)
    window._resize_timer = QTimer(window)
    window._resize_timer.setSingleShot(True)
    window._update_controller = window.process_baseline = None
    window.setStyleSheet(window._qss())
    yield window
    window.deleteLater()


def test_setup_and_settings_share_live_theme_callback(owner, monkeypatch):
    def wizard(_config, *, apply_theme_fn, parent, **kwargs):
        dialog = QDialog(parent)
        dialog.apply = apply_theme_fn
        return dialog

    def settings(_config, _updates, callback, parent, **kwargs):
        return wizard(_config, apply_theme_fn=callback, parent=parent)

    monkeypatch.setattr(setup_wizard, "SetupWizard", wizard)
    monkeypatch.setattr(main_window, "SettingsDialog", settings)
    setup = owner._open_setup()
    preferences = owner._show_settings()
    for dialog, theme in ((setup, "glass"), (preferences, "retro84"), (setup, "netrunner")):
        owner.config.theme = theme
        dialog.apply(theme)
        assert owner.styleSheet() == preferences.styleSheet() == build_qss(theme)
        assert setup.palette().color(QPalette.Window).name() == THEMES[theme]["bg"]
        future = QDialog(owner)
        future.ensurePolished()
        assert future.palette().color(QPalette.Window).name() == THEMES[theme]["bg"]


def test_scale_then_theme_refresh_only_owned_copies(owner):
    cached = QDialog(owner)
    nested = QDialog(cached)
    custom = QDialog(owner)
    custom.setStyleSheet("QDialog { color: #abcdef; }")
    monitor, unrelated = QMainWindow(), QDialog()
    owner._holographic_orb = SimpleNamespace(_component_windows={"watchdog": monitor}, sync_config=lambda: None)
    original = owner.styleSheet()
    for window in (cached, nested, monitor, unrelated):
        window.setStyleSheet(original)
    try:
        owner.config.ui_scale_fixed = 1.25
        owner._maybe_rescale_ui()
        owner.config.accent = "#123456"
        owner.apply_theme("retro84")
        expected = build_qss("retro84", "#123456", scale=1.25)
        assert owner.styleSheet() == cached.styleSheet() == nested.styleSheet() == monitor.styleSheet() == expected
        assert custom.styleSheet() == "QDialog { color: #abcdef; }"
        assert unrelated.styleSheet() == original
        assert not cached.isVisible()
    finally:
        monitor.deleteLater()
        unrelated.deleteLater()

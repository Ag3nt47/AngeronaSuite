"""The optional orbital display can be selected and saved without changing workspace mode."""
import json

import pytest
from PySide6.QtWidgets import QDialog

from angerona.core import autostart
from angerona.core.config import Config
from angerona.gui.pages import SettingsDialog


def test_appearance_display_choice_persists_and_keeps_standard_as_default(tmp_path, monkeypatch):
    monkeypatch.setattr(autostart, "is_enabled", lambda: False)
    config = Config(data_dir=tmp_path, autostart_enabled=False)
    monkeypatch.setenv("ANGERONA_DATA", str(config.data_dir))
    dialog = SettingsDialog(config, lambda: None, lambda _: None)
    try:
        assert dialog._dashboard_display.currentData() == "standard"
        dialog._dashboard_display.setCurrentIndex(dialog._dashboard_display.findData("orbital"))
        dialog._save()
        assert dialog.result() == QDialog.Accepted
        assert config.dashboard_display == "orbital"
        assert config.dashboard_mode == "classic"
        assert json.loads(config.settings_path.read_text(encoding="utf-8"))["dashboard_display"] == "orbital"
    finally:
        dialog.close()
    loaded = Config.load()
    assert loaded is not config
    assert loaded.data_dir == config.data_dir
    assert loaded.dashboard_display == "orbital"
    assert loaded.dashboard_mode == "classic"
    reopened = SettingsDialog(loaded, lambda: None, lambda _: None)
    try:
        assert reopened._dashboard_display.currentData() == "orbital"
    finally:
        reopened.close()


@pytest.mark.parametrize("display", ["standard", "orbital"])
def test_display_setting_survives_a_fresh_config_load(tmp_path, monkeypatch, display):
    config = Config(data_dir=tmp_path, dashboard_display=display, dashboard_mode="flow")
    monkeypatch.setenv("ANGERONA_DATA", str(config.data_dir))
    config.save()

    loaded = Config.load()

    assert loaded.data_dir == config.data_dir
    assert loaded.dashboard_display == display
    assert loaded.dashboard_mode == "flow"


@pytest.mark.parametrize("display_fields", [{}, {"dashboard_display": "unsupported-view"}],
                         ids=["legacy-missing-field", "unsupported-value"])
def test_legacy_or_unsupported_display_falls_back_to_standard(tmp_path, monkeypatch, display_fields):
    config = Config(data_dir=tmp_path)
    monkeypatch.setenv("ANGERONA_DATA", str(config.data_dir))
    config.settings_path.write_text(
        json.dumps({"theme": "slate", "dashboard_mode": "flow", **display_fields}),
        encoding="utf-8",
    )

    loaded = Config.load()

    assert loaded.data_dir == config.data_dir
    assert loaded.dashboard_display == "standard"
    # Confirm that the settings file was loaded, not discarded wholesale.
    assert loaded.theme == "slate"
    assert loaded.dashboard_mode == "flow"


@pytest.mark.parametrize("key,label,background,accent,marker", [
    ("glass", "GlassOS", "#08101a", "#72aaff", "#314466"),
    ("retro84", "Retro '84", "#1a0b2e", "#ff2a85", "#00f5d4"),
    ("netrunner", "Netrunner", "#090b0e", "#00f0ff", "margin-right: 3px"),
])
def test_consilium_theme_round_trip(tmp_path, monkeypatch, key, label, background, accent, marker):
    from angerona.gui import theme
    from angerona.core.settings_catalog import resolve_setting

    monkeypatch.setattr(autostart, "is_enabled", lambda: False)
    monkeypatch.setattr(theme, "_native_high_contrast", lambda: False)
    monkeypatch.setenv("ANGERONA_DATA", str(tmp_path))
    cfg = Config(data_dir=tmp_path, autostart_enabled=False, accent="#44ccaa")
    applied = []
    dialog = SettingsDialog(cfg, lambda: None, applied.append)
    try:
        combo = dialog._theme_combo
        assert combo.currentData() == "cyber"
        i = combo.findData(key)
        assert i >= 0 and combo.itemText(i) == label
        assert not combo.itemIcon(i).isNull()
        assert resolve_setting(label)[1] == "theme"
        combo.setCurrentIndex(i)
        assert cfg.theme == "cyber" and not applied
        dialog._save()
        assert dialog.result() == QDialog.Accepted and applied == [key]
        assert json.loads(cfg.settings_path.read_text(encoding="utf-8"))["theme"] == key
    finally:
        dialog.close()
    loaded = Config.load()
    assert (loaded.theme, loaded.accent) == (key, "#44ccaa")
    reopened = SettingsDialog(loaded, lambda: None, applied.append)
    try:
        assert reopened._theme_combo.currentText() == label
        reopened._theme_combo.setCurrentIndex(0)
        reopened.reject()
        assert Config.load().theme == key
    finally:
        reopened.close()
    for scale in (.75, 1., 1.35):
        qss = theme.build_qss(key, scale=scale)
        assert all(token in qss for token in (background, accent, marker))
        assert "#dc2626" in qss and "#ef4444" in qss
        assert "#44ccaa" in theme.build_qss(key, accent=loaded.accent, scale=scale)

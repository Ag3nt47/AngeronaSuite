"""Offscreen Settings navigation with no live credentials, devices or actions."""
from __future__ import annotations

import copy

import pytest
from PySide6.QtCore import QPoint, QRect, Qt
from PySide6.QtGui import QKeySequence
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QApplication, QCheckBox, QGroupBox, QWidget

from angerona.core import provider_credentials
from angerona.core.config import Config
from angerona.core.menu_info import get_menu_info
from angerona.core.settings_catalog import AREAS
from angerona.gui.pages import SettingsDialog


@pytest.fixture
def stage(tmp_path, monkeypatch):
    calls = []
    monkeypatch.setenv("ANGERONA_REDUCE_MOTION", "1")
    monkeypatch.setattr("angerona.core.autostart.is_enabled", lambda: False)
    monkeypatch.setattr("angerona.core.usb_policy.usb_pin_configured", lambda: False)
    monkeypatch.setattr("angerona.core.secure_store.read_secret_values", lambda *_: {})
    monkeypatch.setattr("angerona.core.process_allowlist.entries", lambda *_: [])
    monkeypatch.setattr("angerona.core.sgx_guard.is_confidential_compute_active", lambda: False)
    monkeypatch.setattr("angerona.connectors.voice.Voice.list_input_devices", lambda: [])
    monkeypatch.setattr("angerona.connectors.voice.offline_model_status", lambda: (False, "Offline"))
    monkeypatch.setattr("angerona.connectors.hand_controls.HandControls.status", lambda *_: "Offline")
    monkeypatch.setattr("angerona.gui.watchdog_settings._cached_status", dict)
    monkeypatch.setattr("angerona.gui.ollama_status.OllamaStatusPanel",
                        lambda host, parent, **_: QWidget(parent))
    monkeypatch.setattr(provider_credentials, "provider_form_values", lambda: {
        item.provider_id: "" for item in provider_credentials.PROVIDER_CREDENTIALS
    })
    monkeypatch.setattr(SettingsDialog, "_refresh_enterprise_assessment", lambda self: None)
    monkeypatch.setattr(SettingsDialog, "_save", lambda self: calls.append("save"))
    config = Config(data_dir=tmp_path, ui_motion_enabled=False)
    before = copy.deepcopy(vars(config))
    dialog = SettingsDialog(config, lambda: calls.append("update"), lambda _: calls.append("theme"),
                            initial_tab=" SELF_test ")
    dialog.resize(800, 540)
    dialog.show()
    QApplication.processEvents()
    try:
        yield dialog, calls
    finally:
        dialog.close()
        dialog.deleteLater()
        assert vars(config) == before
        assert not config.settings_path.exists()


def current(dialog):
    return dialog.tabs.tabText(dialog.tabs.currentIndex())


def test_all_registered_scroll_targets_are_visible_in_their_owner_and_search_is_inert(stage):
    dialog, calls = stage
    assert current(dialog) == "Self-Test"
    assert not dialog._select_tab("integrat")
    assert current(dialog) == "Self-Test"
    assert {group[0] for area in AREAS for group in area.sections} == set(dialog._SEARCH_TARGETS)
    checks = {box: box.isChecked() for box in dialog.findChildren(QCheckBox)}
    dialog._settings_search.setFocus()
    for area in AREAS:
        assert get_menu_info("settings", area.title) is not None
        assert dialog._select_tab(area.key.upper())
        assert current(dialog) == area.title
        for group in area.sections:
            dialog._settings_search.setText(group[0])
            QApplication.processEvents()
            assert current(dialog) == area.title, group
            assert dialog._settings_search.hasFocus()
            control = getattr(dialog, dialog._SEARCH_TARGETS[group[0]])
            viewport = dialog.tabs.currentWidget().viewport()
            assert control.isVisible() and viewport.isAncestorOf(control), group
            rect = QRect(control.mapTo(viewport, QPoint()), control.size())
            if isinstance(control, QGroupBox):
                rect.setHeight(24)  # headings remain visible on tall storage groups
            assert rect.intersects(viewport.rect()), (group, rect, viewport.rect())
    assert all(box.isChecked() == value for box, value in checks.items())
    assert not calls


def test_find_accepts_enter_without_saving_staged_changes_or_opening_an_action(stage):
    dialog, calls = stage
    dialog._ollama_model.setText("staged-only")
    dialog._settings_search.setFocus()
    for term, destination in (("USB PIN", "System"), ("auto-install", "General"),
                              ("_save", "General"), ("cloud theme", "General"),
                              ("Information", "Information")):
        dialog._settings_search.setText(term)
        for key in (Qt.Key_Return, Qt.Key_Enter):
            QTest.keyClick(dialog._settings_search, key)
            assert current(dialog) == destination
            assert dialog.isVisible() and not calls
        assert bool(dialog._settings_match.text()) == (term in ("_save", "cloud theme"))
    dialog._info_search.setFocus()
    dialog._info_search.setText("microphone")
    for key in (Qt.Key_Return, Qt.Key_Enter):
        QTest.keyClick(dialog._info_search, key)
        assert current(dialog) == "Information" and not calls
    QTest.keySequence(dialog._info_search, QKeySequence(QKeySequence.StandardKey.Find))
    assert dialog._settings_search.hasFocus() and dialog._settings_search.hasSelectedText()
    dialog._settings_search.clear()
    assert not dialog._settings_match.text()
    assert dialog._ollama_model.text() == "staged-only"
    dialog._btn_save.setFocus()
    QTest.keyClick(dialog._btn_save, Qt.Key_Return)
    assert calls == ["save"]


def test_sorted_overview_enter_opens_only_the_selected_area(stage):
    dialog, calls = stage
    assert dialog._select_tab("Overview")
    table = dialog._settings_map
    table.sortItems(0, Qt.DescendingOrder)
    table.setCurrentCell(1, 2)
    table.setFocus()
    wanted = table.item(1, 0).text()
    QTest.keyClick(table, Qt.Key_Return)
    assert current(dialog) == wanted
    assert not calls


def test_overview_shares_width_between_purpose_and_privacy(stage):
    dialog, calls = stage
    assert dialog._select_tab("Overview")
    table = dialog._settings_map
    for width in (720, 800):
        dialog.resize(width, 540)
        QApplication.processEvents()
        assert min(table.columnWidth(1), table.columnWidth(2)) > 100
        assert abs(table.columnWidth(1) - table.columnWidth(2)) <= 1
        assert table.wordWrap() and table.accessibleName()
        for row in range(table.rowCount()):
            for column in (1, 2):
                cell = table.item(row, column)
                assert cell.text() and cell.toolTip()
    assert not calls

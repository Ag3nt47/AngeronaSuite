"""Inert Qt surfaces only. No manager, worker, approval or real clipboard."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from types import SimpleNamespace

import pytest
from PySide6.QtCore import Qt
from PySide6.QtGui import QPalette
from PySide6.QtTest import QTest
from PySide6.QtWidgets import (
    QApplication, QBoxLayout, QDialog, QLineEdit, QPushButton, QTabWidget,
    QVBoxLayout, QWidget,
)

from angerona.core.menu_info import MenuInfoTopic
from angerona.gui import context_info, theme
from angerona.gui.dashboard_sections import DashboardDisclosure


@pytest.fixture
def shell():
    app = QApplication.instance() or QApplication([])
    dialog = QDialog()
    QVBoxLayout(dialog)
    try:
        yield dialog
    finally:
        dialog.close()
        dialog.deleteLater()
        app.processEvents()


def _settle():
    for _ in range(4):
        QApplication.processEvents()


@pytest.mark.parametrize("name", theme.THEMES)
@pytest.mark.parametrize("scale", [.75, 1., 1.35])
def test_keyboard_focus_selection_and_disabled_actions(shell, name, scale):
    shell.setStyleSheet(theme.build_qss(name, accent="#010203", scale=scale))
    editor = QLineEdit("Review")
    action = QPushButton("Inspect")
    held = QPushButton("Unavailable")
    held.setObjectName("Primary")
    held.setEnabled(False)
    tabs = QTabWidget()
    for label in ("Overview", "Details", "Info"):
        tabs.addTab(QWidget(), label)
    for widget in (editor, action, held, tabs):
        shell.layout().addWidget(widget)
    shell.show()
    shell.activateWindow()
    editor.setFocus(Qt.TabFocusReason)
    _settle()
    assert editor.font().pixelSize() >= 11
    palette = editor.palette()
    assert theme._contrast(palette.highlightedText().color().name(),
                           palette.highlight().color().name()) >= 4.5
    assert held.palette().color(QPalette.Disabled, QPalette.ButtonText).name() == theme.THEMES[name]["dim"]
    original = action.grab().toImage()
    geometry = action.geometry()
    QTest.keyClick(editor, Qt.Key_Tab)
    _settle()
    assert action.hasFocus() and action.geometry() == geometry
    assert original != action.grab().toImage()
    QTest.keyClick(action, Qt.Key_Tab)
    assert tabs.tabBar().hasFocus() and not held.isEnabled()
    QTest.keyClick(tabs.tabBar(), Qt.Key_Right)
    assert tabs.currentIndex() == 1


@pytest.mark.parametrize("name", theme.THEMES)
def test_context_reader_reflows_and_restores_without_stale_actions(shell, name, monkeypatch):
    monkeypatch.setattr(context_info, "SourceSandboxWorkspace", lambda *_: SimpleNamespace(
        files=(), root="/synthetic/source", available=True,
    ))
    topic = MenuInfoTopic(
        "example", "Review", "Read the selected record.",
        (("A long example term " * 5, "A wrapped explanation " * 9),), (),
    )
    shell.setStyleSheet(theme.build_qss(name, scale=1.35))
    reader = context_info.ContextInfoTab("example")
    shell.layout().addWidget(reader)
    reader.set_topic(topic, animate=False)
    shell.show()
    for width, direction in ((465, QBoxLayout.TopToBottom), (1260, QBoxLayout.LeftToRight),
                             (465, QBoxLayout.TopToBottom)):
        shell.resize(width, 530)
        _settle()
        assert reader._scroll.horizontalScrollBar().maximum() == 0
        assert reader._buttons.direction() == direction
        assert reader.meanings.columnWidth(1) >= reader.meanings.columnWidth(0)
        for button in (reader.open_sandbox, reader.reset_sandbox, reader.copy_paths):
            assert button.width() >= button.sizeHint().width()
    assert reader.meanings.accessibleName() and "Enter" in reader.paths.accessibleDescription()
    assert reader.sandbox_status.textFormat() == Qt.PlainText
    reader.set_topic(None, animate=False)
    assert not reader.copy_paths.isEnabled() and not reader.sandbox_status.text()
    assert not reader.open_sandbox.isEnabled() and not reader.reset_sandbox.isEnabled()
    reader.set_topic(topic, animate=False)
    assert reader.open_sandbox.isEnabled() and reader.copy_paths.isEnabled()


def test_info_enter_stays_inside_table_and_never_runs_dialog_default(shell, monkeypatch):
    opened = []
    monkeypatch.setattr(context_info.ContextInfoTab, "_show_meaning_detail",
                        lambda _owner, row, col: opened.append((row, col)))
    reader = context_info.ContextInfoTab("example")
    default = QPushButton("Save")
    default.setDefault(True)
    default.clicked.connect(lambda: opened.append("save"))
    shell.layout().addWidget(reader)
    shell.layout().addWidget(default)
    shell.show()
    reader.meanings.setFocus()
    _settle()
    QTest.keyClick(reader.meanings, Qt.Key_Return)
    assert opened == []
    reader.meanings.setRowCount(2)
    reader.meanings.setCurrentCell(1, 0)
    QTest.keyClick(reader.meanings, Qt.Key_Return)
    assert opened == [(1, 0)]


def test_disclosure_keeps_ampersand_and_treats_summary_as_plain_text(shell):
    title = "Module health & activity"
    disclosure = DashboardDisclosure(title, QWidget(), "<b>Review</b>")
    shell.layout().addWidget(disclosure)
    assert disclosure.toggle.text() == "Module health && activity"
    assert title in disclosure.toggle.accessibleName()
    assert disclosure._summary.textFormat() == Qt.PlainText


def test_qss_defers_to_native_high_contrast_and_supports_headless_builders(shell, monkeypatch):
    with ThreadPoolExecutor(max_workers=1) as pool:
        assert pool.submit(theme.build_qss, "cyber").result(timeout=5)
    monkeypatch.setattr(theme, "_native_high_contrast", lambda: True)
    assert theme.build_qss("cyber", accent="#010203") == ""

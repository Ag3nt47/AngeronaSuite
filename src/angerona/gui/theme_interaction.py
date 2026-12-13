"""Reusable Qt hover glow and accessible descriptions for the Angerona theme."""
from __future__ import annotations

from html import escape

from PySide6.QtCore import QEvent, QObject, Qt
from PySide6.QtGui import QColor
from PySide6.QtWidgets import QGraphicsDropShadowEffect


def tooltip_text(description: str) -> str:
    """Render descriptions as text even when a filename contains markup."""
    return "<p>" + escape(description).replace("\n", "<br>") + "</p>"


def describe(widget, description: str):
    widget.setToolTip(tooltip_text(description))
    widget.setAccessibleDescription(description)
    return widget


class _HoverGlow(QObject):
    def __init__(self, widget, accent, radius):
        super().__init__(widget)
        self.effect = QGraphicsDropShadowEffect(widget)
        color = QColor(accent)
        color.setAlpha(125)
        self.effect.setColor(color)
        self.effect.setBlurRadius(radius)
        self.effect.setOffset(0, 0)
        self.effect.setEnabled(False)
        widget.setGraphicsEffect(self.effect)
        widget.setAttribute(Qt.WidgetAttribute.WA_Hover)
        widget.installEventFilter(self)

    def eventFilter(self, widget, event):  # noqa: N802 - Qt callback
        state = event.type()
        if state in (QEvent.Type.Enter, QEvent.Type.HoverEnter):
            self.effect.setEnabled(widget.isEnabled())
        elif state in (QEvent.Type.Leave, QEvent.Type.HoverLeave, QEvent.Type.Hide, QEvent.Type.EnabledChange):
            self.effect.setEnabled(False)
        return False


def bind_hover(widget, description: str = "", *, accent="#67dff4", radius=18):
    """Opt a widget into a glow without taking over an existing graphics effect."""
    if description:
        describe(widget, description)
    if widget.graphicsEffect() is None:
        widget._angerona_hover_glow = _HoverGlow(widget, accent, radius)
    return widget


def interaction_qss(accent="#67dff4") -> str:
    """Styles for native tooltip popups, menu rows, and hoverable editors."""
    return f"""
    QToolTip {{ color: #e5f5ff; background: #142737; border: 1px solid {accent};
               padding: 6px 8px; }}
    QComboBox:hover, QLineEdit:hover, QPlainTextEdit:hover, QTreeWidget:hover, QListWidget:hover {{
      border-color: {accent}; }}
    QComboBox::drop-down:hover {{ background: #204057; }}
    QComboBox QAbstractItemView::item:hover, QListWidget::item:hover, QTreeWidget::item:hover {{
      color: #e5f5ff; background: #1d3e54; }}
    QMenu::item:selected {{ color: #e5f5ff; background: #1d3e54; }}
    """

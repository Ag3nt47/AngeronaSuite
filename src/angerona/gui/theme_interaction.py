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
    QToolTip {{ color: #e5f5ff; background: #0c1826; border: 1px solid #1f6f86;
               border-top: 2px solid {accent}; padding: 6px 8px; }}
    QComboBox:hover, QLineEdit:hover, QPlainTextEdit:hover, QTreeWidget:hover, QListWidget:hover {{
      border-color: {accent}; }}
    QComboBox::drop-down:hover {{ background: #204057; }}
    QComboBox QAbstractItemView::item:hover, QListWidget::item:hover, QTreeWidget::item:hover {{
      color: #e5f5ff; background: #1d3e54; }}
    QMenu {{ background: #0c1826; color: #e5f5ff; border: 1px solid #1f6f86; border-top: 0;
            padding: 7px 0 5px 0; }}
    QMenu::item {{ padding: 6px 22px 6px 14px; border-left: 2px solid transparent; }}
    QMenu::item:selected {{ color: #e5f5ff; background: #12324a; border-left: 2px solid {accent}; }}
    QMenu::item:disabled {{ color: #6b8196; }}
    QMenu::separator {{ height: 1px; background: #1d3447; margin: 5px 10px; }}
    """


def _description_at(widget, point, scope):
    """Resolve viewport rows before looking up the enclosing control."""
    from angerona.gui.netrunner_tip import describe_at

    found = describe_at(widget, point, scope, labels=True)
    return None if found is None else found[:2]


def install_hover_descriptions(scope, *, everywhere=False, labels=True, config=None):
    """Show Netrunner hover descriptions in ``scope`` or its owned dialogs.

    ``everywhere`` covers every window of the application. ``labels`` also
    describes plain labels, rows and tabs by their own text.
    """
    from angerona.gui.netrunner_tip import install

    return install(scope, everywhere=everywhere, labels=labels, config=config)


def show_description(widget, text="", point=None, *, focus=False) -> None:
    """Describe ``widget`` now: the Netrunner bubble when installed, else Qt's tooltip.

    Hover needs no call where the bubble is installed; it follows the pointer
    by itself. ``focus`` presents the description for keyboard focus.
    """
    from angerona.gui.netrunner_tip import active_tips

    tips = active_tips()
    if tips is not None:
        if (focus or text or point is not None) and tips.present(widget, text, point, focus=focus):
            return
        if not (focus or text or point is not None):
            return
    from PySide6.QtCore import QPoint
    from PySide6.QtWidgets import QToolTip

    QToolTip.showText(
        point if point is not None
        else widget.mapToGlobal(QPoint(widget.width() // 2, widget.height() + 6)),
        text or widget.toolTip(), widget)


def hide_description(widget=None) -> None:
    from angerona.gui.netrunner_tip import active_tips

    tips = active_tips()
    if tips is not None:
        tips.dismiss(widget)
        return
    from PySide6.QtWidgets import QToolTip

    QToolTip.hideText()

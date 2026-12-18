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


def _description_at(widget, point, scope):
    """Resolve viewport rows before looking up the enclosing control."""
    from PySide6.QtGui import QTextDocumentFragment
    from PySide6.QtWidgets import QAbstractItemView, QLabel, QMenu, QTabBar

    owner = widget
    while owner is not None and owner is not scope:
        owner = owner.parentWidget()
    if owner is None:
        return None

    def plain(value):
        value = str(value or "")
        return QTextDocumentFragment.fromHtml(value).toPlainText() if value.startswith("<p>") else value

    current = widget
    static_label = None
    while current is not None:
        if isinstance(current, QAbstractItemView):
            index = current.indexAt(current.viewport().mapFromGlobal(point))
            if index.isValid():
                text = plain(index.data(Qt.ItemDataRole.ToolTipRole) or index.data(Qt.ItemDataRole.DisplayRole))
                if text:
                    return current, text
        if isinstance(current, QMenu):
            action = current.actionAt(current.mapFromGlobal(point))
            if action is not None:
                text = plain(action.toolTip() or action.text())
                if text:
                    return current, text
        if isinstance(current, QTabBar):
            index = current.tabAt(current.mapFromGlobal(point))
            if index >= 0:
                text = plain(current.tabToolTip(index) or current.tabText(index))
                if text:
                    return current, text
        text = current.accessibleDescription() if current.toolTip() else ""
        text = text or plain(current.toolTip())
        if text:
            return current, text
        if static_label is None and isinstance(current, QLabel) and current.text():
            static_label = (current, current.text())
        if current is scope:
            break
        current = current.parentWidget()
    return static_label


class _Descriptions(QObject):
    def __init__(self, scope):
        from PySide6.QtCore import QTimer
        from PySide6.QtWidgets import QApplication

        super().__init__(scope)
        self.scope = scope
        self.app = QApplication.instance()
        self.label = None
        self.target = None
        self.dwell = QTimer(self, singleShot=True, interval=400)
        self.dwell.timeout.connect(self._show)
        self.poll = QTimer(self, interval=120)
        self.poll.timeout.connect(self._poll)
        self.app.installEventFilter(self)
        self.app.applicationStateChanged.connect(self._sync)
        self._sync()

    def _sync(self, *_args):
        if self.scope.isVisible() and self.app.applicationState() == Qt.ApplicationState.ApplicationActive:
            if not self.poll.isActive():
                self.poll.start()
        else:
            self.poll.stop()
            self._change(None)

    def _poll(self):
        from PySide6.QtGui import QCursor

        point = QCursor.pos()
        resolved = _description_at(self.app.widgetAt(point), point, self.scope)
        self._change(resolved)

    def _change(self, target):
        from shiboken6 import isValid

        if self.target == target:
            return
        self.target = target
        self.dwell.stop()
        if self.label is not None and isValid(self.label):
            self.label.hide()
        if target is not None:
            self.dwell.start()

    def _show(self, point=None):
        from PySide6.QtCore import QPoint
        from PySide6.QtGui import QCursor
        from PySide6.QtWidgets import QLabel
        from shiboken6 import isValid

        if self.target is None:
            return
        source, text = self.target
        if not isValid(source) or not source.isVisible():
            return
        host = source.window()
        if self.label is not None and not isValid(self.label):
            self.label = None
        if self.label is None or self.label.parentWidget() is not host:
            if self.label is not None:
                self.label.deleteLater()
            self.label = QLabel(host)
            self.label.setObjectName("AngeronaHoverDescription")
            self.label.setTextFormat(Qt.TextFormat.PlainText)
            self.label.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents)
            self.label.setWordWrap(True)
            self.label.setStyleSheet(
                "QLabel#AngeronaHoverDescription { color:#e5f5ff; background:#142737; "
                "border:1px solid #67dff4; border-radius:6px; padding:7px 9px; font-size:12px; }"
            )
        text = " ".join(text.split())[:500]
        self.label.setText(text)
        position = host.mapFromGlobal(point if point is not None else QCursor.pos())
        width = min(max(100, self.label.fontMetrics().horizontalAdvance(text) + 22),
                    max(100, min(320, host.width() - 16)))
        height = max(self.label.fontMetrics().height() + 16, self.label.heightForWidth(width))
        self.label.setFixedSize(width, height)
        x = max(8, min(position.x() + 14, host.width() - width - 8))
        y = position.y() + 19
        if y + height > host.height() - 8:
            y = max(8, position.y() - height - 10)
        self.label.move(QPoint(x, y))
        self.label.raise_()
        self.label.show()

    def eventFilter(self, widget, event):  # noqa: N802 - Qt callback
        from PySide6.QtWidgets import QWidget

        state = event.type()
        if widget is self.scope and state in {QEvent.Type.Show, QEvent.Type.Hide}:
            self._sync()
        if state == QEvent.Type.ToolTip and isinstance(widget, QWidget):
            point = event.globalPos()
            candidate = _description_at(widget, point, self.scope)
            if candidate is not None:
                self._change(candidate)
                self.dwell.stop()
                self._show(point)
                return True
        if state in {QEvent.Type.MouseButtonPress, QEvent.Type.KeyPress, QEvent.Type.Wheel}:
            self._change(None)
        return False


def install_hover_descriptions(scope):
    """Show hover descriptions in the active Qt window or its owned dialogs."""
    if not hasattr(scope, "_angerona_descriptions"):
        scope._angerona_descriptions = _Descriptions(scope)
    return scope._angerona_descriptions

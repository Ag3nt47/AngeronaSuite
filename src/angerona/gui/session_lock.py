"""Session-only verification for the local Unlock control.

Only the GUI thread commits a change. A worker calculates a verifier but never
touches the window, changes the lock, or requests shutdown.
"""
from __future__ import annotations

import hashlib
import hmac
import secrets
import threading
import time

from PySide6.QtCore import QEasingCurve, QPointF, QRectF, QSize, Qt, QVariantAnimation
from PySide6.QtGui import QColor, QIcon, QPainter, QPainterPath, QPen, QPixmap
from PySide6.QtWidgets import QPushButton


class _Check(threading.Thread):
    def __init__(self, phrase: str, salt: bytes):
        super().__init__(daemon=True, name="SessionUnlockCheck")
        self._phrase = phrase
        self.salt = salt
        self.cancelled = False
        self.digest: bytes | None = None

    def run(self):
        try:
            self.digest = hashlib.pbkdf2_hmac(
                "sha256", self._phrase.encode("utf-8"), self.salt, 600_000)
        except Exception:
            # Never send input or an exception containing it to the event log.
            self.digest = None
        finally:
            self._phrase = ""


class SessionLock:
    """One in-memory verifier and at most one calculation per dashboard session."""

    def __init__(self):
        self._verifier: tuple[bytes, bytes] | None = None
        self._pending: _Check | None = None
        self._attempts = 0
        self._retry_at = 0.0

    @property
    def locked(self) -> bool:
        return self._verifier is not None

    def begin(self, phrase: str, *, unlocking: bool) -> _Check:
        if self.locked != unlocking or not 8 <= len(phrase) <= 128 or not phrase.strip():
            raise ValueError("Use a session passphrase of 8 to 128 characters.")
        if self._pending is not None and self._pending.is_alive():
            raise ValueError("The previous check is finishing. Please try again.")
        now = time.monotonic()
        if now < self._retry_at:
            raise ValueError(f"Please wait {int(self._retry_at - now) + 1} seconds before retrying.")
        salt = self._verifier[0] if self._verifier else secrets.token_bytes(16)
        check = _Check(phrase, salt)
        check.start()
        self._pending = check
        if unlocking:
            self._attempts += 1
            if self._attempts >= 3:
                self._retry_at = now + min(30, 2 ** min(5, self._attempts - 2))
        return check

    def finish(self, check: _Check) -> None:
        if check is not self._pending or check.is_alive() or check.cancelled:
            raise ValueError("The session lock check is no longer current.")
        self._pending = None
        if check.digest is None:
            raise ValueError("Passphrase check unavailable. The lock state has not changed.")
        if self._verifier is None:
            self._verifier = (check.salt, check.digest)
        elif hmac.compare_digest(self._verifier[1], check.digest):
            self._verifier = None
        else:
            raise ValueError("Incorrect session passphrase. The controls remain locked.")
        self._retry_at = 0.0
        self._attempts = 0

    def discard(self, check: _Check) -> None:
        # Keep the worker until it retires, but discard its right to commit.
        if check is self._pending:
            check.cancelled = True


class UnlockButton(QPushButton):
    """A stationary case with a hinged shackle. Animation never gates consent."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setObjectName("SessionUnlock")
        self.setIconSize(QSize(48, 48))
        self.setMinimumSize(150, 60)
        self.setAutoDefault(False)
        self._progress = 0.0
        self._animation = QVariantAnimation(self)
        self._animation.setDuration(380)
        self._animation.setEasingCurve(QEasingCurve.InOutCubic)
        self._animation.valueChanged.connect(self._draw)
        self.set_locked(False, animate=False)

    def set_locked(self, locked: bool, *, animate: bool) -> None:
        self.setText("Unlock")
        self.setAccessibleName("Unlock session controls" if locked else "Session controls unlocked")
        self._animation.stop()
        target = float(locked)
        if not animate or self._progress == target:
            self._draw(target)
            return
        start = self._progress
        self._animation.setStartValue(start)
        self._animation.setEndValue(target)
        self._animation.start()

    def _draw(self, value: float) -> None:
        self._progress = value
        ratio = self.devicePixelRatioF()
        image = QPixmap(round(48 * ratio), round(48 * ratio))
        image.setDevicePixelRatio(ratio)
        image.fill(Qt.transparent)
        painter = QPainter(image)
        painter.setRenderHint(QPainter.Antialiasing)
        color = QColor.fromRgbF(.20 + .78 * value, .82 - .10 * value, .75 - .53 * value)
        # First lift the free end, then swing the shackle about its left leg.
        lift = min(1.0, (1.0 - value) * 3.0)
        span = 16.0 - 29.0 * max(0.0, 1.0 - 1.5 * value)
        arc = QPainterPath(QPointF(16, 26))
        arc.lineTo(16, 15 - 3 * lift)
        arc.cubicTo(16, 4 - 3 * lift, 16 + span, 4 - 3 * lift, 16 + span, 15 - 3 * lift)
        arc.lineTo(16 + span, 24 - 8 * lift)
        painter.setPen(QPen(color, 4, Qt.SolidLine, Qt.RoundCap, Qt.RoundJoin))
        painter.drawPath(arc)
        painter.setPen(Qt.NoPen)
        painter.setBrush(color)
        painter.drawRoundedRect(QRectF(9, 20, 30, 23), 5, 5)
        painter.setBrush(QColor("#102335"))
        painter.drawEllipse(QPointF(24, 29), 3, 3)
        painter.drawRoundedRect(QRectF(22.5, 30, 3, 7), 1.5, 1.5)
        painter.end()
        icon = QIcon(image)
        icon.addPixmap(image, QIcon.Disabled)
        self.setIcon(icon)

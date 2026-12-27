"""Persistent metrics must remain readable, truthful, and sampling-free."""
from __future__ import annotations

from unittest.mock import Mock

from PySide6.QtCore import QTimer, Qt
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QApplication

from angerona.gui.dashboard_footer import DashboardFooter


def test_footer_preserves_exact_metrics_and_keyboard_details(monkeypatch):
    footer = DashboardFooter()
    details = Mock()
    footer.details_requested.connect(details)
    try:
        footer.update_sample(dict(cpu=32.125, ram=68.75, down=12_345, up=678_901))
        footer.update_posture(dict(score=63, label="Critical", color="#ef4444"))
        assert "CPU: 32.125%" in footer.accessibleName()
        assert "RAM: 68.75%" in footer.toolTip()
        assert "Network receive: 12345 bytes/s" in footer.toolTip()
        assert "Network send: 678901 bytes/s" in footer.toolTip()
        assert "Posture score: 63/100. State: Critical." in footer.accessibleName()
        setters = []
        for name in ("setAccessibleName", "setAccessibleDescription", "setToolTip", "update"):
            setter = Mock(wraps=getattr(footer, name))
            monkeypatch.setattr(footer, name, setter)
            setters.append(setter)
        footer.update_sample(dict(cpu=32.125, ram=68.75, down=12_345, up=678_901))
        footer.update_posture(dict(score=63, label="Critical", color="#ef4444"))
        assert all(setter.call_count == 0 for setter in setters)
        footer.show()
        QTest.keyClick(footer, Qt.Key_Return)
        QTest.keyClick(footer, Qt.Key_Space)
        QTest.mouseClick(footer, Qt.LeftButton)
        assert details.call_count == 3
        assert not footer.findChildren(QTimer)
    finally:
        footer.close()
        footer.deleteLater()


def test_footer_invalid_or_failed_samples_never_claim_zero_usage():
    footer = DashboardFooter()
    try:
        footer.update_sample(dict(cpu=float("nan"), ram=101, down=-1, up=float("inf")))
        assert "CPU: unavailable" in footer.accessibleName()
        assert "RAM: unavailable" in footer.accessibleName()
        assert "Network receive: unavailable" in footer.accessibleName()
        footer.update_sample(dict(cpu=25, ram=60, down=0, up=0))
        assert "CPU: 25%" in footer.accessibleName()
        footer.update_sample(dict(error="inert collection failure"))
        assert "Host metrics unavailable" in footer.accessibleName()
        assert "CPU: 25%" not in footer.accessibleName()
        footer.update_posture(dict(score=float("inf"), label="Critical"))
        assert "Posture unavailable" in footer.toolTip()
        footer.update_sample(dict(cpu=0, ram=0, down=0, up=0))
        assert "CPU: 0%" in footer.accessibleName()  # actual zero is meaningful
    finally:
        footer.close()
        footer.deleteLater()


def test_footer_reflows_at_480_and_restores_single_row_for_larger_windows():
    footer = DashboardFooter()
    try:
        footer.update_sample(dict(cpu=100, ram=100, down=10**10, up=10**10))
        footer.update_posture(dict(score=63, label="Critical", color="#ef4444"))
        footer.resize(480, 40)
        footer.show()
        QApplication.instance().processEvents()
        assert footer.width() == 480
        assert footer.height() <= footer._row_height() * 3 + 12
        font = footer.font()
        font.setPixelSize(22)
        footer.setFont(font)
        QApplication.instance().processEvents()
        assert footer.height() == footer._row_height() * 3 + 12
        assert "Network receive: 1e+10 bytes/s" in footer.toolTip()
        # Six metrics at an intentionally large 22px font need more width than
        # the old four-cell footer before every caption fits on one row.
        footer.resize(2400, footer.height())
        QApplication.instance().processEvents()
        assert footer.height() == footer._row_height() + 12
        assert not footer.grab().isNull()
    finally:
        footer.close()
        footer.deleteLater()


def test_footer_fps_and_pacing_bar_do_not_claim_cpu_quota_or_security_percentage():
    footer = DashboardFooter()
    try:
        footer.update_sample(dict(cpu=10, ram=50, down=0, up=0))
        footer.update_responsiveness({
            "active": True, "ready": True, "fps": 15.0, "percent": 50.0,
            "worst_lag_ms": 125.0,
            "pacing": {"enabled": True, "multiplier": 4, "level": "strained",
                       "reason": "UI responsiveness"},
        })
        assert footer._fps == "FPS 15 (50%)"
        assert footer._pace == "Angerona pace 25%"
        assert footer._pace_percent == 25.0
        assert "CPU: 10%" in footer.toolTip()
        assert "not GPU or display frame rate" in footer.toolTip()
        assert "not a CPU quota, measured throughput, or security coverage percentage" in footer.toolTip()
        for width in (480, 1920):
            footer.resize(width, footer.height())
            footer.show()
            QApplication.instance().processEvents()
            assert footer._rows == (3 if width == 480 else 1)
            assert not footer.grab().isNull()
    finally:
        footer.close()
        footer.deleteLater()


def test_footer_exposes_automatic_response_holds_without_claiming_readiness():
    footer = DashboardFooter()
    try:
        footer.update_response({"state": "ARMED", "ready": False})
        assert footer._response == "Auto UNAVAILABLE"
        # A saved policy or a stale ready flag cannot stand in for the worker's
        # actual installed-authority sample. Literal booleans are required.
        for fields in ({}, {"policy_armed": True},
                       {"policy_armed": True, "host_authority_verified": False},
                       {"policy_armed": True, "host_authority_verified": 1},
                       {"policy_armed": False, "host_authority_verified": True}):
            footer.update_response({"state": "ARMED", "ready": True, **fields})
            assert footer._response == "Auto HELD"
        footer.update_response({"state": "AUTHORITY HELD", "ready": False,
                                "policy_armed": True, "host_authority_verified": False,
                                "reason": "Source Observe mode cannot authorize host mutation."})
        assert footer._response == "Auto HELD"
        assert "Source Observe" in footer.accessibleName()
        footer.update_response({"state": "RECOVERY REQUIRED", "ready": False,
                                "reason": "<b>checkpoint mismatch</b>"})
        assert footer._display_cells()[-1].startswith("Auto HELD")
        assert "<b>checkpoint mismatch</b>" in footer.accessibleName()
        assert "&lt;b&gt;checkpoint mismatch&lt;/b&gt;" in footer.toolTip()
        footer.update_response({"state": "ARMED", "ready": True,
                                "policy_armed": True, "host_authority_verified": True,
                                "reason": "Waiting for exact evidence"})
        assert footer._response == "Auto ARMED"
        footer.update_response({"state": "DISABLED", "ready": False})
        assert footer._response == "Auto OFF"
        assert not footer.findChildren(QTimer)
    finally:
        footer.close()
        footer.deleteLater()


def test_footer_reports_exact_pace_without_reflow_for_lag_only_updates(monkeypatch):
    footer = DashboardFooter()
    try:
        sample = dict(active=True, ready=True, fps=10, percent=100 / 3, worst_lag_ms=270,
                      pacing=dict(enabled=True, multiplier=8, reason="Host CPU pressure"))
        footer.update_responsiveness(sample)
        assert footer._pace == "Angerona pace 12.5%"
        assert "Host CPU pressure" in footer.toolTip()
        layout, repaint = Mock(), Mock()
        monkeypatch.setattr(footer, "updateGeometry", layout)
        monkeypatch.setattr(footer, "update", repaint)
        footer.update_responsiveness(dict(sample, worst_lag_ms=280))
        assert "280 ms" in footer.accessibleName()
        assert "280 ms" in footer.toolTip()
        layout.assert_not_called()
        repaint.assert_not_called()
        footer.update_responsiveness(dict(sample, pacing=dict(enabled=True, multiplier=2)))
        assert footer._pace == "Angerona pace 50%"
        layout.assert_called_once()
        repaint.assert_called_once()
    finally:
        footer.close()
        footer.deleteLater()

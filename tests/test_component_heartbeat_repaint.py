"""Unchanged signer evidence must not restyle the marker on every poll."""
import os

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtWidgets import QApplication

from angerona.gui.component_heartbeat import ComponentHeartbeatStrip


def test_signature_marker_is_written_only_when_it_changes(monkeypatch):
    app = QApplication.instance() or QApplication([])
    strip = ComponentHeartbeatStrip()
    marker = strip._signature_marker
    writes = []
    original_style, original_name = marker.setStyleSheet, marker.setAccessibleName
    monkeypatch.setattr(marker, "setStyleSheet", lambda v: (writes.append(v), original_style(v)))
    monkeypatch.setattr(marker, "setAccessibleName", lambda v: (writes.append(v), original_name(v)))
    for _ in range(5):
        strip.refresh_snapshot()
    assert writes == []
    # A marker left in any other state is still corrected on the next poll.
    original_style("")
    original_name("")
    strip.refresh_snapshot()
    assert len(writes) == 2
    assert "#f87171" in marker.styleSheet()
    assert marker.accessibleName().startswith("Third watchdog ")
    strip.deleteLater()
    app.processEvents()

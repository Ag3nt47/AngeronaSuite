"""Keep animation and signer work proportional to visible changes."""
import os

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtWidgets import QApplication

from angerona.gui.component_heartbeat import ComponentHeartbeatStrip


def test_one_wave_per_frame_with_independent_lane_expiry(monkeypatch):
    from angerona.gui import component_heartbeat

    app = QApplication.instance() or QApplication([])
    now = [100.0]
    strip = ComponentHeartbeatStrip(clock=lambda: now[0])
    strip.resize(220, 38)
    records = [
        {"role": role, "generation_id": "g", "pid": index, "state": "running",
         "last_heartbeat_monotonic": 100.0, "deadline_seconds": index}
        for index, role in enumerate((*component_heartbeat.EXPECTED_ROLES, "watchdog3", "helper"), 1)
    ]
    calls = []
    wave_path = component_heartbeat._wave_path

    def count_path(width, timestamp):
        calls.append(timestamp)
        return wave_path(width, timestamp)

    monkeypatch.setattr(component_heartbeat, "_wave_path", count_path)
    try:
        strip.set_source(lambda: records)
        strip.show()
        app.processEvents()
        calls.clear()
        strip.grab()
        assert calls == [100.0]
        now[0] = 104.0  # Only the third watchdog still has a live lane.
        image = strip.grab().toImage()
        assert calls == [100.0, 104.0]
        for index in range(5):
            scale = image.devicePixelRatio()
            pixel = image.pixelColor(round((index * 44 + 5) * scale), round(28 * scale))
            assert (pixel.green() > pixel.red()) == (index == 4)
        now[0] = 105.0
        strip._animate()
        strip.grab()
        assert calls == [100.0, 104.0]
        assert "helper: live" in strip.accessibleName()
        assert not strip._animation_timer.isActive()
        assert strip._poll_timer.isActive()
    finally:
        strip.close()
        strip.deleteLater()
        app.processEvents()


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


def test_chill_holds_the_wave_still_but_still_reports_a_lost_heartbeat(monkeypatch):
    from angerona.core.background_pacing import get_pacing_controller

    app = QApplication.instance() or QApplication([])
    now = [100.0]
    beat = [99.9]
    strip = ComponentHeartbeatStrip(clock=lambda: now[0])
    strip.set_source(lambda: [{
        "role": "core", "generation_id": "g", "pid": 1, "state": "running",
        "last_heartbeat_monotonic": beat[0], "deadline_seconds": 5,
    }])
    repaints = []
    monkeypatch.setattr(strip, "update", lambda *a: repaints.append(1))
    controller = get_pacing_controller()
    try:
        strip.show()
        strip.refresh_snapshot()
        assert strip._animation_timer.isActive()
        controller.set_chill_active(True)
        strip.refresh_snapshot()
        assert not strip._animation_timer.isActive()
        repaints.clear()
        for _ in range(5):
            strip.refresh_snapshot()
        assert repaints == []
        now[0] = 200.0  # the heartbeat is now past its deadline
        strip.refresh_snapshot()
        assert repaints == [1]
        assert "core: stale" in strip.accessibleName()
        controller.set_chill_active(False)
        beat[0] = 199.9
        strip.refresh_snapshot()
        assert strip._animation_timer.isActive()
    finally:
        controller.set_chill_active(False)
        strip.close()
        strip.deleteLater()
        app.processEvents()

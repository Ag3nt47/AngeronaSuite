"""Idle dashboard wakeups: coaching drain on demand, FPS heartbeat in the foreground only."""

from __future__ import annotations

import threading
from types import MethodType, SimpleNamespace

from angerona.gui import main_window
from angerona.gui.main_window import MainWindow, _FlightInstructorQueue


class Timer:
    def __init__(self):
        self.active = False
        self.starts = 0

    def isActive(self):
        return self.active

    def start(self):
        self.active = True
        self.starts += 1

    def stop(self):
        self.active = False


def owner_for(state):
    delivered = []
    owner = SimpleNamespace(
        _fi_coaching_worker=state, _fi_delivery_timer=Timer(), _fi_enabled=True,
        _fi_coaching=SimpleNamespace(emit=delivered.append),
        _fi_wake=SimpleNamespace(emit=lambda: owner._wake_flight_instructor_delivery()),
        _shark_narration=SimpleNamespace(emit=lambda _text: None),
        delivered=delivered,
    )
    for name in ("_wake_flight_instructor_delivery", "_drain_flight_instructor_coaching",
                 "_on_shark_narration"):
        setattr(owner, name, MethodType(getattr(MainWindow, name), owner))
    return owner


def wait_idle(state):
    with state._requests.all_tasks_done:
        assert state._requests.all_tasks_done.wait_for(
            lambda: state._requests.unfinished_tasks == 0, timeout=3)


def test_coaching_drain_runs_only_while_the_worker_holds_work():
    entered, release = threading.Event(), threading.Event()

    def narrate(line):
        entered.set()
        assert release.wait(3)
        return "coaching " + line

    state = _FlightInstructorQueue(narrate)
    owner = owner_for(state)
    try:
        timer = owner._fi_delivery_timer
        assert not timer.active and not state.busy()          # no drill: no wakeups
        owner._on_shark_narration("stage 1")
        assert timer.active and timer.starts == 1 and state.busy()
        assert entered.wait(3)
        owner._on_shark_narration("stage 2")                  # already draining
        assert timer.starts == 1
        owner._drain_flight_instructor_coaching()             # still narrating: keep polling
        assert timer.active and owner.delivered == []
        release.set()
        wait_idle(state)
        owner._drain_flight_instructor_coaching()
        assert owner.delivered == ["coaching stage 1", "coaching stage 2"]
        assert not timer.active and not state.busy()          # idle again
        owner._drain_flight_instructor_coaching()
        assert not timer.active and len(owner.delivered) == 2

        owner._on_shark_narration("stage 3")                  # the next line wakes it again
        assert timer.active and timer.starts == 2
        wait_idle(state)
        owner._drain_flight_instructor_coaching()
        assert owner.delivered[-1] == "coaching stage 3" and not timer.active
    finally:
        release.set()
        state.close()
        state.thread.join(3)


def test_disabled_or_closed_coaching_never_starts_the_drain():
    state = _FlightInstructorQueue(lambda line: line)
    owner = owner_for(state)
    try:
        owner._fi_enabled = False
        owner._on_shark_narration("ignored")
        assert not owner._fi_delivery_timer.active and not state.busy()
        owner._fi_enabled = True
        state.close()
        owner._on_shark_narration("after close")
        owner._wake_flight_instructor_delivery()
        assert not owner._fi_delivery_timer.active and not state.busy()
        owner._drain_flight_instructor_coaching()
        assert owner.delivered == []
    finally:
        state.close()
        state.thread.join(3)


def test_fps_heartbeat_pauses_while_angerona_is_in_the_background():
    calls = []
    foreground = [True]
    harness = SimpleNamespace(
        _quiet_chill_active=lambda: False, isVisible=lambda: True,
        isMinimized=lambda: False, isActiveWindow=lambda: True,
        _application_foreground=lambda: foreground[0],
        _responsiveness_monitor=SimpleNamespace(set_active=calls.append),
        _current_refresh_plan=lambda: (1000, 1, 2, 4, 12),
    )
    MainWindow._sync_idle_presentation(harness)
    foreground[0] = False                                     # another application is active
    MainWindow._sync_idle_presentation(harness)
    foreground[0] = True
    MainWindow._sync_idle_presentation(harness)
    assert calls == [True, False, True]


def test_foreground_follows_the_application_state(monkeypatch):
    from PySide6.QtCore import Qt

    state = [Qt.ApplicationActive]
    monkeypatch.setattr(main_window.QApplication, "instance",
                        staticmethod(lambda: SimpleNamespace(applicationState=lambda: state[0])))
    assert MainWindow._application_foreground() is True
    state[0] = Qt.ApplicationInactive
    assert MainWindow._application_foreground() is False
    state[0] = Qt.ApplicationHidden                           # not "another app is in front"
    assert MainWindow._application_foreground() is True
    monkeypatch.setattr(main_window.QApplication, "instance", staticmethod(lambda: None))
    assert MainWindow._application_foreground() is True

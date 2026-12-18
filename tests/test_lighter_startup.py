"""Tests for Angerona lighter startup configuration and module scheduler."""
from __future__ import annotations

import json
import sys
import threading
import time
from collections import OrderedDict
from pathlib import Path
from types import ModuleType, SimpleNamespace

import pytest

from angerona.core.chill_mode import CHILL_THROTTLE_FLOORS, set_chill_ai_blocked
from angerona.core.config import Config
from angerona.core.eventbus import EventBus
from angerona.core.module_base import BaseModule
from angerona.core.module_manager import ModuleManager
from angerona.core.platforms import declared_platforms_from_source


def test_lighter_startup_config_defaults_persist_and_validate(tmp_path, monkeypatch) -> None:
    monkeypatch.setenv("ANGERONA_DATA", str(tmp_path))
    cfg = Config(data_dir=tmp_path)
    assert cfg.lighter_startup_enabled is True
    assert cfg.startup_stagger_ms == 150

    cfg.lighter_startup_enabled = False
    cfg.startup_stagger_ms = 320
    cfg.save()

    reloaded = Config.load()
    assert reloaded.lighter_startup_enabled is False
    assert reloaded.startup_stagger_ms == 320
    assert reloaded.settings_degraded is False

    # Out-of-range stagger falls back safely and flags settings issue.
    cfg.settings_path.write_text(
        json.dumps({"lighter_startup_enabled": True, "startup_stagger_ms": 99999}),
        encoding="utf-8",
    )
    bad = Config.load()
    assert bad.lighter_startup_enabled is True
    assert bad.startup_stagger_ms == 150
    assert "startup_stagger_ms" in bad.settings_issues


def test_declared_platforms_fast_path_preserves_legacy_and_declared(tmp_path) -> None:
    legacy = tmp_path / "legacy_big.py"
    legacy.write_text("# large legacy file without platform marker\nX = 1\n" * 200, encoding="utf-8")
    assert declared_platforms_from_source(legacy) == frozenset({"windows"})

    portable = tmp_path / "portable.py"
    portable.write_text("SUPPORTED_PLATFORMS = ('windows', 'macos', 'linux')\n", encoding="utf-8")
    assert declared_platforms_from_source(portable) == frozenset({"windows", "macos", "linux"})

    broken = tmp_path / "broken.py"
    broken.write_text("SUPPORTED_PLATFORMS = (\n", encoding="utf-8")
    assert declared_platforms_from_source(broken) == frozenset({"windows"})


def test_chill_throttle_floor_applied_before_first_module_start() -> None:
    observed_at_start: list[tuple[float, float]] = []

    class ThrottledProbe(BaseModule):
        name = "Process Monitor"

        def start(self, initial_delay: float = 0.0) -> None:
            observed_at_start.append((self._throttle_floor, self._throttle))
            self.status = "running"

        def run(self) -> None:
            return

    cfg = SimpleNamespace(eco_mode=True, runtime_chill_active=True, module_states={})
    mgr = ModuleManager(EventBus(), cfg, target_platform="windows")
    probe = ThrottledProbe()
    mgr.modules = OrderedDict([(probe.name, probe)])
    mgr.start_enabled(sequential_cycles=False, min_settle=0.0)

    expected = CHILL_THROTTLE_FLOORS["Process Monitor"]
    assert observed_at_start == [(expected, expected)]


def test_staggered_scheduler_spreads_staged_modules_and_extends_watchdog() -> None:
    starts: list[tuple[str, float]] = []

    class RecordedModule(BaseModule):
        def __init__(self, name: str, *, wait: bool = True) -> None:
            super().__init__()
            self.name = name
            self._wait = wait

        def start(self, initial_delay: float = 0.0) -> None:
            starts.append((self.name, initial_delay))
            super().start(initial_delay=initial_delay)

        def run(self) -> None:
            self.mark_cycle_complete(interval_seconds=1.0)
            while not self.stopping:
                self.sleep(0.05)

    cfg = SimpleNamespace(eco_mode=False, runtime_chill_active=False, module_states={})
    mgr = ModuleManager(EventBus(), cfg, target_platform="windows")
    critical = RecordedModule("Network Monitor")
    staged_a = RecordedModule("Staged Sensor A")
    staged_b = RecordedModule("Staged Sensor B")
    staged_c = RecordedModule("Staged Sensor C")
    mgr.modules = OrderedDict([
        (critical.name, critical),
        (staged_a.name, staged_a),
        (staged_b.name, staged_b),
        (staged_c.name, staged_c),
    ])

    t0 = time.monotonic()
    try:
        mgr.start_enabled(
            sequential_cycles=False,
            min_settle=0.0,
            stagger_step=0.20,
            max_stagger_delay=0.50,
        )
        elapsed = time.monotonic() - t0
        # Non-blocking schedule returns far faster than staged delays + 30s timeouts.
        assert elapsed < 0.15
        assert starts == [
            ("Network Monitor", 0.0),
            ("Staged Sensor A", 0.20),
            ("Staged Sensor B", 0.40),
            ("Staged Sensor C", 0.50),
        ]
        # Watchdog startup deadline accounts for the scheduled stagger delay.
        assert staged_c._watchdog_deadline_at >= staged_c._generation_started_at + 0.50 + 5.0 - 0.05
    finally:
        mgr.stop_all()


def test_staggered_scheduler_spreads_many_modules_past_three_seconds() -> None:
    starts: list[tuple[str, float]] = []

    class ProbeModule(BaseModule):
        def __init__(self, name: str) -> None:
            super().__init__()
            self.name = name

        def start(self, initial_delay: float = 0.0) -> None:
            starts.append((self.name, initial_delay))
            self.status = "running"

        def run(self) -> None:
            return

    cfg = SimpleNamespace(eco_mode=False, runtime_chill_active=False, module_states={})
    mgr = ModuleManager(EventBus(), cfg, target_platform="windows")
    mgr.modules = OrderedDict(
        (f"Staged {i}", ProbeModule(f"Staged {i}")) for i in range(30)
    )

    mgr.start_enabled(sequential_cycles=False, min_settle=0.0, stagger_step=0.15)
    delays = [delay for _name, delay in starts]
    assert delays[0] == pytest.approx(0.15)
    assert delays[19] == pytest.approx(3.0)
    assert delays[29] == pytest.approx(4.5)
    assert len(set(round(d, 4) for d in delays)) == 30


def test_app_lighter_startup_routes_staggered_schedule_and_skips_ollama_in_chill(monkeypatch) -> None:
    # Stub PySide6 and gui.main_window cleanly if absent so app.py loads in non-Qt envs.
    calls: list[tuple[int, object]] = []
    if "PySide6.QtWidgets" not in sys.modules:
        qt_pkg = ModuleType("PySide6")
        qt_widgets = ModuleType("PySide6.QtWidgets")
        qt_core = ModuleType("PySide6.QtCore")
        qt_widgets.QApplication = type("QApplication", (), {})
        qt_core.QTimer = type("QTimer", (), {
            "singleShot": staticmethod(lambda ms, cb: calls.append((ms, cb)))
        })
        gui_main_win = ModuleType("angerona.gui.main_window")
        gui_main_win.MainWindow = type("MainWindow", (), {})
        gui_anim = ModuleType("angerona.gui.animations")
        gui_anim.begin_loading = lambda _msg: "tok"
        gui_anim.update_loading = lambda *_a, **_kw: None
        gui_anim.finish_loading = lambda *_a, **_kw: None
        monkeypatch.setitem(sys.modules, "PySide6", qt_pkg)
        monkeypatch.setitem(sys.modules, "PySide6.QtWidgets", qt_widgets)
        monkeypatch.setitem(sys.modules, "PySide6.QtCore", qt_core)
        monkeypatch.setitem(sys.modules, "angerona.gui.main_window", gui_main_win)
        monkeypatch.setitem(sys.modules, "angerona.gui.animations", gui_anim)
    else:
        from PySide6.QtCore import QTimer
        monkeypatch.setattr(QTimer, "singleShot", lambda ms, cb: calls.append((ms, cb)))

    from angerona.app import AngeronaApp

    recorded_kwargs: list[dict] = []

    class StubManager(ModuleManager):
        def __init__(self, bus, cfg):
            super().__init__(bus, cfg)

        def discover(self, *, continue_bootstrap: bool = False) -> None:
            return None

        def start_enabled(self, **kwargs):
            recorded_kwargs.append(kwargs)
            return []

    cfg = Config(eco_mode=True, lighter_startup_enabled=True, startup_stagger_ms=120)
    set_chill_ai_blocked(cfg, True)

    app = object.__new__(AngeronaApp)
    app.config = cfg
    app.bus = EventBus()
    app.manager = StubManager(app.bus, cfg)
    app.reporter = SimpleNamespace(start=lambda: None)
    app._mcp = None
    app._resilience = None
    app._shutdown_requested = threading.Event()
    app._startup_loading_token = None
    app._start_runtime_healer = lambda: None
    app._start_fleet_service = lambda: True
    app.window = SimpleNamespace(
        _ECO_HEAVY_MODULES=(),
        startup_eco_requested=SimpleNamespace(emit=lambda: None),
        _mark_operations_modules_discovered=lambda: None,
        _ensure_operations_service=lambda **_kw: object(),
    )

    monkeypatch.setenv("ANGERONA_RESILIENCE", "0")
    monkeypatch.setattr("angerona.resilience.shutdown_token.clear_standdown", lambda: None)

    app._load_modules()
    assert len(recorded_kwargs) == 1
    assert recorded_kwargs[0]["sequential_cycles"] is False
    assert recorded_kwargs[0]["min_settle"] == 0.0
    assert recorded_kwargs[0]["stagger_step"] == pytest.approx(0.12)

    # Verify _deferred_start skips request_ollama_start when Chill blocks local AI.
    import angerona.core.ollama_lifecycle as ollama_mod
    ollama_calls: list[str] = []
    monkeypatch.setattr(ollama_mod, "request_ollama_start", lambda *a, **kw: ollama_calls.append("called"))

    gui_anim = ModuleType("angerona.gui.animations")
    gui_anim.begin_loading = lambda _msg: "tok"
    monkeypatch.setitem(sys.modules, "angerona.gui.animations", gui_anim)
    monkeypatch.setattr(threading.Thread, "start", lambda self: None)
    app._deferred_start()
    assert ollama_calls == []

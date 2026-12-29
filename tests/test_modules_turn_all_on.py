"""Bulk module startup uses real manager policy and never blocks Qt on I/O."""
from __future__ import annotations

import os
import threading
import time
from types import SimpleNamespace

from PySide6.QtCore import QCoreApplication, QEvent, QTimer, Qt
from PySide6.QtGui import QAction
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QApplication
import pytest
import shiboken6

from angerona.core.eventbus import EventBus
from angerona.core.module_base import BaseModule
from angerona.core.module_manager import ModuleManager
from angerona.gui import pages
from angerona.gui.pages import ModuleInspector, ModulesPanel, ModulesStatusWindow


class _InertModule(BaseModule):
    def __init__(self, name, *, fail=False, complete=True):
        super().__init__()
        self.name, self.fail, self.complete = name, fail, complete
        self.started = []
        self.eco_cycle_timeout = 0.2

    def start(self, initial_delay=0):
        self.started.append(threading.get_ident())
        if self.fail:
            raise RuntimeError("inert startup failure")
        self.status = "running"
        if self.complete:
            self._first_cycle_complete.set()

    def stop(self):
        self.status = "stopped"

    def run(self):
        raise AssertionError("The inert fixture must never create a real sensor")


def _optional(name, module_path, class_name):
    fixture_type = type(class_name, (_InertModule,), {"__module__": module_path})
    return fixture_type(name)


def _manager(modules, **settings):
    saves = []
    config = SimpleNamespace(module_states={}, ugcap_enabled=False, eco_mode=False,
                             mobile_enabled=False, ebpf_enabled=False,
                             adversary_combat_enabled=False, runtime_chill_active=False,
                             runtime_chill_ai_blocked=False)
    for key, value in settings.items():
        setattr(config, key, value)
    config.save = lambda: saves.append((threading.get_ident(), dict(config.module_states)))
    manager = ModuleManager(EventBus(), config, target_platform="windows")
    manager.modules = {module.name: module for module in modules}
    manager._kernel_installed = False
    return manager, saves


def _pump(predicate, timeout=5):
    deadline = time.monotonic() + timeout
    while not predicate() and time.monotonic() < deadline:
        QApplication.instance().processEvents()
        time.sleep(0.005)
    assert predicate()


def _dispose(window):
    job = window._bulk_job
    window.close()
    if job is not None:
        job.cancel.set()
        job.thread.join(2)
        assert not job.thread.is_alive()
    window.deleteLater()
    QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)


def _live_module(name):
    module = _InertModule(name)
    module.status = "running"
    module._thread = SimpleNamespace(is_alive=lambda: True)
    module._first_cycle_complete.set()
    return module


def test_search_enter_never_starts_hidden_modules_and_review_clears_conflicting_filters(monkeypatch):
    ready, stopped = _live_module("Ready"), _InertModule("Stopped")
    manager, saves = _manager([ready, stopped])
    window = ModulesStatusWindow(manager, manager.bus)
    opened = []
    monkeypatch.setattr(window, "_open_module_details", lambda mod, col: opened.append((mod, col)))
    try:
        window.show()
        window._timer.stop()
        window.search.setFocus()
        QApplication.instance().processEvents()
        window.search.setText("No matches")
        QTest.keyClick(window.search, Qt.Key_Return)
        assert window._bulk_job is None and window.table.rowCount() == 0
        window.search.setText("Ready")
        QTest.keyClick(window.search, Qt.Key_Return)
        assert window.table.hasFocus() and window.table.currentRow() == 0
        QTest.keyClick(window.table, Qt.Key_Return)
        assert opened == [(ready, 0)]
        window.status_filter.setCurrentText("running")
        window.mode_filter.setCurrentText("detect")
        window.assurance_filter.setCurrentText("100%")
        window.review_btn.click()
        assert window.status_filter.currentText() == "Needs attention"
        assert window.table.rowCount() == 1 and window.table.item(0, 0).text() == "Stopped"
        window.reset_btn.click()
        assert window.table.rowCount() == 2
        assert not saves and not stopped.started and window._bulk_job is None
    finally:
        _dispose(window)


def test_one_module_refresh_replaces_only_its_live_cells_and_follows_sorted_selection(monkeypatch):
    modules = [_live_module(f"Module {index:03}") for index in range(84)]
    manager, _ = _manager(modules)
    window = ModulesStatusWindow(manager, manager.bus)
    window._timer.stop()
    table = window.table
    writes = []
    original = table.setItem

    def record(row, column, item):
        writes.append((table.item(row, 0).text(), column))
        original(row, column, item)

    try:
        table.sortItems(2, Qt.AscendingOrder)
        table.setCurrentCell(40, 2)
        name = table.item(40, 0).text()
        unchanged = table.item(0, 3)
        monkeypatch.setattr(table, "setItem", record)
        manager.modules[name].set_health(42, "Incomplete collection")
        window._refresh()
        assert writes == [(name, 1), (name, 2), (name, 3)]
        assert table.currentRow() == 0 and table.item(0, 0).text() == name
        assert table.item(0, 2).text() == "42%" and table.item(0, 2).isSelected()
        assert shiboken6.isValid(unchanged)
        writes.clear()
        window._refresh()
        assert not writes
    finally:
        _dispose(window)


@pytest.mark.parametrize("replace", [False, True])
def test_menu_does_not_reuse_deleted_cells_or_act_on_replacement(monkeypatch, replace):
    module = _live_module("Original")
    manager, saves = _manager([module])
    window = ModulesStatusWindow(manager, manager.bus)
    window._timer.stop()
    opened = []
    monkeypatch.setattr(window, "_open_module_details", lambda mod, col: opened.append((mod, col)))

    class RefreshingMenu(pages.QMenu):
        def exec(self, _position):
            action = "Disable" if replace else "Explain assurance score"
            if replace:
                manager.modules[module.name] = _live_module(module.name)
            module.set_health(50, "Synthetic partial report")
            window._refresh()
            return next(item for item in self.actions() if item.text() == action)

    monkeypatch.setattr(pages, "QMenu", RefreshingMenu)
    try:
        cell = window.table.item(0, 1)
        window._context_menu(window.table.visualItemRect(cell).center())
        assert not shiboken6.isValid(cell)
        assert not saves
        if replace:
            assert not opened and "registration changed" in window.bulk_status.text()
        else:
            assert opened == [(module, 3)]
    finally:
        _dispose(window)


def test_offline_thread_and_failed_health_reader_are_visible_until_recovery(monkeypatch):
    missing, failed, ready = (_live_module(name) for name in ("A missing", "B failed", "C live"))
    missing._thread = None
    manager, saves = _manager([missing, failed, ready])
    window = ModulesStatusWindow(manager, manager.bus)
    window._timer.stop()
    panel = ModulesPanel(manager, manager.bus)
    inspector = ModuleInspector(manager, manager.bus, missing)
    inspector._timer.stop()
    try:
        window.table.sortItems(0, Qt.AscendingOrder)
        assert "offline" in inspector.status_lbl.text()
        assert window.table.item(0, 1).text() == "offline"
        assert window.table.item(0, 2).text() == "—"
        assert panel.table.item(0, 2).text() == "offline"

        def unavailable():
            raise RuntimeError("synthetic collector failure")

        with monkeypatch.context() as patch:
            patch.setattr(failed, "health_summary", unavailable)
            ready.set_health(70, "Incomplete sample")
            window._refresh()
            panel.refresh()
            assert window.table.item(1, 1).text() == "unavailable"
            assert "health summary unavailable" in window.table.item(1, 1).toolTip()
            assert "1 health unknown" in window.attention_summary.text()
            assert panel.table.item(1, 2).text() == "unavailable"
            assert window.table.item(2, 2).text() == "70%"
            assert window.table.item(1, 3).text() == "0%"
            window.status_filter.setCurrentText("running")
            assert window.table.rowCount() == 1 and window.table.item(0, 0).text() == "C live"
        missing._thread = SimpleNamespace(is_alive=lambda: True)
        window._refresh()
        panel.refresh()
        assert window.table.rowCount() == 3
        assert panel.table.item(1, 2).text() == "running 100%"
        assert not saves
    finally:
        for view in (inspector, panel):
            view.close()
            view.deleteLater()
        _dispose(window)


def test_attention_summary_survives_every_filter_and_counts_each_module_once(monkeypatch):
    modules = {name: _InertModule(name) for name in (
        "Ready", "Disabled", "Held", "Overdue", "Degraded", "Loss", "Starting", "Stopped",
    )}
    for module in modules.values():
        module.status = "running"
        module._thread = SimpleNamespace(is_alive=lambda: True)
        module._first_cycle_complete.set()
        module._watchdog_deadline_at = 200.0
    modules["Disabled"].status = "error"
    modules["Held"].status = "stopped"
    modules["Overdue"]._watchdog_deadline_at = 99.0
    modules["Overdue"].set_health(40, "overlapping degradation")
    modules["Degraded"].set_health(95, "partial collection")
    modules["Loss"]._bus_overflow_count = 3
    modules["Starting"]._first_cycle_complete.clear()
    modules["Stopped"].status = "unavailable"
    manager, saves = _manager(modules.values(), module_states={"Disabled": False})
    monkeypatch.setattr(manager, "module_runtime_hold_reason",
                        lambda module: "policy hold" if module.name == "Held" else "")
    monkeypatch.setattr(pages, "time", SimpleNamespace(monotonic=lambda: 100.0))
    window = ModulesStatusWindow(manager, manager.bus)
    window._timer.stop()
    try:
        summary = window.attention_summary.text()
        assert "Needs attention 5/8" in summary
        for state in ("held", "not running", "overdue", "degraded", "evidence loss",
                      "starting", "off by policy"):
            assert f"1 {state}" in summary
        assert window.attention_summary.accessibleName() == summary
        assert window.status_filter.accessibleName()
        window.status_filter.setCurrentText("Needs attention")
        table = window.table
        assert {table.item(i, 0).text() for i in range(table.rowCount())} == {
            "Held", "Overdue", "Degraded", "Loss", "Stopped",
        }
        for row in range(table.rowCount()):
            status = table.item(row, 1)
            assert "Needs attention" in status.data(Qt.AccessibleDescriptionRole)
            assert "Needs attention" in status.toolTip()
            assert not status.icon().isNull()
        window.search.setText("Ready")
        assert not table.rowCount()
        assert window.attention_summary.text() == summary
        window.search.clear()
        for dropdown in (window.status_filter, window.mode_filter,
                         window.maturity_filter, window.assurance_filter):
            dropdown.setCurrentIndex(1)
            assert window.attention_summary.text() == summary
            dropdown.setCurrentIndex(0)
        assert not saves and not any(module.started for module in modules.values())
    finally:
        _dispose(window)


def test_hidden_worker_deadlines_update_without_probes_or_rebuilding_visible_rows(monkeypatch):
    visible, hidden = _InertModule("Visible"), _InertModule("Hidden")
    manager, _ = _manager([visible, hidden])
    clock = SimpleNamespace(now=100.0)
    monkeypatch.setattr(pages, "time", SimpleNamespace(monotonic=lambda: clock.now))
    reads = []
    for module in (visible, hidden):
        module.status = "running"
        module._thread = SimpleNamespace(is_alive=lambda: True)
        module._first_cycle_complete.set()
        original = module.health_summary

        def read_health(name=module.name, read=original):
            reads.append(name)
            return read()

        monkeypatch.setattr(module, "health_summary", read_health)
        monkeypatch.setattr(module, "operational_snapshot", lambda: pytest.fail("full snapshot"))
        monkeypatch.setattr(module, "self_test", lambda: pytest.fail("unexpected probe"))
    visible._watchdog_deadline_at = 300.0
    hidden._watchdog_deadline_at = clock.now
    window = ModulesStatusWindow(manager, manager.bus)
    window._timer.stop()
    try:
        window.search.setText("Visible")
        assert "Needs attention 0/2" in window.attention_summary.text()
        reads.clear()
        monkeypatch.setattr(window.table, "setRowCount", lambda _n: pytest.fail("table rebuilt"))
        clock.now += 0.1
        window._refresh()
        assert sorted(reads) == ["Hidden", "Visible"]
        assert "Needs attention 1/2 · 1 overdue" in window.attention_summary.text()
        hidden.watchdog_liveness_enabled = False
        window._refresh()
        assert "Needs attention 0/2" in window.attention_summary.text()
        hidden._thread = None
        window._refresh()
        assert "1 not running" in window.attention_summary.text()
        manager.modules.pop("Hidden")
        window._refresh()
        assert "Needs attention 0/1" in window.attention_summary.text()
        assert "Showing 1/1" in window.summary.text()
    finally:
        _dispose(window)


def test_turn_all_on_reviews_filtered_modules_without_overriding_policy(monkeypatch):
    monkeypatch.delenv("ANGERONA_SOAR_KILL_AND_ROLLBACK", raising=False)
    available, failed, already = _InertModule("Available"), _InertModule("Failure", fail=True), _InertModule("Already")
    already.status = "running"
    unsupported = _InertModule("Linux only")
    unsupported.supported_platforms = {"linux"}
    mobile = _optional("Mobile", "angerona.modules.mobile_bridge", "MobileResponseBridge")
    kernel = _optional("Kernel", "angerona.modules.kernel_bridge", "KernelBridgeModule")
    soar = _optional("SOAR", "angerona.modules.soar_engine", "ActiveResponseSOAR")
    deep = _InertModule("File Integrity Monitor")
    modules = [available, failed, already, unsupported, mobile, kernel, soar, deep]
    manager, saves = _manager(modules, runtime_chill_active=True, eco_mode=True,
                              module_states={"Available": False})
    window = ModulesStatusWindow(manager, manager.bus)
    window._timer.stop()
    window.search.setText("Available")
    try:
        assert window.table.rowCount() == 1
        assert window.turn_all_on_btn.text() == "Turn all on"
        window.turn_all_on_btn.click()
        _pump(lambda: window._bulk_job.progress[-1] and window.turn_all_on_btn.isEnabled())
        records = {name: (outcome, detail) for name, outcome, detail in window._bulk_job.progress[4]}
        assert records["Available"][0] == "running"
        assert records["Failure"][0] == "failed"
        assert "inert startup failure" in records["Failure"][1]
        assert records["Already"][0] == "already on"
        assert all(records[module.name][0] == "held" for module in [unsupported, mobile, kernel, soar, deep])
        assert all(not module.started for module in [already, unsupported, mobile, kernel, soar, deep])
        assert manager.config.module_states == {"Available": True, "Failure": True}
        assert saves and all(tid != threading.get_ident() for tid, _state in saves)
        assert available.started and all(tid != threading.get_ident() for tid in available.started)
        assert manager.config.eco_mode is True and manager.config.adversary_combat_enabled is False
        assert manager.config.mobile_enabled is False and "ANGERONA_SOAR_KILL_AND_ROLLBACK" not in os.environ
        assert "held" in window.bulk_status.text() and "Failure" in window.bulk_details.toPlainText()
    finally:
        _dispose(window)


@pytest.mark.parametrize("gate", ["attestation", "shutdown", "AI consent"])
def test_bulk_does_not_clear_runtime_holds(gate):
    module = _InertModule("AI Triage (Ollama)" if gate == "AI consent" else "Inert")
    manager, saves = _manager([module], runtime_chill_ai_blocked=gate == "AI consent")
    manager._ugcap_paused = gate == "attestation"
    manager._shutdown = gate == "shutdown"
    window = ModulesStatusWindow(manager, manager.bus)
    window._timer.stop()
    try:
        window.turn_all_on_btn.click()
        _pump(lambda: window._bulk_job.progress[-1] and window.turn_all_on_btn.isEnabled())
        assert window._bulk_job.progress[3] == {"held": 1}
        assert not module.started and not saves and manager.config.module_states == {}
        assert manager._ugcap_paused == (gate == "attestation")
        assert manager._shutdown == (gate == "shutdown")
        assert manager.config.runtime_chill_ai_blocked == (gate == "AI consent")
    finally:
        _dispose(window)


def test_blocked_save_keeps_competing_qt_controls_responsive_and_close_cancels(monkeypatch):
    first, second = _InertModule("A first"), _InertModule("B next")
    manager, _saves = _manager([first, second])
    entered, release = threading.Event(), threading.Event()

    def blocked_save():
        entered.set()
        assert release.wait(5)

    manager.config.save = blocked_save
    window = ModulesStatusWindow(manager, manager.bus)
    window._timer.stop()
    panel = ModulesPanel(manager, manager.bus)
    inspector = ModuleInspector(manager, manager.bus, first)
    inspector._timer.stop()
    beats = []
    pulse = QTimer()
    pulse.setInterval(5)
    pulse.timeout.connect(lambda: beats.append(1))
    pulse.start()
    safety_release = threading.Timer(2, release.set)
    safety_release.daemon = True
    try:
        window.turn_all_on_btn.click()
        _pump(entered.is_set)
        job = window._bulk_job
        window._turn_all_on()  # duplicate requests attach to the same worker
        assert window._bulk_job is job
        _pump(lambda: len(beats) >= 5)
        safety_release.start()  # a regression fails rather than hanging pytest
        start = time.monotonic()
        inspector._toggle()
        inspector._restart()
        item = panel.table.item(0, 0)
        item.setCheckState(Qt.Unchecked)

        def choose_disabled_toggle(menu, _position):
            actions = {action.text(): action for action in menu.actions()}
            toggle = actions.get("Disable") or actions["Enable"]
            assert not toggle.isEnabled() and not actions["Restart module"].isEnabled()
            return toggle  # also exercise the dispatch-time race guard

        class InertMenu:
            def __init__(self, parent):
                self.parent, self._actions = parent, []

            def addAction(self, text):  # noqa: N802 - QMenu API
                action = QAction(text, self.parent)
                self._actions.append(action)
                return action

            def addSeparator(self):  # noqa: N802 - QMenu API
                return None

            def actions(self):
                return self._actions

            def exec(self, position):
                return choose_disabled_toggle(self, position)

        monkeypatch.setattr(pages, "QMenu", InertMenu)
        window._context_menu(window.table.visualItemRect(window.table.item(0, 0)).center())
        assert time.monotonic() - start < 0.1
        assert "startup is active" in inspector.test_lbl.text()
        assert "startup is active" in panel.table.toolTip()
        assert not first.started and not second.started
        start = time.monotonic()
        window.close()
        assert time.monotonic() - start < 0.1
        window.deleteLater()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)
        assert not shiboken6.isValid(window)
        release.set()  # persistence may finish; startup must recheck cancellation
        job.thread.join(2)
        assert not job.thread.is_alive()
        assert not first.started and not second.started
        assert "B next" not in manager.config.module_states
        assert job.cancel.is_set() and job.progress[-1]
    finally:
        release.set()
        safety_release.cancel()
        if safety_release.ident is not None:
            safety_release.join(1)
        pulse.stop()
        for view in (inspector, panel):
            view.close()
            view.deleteLater()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)
        if shiboken6.isValid(window):
            _dispose(window)


def test_late_operator_selection_change_is_not_overwritten():
    first, second = _InertModule("A first", complete=False), _InertModule("B next")
    first.eco_cycle_timeout = 2
    manager, _saves = _manager([first, second], module_states={"B next": True})
    window = ModulesStatusWindow(manager, manager.bus)
    window._timer.stop()
    try:
        window.turn_all_on_btn.click()
        _pump(lambda: bool(first.started))
        manager.config.module_states["B next"] = False
        first._first_cycle_complete.set()
        _pump(lambda: window._bulk_job.progress[-1] and window.turn_all_on_btn.isEnabled())
        assert not second.started and manager.config.module_states["B next"] is False
        records = {name: (outcome, detail) for name, outcome, detail in window._bulk_job.progress[4]}
        assert records["B next"][0] == "held" and "selection changed" in records["B next"][1]
    finally:
        _dispose(window)


@pytest.mark.parametrize("transition", [
    "Chill", "Chill transition mark", "cancel", "generation", "shutdown",
    "attestation", "AI hold", "eligibility", "platform", "registration", "selection", "module stop",
])
def test_blocked_persistence_revalidates_every_bulk_start_hold(transition):
    name = ("File Integrity Monitor" if transition.startswith("Chill") else
            "AI Triage (Ollama)" if transition == "AI hold" else "Inert")
    module = (_optional(name, "angerona.modules.mobile_bridge", "MobileResponseBridge")
              if transition == "eligibility" else _InertModule(name))
    manager, _saves = _manager([module], module_states={name: False}, mobile_enabled=True)
    entered, release = threading.Event(), threading.Event()

    def blocked_save():
        entered.set()
        assert release.wait(5)

    manager.config.save = blocked_save
    window = ModulesStatusWindow(manager, manager.bus)
    window._timer.stop()
    beats = []
    pulse = QTimer()
    pulse.setInterval(5)
    pulse.timeout.connect(lambda: beats.append(1))
    pulse.start()
    replacement = None
    try:
        window.turn_all_on_btn.click()
        _pump(entered.is_set)
        _pump(lambda: len(beats) >= 3)
        job = window._bulk_job
        if transition == "Chill":
            manager.config.runtime_chill_active = manager.config.eco_mode = True
            module.stop()
        elif transition == "Chill transition mark":
            module.stop()
            module._chill_paused = True  # MainWindow marks this before publishing runtime Chill
        elif transition == "cancel":
            start = time.monotonic()
            window.close()
            assert time.monotonic() - start < 0.1
        elif transition == "generation":
            manager._control_generation += 1
        elif transition == "shutdown":
            manager._shutdown = True
        elif transition == "attestation":
            manager._ugcap_paused = True
        elif transition == "AI hold":
            manager.config.runtime_chill_ai_blocked = True
        elif transition == "eligibility":
            manager.config.mobile_enabled = False
        elif transition == "platform":
            module.supported_platforms = {"linux"}
        elif transition == "registration":
            replacement = _InertModule(name)
            manager.modules[name] = replacement
        elif transition == "selection":
            manager.config.module_states[name] = False
        elif transition == "module stop":
            BaseModule.stop(module)  # stop admission changes before any Chill marker is published
        release.set()
        _pump(lambda: not job.thread.is_alive())
        assert not module.started
        assert replacement is None or not replacement.started
        assert job.progress[3] == {"held": 1}, job.progress
        assert job.progress[-1]
        assert len(beats) >= 3
    finally:
        release.set()
        pulse.stop()
        _dispose(window)


def test_start_admission_runs_after_save_and_can_only_veto():
    module = _InertModule("Inert")
    manager, _saves = _manager([module])
    events = []
    manager.config.save = lambda: events.append("saved")

    def refuse(current):
        assert current is module and events == ["saved"]
        events.append("checked")
        return False

    module.status = "running"
    manager.set_enabled(module.name, True, start_admission=refuse)
    assert events == ["saved", "checked"]
    assert not module.started and module.status == "running"
    assert manager.config.module_states[module.name] is True


@pytest.mark.parametrize("changed_authority", ["shutdown", "generation", "registration", "selection", "attestation"])
def test_positive_admission_cannot_override_manager_authority(changed_authority):
    module = _InertModule("Inert")
    manager, _saves = _manager([module])

    def admit(_current):
        if changed_authority == "shutdown":
            manager._shutdown = True
        elif changed_authority == "generation":
            manager._control_generation += 1
        elif changed_authority == "registration":
            manager.modules[module.name] = _InertModule(module.name)
        elif changed_authority == "selection":
            manager.config.module_states[module.name] = False
        elif changed_authority == "attestation":
            manager._ugcap_paused = True
        return True

    manager.set_enabled(module.name, True, start_admission=admit)
    assert not module.started


def test_default_enable_still_forces_required_ugcap_guard_selection():
    guard = _optional("UGCAP Integrity Guard", "angerona.modules.ugcap_guard", "UGCAPGuardModule")
    manager, _saves = _manager([guard], ugcap_enabled=True)
    # This fixture owns the control authority started by UGCAP enrollment.
    authority = manager.bus._control_mesh
    rotator = authority._rotator
    try:
        manager.set_enabled(guard.name, False)
        assert manager.config.module_states[guard.name] is True and guard.started
    finally:
        try:
            manager.bus.close_mesh()
        finally:
            # close_mesh() has released its locks before this bounded join.
            rotator.join(timeout=2.0)
            assert not rotator.is_alive(), "test-owned mesh rotator did not retire"
        assert authority.snapshot()["closed"] is True


def test_unarmed_soar_displays_off_even_with_running_worker(monkeypatch):
    monkeypatch.delenv("ANGERONA_SOAR_KILL_AND_ROLLBACK", raising=False)
    module = _optional("Active Response SOAR", "angerona.modules.soar_engine", "ActiveResponseSOAR")
    module.status = "running"
    module.set_health(100)
    module._lifecycle_generation = 1
    manager, saves = _manager([module])
    restart = []
    monkeypatch.setattr(manager, "restart_module_generation", lambda *args: restart.append(args))
    center = ModulesStatusWindow(manager, manager.bus)
    center._timer.stop()
    panel = ModulesPanel(manager, manager.bus)
    inspector = ModuleInspector(manager, manager.bus, module)
    inspector._timer.stop()
    try:
        assert "Worker — running · health 100%" in inspector.status_lbl.text()
        assert pages.HEALTH_COLOR["ok"] not in inspector.status_lbl.styleSheet()
        assert "Off" in inspector.policy_lbl.text() and "operator policy" in inspector.policy_lbl.text()
        assert not inspector.restart_btn.isEnabled()
        assert not inspector.toggle_btn.isEnabled()
        assert inspector.toggle_btn.text() == "Selection unavailable"
        assert not panel.table.item(0, 0).flags() & Qt.ItemIsUserCheckable
        inspector._restart()
        assert "not armed by operator policy" in inspector.test_lbl.text()
        for item in (center.table.item(0, 1), panel.table.item(0, 2)):
            assert item.text() == "off"
            assert item.foreground().color().name() == pages.HEALTH_COLOR["off"]
            assert "Worker: running" in item.toolTip() and "operator policy" in item.toolTip()
        assert "0 running" in center.summary.text()

        class ChooseRestart(pages.QMenu):
            def exec(self, _position):
                actions = {item.text(): item for item in self.actions()}
                assert not actions["Selection unavailable"].isEnabled()
                assert not actions["Restart module"].isEnabled()
                return actions["Restart module"]  # Exercise the stale dispatch guard.

        monkeypatch.setattr(pages, "QMenu", ChooseRestart)
        center._context_menu(center.table.visualItemRect(center.table.item(0, 0)).center())
        assert "not armed by operator policy" in center.bulk_status.text()
        assert not restart and not saves and not module.started
    finally:
        for view in (panel, inspector):
            view.close()
            view.deleteLater()
        _dispose(center)


@pytest.mark.parametrize("hold", ["Chill", "Chill transition", "UGCAP", "shutdown"])
def test_restart_manager_refuses_policy_holds_without_stopping(hold, monkeypatch):
    module = _InertModule("File Integrity Monitor")
    module.status = "running"
    module._lifecycle_generation = 1
    manager, _saves = _manager([module], runtime_chill_active=hold == "Chill")
    module._chill_paused = hold == "Chill transition"
    manager._ugcap_paused = hold == "UGCAP"
    manager._shutdown = hold == "shutdown"
    restart = []
    monkeypatch.setattr(module, "restart_if_generation", lambda generation: restart.append(generation))

    assert not manager.restart_module_generation(module.name, module, 1)
    assert not restart and not module.started and module.status == "running"


def test_enabling_a_deep_module_during_chill_saves_selection_without_starting():
    module = _InertModule("File Integrity Monitor")
    manager, saves = _manager([module], runtime_chill_active=True, eco_mode=True)

    manager.set_enabled(module.name, True)

    assert saves and manager.config.module_states[module.name] is True
    assert not module.started and module.status == "stopped" and module._chill_paused is True


def test_disabling_a_parked_module_does_not_leave_a_stale_chill_hold():
    module = _InertModule("File Integrity Monitor")
    module._chill_paused = True
    manager, _saves = _manager([module], runtime_chill_active=True, eco_mode=True)

    manager.set_enabled(module.name, False)
    manager.config.runtime_chill_active = False
    manager.config.eco_mode = False
    manager.set_enabled(module.name, True)

    assert module.started and module._chill_paused is False


def test_inspector_restarts_the_displayed_generation_off_qt(monkeypatch):
    module = _InertModule("Inert")
    module.status = "running"
    module._lifecycle_generation = 12
    manager, _saves = _manager([module])
    calls = []

    def restart(generation):
        calls.append((generation, threading.get_ident()))
        return generation == module.lifecycle_generation

    monkeypatch.setattr(module, "restart_if_generation", restart)
    inspector = ModuleInspector(manager, manager.bus, module)
    inspector._timer.stop()
    try:
        assert inspector.restart_btn.isEnabled()
        module._lifecycle_generation = 13
        inspector._restart()
        _pump(lambda: "generation or module policy changed" in inspector.test_lbl.text())
        inspector._restart()
        _pump(lambda: "Restart accepted" in inspector.test_lbl.text())
        assert [generation for generation, _thread in calls] == [12, 13]
        assert all(thread != threading.get_ident() for _generation, thread in calls)
        assert not module.started
    finally:
        inspector.close()
        inspector.deleteLater()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)

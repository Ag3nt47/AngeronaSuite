"""The promo video's breach, replayed end to end through the real classes.

The stage tests exercise each detector alone and the case tests feed the
breach controller hand-written alerts. This module joins them: every alert
below is published by the real detector class from synthetic input, onto one
signed bus, in the order the video shows them, and the same bus then drives
the real case rule, breach latch, response rows and Adversary Combat.

Everything is inert. Process rows, registry values, the process-access
record and the connection row are supplied values; the payload is the bundled
benign marker file in a pytest temp directory; the firewall is a fake; and the
only processes ever signalled are disposable children this module starts.
"""
from __future__ import annotations

import hashlib
import time
from types import SimpleNamespace

import psutil
import pytest

from angerona.core import breach_state as breach
from angerona.core import incidents
from angerona.core.eventbus import Severity
from angerona.core.threat import event_disposition
from angerona.modules import beacon_detector, file_integrity, lsass_guard, process_monitor
from angerona.modules.file_integrity import FileIntegrityModule
from angerona.modules.yara_scanner import DEMO_LOADER_STUB_PAYLOAD, YaraScannerModule
from angerona.telemetry import sensors
from test_breach_lockdown import FakeFirewall, bind_provider
from test_video_parity_case_response import (
    SOURCE_REASON, alive, approve_and_execute, case_graph, children, decide, drain,  # noqa: F401
    installed_protect, rows, timeline_index)
from test_video_parity_detection import RULES, temp_root  # noqa: F401
from test_video_parity_detection_late import (
    _AccessProvider, _handle_request, _persistence_fixture, _run_guard)

PEER = "8.8.8.8"      # A supplied connection row only; nothing is ever sent.


def _register(graph, module):
    """Install a real detector on the case graph's signed bus.

    The live app runs each detector in its own worker; here a stage runs one
    bounded pass and is then marked running again, as it would still be.
    """
    module._angerona_origin = "builtin"
    module.bind(graph.bus)
    graph.manager.modules[module.name] = module
    return module


def _latest(graph, module_name, fragment=""):
    for event in graph.bus.recent(200):          # newest first
        if event.module == module_name and fragment in event.message:
            return event
    raise AssertionError(f"no {module_name} alert containing {fragment!r}")


class Walkthrough:
    """The six detector stages of the video, each one a real detector pass."""

    def __init__(self, graph, monkeypatch, temp, shell, service):
        self.graph, self.patch, self.temp = graph, monkeypatch, temp
        self.shell_pid, self.shell_born = shell.pid, psutil.Process(shell.pid).create_time()
        self.service_pid, self.service_born = service.pid, psutil.Process(service.pid).create_time()
        self.payload = temp / "upd-svc.exe"
        self.digest = hashlib.sha256(DEMO_LOADER_STUB_PAYLOAD).hexdigest()
        self.fim = _register(graph, FileIntegrityModule())
        self.fim.status = "running"
        self.yara = _register(graph, YaraScannerModule())
        self.yara.status = "running"
        self.scanner = self.yara._make_scanner(self.yara._compile_rules(RULES))
        self.fim._sweep_temp_executables()       # adopt what is already in temp

    def process_monitor(self):
        """j2: a document opens and quietly launches a script."""
        module = _register(self.graph, process_monitor.ProcessMonitorModule())
        table = (
            dict(pid=4100, ppid=None, name="WINWORD.EXE", exe=r"C:\Program Files\WINWORD.EXE",
                 cmdline=["WINWORD.EXE"], create_time=self.shell_born - 5.0),
            dict(pid=self.shell_pid, ppid=4100, name="powershell.exe",
                 exe=r"C:\Program Files\powershell.exe",
                 cmdline=["powershell.exe", "-NoProfile"], create_time=self.shell_born),
        )
        polls = []
        self.patch.setattr("psutil.pids", lambda: [])
        self.patch.setattr(process_monitor, "process_snapshot", lambda **_kwargs: (
            polls.append(True), sensors.ProcessSnapshot(table, time.time(), True, len(table), 0))[1])
        self.patch.setattr(module, "sleep", lambda *_a, **_k: module.stop() if polls else None)
        module.run()
        module.status = "running"
        return _latest(self.graph, "Process Monitor", "Office app")

    def payload_drop(self):
        """j3: the script drops a payload; FIM sees it, then a YARA rule matches."""
        self.payload.write_bytes(DEMO_LOADER_STUB_PAYLOAD)
        self.fim._sweep_temp_executables()
        seen = _latest(self.graph, "File Integrity Monitor", "New executable in temp directory")
        assert self.yara._scan_temp_drops(self.scanner) == (1, 0, 0)
        return seen, _latest(self.graph, "YARA Scanner", "demo_loader_stub")

    def persistence(self):
        """j4: seconds later, a new startup entry."""
        module, _own_bus, registry, _calls = _persistence_fixture(self.patch)
        _register(self.graph, module)
        waits = []

        def wait(_seconds):
            waits.append(True)
            if len(waits) == 2:
                registry.values["UpdSvc"] = (str(self.payload), 1)
            elif len(waits) == 4:
                module.stop()

        self.patch.setattr(module, "sleep", wait)
        module.run()
        module.status = "running"
        return _latest(self.graph, "Persistence Sweep", "New persistence entry")

    def credential_access(self):
        """j5: the payload requests a handle to lsass.exe."""
        image = str(self.payload)
        request = _handle_request(source_pid=self.service_pid, source_image=image,
                                  observed_at=self.service_born + 13.0)
        module = _register(self.graph, lsass_guard.LsassGuardModule(
            process_access_provider=_AccessProvider([request])))
        _run_guard(self.patch, module, [dict(pid=self.service_pid, name="upd-svc.exe", exe=image,
                                             cmdline=[image], create_time=self.service_born)])
        module.status = "running"
        return _latest(self.graph, "LSASS Credential-Access Guard", "requested a handle to lsass.exe")

    def beacon(self, *, listed=True):
        """j6: it calls home on a steady 60 second rhythm."""
        module = _register(self.graph, beacon_detector.BeaconDetectorModule())
        module.status = "running"
        state = {"now": 0.0, "present": True}
        born = self.service_born
        fake_process = type("Process", (), {
            "__init__": lambda self, _pid: None,
            "name": staticmethod(lambda: "upd-svc.exe"),
            "create_time": staticmethod(lambda: born)})
        # A module-local stand-in: the real psutil stays untouched for the
        # response worker, which must look at the real disposable children.
        self.patch.setattr(beacon_detector, "psutil", SimpleNamespace(
            Process=fake_process, NoSuchProcess=psutil.NoSuchProcess,
            AccessDenied=psutil.AccessDenied, Error=psutil.Error))
        self.patch.setattr(beacon_detector, "is_ip_flagged", lambda ip: listed and ip == PEER)
        # Only this module's view of the clock moves; alerts keep real timestamps.
        self.patch.setattr(beacon_detector, "time", SimpleNamespace(
            time=lambda: state["now"], monotonic=time.monotonic, sleep=time.sleep))
        self.patch.setattr(beacon_detector, "list_connections", lambda: [{
            "pid": self.service_pid, "status": "ESTABLISHED", "raddr": f"{PEER}:443",
        }] if state["present"] else [])
        end = time.time()
        counts = []
        for callback in range(4):
            state.update(now=end - (3 - callback) * 60.0, present=True)
            module._poll_once()
            counts.append(sum(1 for event in self.graph.bus.recent(200) if event.module == module.name))
            state["present"] = False
            module._poll_once()
        assert counts == [0, 0, 0, 1]             # four callbacks, never fewer
        return _latest(self.graph, "C2 Beacon Detector")


def _active(graph):
    graph.controller.process_once()
    return graph.controller.snapshot()


def _case_row(snapshot):
    return dict(snapshot.details)["Case"]


@pytest.fixture
def walkthrough(tmp_path, monkeypatch, temp_root, children):  # noqa: F811
    with case_graph(tmp_path) as graph:
        shell, service = children(), children()
        yield SimpleNamespace(graph=graph, shell=shell, service=service, temp=temp_root,
                              stages=Walkthrough(graph, monkeypatch, temp_root, shell, service))


def test_real_detector_alerts_correlate_into_one_five_lead_case_in_the_video_order(walkthrough, monkeypatch):
    graph, stages = walkthrough.graph, walkthrough.stages
    monkeypatch.setattr(breach, "protect_authority", lambda: (False, SOURCE_REASON))

    office = stages.process_monitor()
    assert office.severity is Severity.CRITICAL and "'powershell.exe -NoProfile'" in office.message
    assert not _active(graph).active

    seen, match = stages.payload_drop()
    assert seen.severity is Severity.MEDIUM and seen.details["mitre"] == "T1105"
    assert match.severity is Severity.HIGH and match.details["observed_content_sha256"] == stages.digest
    assert not _active(graph).active

    autorun = stages.persistence()
    assert autorun.severity is Severity.HIGH and autorun.details["mitre"] == "T1547.001"
    # Three detectors agree, and that is still one module short of a case.
    assert not _active(graph).active and not graph.controller.response_rows()

    access = stages.credential_access()
    assert access.severity is Severity.CRITICAL and access.details["mitre"] == "T1003.001"
    assert event_disposition(access) == "observation" and access.details["process_identity"] == "exact"
    opened = _active(graph)
    assert opened.active and opened.state == "breached"
    assert "4 leads · 4 detector modules" in _case_row(opened)

    callback = stages.beacon()
    assert callback.severity is Severity.HIGH and callback.message.startswith("Possible C2 beacon: upd-svc.exe")
    assert callback.details["mitre"] == "T1071.001" and callback.details["interval_s"] == 60.0
    snapshot = _active(graph)
    assert snapshot.active and snapshot.state == "breached" and snapshot.case_id == opened.case_id

    # "Five separate leads. Angerona correlates them into one case."
    assert "5 leads · 5 detector modules" in _case_row(snapshot)
    produced = [office, seen, match, autorun, access, callback]
    assert [event.ts for event in produced] == sorted(event.ts for event in produced)
    order = [timeline_index(snapshot, fragment) for fragment in (
        "First lead · Process Monitor", "Lead · YARA Scanner", "Lead · Persistence Sweep",
        "Lead · LSASS Credential-Access Guard", "4 leads correlated · case CASE-0001 opened",
        "Lead · C2 Beacon Detector")]
    assert order == sorted(order) and len(set(order)) == len(order)
    details = dict(snapshot.details)
    assert "alert-only observation; supporting evidence" in details["Lead 4 · LSASS Credential-Access Guard"]
    assert "supporting evidence" not in details["Lead 5 · C2 Beacon Detector"]
    # The Medium file alert is context, not a lead.
    assert not any(title.endswith("File Integrity Monitor") for title in details)
    assert "Angerona does not remove persistence entries" in details["Persistence entries"]
    assert details["Startup location · lead 3"] == (
        r"HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run · value UpdSvc")

    # The response rows name exactly what the leads observed.
    queue = rows(graph)
    assert set(queue) == {"kill_process", "isolate_host", "quarantine_file"}
    killed = queue["kill_process"]["action"]["targets"]
    assert len(killed) == 2
    assert any(label.startswith(f"powershell.exe · PID {stages.shell_pid} · created ") for label in killed)
    assert any(label.startswith(f"upd-svc.exe · PID {stages.service_pid} · created ") for label in killed)
    assert queue["quarantine_file"]["action"]["targets"] == [
        f"{stages.payload} · sha256 {stages.digest} · observed hash match required"]

    # A source session shows the red state and holds every approved action.
    provider = FakeFirewall()
    bind_provider(graph, provider, monkeypatch)
    for kind in breach.ROW_KINDS:
        held = approve_and_execute(graph, kind)
        assert held["status"].startswith(breach.ROW_HELD) and SOURCE_REASON in held["status"]
    assert alive(walkthrough.shell) and alive(walkthrough.service)
    assert stages.payload.read_bytes() == DEMO_LOADER_STUB_PAYLOAD
    assert provider.calls == [] and graph.combat.list_actions() == []
    assert graph.controller.snapshot().active


def test_stop_remove_recover_follow_the_real_detections_with_installed_authority(walkthrough, monkeypatch):
    graph, stages = walkthrough.graph, walkthrough.stages
    control = installed_protect(graph, monkeypatch)
    stages.process_monitor()
    stages.payload_drop()
    stages.persistence()
    stages.credential_access()
    stages.beacon()
    case_id = _active(graph).case_id
    assert "5 leads" in _case_row(graph.controller.snapshot())

    # Step one, stop it: approval, then the exact processes and the network.
    decide(graph, "kill_process", "approve")
    assert alive(walkthrough.shell) and alive(walkthrough.service)
    decide(graph, "kill_process", "execute")
    drain(graph)
    kill = rows(graph)["kill_process"]
    assert kill["status"].startswith(breach.ROW_EXECUTED), kill["status"]
    assert [receipt["label"] for receipt in kill["receipts"]] == ["A-0001", "A-0002"]
    walkthrough.shell.wait(timeout=10), walkthrough.service.wait(timeout=10)
    assert not alive(walkthrough.shell) and not alive(walkthrough.service)
    isolate = approve_and_execute(graph, "isolate_host")
    assert isolate["status"].startswith(breach.ROW_EXECUTED) and "LOCKED DOWN" in isolate["status"]
    assert graph.controller.snapshot().containment_state == "locked-down"

    # Step two, remove it: quarantine by the exact observed hash, with an undo.
    quarantine = approve_and_execute(graph, "quarantine_file")
    assert quarantine["status"].startswith(breach.ROW_EXECUTED), quarantine["status"]
    assert "QUARANTINED" in quarantine["status"] and "undo available" in quarantine["status"]
    assert not stages.payload.exists()
    journal = {record["action_id"]: record for record in graph.combat.list_actions()}
    receipt = journal[quarantine["receipts"][0]["action_id"]]
    assert receipt["details"]["sha256"] == stages.digest and receipt["reversible"] is True
    assert all(record["integrity_status"] == "verified" for record in journal.values())
    # "A fresh scan looks for anything left behind": nothing new is reported.
    before = len(graph.bus.recent(400))
    stages.fim._sweep_temp_executables()
    assert stages.yara._scan_temp_drops(stages.scanner) == (0, 0, 0)
    assert len(graph.bus.recent(400)) == before
    assert file_integrity.temp_drop_roots() == [str(walkthrough.temp)]

    # Step three, recover: lift only Angerona's rules, then review.
    assert not graph.controller.request_action(case_id, "review_resolved")
    assert graph.controller.request_action(case_id, "lift_lockdown")
    graph.controller.process_once()
    drain(graph)
    assert rows(graph)["isolate_host"]["status"].startswith(breach.ROW_LIFTED)
    assert control.firewall.rules == {"User existing allow rule": {"action": "allow"}}
    assert graph.controller.snapshot().active          # lifting is not reviewing
    assert graph.controller.request_action(case_id, "review_resolved")
    graph.controller.process_once()
    report = graph.controller.snapshot()
    assert not report.active and report.state == "resolved"
    order = [timeline_index(report, fragment) for fragment in (
        "First lead · Process Monitor", "Lead · YARA Scanner", "Lead · Persistence Sweep",
        "Lead · LSASS Credential-Access Guard", "leads correlated · case CASE-0001 opened",
        "Lead · C2 Beacon Detector", "kill_process approved by operator",
        "kill_process executed · verified · receipt A-0001", "isolate_host executed · verified",
        "quarantine_file executed · verified", "Lockdown lifted · verified",
        "Case reviewed / resolved by operator")]
    assert order == sorted(order) and len(set(order)) == len(order)

    # The after-action timeline survives a restart.
    graph.controller.close()
    restarted = breach.BreachStateController(graph.manager, start=False)
    try:
        restarted.process_once()
        saved = restarted._cases[case_id]
        assert saved["resolved"] is True and not restarted.snapshot().active
        assert [entry["text"] for entry in saved["timeline"]] == [text for _when, text in report.timeline]
    finally:
        restarted.close()


def test_alert_only_observation_supports_a_case_but_never_anchors_one(walkthrough, monkeypatch):
    graph, stages = walkthrough.graph, walkthrough.stages
    monkeypatch.setattr(breach, "protect_authority", lambda: (False, SOURCE_REASON))
    assert incidents.CASE_MIN_ACTIVE_MODULES == 3
    assert incidents._SUPPORTING_POLICIES == {
        ("LSASS Credential-Access Guard", "lsass-handle-request-alert-only")}

    # Two active detectors plus the observation and an unlisted cadence: four
    # modules have spoken, but only two with active alerts, so there is no case.
    stages.process_monitor()
    stages.payload_drop()
    access = stages.credential_access()
    cadence = stages.beacon(listed=False)
    assert cadence.severity is Severity.MEDIUM and event_disposition(cadence) == "observation"
    assert not _active(graph).active and not graph.controller.response_rows()

    # The cadence observation is not a reviewed supporting policy at all.
    lead = incidents.make_lead(access)
    assert lead is not None and lead.supporting and lead.stage == "credential-access"
    assert incidents.make_lead(cadence) is None

    # A third active detector anchors the group the observation completes.
    stages.persistence()
    snapshot = _active(graph)
    assert snapshot.active and "4 leads · 4 detector modules" in _case_row(snapshot)


def test_supporting_lead_names_a_process_only_with_an_exact_identity(walkthrough):
    stages = walkthrough.stages
    stages.process_monitor()
    stages.payload_drop()
    stages.persistence()
    access = stages.credential_access()
    leads = [incidents.make_lead(event) for event in reversed(walkthrough.graph.bus.recent(200))]
    leads = [lead for lead in leads if lead is not None]
    assert [lead.module for lead in leads] == [
        "Process Monitor", "YARA Scanner", "Persistence Sweep", "LSASS Credential-Access Guard"]
    assert incidents.case_qualifies(leads) == (True, "multi-stage case")
    targets = incidents.harvest_targets(leads)
    assert (stages.service_pid, stages.service_born, "upd-svc.exe") in targets.processes

    # The same observation without a proven generation names no process.
    access.details["process_identity"] = "unverified"
    unverified = [incidents.CaseLead(lead.module, lead.severity, lead.message, lead.ts, lead.technique,
                                     lead.stage, lead.signature,
                                     access if lead.supporting else lead.event, lead.supporting)
                  for lead in leads]
    assert [row[0] for row in incidents.harvest_targets(unverified).processes] == [stages.shell_pid]
    # And active alerts alone must still meet the severity threshold.
    assert incidents.case_qualifies([lead for lead in leads if lead.supporting]) == (
        False, "fewer than 4 distinct detector modules")

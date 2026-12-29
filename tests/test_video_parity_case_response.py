"""Replay of the promo video's breach walk-through with inert providers.

Every detector event below is synthetic and signed by a test bus; the
firewall is a fake, files live in pytest temp directories and the only
process that is ever signalled is a disposable child this module starts.
"""
from __future__ import annotations

import hashlib
import json
import subprocess
import sys
import time
from contextlib import contextmanager
from dataclasses import asdict, replace
from types import SimpleNamespace

import psutil
import pytest

from angerona.core import breach_state as breach
from angerona.core import incidents
from angerona.core.eventbus import BusAuthority, Event, EventBus, Severity
from angerona.core.module_base import BaseModule
from angerona.modules.adversary_combat import AdversaryCombat
from test_breach_lockdown import FakeFirewall, bind_provider
from test_breach_state import execute_next

SOURCE_REASON = "Source Observe mode cannot authorize host network or process mutation."
MODULES = ("Process Monitor", "File Integrity Monitor", "YARA Scanner", "Persistence Sweep",
           "LSASS Credential-Access Guard", "C2 Beacon Detector")


class _InertDetector(BaseModule):
    __module__ = "angerona.modules.inert_case_fixture"

    def run(self):
        pass


def _detector(name, bus, *, origin="builtin"):
    module = type("InertDetector", (_InertDetector,), {
        "name": name, "__module__": "angerona.modules.inert_case_fixture"})()
    module._angerona_origin = origin
    module.bind(bus)
    module.status = "running"
    return module


@pytest.fixture
def children():
    """Disposable sleeping children owned by this test; always reaped."""
    started = []

    def spawn():
        child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(120)"])
        started.append(child)
        return child

    yield spawn
    for child in started:
        if child.poll() is None:
            child.kill()
        try:
            child.wait(timeout=10)
        except Exception:
            pass


def alive(child) -> bool:
    try:
        return psutil.Process(child.pid).status() != psutil.STATUS_ZOMBIE
    except psutil.NoSuchProcess:
        return False


def installed_protect(graph, monkeypatch):
    """Test-only native-authority DI (as tests/test_breach_lockdown.py does).

    The firewall provider is the inert FakeFirewall and the Windows-only
    companion-ownership inventory is replaced by a recorder. These replays
    end real disposable children, so every platform takes the portable
    termination path: the Windows retained-handle path needs the running
    application's own-process roster, which this bare graph does not have, and
    is covered with a fake native layer in tests/test_windows_process_lease.py
    and tests/test_breach_lockdown.py. No production flag or argument is
    involved.
    """
    from angerona.modules import adversary_combat as combat_module
    monkeypatch.setattr(combat_module, "_WINDOWS_PROCESS_CUSTODY", False)
    monkeypatch.setattr(breach, "protect_authority", lambda: (True, "Inert installed authority fixture"))
    provider = FakeFirewall()
    bind_provider(graph, provider, monkeypatch)
    ownership_checks = []
    monkeypatch.setattr(graph.combat, "_require_process_not_owned",
                        lambda pid, created, exe, **_kwargs: ownership_checks.append((pid, created)))
    graph.combat._host_authority_verified = True  # What the worker samples at start.
    return SimpleNamespace(firewall=provider, ownership_checks=ownership_checks)


@contextmanager
def case_graph(tmp_path, *, key=b"v" * 32, clock=time.time, **settings):
    """An armed (HMAC) bus without the UGCAP mesh, as a default install has."""
    data = tmp_path / "data"
    data.mkdir(parents=True, exist_ok=True)
    config = SimpleNamespace(data_dir=data, adversary_combat_enabled=True,
        adversary_combat_mode="contain", adversary_combat_min_severity="HIGH",
        adversary_combat_isolate_host=True, adversary_combat_activate_honeypots=False,
        adversary_combat_quarantine_files=True, adversary_combat_block_network=False,
        adversary_combat_process_action="suspend", breach_auto_isolate_enabled=True,
        breach_lifted_cases=[], save=lambda: None)
    for name, value in settings.items():
        setattr(config, name, value)
    bus = EventBus()
    bus.arm(BusAuthority(key))
    assert not bus.mesh_required
    combat = AdversaryCombat(data, rollback_anchor={})
    manager = SimpleNamespace(config=config, bus=bus, modules={combat.name: combat})
    for name in MODULES:
        manager.modules[name] = _detector(name, bus)
    combat.bind(bus)
    combat.bind_manager(manager)
    combat.status = "running"
    combat._response_initialized = True
    controller = breach.BreachStateController(manager, start=False, clock=clock)
    graph = SimpleNamespace(bus=bus, combat=combat, manager=manager, config=config,
                            controller=controller, data=data, tmp=tmp_path)
    try:
        yield graph
    finally:
        controller.close()


def publish_chain(graph, *, child=None, parent=None, payload=None, start=None, skip=(), born=None, tag=""):
    """Step A: the video's alerts from the detector modules, in order."""
    start = time.time() - 4 if start is None else start
    pid, child_born = (child.pid, psutil.Process(child.pid).create_time()) if child else (5120, 1_700_000_048.0)
    born = child_born if born is None else born
    parent_pid, parent_born = ((parent.pid, psutil.Process(parent.pid).create_time()) if parent
                               else (4242, 1_700_000_043.0))
    path = str(payload) if payload else str(graph.tmp / "upd-svc.exe")
    digest = hashlib.sha256(payload.read_bytes()).hexdigest() if payload else "c" * 64
    alerts = (
        ("Process Monitor", Severity.HIGH, "Office app 'winword.exe' spawned 'powershell.exe' (pid 4242) — possible macro abuse.",
         dict(pid=parent_pid, ppid=3100, parent="winword.exe", name="powershell.exe",
              process_create_time=parent_born, mitre="T1059.001", active_attack=True)),
        ("File Integrity Monitor", Severity.HIGH, "New executable written: upd-svc.exe",
         dict(path=path, observed_content_sha256=digest, active_attack=True)),
        ("YARA Scanner", Severity.HIGH, "YARA rule match in upd-svc.exe",
         dict(path=path, observed_content_sha256=digest, rule="Inert_Fixture_Rule", active_attack=True)),
        ("Persistence Sweep", Severity.HIGH, r"New autorun: HKCU\Software\Microsoft\Windows\CurrentVersion\Run\Updater",
         dict(mitre="T1547.001", active_attack=True)),
        ("LSASS Credential-Access Guard", Severity.CRITICAL, f"LSASS credential-access attempt: upd-svc.exe (pid {pid})",
         dict(pid=pid, name="upd-svc.exe", ppid=parent_pid, parent="powershell.exe", process_create_time=born,
              mitre="T1003.001", active_attack=True)),
        ("C2 Beacon Detector", Severity.HIGH, f"Possible C2 beacon: upd-svc.exe → 203.0.113.50",
         dict(pid=pid, name="upd-svc.exe", process_create_time=born, remote="203.0.113.50", interval_s=60.0,
              mitre="T1071", active_attack=True)),
    )
    for index, (module, severity, message, details) in enumerate(alerts):
        if module in skip:
            continue
        producer = graph.manager.modules[module]
        producer.publish_event(Event(module, message + tag, severity, start + index * 0.5, details))
    return SimpleNamespace(pid=pid, born=born, parent_pid=parent_pid, parent_born=parent_born,
                           path=path, digest=digest)


def rows(graph):
    return {row["action"]["kind"]: row for row in graph.controller.response_rows()}


def decide(graph, kind, operation):
    assert graph.controller.request_response(rows(graph)[kind]["request_id"], operation)
    graph.controller.process_once()


def drain(graph):
    """Run every queued response-worker command, then fold the results."""
    while graph.combat._queue.qsize():
        execute_next(graph.combat)
    graph.controller.process_once()


def approve_and_execute(graph, kind):
    decide(graph, kind, "approve")
    assert rows(graph)[kind]["status"] == breach.ROW_APPROVED
    decide(graph, kind, "execute")
    drain(graph)
    return rows(graph)[kind]


def timeline_index(snapshot, fragment):
    matches = [index for index, (_when, text) in enumerate(snapshot.timeline) if fragment in text]
    assert matches, (fragment, snapshot.timeline)
    return matches[0]


# ── Step A/B: the correlation rule ────────────────────────────────────────────

def test_rule_thresholds_are_named_and_time_adjacency_alone_never_makes_a_case(tmp_path):
    assert (incidents.CASE_MIN_MODULES, incidents.CASE_MIN_STAGES) == (4, 3)
    assert (incidents.CASE_MIN_CRITICAL, incidents.CASE_MIN_HIGH) == (1, 2)
    assert incidents.CASE_WINDOW_SECONDS == 120.0 and incidents.CASE_LEAD_MIN_SEVERITY is Severity.HIGH
    with case_graph(tmp_path) as graph:
        monitor = graph.manager.modules["Process Monitor"]
        # Six HIGH alerts within seconds from ONE module: adjacent, not a case.
        for index in range(6):
            monitor.emit(f"Suspicious child process {index}", Severity.HIGH, pid=7000 + index,
                         process_create_time=1_700_000_000.0 + index, active_attack=True)
        graph.controller.process_once()
        assert not graph.controller.snapshot().active and not graph.controller.response_rows()
        # The legacy burst correlator still groups them; that is not a case.
        burst = incidents.IncidentCorrelator()
        for event in graph.bus.recent(6):
            burst.on_event(event)
        assert burst.incidents()[0].count == 6


def test_too_few_modules_or_stages_or_a_slow_drip_do_not_qualify(tmp_path):
    with case_graph(tmp_path / "modules") as graph:
        # Three modules / three stages: one module short.
        publish_chain(graph, skip=("File Integrity Monitor", "YARA Scanner", "Persistence Sweep"))
        graph.controller.process_once()
        assert not graph.controller.snapshot().active
    with case_graph(tmp_path / "stages") as graph:
        # Four modules, but only two stages (execution, payload delivery).
        graph.manager.modules["AMSI Bridge"] = _detector("AMSI Bridge", graph.bus)
        graph.manager.modules["ETW Real-Time Process Sensor"] = _detector("ETW Real-Time Process Sensor", graph.bus)
        for name in ("Process Monitor", "AMSI Bridge", "ETW Real-Time Process Sensor", "YARA Scanner", "File Integrity Monitor"):
            graph.manager.modules[name].emit(f"{name} high alert", Severity.HIGH, active_attack=True)
        graph.controller.process_once()
        assert not graph.controller.snapshot().active
    with case_graph(tmp_path / "drip") as graph:
        # Enough modules and stages, but more than the window apart.
        events = []
        for index, name in enumerate(("Process Monitor", "YARA Scanner", "Persistence Sweep", "C2 Beacon Detector")):
            graph.manager.modules[name].publish_event(Event(name, "slow alert", Severity.HIGH,
                time.time() + index * (incidents.CASE_WINDOW_SECONDS + 1), {"active_attack": True}))
            events.append(graph.bus.recent(1)[0])
        leads = [incidents.make_lead(event) for event in events]
        assert all(leads) and not incidents.case_qualifies(leads)[0]
        builder = incidents.MultiStageCaseBuilder()
        assert all(builder.add(lead) is None for lead in leads)
        # MEDIUM alerts are below the lead floor however many modules agree.
        for name in MODULES:
            graph.manager.modules[name].emit("medium alert", Severity.MEDIUM, active_attack=True)
        graph.controller.process_once()
        assert not graph.controller.snapshot().active


def test_unsigned_foreign_remote_practice_and_spoofed_events_are_never_leads(tmp_path):
    with case_graph(tmp_path / "foreign") as graph:
        now = time.time()
        # 1. Caller-supplied module names with a valid bus signature but no
        #    live module provenance (e.g. a bridge or an imported report).
        for index, name in enumerate(MODULES):
            graph.bus.publish(Event(name, "spoofed alert", Severity.CRITICAL, now, {"active_attack": True, "n": index}))
        # 2. A plugin (not built-in) and an unregistered producer.
        plugin = _detector("Process Monitor Plugin", graph.bus, origin="plugin")
        graph.manager.modules[plugin.name] = plugin
        plugin.emit("plugin alert", Severity.CRITICAL, active_attack=True, mitre="T1059")
        stranger = _detector("C2 Beacon Detector", graph.bus)  # same name, not the registered instance
        stranger.emit("unregistered instance", Severity.CRITICAL, active_attack=True)
        # 3. Remote observe-only, practice, health and response-tier records.
        for extra in ({"node_origin": "other-host"}, {"simulated": True}, {"observation_only": True},
                      {"active_attack": False, "disposition": "observation"}):
            for name in MODULES:
                graph.manager.modules[name].emit("non-local or non-active alert", Severity.CRITICAL,
                                                 **{"active_attack": True, **extra})
        graph.combat.emit("response summary", Severity.CRITICAL, active_attack=True)
        graph.controller.process_once()
        assert not graph.controller.snapshot().active and not graph.controller.response_rows()
        assert graph.combat._queue.qsize() == 0
    # An unarmed bus signs nothing: the same chain is unsigned and not a case.
    with case_graph(tmp_path / "unsigned") as graph:
        graph.bus._authority = None
        publish_chain(graph)
        assert all(not event.hmac_sig for event in graph.bus.recent(6))
        graph.controller.process_once()
        assert not graph.controller.snapshot().active
        assert incidents.make_lead(graph.bus.recent(1)[0]) is None


# ── Step B/C: one case, latched without the mesh, with no automatic action ───

def test_alerts_correlate_into_one_case_that_latches_without_mesh_or_any_automatic_action(tmp_path, monkeypatch):
    monkeypatch.setattr(breach, "protect_authority", lambda: (False, SOURCE_REASON))
    with case_graph(tmp_path) as graph:
        assert graph.config.breach_auto_isolate_enabled is True and not graph.bus.mesh_required
        chain = publish_chain(graph)
        originals = graph.bus.recent(6)
        # No single alert satisfies the mesh-bound single-event breach proof.
        assert all(breach.verified_breach(event, graph.bus, graph.manager.modules) is None for event in originals)
        assert not graph.controller.snapshot().active  # The bus callback never latches inline.
        graph.controller.process_once()
        snapshot = graph.controller.snapshot()
        assert snapshot.active and snapshot.state == "breached" and len(snapshot.case_id) == 32
        details = dict(snapshot.details)
        assert details["Case"].startswith("CASE-0001 · 6 leads · 6 detector modules")
        assert "grants no response authority" in details["Response authority"]
        assert details["Authority"] == SOURCE_REASON
        assert [name for name in details if name.startswith("Lead ")][0] == "Lead 1 · Process Monitor"
        assert "T1003.001" in details["Lead 5 · LSASS Credential-Access Guard"]
        assert "manual removal" in details["Persistence entries"]
        # One stable case: more leads and more review passes never rename it.
        graph.manager.modules["C2 Beacon Detector"].emit("Possible C2 beacon: second callback", Severity.HIGH,
            pid=chain.pid, process_create_time=chain.born, remote="203.0.113.50", active_attack=True)
        for _ in range(3):
            graph.controller.process_once()
        assert graph.controller.snapshot().case_id == snapshot.case_id
        assert dict(graph.controller.snapshot().details)["Case"].startswith("CASE-0001 · 7 leads")
        # Typed targets come only from the leads' own details.
        queue = rows(graph)
        assert list(queue) == ["kill_process", "isolate_host", "quarantine_file"]
        assert all(row["status"] == breach.ROW_PENDING and row["case_id"] == snapshot.case_id for row in queue.values())
        assert queue["kill_process"]["action"]["targets"] == [
            "powershell.exe · PID 4242 · created " + time.strftime("%H:%M:%S", time.localtime(chain.parent_born)),
            "upd-svc.exe · PID 5120 · created " + time.strftime("%H:%M:%S", time.localtime(chain.born))]
        assert queue["isolate_host"]["action"]["targets"] == [
            "Ethernet · Wi-Fi · other interfaces; IPv4 / IPv6 · inbound and outbound"]
        assert chain.digest in queue["quarantine_file"]["message"] and chain.path in queue["quarantine_file"]["message"]
        # Crucially: nothing was requested, queued or journaled automatically.
        assert graph.combat._queue.qsize() == 0 and not graph.combat._breach_pending
        assert graph.combat.list_actions() == []
        assert snapshot.containment_state == "not-requested"
        actions = {row.action: row for row in graph.controller.snapshot().actions}
        assert actions["investigate"].enabled and actions["trace"].enabled
        assert not actions["isolate"].enabled and not actions["kill"].enabled and not actions["patch"].enabled
        assert actions["isolate"].reason == SOURCE_REASON


def test_response_worker_refuses_automatic_forged_or_foreign_case_commands(tmp_path, monkeypatch, children):
    with case_graph(tmp_path) as graph:
        installed_protect(graph, monkeypatch)
        bystander = children()
        chain = publish_chain(graph)
        graph.controller.process_once()
        case_id = graph.controller.snapshot().case_id
        evidence = graph.controller._cases[case_id]["case"]
        request = graph.combat.request_breach_action
        exact = (chain.pid, chain.born)
        assert incidents.verify_case(evidence, graph.bus, graph.manager.modules).case_id == case_id
        # Never automatic, never batched, never with a caller-chosen target.
        assert not request(None, case_id, "isolate", "1" * 32, case=evidence, automatic=True)
        assert not request(None, case_id, "isolate", "1" * 32, case=evidence, reviewed_cases=("a" * 32,))
        assert not request(None, case_id, "kill", "1" * 32, case=evidence,
                           target=(bystander.pid, psutil.Process(bystander.pid).create_time()))
        assert not request(None, case_id, "kill", "1" * 32, case=evidence, target=(chain.pid, chain.born + 1.0))
        assert not request(None, case_id, "quarantine", "1" * 32, case=evidence, target=(chain.path, "d" * 64))
        assert not request(None, "f" * 32, "kill", "1" * 32, case=evidence, target=exact)
        assert not request(None, case_id, "quarantine", "1" * 32, target=(chain.path, chain.digest))
        assert not request(None, case_id, "lift_lockdown", "1" * 32, case=evidence)
        # Tampered or re-targeted lead evidence no longer verifies.
        lead = evidence.leads[4]
        forged_event = replace(lead.event, details={**lead.event.details, "pid": bystander.pid,
                               "process_create_time": psutil.Process(bystander.pid).create_time()})
        forged = replace(evidence, leads=(*evidence.leads[:4], replace(lead, event=forged_event), *evidence.leads[5:]))
        assert incidents.verify_case(forged, graph.bus, graph.manager.modules) is None
        assert not request(None, case_id, "kill", "1" * 32, case=forged,
                           target=(bystander.pid, psutil.Process(bystander.pid).create_time()))
        # A producer that is no longer a registered built-in detector.
        removed = graph.manager.modules.pop("LSASS Credential-Access Guard")
        assert not request(None, case_id, "kill", "1" * 32, case=evidence, target=exact)
        graph.manager.modules[removed.name] = removed
        assert graph.combat._queue.qsize() == 0 and alive(bystander)
        # The exact request is admitted, but a changed producer set at
        # execution time still holds it.
        assert request(None, case_id, "kill", "2" * 32, case=evidence, target=exact)
        graph.manager.modules.pop(removed.name)
        assert execute_next(graph.combat)["state"] == "held"
        assert graph.combat.list_actions() == []


def test_detector_owned_receipts_are_required_at_intake_and_again_at_execution(tmp_path, monkeypatch):
    with case_graph(tmp_path / "unreceipted") as graph:
        scanner = graph.manager.modules["YARA Scanner"]
        receipts = set()
        # Shaped like the YARA scanner's own retained-observation verifier.
        scanner.verify_detection_event = lambda event: event.message in receipts
        # Without YARA's receipt its alert is not a lead: 3 modules is no case.
        publish_chain(graph, skip=("Persistence Sweep", "LSASS Credential-Access Guard", "C2 Beacon Detector"))
        graph.manager.modules["Persistence Sweep"].emit("New autorun", Severity.HIGH, mitre="T1547.001", active_attack=True)
        graph.controller.process_once()
        assert not graph.controller.snapshot().active
    with case_graph(tmp_path / "revoked") as graph:
        installed_protect(graph, monkeypatch)
        scanner = graph.manager.modules["YARA Scanner"]
        receipts = {"YARA rule match in upd-svc.exe"}
        scanner.verify_detection_event = lambda event: event.message in receipts
        publish_chain(graph)
        graph.controller.process_once()
        assert dict(graph.controller.snapshot().details)["Case"].startswith("CASE-0001 · 6 leads")
        # The detector generation that vouched for the lead is gone.
        receipts.clear()
        held = approve_and_execute(graph, "isolate_host")
        assert held["status"].startswith(breach.ROW_HELD) and "could not be verified" in held["status"]
        assert graph.combat._queue.qsize() == 0 and graph.combat.list_actions() == []


# ── Step D/E in a Source Observe session: HELD, nothing touched ───────────────

def test_source_observe_session_ends_every_approved_row_as_held_and_touches_nothing(tmp_path, monkeypatch, children):
    monkeypatch.setattr(breach, "protect_authority", lambda: (False, SOURCE_REASON))
    payload = tmp_path / "upd-svc.exe"
    payload.write_bytes(b"inert fixture payload")
    with case_graph(tmp_path) as graph:
        provider = FakeFirewall()
        bind_provider(graph, provider, monkeypatch)
        child = children()
        publish_chain(graph, child=child, payload=payload)
        graph.controller.process_once()
        case_id = graph.controller.snapshot().case_id
        # Execute before approval is refused outright.
        decide(graph, "kill_process", "execute")
        assert rows(graph)["kill_process"]["status"] == breach.ROW_PENDING and graph.combat._queue.qsize() == 0
        for kind in breach.ROW_KINDS:
            row = approve_and_execute(graph, kind)
            assert row["status"].startswith(breach.ROW_HELD) and SOURCE_REASON in row["status"], row["status"]
            assert row["receipts"] == []
        assert alive(child) and payload.read_bytes() == b"inert fixture payload"
        assert provider.calls == [] and provider.rules == {"User existing allow rule": {"action": "allow"}}
        assert graph.combat.list_actions() == []
        snapshot = graph.controller.snapshot()
        assert snapshot.active and snapshot.case_id == case_id and snapshot.containment_state == "held"
        assert timeline_index(snapshot, "kill_process approved by operator") < timeline_index(snapshot, "kill_process HELD")
        assert SOURCE_REASON in snapshot.timeline[timeline_index(snapshot, "isolate_host HELD")][1]
        # The dialog offers no host action either, and says why.
        assert not graph.controller.request_action(case_id, "kill")
        assert not graph.controller.request_action(case_id, "isolate")
        # A HELD row is not terminal: approval is needed again, per attempt.
        decide(graph, "kill_process", "execute")
        assert rows(graph)["kill_process"]["status"].startswith(breach.ROW_HELD) and graph.combat._queue.qsize() == 0


# ── Steps D–H with installed authority, in the video's order ─────────────────

def test_operator_approved_response_replays_the_video_in_order(tmp_path, monkeypatch, children):
    payload = tmp_path / "upd-svc.exe"
    payload.write_bytes(b"inert fixture payload")
    with case_graph(tmp_path) as graph:
        control = installed_protect(graph, monkeypatch)
        shell, service = children(), children()
        chain = publish_chain(graph, child=service, parent=shell, payload=payload)
        graph.controller.process_once()
        case_id = graph.controller.snapshot().case_id
        actions = {row.action: row.enabled for row in graph.controller.snapshot().actions}
        assert actions["isolate"] and actions["kill"] and not actions["lift_lockdown"]

        # Approval alone changes nothing; execution is a separate decision.
        decide(graph, "kill_process", "approve")
        assert rows(graph)["kill_process"]["status"] == breach.ROW_APPROVED
        assert alive(shell) and alive(service) and graph.combat._queue.qsize() == 0

        # E1. "The response queue ends the exact process."
        decide(graph, "kill_process", "execute")
        assert rows(graph)["kill_process"]["status"] == breach.ROW_SUBMITTED
        assert graph.combat._queue.qsize() == 2  # one terminate per exact generation
        drain(graph)
        kill = rows(graph)["kill_process"]
        assert kill["status"].startswith(breach.ROW_EXECUTED) and "journaled" in kill["status"], kill["status"]
        assert [receipt["label"] for receipt in kill["receipts"]] == ["A-0001", "A-0002"]
        assert all(receipt["action_id"].startswith("act-") and receipt["action_id"] in kill["status"]
                   for receipt in kill["receipts"])
        shell.wait(timeout=10), service.wait(timeout=10)
        assert not alive(shell) and not alive(service)
        assert sorted(control.ownership_checks)[0][0] in {shell.pid, service.pid}

        # E2. "...and locks down the network."
        isolate = approve_and_execute(graph, "isolate_host")
        assert isolate["status"].startswith(breach.ROW_EXECUTED) and "LOCKED DOWN" in isolate["status"]
        assert [receipt["label"] for receipt in isolate["receipts"]] == ["A-0003"]
        assert len(control.firewall.rules) == 3
        assert graph.controller.snapshot().containment_state == "locked-down"
        assert not graph.controller.request_action(case_id, "review_resolved")  # Review is blocked while locked down.

        # F. "The payload is quarantined by its exact hash, with an undo."
        quarantine = approve_and_execute(graph, "quarantine_file")
        assert quarantine["status"].startswith(breach.ROW_EXECUTED), quarantine["status"]
        assert "QUARANTINED" in quarantine["status"] and "undo available" in quarantine["status"]
        assert [receipt["label"] for receipt in quarantine["receipts"]] == ["A-0004"]
        assert not payload.exists()
        journal = {record["action_id"]: record for record in graph.combat.list_actions()}
        receipt = journal[quarantine["receipts"][0]["action_id"]]
        assert receipt["action"] == "quarantine_file" and receipt["details"]["sha256"] == chain.digest
        assert receipt["reversible"] is True and receipt["integrity_status"] == "verified"
        assert graph.combat.undo_action(receipt["action_id"])["ok"] is True
        assert payload.read_bytes() == b"inert fixture payload"

        # Every action left a signed receipt and used Combat's own action names.
        journal = graph.combat.list_actions()
        assert sorted(record["action"] for record in journal) == [
            "isolate_host", "quarantine_file", "terminate_process", "terminate_process"]
        assert all(record["integrity_status"] == "verified" and record["trigger_module"] == "Adversary Combat"
                   for record in journal)
        assert {record["details"]["pid"] for record in journal if record["action"] == "terminate_process"} == {
            shell.pid, service.pid}
        requests = [event for event in graph.bus.recent(64)
                    if event.module == "Adversary Combat" and event.details.get("operator_approved") is True]
        assert len(requests) == 4 and all(event.details["breach_case_id"] == case_id for event in requests)

        # G. "Lift the lockdown, and only the rules Angerona created are removed."
        assert graph.controller.request_action(case_id, "lift_lockdown")
        graph.controller.process_once()
        drain(graph)
        lifted = rows(graph)["isolate_host"]
        assert lifted["status"].startswith(breach.ROW_LIFTED) and "receipt A-0003 matched" in lifted["status"]
        assert control.firewall.rules == {"User existing allow rule": {"action": "allow"}}
        snapshot = graph.controller.snapshot()
        assert snapshot.active and snapshot.containment_state == "lifted"  # Lifting is not reviewing.

        # H. "Mark the case reviewed, and keep the after-action report."
        assert graph.controller.request_action(case_id, "review_resolved")
        graph.controller.process_once()
        snapshot = graph.controller.snapshot()
        assert not snapshot.active and snapshot.state == "resolved" and snapshot.case_id == case_id
        order = [timeline_index(snapshot, fragment) for fragment in (
            "First lead · Process Monitor", "leads correlated · case CASE-0001 opened",
            "kill_process approved by operator", "kill_process executed · verified · receipt A-0001",
            "isolate_host executed · verified · receipt A-0003", "quarantine_file executed · verified · receipt A-0004",
            "Lockdown lifted · verified", "Case reviewed / resolved by operator")]
        assert order == sorted(order) and len(set(order)) == len(order)
        assert len(snapshot.timeline) <= 64
        # A reviewed case accepts no further response.
        assert not graph.controller.request_action(case_id, "kill")
        assert not graph.controller.request_response(lifted["request_id"], "approve")
        graph.controller.process_once()
        assert graph.controller.snapshot().timeline == snapshot.timeline
        assert graph.combat._queue.qsize() == 0


def test_lockdown_undone_from_action_history_is_reflected_and_timeline_stays_bounded(tmp_path, monkeypatch):
    now = [time.time()]
    with case_graph(tmp_path, clock=lambda: now[0]) as graph:
        control = installed_protect(graph, monkeypatch)
        publish_chain(graph, start=now[0] - 4)
        graph.controller.process_once()
        case_id = graph.controller.snapshot().case_id
        row = approve_and_execute(graph, "isolate_host")
        assert row["status"].startswith(breach.ROW_EXECUTED)
        # Undo from Action history uses the same exact receipt.
        assert graph.combat.undo_action(row["receipts"][0]["action_id"])["ok"] is True
        now[0] += 5
        graph.controller.process_once()
        assert graph.controller.snapshot().containment_state == "lifted"
        assert rows(graph)["isolate_host"]["status"] == breach.ROW_LIFTED
        assert control.firewall.rules == {"User existing allow rule": {"action": "allow"}}
        assert graph.controller.snapshot().active  # Still a separate review decision.
        case = graph.controller._cases[case_id]
        for index in range(300):
            graph.controller._timeline(case, f"synthetic entry {index}")
        graph.controller._publish(case)
        snapshot = graph.controller.snapshot()
        assert len(case["timeline"]) <= 64 and len(snapshot.timeline) <= 64
        assert snapshot.timeline[0][1].startswith("First lead") and snapshot.timeline[-1][1] == "synthetic entry 299"


def test_dialog_kill_and_isolate_buttons_take_the_same_approved_route(tmp_path, monkeypatch, children):
    with case_graph(tmp_path) as graph:
        control = installed_protect(graph, monkeypatch)
        service = children()
        publish_chain(graph, child=service)
        graph.controller.process_once()
        case_id = graph.controller.snapshot().case_id
        assert graph.controller.request_action(case_id, "kill")
        graph.controller.process_once()
        drain(graph)
        kill = rows(graph)["kill_process"]
        # The fixture's "powershell" generation never existed: reported, not signalled.
        assert kill["status"].startswith(breach.ROW_EXECUTED) and "1 target(s) unchanged" in kill["status"]
        service.wait(timeout=10)
        assert not alive(service)
        assert graph.controller.request_action(case_id, "isolate")
        graph.controller.process_once()
        drain(graph)
        assert graph.controller.snapshot().containment_state == "locked-down"
        assert len(control.firewall.rules) == 3
        snapshot = graph.controller.snapshot()
        assert timeline_index(snapshot, "kill_process approved by operator (case dialog)") >= 0


def test_old_evidence_is_decided_by_exact_identity_and_not_by_age(tmp_path, monkeypatch, children):
    payload = tmp_path / "upd-svc.exe"
    payload.write_bytes(b"observed bytes")
    with case_graph(tmp_path / "old") as graph:
        installed_protect(graph, monkeypatch)
        service = children()
        publish_chain(graph, child=service, payload=payload)
        graph.controller.process_once()
        # Ten minutes later the leads are far outside the 30 s automatic window.
        real_time = time.time
        monkeypatch.setattr(time, "time", lambda: real_time() + 600)
        lead = graph.controller._cases[graph.controller.snapshot().case_id]["case"].leads[-1]
        assert time.time() - lead.ts > 590
        # The file changed after it was observed: the hash decides, not the age.
        payload.write_bytes(b"replaced after detection")
        held = approve_and_execute(graph, "quarantine_file")
        assert held["status"].startswith(breach.ROW_HELD) and "observed SHA-256" in held["status"]
        assert payload.read_bytes() == b"replaced after detection"
        # The exact process generation is still the one observed: it is ended.
        kill = approve_and_execute(graph, "kill_process")
        assert kill["status"].startswith(breach.ROW_EXECUTED), kill["status"]
        service.wait(timeout=10)
        assert not alive(service)
        monkeypatch.setattr(time, "time", real_time)
    with case_graph(tmp_path / "reused") as graph:
        installed_protect(graph, monkeypatch)
        bystander = children()
        # Fresh leads that name this PID but an earlier birth time (PID reuse).
        publish_chain(graph, child=bystander, born=psutil.Process(bystander.pid).create_time() - 50.0)
        graph.controller.process_once()
        kill = approve_and_execute(graph, "kill_process")
        assert kill["status"].startswith(breach.ROW_FAILED) and "no longer present" in kill["status"]
        assert kill["receipts"] == [] and alive(bystander)
        assert graph.combat.list_actions() == []


def test_saved_policy_still_decides_an_approved_response(tmp_path, monkeypatch, children):
    payload = tmp_path / "upd-svc.exe"
    payload.write_bytes(b"inert fixture payload")
    monkeypatch.delenv("ANGERONA_ADVERSARY_COMBAT_QUARANTINE_FILES", raising=False)
    monkeypatch.delenv("ANGERONA_ADVERSARY_COMBAT_ISOLATE_HOST", raising=False)
    with case_graph(tmp_path, adversary_combat_quarantine_files=False, adversary_combat_isolate_host=False) as graph:
        control = installed_protect(graph, monkeypatch)
        publish_chain(graph, payload=payload)
        graph.controller.process_once()
        assert approve_and_execute(graph, "quarantine_file")["status"].startswith(breach.ROW_HELD)
        assert approve_and_execute(graph, "isolate_host")["status"].startswith(breach.ROW_HELD)
        assert payload.exists() and len(control.firewall.rules) == 1 and graph.combat.list_actions() == []


# ── Restart persistence and multi-case review ────────────────────────────────

def test_restart_keeps_an_unreviewed_case_latched_and_a_reviewed_case_resolved(tmp_path, monkeypatch):
    monkeypatch.setattr(breach, "protect_authority", lambda: (False, SOURCE_REASON))
    with case_graph(tmp_path) as graph:
        publish_chain(graph)
        graph.controller.process_once()
        before = graph.controller.snapshot()
        assert before.active and (graph.data / "breach_cases.json").is_file()
        graph.controller.close()

        restarted = breach.BreachStateController(graph.manager, start=False)
        try:
            restarted.process_once()
            after = restarted.snapshot()
            assert after.active and after.state == "breached" and after.case_id == before.case_id
            assert after.timeline == before.timeline and after.trace == before.trace
            assert "display-only after a restart" in dict(after.details)["Evidence state"]
            # Saved evidence is never response authority.
            saved = {row["action"]["kind"]: row for row in restarted.response_rows()}
            assert all(row["status"].startswith(breach.ROW_HELD) for row in saved.values())
            assert restarted.request_response(saved["kill_process"]["request_id"], "approve")
            restarted.process_once()
            assert restarted.request_response(saved["kill_process"]["request_id"], "execute")
            restarted.process_once()
            assert graph.combat._queue.qsize() == 0
            assert not any(row.enabled for row in restarted.snapshot().actions if row.action in {"isolate", "kill"})
            # The review decision is the operator's, and it is saved too.
            assert restarted.request_action(after.case_id, "review_resolved")
            restarted.process_once()
            assert not restarted.snapshot().active and restarted.snapshot().state == "resolved"
        finally:
            restarted.close()

        again = breach.BreachStateController(graph.manager, start=False)
        try:
            again.process_once()
            assert not again.snapshot().active
            assert again._cases[before.case_id]["resolved"] is True
            assert any("Case reviewed / resolved by operator" in entry["text"]
                       for entry in again._cases[before.case_id]["timeline"])
        finally:
            again.close()


def test_restart_recovers_an_active_lockdown_from_its_signed_receipt(tmp_path, monkeypatch):
    with case_graph(tmp_path) as graph:
        control = installed_protect(graph, monkeypatch)
        publish_chain(graph)
        graph.controller.process_once()
        case_id = graph.controller.snapshot().case_id
        assert approve_and_execute(graph, "isolate_host")["status"].startswith(breach.ROW_EXECUTED)
        graph.controller.close()

        restarted = breach.BreachStateController(graph.manager, start=False)
        try:
            restarted.process_once()
            snapshot = restarted.snapshot()
            assert snapshot.active and snapshot.case_id == case_id and snapshot.containment_state == "locked-down"
            available = {row.action: row.enabled for row in snapshot.actions}
            assert available["lift_lockdown"] and not available["review_resolved"] and not available["isolate"]
            assert restarted.request_action(case_id, "lift_lockdown")
            restarted.process_once()
            while graph.combat._queue.qsize():
                execute_next(graph.combat)
            restarted.process_once()
            assert restarted.snapshot().containment_state == "lifted" and restarted.snapshot().active
            assert control.firewall.rules == {"User existing allow rule": {"action": "allow"}}
            row = {item["action"]["kind"]: item for item in restarted.response_rows()}["isolate_host"]
            assert row["status"].startswith(breach.ROW_LIFTED) and "receipt A-0001 matched" in row["status"]
        finally:
            restarted.close()


def test_unreadable_saved_state_fails_closed_to_breached_until_reviewed(tmp_path, monkeypatch):
    monkeypatch.setattr(breach, "protect_authority", lambda: (False, SOURCE_REASON))
    with case_graph(tmp_path) as graph:
        publish_chain(graph)
        graph.controller.process_once()
        case_id = graph.controller.snapshot().case_id
        assert graph.controller.request_action(case_id, "review_resolved")
        graph.controller.process_once()
        assert not graph.controller.snapshot().active
        graph.controller.close()
        store = graph.data / "breach_cases.json"
        document = json.loads(store.read_text(encoding="utf-8"))
        assert document["payload"]["cases"][0]["resolved"] is True
        # An edit that would "un-breach" or forge a review breaks authentication.
        document["payload"]["cases"][0]["timeline"] = []
        store.write_text(json.dumps(document), encoding="utf-8")

        tampered = breach.BreachStateController(graph.manager, start=False)
        try:
            tampered.process_once()
            snapshot = tampered.snapshot()
            assert snapshot.active and snapshot.state == "breached" and snapshot.case_id != case_id
            assert "could not be authenticated" in snapshot.summary
            assert (graph.data / "breach_cases.unverified.json").is_file()
            assert not tampered.response_rows() and graph.combat._queue.qsize() == 0
        finally:
            tampered.close()
        # Still latched after another restart, until an operator reviews it.
        reopened = breach.BreachStateController(graph.manager, start=False)
        try:
            reopened.process_once()
            assert reopened.snapshot().active and reopened.snapshot().case_id == snapshot.case_id
            assert reopened.request_action(snapshot.case_id, "review_resolved")
            reopened.process_once()
            assert not reopened.snapshot().active
        finally:
            reopened.close()
        # A different install key cannot authenticate the file either.
        other = EventBus()
        other.arm(BusAuthority(b"w" * 32))
        foreign = breach.BreachStateController(SimpleNamespace(config=graph.config, bus=other, modules={}), start=False)
        try:
            foreign.process_once()
            assert foreign.snapshot().active and "could not be authenticated" in foreign.snapshot().summary
        finally:
            foreign.close()


def test_reviewing_one_case_falls_back_to_the_next_unresolved_case(tmp_path, monkeypatch):
    monkeypatch.setattr(breach, "protect_authority", lambda: (False, SOURCE_REASON))
    now = [time.time()]
    with case_graph(tmp_path, clock=lambda: now[0]) as graph:
        publish_chain(graph, start=now[0] - 4, tag=" (first intrusion)")
        graph.controller.process_once()
        first = graph.controller.snapshot().case_id
        now[0] += 900  # A second, separate intrusion fifteen minutes later.
        publish_chain(graph, start=now[0] - 4, tag=" (second intrusion)")
        graph.controller.process_once()
        second = graph.controller.snapshot().case_id
        assert second != first and len({row["case_id"] for row in graph.controller.response_rows()}) == 2
        assert dict(graph.controller.snapshot().details)["Case"].startswith("CASE-0002")
        assert graph.controller.request_action(second, "review_resolved")
        graph.controller.process_once()
        snapshot = graph.controller.snapshot()
        assert snapshot.active and snapshot.state == "breached" and snapshot.case_id == first
        assert graph.controller.request_action(first, "review_resolved")
        graph.controller.process_once()
        assert not graph.controller.snapshot().active


# ── The operator's surfaces: SOAR Queue tab and the report's Trace view ──────

def test_soar_queue_tab_shows_case_rows_and_routes_operator_decisions(tmp_path, monkeypatch):
    from PySide6.QtWidgets import QMessageBox

    from angerona.gui import pages
    from test_soar_queue_controls import _app, _refresh_panel

    assert (pages._SOAR_PENDING, pages._SOAR_APPROVED, pages._SOAR_DISMISSED, pages._SOAR_SUBMITTED,
            pages._SOAR_EXECUTED, pages._SOAR_HELD, pages._SOAR_LIFTED) == (
        breach.ROW_PENDING, breach.ROW_APPROVED, breach.ROW_DISMISSED, breach.ROW_SUBMITTED,
        breach.ROW_EXECUTED, breach.ROW_HELD, breach.ROW_LIFTED)
    monkeypatch.setattr(breach, "protect_authority", lambda: (False, SOURCE_REASON))
    asked = []
    monkeypatch.setattr(QMessageBox, "question",
                        lambda _parent, title, text, *_args, **_kwargs: asked.append((title, text)) or QMessageBox.Yes)
    app = _app()
    with case_graph(tmp_path) as graph:
        publish_chain(graph)
        graph.controller.process_once()
        graph.manager._breach_state_controller = graph.controller
        panel = pages.SoarPanel(graph.bus, graph.manager)

        def refresh():
            panel._queue_fingerprint = None
            _refresh_panel(panel)
            app.processEvents()

        def select(kind):
            for index in range(panel.table.rowCount()):
                if panel.table.item(index, 3).text().startswith(kind):
                    panel.table.selectRow(index)
                    app.processEvents()
                    return panel.table.item(index, 4).text()
            raise AssertionError(kind)

        try:
            refresh()
            assert "installed Protect authority" in panel._authority_caption.text()
            assert "Source Observe sessions show these actions as HELD" in panel._authority_caption.text()
            assert [panel.table.item(index, 3).text().split(" · ")[0] for index in range(3)] == list(breach.ROW_KINDS)
            assert panel.table.item(0, 1).text() == "Breach case CASE-0001"
            assert select("kill_process") == pages._SOAR_PENDING
            assert panel._btn_approve.isEnabled() and not panel._btn_execute.isEnabled()
            panel._execute_selected()  # Not approved: refused before any prompt.
            assert not asked and "approve this case response" in panel._status.text()
            panel._approve_selected()
            assert asked[-1][0] == "Approve case response" and "PID 5120" in asked[-1][1]
            graph.controller.process_once()
            refresh()
            assert select("kill_process") == pages._SOAR_APPROVED and panel._btn_execute.isEnabled()
            assert graph.combat._queue.qsize() == 0
            panel._execute_selected()
            assert asked[-1][0] == "Execute approved case response"
            graph.controller.process_once()
            drain(graph)
            refresh()
            status = select("kill_process")
            assert status.startswith(pages._SOAR_HELD) and SOURCE_REASON in status
            assert not pages.SoarPanel._terminal_record(panel._selected_record())
            select("quarantine_file")
            panel._dismiss_selected()
            graph.controller.process_once()
            refresh()
            assert select("quarantine_file") == pages._SOAR_DISMISSED
            assert pages.SoarPanel._terminal_record(panel._selected_record())
            assert not panel._btn_approve.isEnabled() and not panel._btn_execute.isEnabled()
        finally:
            panel.close()
            panel.deleteLater()
            app.processEvents()


def test_dashboard_turns_red_for_the_case_and_stays_red_until_reviewed(tmp_path, monkeypatch):
    from PySide6.QtWidgets import QLabel, QMainWindow, QVBoxLayout, QWidget

    from angerona.gui import breach_display as ui
    from angerona.gui.dashboard_footer import DashboardFooter
    from angerona.gui.main_window import MainWindow
    from angerona.gui.pages import DashboardCards
    from test_soar_queue_controls import _app

    monkeypatch.setattr(breach, "protect_authority", lambda: (False, SOURCE_REASON))
    monkeypatch.setattr(ui, "motion_allowed", lambda _config: False)
    app = _app()
    with case_graph(tmp_path) as graph:
        graph.manager._breach_state_controller = graph.controller
        window = QMainWindow()
        window.config = SimpleNamespace(ui_motion_enabled=False, breach_alert_popup_enabled=True)
        window.manager = graph.manager
        window._last_posture = dict(score=86, label="Secure", color="#22c55e")
        window._last_posture_tooltip = "Composite posture fixture"
        body = QWidget()
        layout = QVBoxLayout(body)
        window.posture_lbl = QLabel("POSTURE 86 · Secure")
        layout.addWidget(window.posture_lbl)
        window.cards = DashboardCards(SimpleNamespace(), None, None)
        window.cards._count_reader.close()
        window.cards._threat_reader.close()
        window.cards._threat_reader = SimpleNamespace(request=lambda: None, close=lambda: None)
        window._posture_reader = SimpleNamespace(request=lambda: None)
        window._dashboard_footer = DashboardFooter()
        layout.addWidget(window.cards)
        layout.addWidget(window._dashboard_footer)
        window.setCentralWidget(body)
        window.show()
        bridge = ui.BreachDisplayBridge(window)
        window._breach_view = bridge
        try:
            window.cards._apply_threat_snapshot((0, ("Secure", "#22c55e")))
            assert bridge.apply(graph.controller.snapshot()) and not bridge.active
            assert window.cards.c_threat.value.text() != "Compromised"

            publish_chain(graph)
            graph.controller.process_once()
            snapshot = graph.controller.snapshot()
            assert bridge.apply(snapshot) and bridge.active
            assert window.posture_lbl.text() == "⚠️Breached⚠️"
            assert window.cards.c_threat.value.text() == "Compromised"
            assert f"Confirmed case {snapshot.case_id}" in window.cards.c_threat.toolTip()
            assert "COMPROMISED" in window._dashboard_footer._display_cells()[-1]
            assert MainWindow._current_assessment_rows(window, time.time()) == [
                ("case", "Confirmed case · review now", "the case report", True)]
            assert bridge.dialog is not None and "Confirmed breach · case " + snapshot.case_id in bridge.dialog.notice.text()
            assert "grants no response authority" in bridge.dialog.text.toPlainText()
            assert not bridge.dialog.actions["kill"].isEnabled() and not bridge.dialog.actions["isolate"].isEnabled()
            assert bridge.dialog.actions["kill"].toolTip() == SOURCE_REASON

            # Normal refreshes and further review passes do not clear it.
            for _ in range(3):
                graph.controller.process_once()
                bridge.apply(graph.controller.snapshot())
                window.cards._apply_threat_snapshot((0, ("Secure", "#22c55e")))
            assert window.cards.c_threat.value.text() == "Compromised"

            # Only the operator's review decision does.
            assert graph.controller.request_action(snapshot.case_id, "review_resolved")
            graph.controller.process_once()
            assert bridge.apply(graph.controller.snapshot()) and not bridge.active
            assert window.cards.c_threat.value.text() != "Compromised"
            assert window.posture_lbl.text() != "⚠️Breached⚠️"
        finally:
            bridge.shutdown()
            window.close()
            bridge.deleteLater()
            window.deleteLater()
            app.processEvents()
    assert graph.combat.list_actions() == []


def test_report_trace_shows_lineage_and_network_context_and_timeline_is_exportable(tmp_path, monkeypatch):
    from angerona.gui import breach_display as ui
    from test_soar_queue_controls import _app

    monkeypatch.setattr(breach, "protect_authority", lambda: (False, SOURCE_REASON))
    app = _app()
    with case_graph(tmp_path) as graph:
        observed = []
        monkeypatch.setattr(psutil, "Process", lambda *args, **kwargs: observed.append(args) or pytest.fail("host query"))
        publish_chain(graph)
        graph.controller.process_once()
        snapshot = graph.controller.snapshot()
        assert ui._valid_projection(snapshot)
        trace = dict(snapshot.trace)
        assert trace["Process lineage"].startswith("winword.exe (PID 3100) → powershell.exe (PID 4242")
        assert "powershell.exe (PID 4242) → upd-svc.exe (PID 5120" in trace["Process lineage"]
        assert trace["Network context"] == "upd-svc.exe (PID 5120) → 203.0.113.50 about every 60 s"
        assert "upd-svc.exe · sha256 " + "c" * 64 in trace["File context"]
        assert "no process, file, host or network was queried" in trace["Trace scope"]
        report = dict(asdict(snapshot), provenance="Angerona verified breach controller")
        dialog = ui.AfterActionReportDialog(report, confirmed=True, availability=snapshot.actions)
        try:
            assert dialog.windowTitle() == "Angerona — After-action report"
            assert [dialog.actions[name].text() for name in ("investigate", "trace", "isolate", "kill")] == [
                "Investigate", "Trace", "Isolate", "Kill"]
            assert not dialog.actions["isolate"].isEnabled() and not dialog.actions["kill"].isEnabled()
            investigation = dialog.text.toPlainText()
            assert "timeline" in investigation and "leads correlated" in investigation
            dialog.show_trace()
            shown = dialog.text.toPlainText()
            assert "Process lineage" in shown and "203.0.113.50" in shown and "read-only" in shown
            assert shown != investigation and "Response authority" not in shown
            complete = json.loads(b"".join(ui._complete_report_chunks(report, 2 * 1024 * 1024)))
            assert [entry[1] for entry in complete["timeline"]][0].startswith("First lead · Process Monitor")
            assert complete["trace"] and complete["case_id"] == snapshot.case_id
        finally:
            dialog.close()
            dialog.deleteLater()
            app.processEvents()
        assert observed == []

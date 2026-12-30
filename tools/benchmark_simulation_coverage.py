"""Offline default-plan and matcher checks. No drill, sensor, response or report writer runs."""
from __future__ import annotations

import argparse
from collections import Counter
import hashlib
from importlib.metadata import version
import json
from pathlib import Path
import random
import sys
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
RESULTS = ROOT / "analysis/validation-1.17.3/simulation"
if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, default=ROOT / "src", help="Trusted checkout src directory")
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    if not (args.source / "angerona/__init__.py").is_file():
        parser.error("Expected a trusted Angerona source directory")
    sys.path.insert(0, str(args.source.resolve()))

import angerona
from angerona.core.eventbus import Event, Severity
from angerona.modules import purple_guard
from angerona.shark import aar_report, red_team, run_manifest, simulation_session

CHECKOUT = Path(angerona.__file__).resolve().parents[2]
DEFAULTS = dict(run_redteam=True, run_shark=True, intensity="Medium", complexity=2,
                comprehensive=True, campaign=True, auto_remediate=True)
# Independent fixture names from the producer's fixed filenames. Never derive
# them from the guard's pattern table or use that table as an expected answer.
BASE_NAMES = {
    "initial_access": "invoice_macro", "credential_access": "lsass_dump",
    "privilege_escalation": "uac_bypass", "wmi_persistence": "wmi_subscription",
    "defense_evasion": "amsi_bypass", "scheduled_task": "schtask",
    "registry_runkey": "runkey", "lateral_movement": "psexec",
    "c2_beacon": "c2_beacon_cfg", "exfil_staging": "exfil_stage",
    "ransomware_canary": "README_DECRYPT", "data_destruction": "wiper",
}
SHARK_STAGES = {
    "initial_access": "Initial Access", "discovery": "Discovery",
    "simulated_persistence": "Persistence (simulated)",
    "simulated_byovd": "BYOVD (simulated)", "exfiltration": "Exfiltration",
    "noise_injection": "Noise Injection",
}


def _plans():
    # Freeze the scheduling RNG only. The UUIDs and filesystem paths are omitted
    # from results. prepare_session builds immutable metadata without starting a run.
    with patch.object(simulation_session, "random", random.Random(0)):
        apt, shark = simulation_session.prepare_session(
            DEFAULTS, data_root=CHECKOUT, default_target=CHECKOUT / "unused-drill-path"
        ).runs
    safety = json.loads(apt.preflight_json)
    return run_manifest.expected_red_team_plan(safety), shark.steps


def _red_team(plan):
    steps, observations, rows = [], [], []
    for i, item in enumerate(plan, 1):
        ts = float(i)
        step = {**item, "ts_start": ts, "ts_end": ts, "description": "offline fixture"}
        steps.append(step)
        if item["category"] != "detection":
            continue
        if item["key"] == "random_processes":
            token = f"ANGERONA_REDTEAM_{i:08x}"
            step.update(pids=[i], correlation_tokens=[token])
            event = Event("Process Monitor", "inert observation", Severity.INFO, ts,
                          {"pid": i, "event_type": "process_creation", "cmdline": token})
            match = purple_guard.classify_process_event(event)
            kind = "process"
        else:
            name = item.get("marker_token") or BASE_NAMES[item["key"]]
            path = Path(f"_redteam_{name}_{i:08x}.txt")
            step.update(artifact_paths=[str(path)])
            event = Event("File Integrity Monitor", "inert observation", Severity.MEDIUM, ts,
                          {"path": str(path), "event_type": "file_observation"})
            match = purple_guard.classify_marker(path)
            kind = "file"
        observations.append(event)
        rows.append({"id": item["plan_step_id"], "kind": kind, "expected": item["attack_ids"],
                     "classified": match[0] if match else None})
    # Negative control only. A raw observation never becomes an analytic verdict
    # merely because a separate standalone matcher recognized its fixture.
    verdicts = aar_report.evaluate({"steps": steps}, observations, red_team.REDTEAM_STAGE_CATEGORY)
    scored = [v for v in verdicts if v.category == "detection"]
    return {
        "expected_positive": len(scored),
        "excluded": dict(Counter(v.category for v in verdicts if v.category != "detection")),
        "distinct_contracts": len({row["id"].split("-", 2)[-1] for row in rows}),
        "matcher_inputs": dict(Counter(row["kind"] for row in rows)),
        "matched_expected_id": sum(row["classified"] in row["expected"] for row in rows),
        "raw_observations_only": {
            "attributed": sum(v.observation is not None for v in scored),
            "analytic_credit": sum(v.catch is not None for v in scored),
            "containment_credit": sum(v.target_containment_verified for v in scored),
        },
        "classifications": rows,
    }


def _shark(steps):
    import yara_x

    # These are benign test strings from the issuer. No executable, network,
    # archive extraction or file data is used. Seed 0 selects PDF-text and HTML.
    text = b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE :: inert local drill"
    fixtures = {
        "text": text, "pdf-text": text,
        "html": b"<!doctype html><html><body><p>" + text + b"</p></body></html>\n",
        "driver": b"ANGERONA-BYOVD-DRILL-BENIGN-MARKER :: inert never loaded",
    }
    rules = (CHECKOUT / "rules.yar").read_text(encoding="utf-8")
    scanner = yara_x.Scanner(yara_x.compile(rules))
    scanner.set_timeout(10)
    scanner.max_matches_per_pattern(64)
    scanner.fast_scan(True)

    def match(data):
        return sorted(hit.identifier for hit in scanner.scan(data).matching_rules)

    rows, excluded = [], Counter()
    for step in steps:
        stage = SHARK_STAGES[step.operation]
        category = aar_report.STAGE_CATEGORY.get(stage, "detection")
        if category != "detection":
            excluded[category] += 1
            continue
        expected = ["Angerona_BYOVD_Probe" if kind == "driver" else "EICAR_Test_File"
                    for kind in step.control_kinds]
        matches = [match(fixtures[kind]) for kind in step.control_kinds]
        rows.append({"cycle": step.cycle, "operation": step.operation,
                     "inputs": list(step.control_kinds), "rules": matches,
                     "all_expected_rules": all(r in m for r, m in zip(expected, matches))
                     if expected else None})
    return {
        "expected_positive": len(rows), "excluded": dict(excluded),
        "file_steps": sum(bool(row["inputs"]) for row in rows),
        "file_inputs": sum(len(row["inputs"]) for row in rows),
        "file_steps_matching_all_rules": sum(row["all_expected_rules"] is True for row in rows),
        "network_steps_untested": sum(row["operation"] == "exfiltration" for row in rows),
        "benign_note_matches": match(b"just an ordinary note\n"),
        "rules_sha256_lf": hashlib.sha256(rules.encode()).hexdigest(),
        "yara_x": version("yara-x"), "classifications": rows,
    }


def benchmark():
    plan, steps = _plans()
    apt, shark = _red_team(plan), _shark(steps)
    return {
        "scope": "In-memory matcher checks and raw observation controls only. No authenticated run.",
        "version": angerona.__version__, "configuration": DEFAULTS, "shark_seed": 0,
        "expected_positive": apt["expected_positive"] + shark["expected_positive"],
        "live_catch_rate": None, "live_containment_rate": None,
        "red_team": apt, "shark": shark,
    }


if __name__ == "__main__":
    if CHECKOUT / "src" != args.source.resolve():
        parser.error("Loaded a different checkout")
    if args.output and args.output.suffix != ".json":
        parser.error("Select a JSON output file")
    report = benchmark()
    text = json.dumps(report, indent=2, sort_keys=True, allow_nan=False) + "\n"
    if args.output:
        args.output.write_text(text, encoding="utf-8", newline="\n")
    else:
        print(text, end="")

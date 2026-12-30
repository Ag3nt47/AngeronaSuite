"""Offline simulation observations only. No engine, sensors, leases, responses or live score."""
from __future__ import annotations

import argparse
from collections import Counter, defaultdict
import hashlib
import json
from pathlib import Path
import random
import sys
from tempfile import TemporaryDirectory
import time

if __name__ == "__main__":
    root = Path(__file__).resolve().parents[1]
    sys.path[:0] = [str(root / "src"), str(root)]

from angerona.core.eventbus import Event, EventBus
from angerona.modules import purple_guard
from angerona.shark import aar_report, red_team
from tools import benchmark_simulation_coverage as inventory


def _inputs(plan, sandbox):
    """Keep the answer key off the bus and out of the sandbox."""
    steps, files, telemetry, negatives = [], [], [], {}
    for i, item in enumerate(plan, 1):
        if item["category"] != "detection":
            continue
        step = {**item, "description": "Offline observation"}
        steps.append(step)
        if item["key"] == "random_processes":
            token = f"ANGERONA_REDTEAM_{i:08x}"
            step.update(pids=[i], correlation_tokens=[token])
            telemetry.append((i, "process_creation", token))
            # Plain creation and a tag on a non-creation record.
            kind, command = (("process_creation", "calendar reminder") if item["cycle"] == 1
                             else ("process_exit", f"ANGERONA_REDTEAM_{i + 1000:08x}"))
            telemetry.append((i + 1000, kind, command))
            negatives[i + 1000] = kind
        else:
            name = item.get("marker_token") or inventory.BASE_NAMES[item["key"]]
            path = sandbox / f"_redteam_{name}_{i:08x}.txt"
            step.update(artifact_paths=[str(path)])
            # Include ordinary notes, ignored drill noise and similar names.
            variant = i % 4
            neutral = ("meeting_notes", "_redteam_office_supplies",
                       f"_redteam_custom_{name}", f"_redteam_benign_note_{name}")[variant]
            control = sandbox / f"{neutral}_{i:08x}.txt"
            files.extend((path, control))
            negatives[str(control)] = ("note", "unrelated", "custom", "noise")[variant]
    rng = random.Random(42)
    rng.shuffle(files)
    rng.shuffle(telemetry)
    return steps, files, telemetry, negatives


def _observe(root, files, telemetry):
    bus = EventBus()
    guard = purple_guard.PurpleGuard(root)
    guard.bind(bus)
    purple_guard.ensure_redteam_validation_pack(root, comprehensive=True)
    for path in files:
        path.write_text("Wednesday meeting notes.\n", encoding="utf-8")
    for pid, kind, command in telemetry:
        bus.publish(Event("Offline fixture", "In-memory input", details={
            "pid": pid, "event_type": kind, "cmdline": command,
        }))
    # No global drill targets, workers or leased producer. Subscribe after
    # seeding the ring so raw inputs cannot stand in for detector outputs.
    emitted = []
    bus.subscribe(emitted.append)
    if purple_guard._runtime_targets_snapshot():
        raise RuntimeError("Passive benchmark needs its own offline interpreter")
    guard.work_cycle()
    first = len(emitted)
    guard.work_cycle()
    if guard.detected or any(
        ev.module != guard.name
        or ev.details.get("evidence_type") != "unleased_simulation_marker"
        or ev.details.get("detector_verdict") != "unverified"
        or ev.details.get("disposition") != "observation"
        or ev.details.get("active_attack") is not False
        or ev.details.get("response_authorized") is not False
        or "response_contract" in ev.details
        for ev in emitted
    ):
        raise RuntimeError("Unexpected evidence or response authority in passive replay")
    return emitted, len(emitted) - first


def _red_team(plan, root):
    sandbox = root / "drill-sandbox"
    sandbox.mkdir()
    steps, files, telemetry, negatives = _inputs(plan, sandbox)
    start = time.time()
    events, repeated = _observe(root, files, telemetry)
    for step in steps:
        step.update(ts_start=start, ts_end=time.time())
    history = {"steps": steps}
    categories = red_team.REDTEAM_STAGE_CATEGORY
    attributed = aar_report.evaluate(history, events, categories)
    strict = aar_report.evaluate(history, events, categories, require_authenticated=True)
    if any(v.catch or v.target_containment_verified for v in attributed + strict):
        raise RuntimeError("Unverified observation received analytic or containment credit")

    indexed = defaultdict(list)
    for event in events:
        indexed[event.details.get("path", event.details.get("pid"))].append(event)
    rows = []
    for step, verdict in zip(steps, attributed, strict=True):
        is_file = "artifact_paths" in step
        key = step["artifact_paths"][0] if is_file else step["pids"][0]
        matches = indexed.pop(key, [])
        ids = [ev.details.get("mitre") for ev in matches]
        ok = (len(matches) == 1 and verdict.observation is matches[0]
              and verdict.category == "detection" and ids[0] in step["attack_ids"])
        if not is_file and ok:
            ok = matches[0].details.get("correlation_token") == step["correlation_tokens"][0]
        rows.append({"id": step["plan_step_id"], "kind": "file" if is_file else "process",
                     "expected": step["attack_ids"], "observed": ids, "matched": ok})
    flagged = Counter(kind for key, kind in negatives.items() if indexed.pop(key, []))
    return {
        "expected_positive": len(steps),
        "excluded": dict(Counter(s["category"] for s in plan if s["category"] != "detection")),
        "inputs": dict(Counter(row["kind"] for row in rows)),
        "matched_steps": sum(row["matched"] for row in rows),
        "negative_controls": len(negatives),
        "false_positives": sum(flagged.values()),
        "false_positives_by_kind": dict(flagged),
        "unassigned_events": sum(map(len, indexed.values())),
        "repeat_scan_events": repeated,
        "aar": {
            "attributed_observations": sum(v.observation is not None for v in attributed),
            "authenticated_observations": sum(v.observation is not None for v in strict),
            "analytic_credit": sum(v.catch is not None for v in strict),
            "containment_credit": sum(v.target_containment_verified for v in strict),
        },
        "steps": rows,
    }


def _shark(steps):
    # Use the established plan and byte fixtures. Count one step only when
    # every object matched. Never infer network coverage from a file rule.
    result = inventory._shark(steps)
    import yara_x

    scanner = yara_x.Scanner(yara_x.compile(
        (inventory.CHECKOUT / "rules.yar").read_text(encoding="utf-8")
    ))
    scanner.set_timeout(10)
    notes = (
        b"<html><body>Office hours</body></html>",
        b"PDF export: weekly rota", b"Inventory of device drivers",
        b"Quarterly antivirus test schedule", b"Calendar reminders",
        b"Annual report archive index",
    )
    controls = [result["benign_note_matches"]]
    controls.extend(sorted(hit.identifier for hit in scanner.scan(note).matching_rules)
                    for note in notes)
    result.update(negative_controls=len(controls), false_positives=sum(map(bool, controls)),
                  negative_rule_matches=controls,
                  unmeasured=[{"cycle": row["cycle"], "operation": row["operation"]}
                              for row in result["classifications"]
                              if row["all_expected_rules"] is None])
    return result


NEUTRAL = Path(__file__).resolve().parents[1] / "analysis/validation-1.17.4/simulation/neutral.jsonl"


def neutral_controls(path=NEUTRAL):
    """Score independent text against bytes rules and process records against the token classifier."""
    import yara_x

    scanner = yara_x.Scanner(yara_x.compile((inventory.CHECKOUT / "rules.yar").read_text(encoding="utf-8")))
    scanner.set_timeout(10)
    text = path.read_text(encoding="utf-8")
    seen, inputs, rows = set(), set(), []
    for line in text.splitlines():
        case = json.loads(line)
        key = case["id"]
        if set(case) == {"id", "text"} and isinstance(case["text"], str) and case["text"].strip():
            kind = "text"
            sample = case["text"].encode()
            flagged = bool(scanner.scan(sample).matching_rules)
        elif (set(case) == {"id", "process"} and isinstance(case["process"], dict)
              and set(case["process"]) == {"name", "cmdline"}
              and all(isinstance(x, str) and x.strip() for x in case["process"].values())):
            kind = "process"
            sample = case["process"]["cmdline"].encode()
            event = Event("Offline fixture", "Process metadata",
                          details={"event_type": "process_creation", **case["process"]})
            flagged = purple_guard.classify_process_event(event) is not None
        else:
            raise ValueError("Invalid negative control")
        if not key or key in seen or sample in inputs:
            raise ValueError("Missing or duplicate negative control")
        seen.add(key)
        inputs.add(sample)
        rows.append({"id": key, "kind": kind, "flagged": flagged})
    return {
        "sha256_lf": hashlib.sha256(text.encode()).hexdigest(),
        "counts": dict(Counter(row["kind"] for row in rows)),
        "false_positives": sum(row["flagged"] for row in rows), "rows": rows,
    }


def benchmark():
    plan, shark_steps = inventory._plans()
    with TemporaryDirectory(prefix="offline-observation-") as scratch:
        red = _red_team(plan, Path(scratch).resolve())
    shark = _shark(shark_steps)
    return {
        "scope": "Passive Purple Guard observations and Shark byte-rule checks only. "
                 "No host sensors, authenticated run, network check or response.",
        "version": inventory.angerona.__version__, "plan": inventory.DEFAULTS, "shark_seed": 0,
        "expected_positive": red["expected_positive"] + shark["expected_positive"],
        "red_team": red, "shark": shark, "independent_controls": neutral_controls(),
        "live_catch_rate": None, "live_containment_rate": None,
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    if args.output and args.output.suffix != ".json":
        parser.error("Select a JSON output file")
    text = json.dumps(benchmark(), indent=2, sort_keys=True, allow_nan=False) + "\n"
    if args.output:
        args.output.write_text(text, encoding="utf-8", newline="\n")
    else:
        print(text, end="")

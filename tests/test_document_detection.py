"""Offline tests of direct document-to-interpreter telemetry in SentinelLens."""
from __future__ import annotations

import json
from types import SimpleNamespace

import pytest

from angerona.core.sentinel_lens import (
    analyze_events,
    build_sentinel_snapshot,
    parse_windows_event,
)


def _event(**details):
    return SimpleNamespace(
        module="Synthetic process sensor", ts=123.0, severity=1,
        message="Synthetic observation", details=details,
    )


@pytest.mark.parametrize("details", [
    {"parent": "WINWORD.EXE", "exe": r"C:\Windows\System32\cmd.exe"},
    {"parent_name": "EXCEL.EXE", "name": "pwsh.exe", "event_type": "process_creation"},
    {"parent_name": "ONENOTE.EXE", "path": r"C:\Windows\wscript.exe", "eid": 4688},
    {"parent_process_name": "Visio.exe", "new_process_name": "pwsh.exe"},
    {"ParentImage": r'"C:\Program Files\Office\MsAccess.exe"', "Image": '"C:/Tools/CSCRIPT.EXE"'},
    {"parent_image": "AcroRd32.exe", "image": "mshta.exe"},
    {"parent_exe": "soffice.bin", "process_name": "powershell"},
    {"process.parent.name": "Microsoft Word", "process.executable": "/usr/bin/osascript"},
    {"parent_image": "/opt/libreoffice/program/soffice.bin", "image": "/bin/bash"},
    {"parent_image": "DesktopEditors.exe", "image": "cscript.exe"},
    {"parent_image": "POWERPNT", "image": "pwsh", "approved": True, "trusted": True},
])
def test_direct_document_lineage_preserves_rule_and_advisory_score(details):
    event = _event(**details)
    finding, = analyze_events([event, event])
    assert (finding.rule_id, finding.score) == ("SL-OFFICE-SCRIPT", 92)
    assert finding.evidence == (finding.event_id,)
    assert finding.remediation_proposals
    assert event.severity == 1
    assert event.details == details


@pytest.mark.parametrize("details", [
    {"parent_image": "fakewinword.exe", "image": "pwsh.exe"},
    {"parent_image": "winword.exe", "image": "pwsh.exe.bak"},
    {"parent_image": "winword.exe", "image": "powerſhell.exe"},
    {"parent_image": "outlook.exe", "image": "powershell_ise.exe"},
    {"parent_image": "acrobat.exe", "image": "explorer.exe", "name": "cmd.exe", "eid": 1},
    {"parent_name": "winword.exe", "path": "cmd.exe", "event_type": "file_create"},
    {"parent_name": "excel.exe", "name": "powershell.exe", "eid": 1, "event_type": "file"},
    {"parent_image": "Microsoft Word", "image": "open /bin/sh"},
    {"parent_image": "excel.exe", "image": "https://example.invalid/cmd.exe"},
    {"parent_image": "winword.exe", "image": r'"viewer.exe" "C:\docs\pwsh.exe"'},
    {"parent_image": "winword.exe", "image": r"C:\docs\powershell.exe\readme.txt"},
    {"parent_image": "winword.exe", "image": ["pwsh.exe"]},
    {"parent_image": "excel.exe", "command_line": "powershell.exe"},
    {"parent_image": "OneNote.exe", "image": "notepad.exe", "command_line": "cmd.exe"},
    {"parent_image": "explorer.exe", "parent_name": "winword.exe", "image": "pwsh.exe"},
    {"parent_image": "winword.exe", "image": "python.exe"},
])
def test_document_mentions_ambiguous_fields_and_lookalikes_are_not_lineage(details):
    event = _event(**details)
    event.message = "Reference to winword.exe and powershell.exe"
    assert not analyze_events([event])


def test_document_finding_links_to_unmodified_windows_evidence():
    payload = {
        "EventID": 4688,
        "EventData": {
            "ParentProcessName": r"C:\Office\MSPUB.EXE",
            "NewProcessName": r"C:\Tools\pwsh.exe",
            "CommandLine": "private argument",
            "approved": True,
        },
    }
    record = parse_windows_event(json.dumps(payload).encode(), observed_at=123)
    snapshot = build_sentinel_snapshot([record.as_event()])
    finding, = snapshot["anomalies"]
    assert finding["rule_id"] == "SL-OFFICE-SCRIPT"
    assert "mspub.exe" in finding["reason"] and "pwsh.exe" in finding["reason"]
    assert "private argument" not in finding["reason"]
    node = next(node for node in snapshot["nodes"] if node["id"] == finding["event_id"])
    assert node["exact_evidence"]["details"]["command_line"] == "private argument"
    assert snapshot["privacy"]["remediation_execution"] is False


def test_short_wps_names_need_specific_parent_path():
    assert not analyze_events([_event(parent_image="et.exe", image="cscript.exe")])
    finding, = analyze_events([_event(parent_image="D:/WPS Office/bin/wpp.exe", image="Rscript.exe")])
    assert finding.rule_id == "SL-OFFICE-SCRIPT"

"""Inert folder scans through the real case guide, Qt worker and timeline."""
from __future__ import annotations

import threading
from types import SimpleNamespace

import pytest

import test_case_guide as guide
from angerona.gui.scan_center import _manual_scan_report

active_case = guide.active_case


@pytest.mark.parametrize(("result", "stop", "expected"), [
    (OSError("private diagnostic"), True, "cancelled"),
    ({"status": "completed"}, True, "cancelled"),
    ({"status": "completed", "errors": ["private diagnostic"]}, False, "partial"),
    ({"status": "cancelled"}, True, "cancelled"),
    ({"status": "limited"}, False, "limited"),
    (OSError("private diagnostic"), False, "failed"),
])
def test_folder_outcome_matches_reopened_case(active_case, tmp_path, monkeypatch, result, stop, expected):
    graph, bridge = active_case
    panel = bridge.window.scan_center
    started = threading.Event()
    defender_calls = []

    def scan_path(path, *, cancellation, progress):
        started.set()
        if stop:
            assert cancellation.wait(5)
        if isinstance(result, Exception):
            raise result
        return {**result, "findings": [{"title": "private finding"}]}

    service = SimpleNamespace(
        scan_path=scan_path,
        run_microsoft_defender_scan=lambda *_a, **_kw: defender_calls.append(True),
    )
    monkeypatch.setattr(panel, "_service", lambda: service)
    monkeypatch.setattr(panel, "_confirm_defender", lambda *_a, **_kw: True)
    bridge.open_report().guide.buttons["scan"].click()
    panel.path_edit.setText(str(tmp_path))
    panel.include_defender.setChecked(stop)
    panel.path_scan_button.click()
    assert started.wait(3)
    if stop:
        panel.stop_button.click()
    panel._worker_thread.join(5)
    guide._app().processEvents()
    assert not panel._busy and not panel._active_case_scan and not defender_calls
    assert panel.last_attempt_state == expected and panel.progress.format() == expected.title()
    if expected in {"partial", "limited"}:
        assert "Coverage incomplete" in panel.status.text()
    else:
        assert expected in panel.status.text().casefold()
    if isinstance(result, Exception):
        assert panel._result is None and "private diagnostic" in panel.log.toPlainText()
        count = 0
    else:
        assert panel._result["status"] == expected
        assert panel.findings.item(0, 1).text() == "private finding"
        if expected != result["status"]:
            assert panel._result["scanner_status"] == result["status"]
        if result.get("errors"):
            assert "private diagnostic" in panel.log.toPlainText()
        count = 1

    graph.controller.process_once()
    assert bridge.apply(graph.controller.snapshot())
    dialog = bridge.open_report()
    dialog.guide.buttons["timeline"].click()
    timeline = dialog.text.toPlainText()
    assert timeline.count("Folder re-scan · ") == 1
    assert f"Folder re-scan · {expected} · {count} reported" in timeline
    assert "private" not in timeline and graph.combat._queue.empty()


def test_combined_outcome_keeps_original_component_evidence():
    component = {"status": "completed", "metrics": {"unreadable_files": 1}}
    original = {"status": "completed", "components": [component],
                "summary": {"aggregate_status": "completed"}}
    report, count = _manual_scan_report(original, cancelled=False)
    assert count == 0 and report["status"] == report["summary"]["aggregate_status"] == "partial"
    assert report["scanner_status"] == original["summary"]["aggregate_status"] == "completed"
    assert report["components"] == [component] and component["status"] == "completed"

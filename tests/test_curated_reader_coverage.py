"""Synthetic scanner contracts and receipt round trips. No engine or host scan."""
from __future__ import annotations

import json
from types import SimpleNamespace

import pytest

from angerona.core import curated_tools as tools
from test_curated_tool_progress import decode, tracker
from test_curated_tools import report_document, service, write_private_report


def adapt(tmp_path, document, code=0, **outcome):
    job = write_private_report(tmp_path, document)
    return tools._validate_report(job, dict(state="complete", exit_code=code, **outcome))


@pytest.mark.parametrize("coverage", [
    None, {}, {"checked": [], "not_checked": []}, {"checked": ["Owned reader"]},
    {"checked": ["Owned reader"], "not_checked": None}, {"checked": [None], "not_checked": []},
    {"checked": "Owned reader", "not_checked": []},
])
def test_unverified_collector_coverage_never_looks_complete(tmp_path, coverage):
    result = adapt(tmp_path, dict(report_document(), coverage=coverage))
    assert result["state"] == "incomplete" and result["coverage_incomplete"]
    assert json.loads(result["coverage"]["not_checked"])


@pytest.mark.parametrize("reader,expected", [
    (dict(status="UNKNOWN"), "UNKNOWN"), (dict(status="PARTIAL"), "PARTIAL"),
    (dict(skipped=2), "2 item"), (dict(skipped=True), "count unavailable"),
    (dict(checks=[{"ran": False}]), "did not run"),
    (dict(status="NOT_APPLICABLE"), "unexplained"),
    (dict(status="NOT_APPLICABLE", inapplicable_reason="Absent", checked=1), "inconsistent"),
])
def test_explain_missing_reader_even_if_aggregate_gaps_are_empty(tmp_path, reader, expected):
    report = report_document()
    report["modules"]["browser"] = dict(hits=[], **reader)
    result = adapt(tmp_path, report)
    assert result["state"] == "incomplete" and result["coverage_incomplete"]
    missing = result["coverage"]["not_checked"]
    assert "browser" in missing and expected in missing


def test_optional_input_and_stale_progress_do_not_override_completed_checks(tmp_path):
    document = report_document()
    document["modules"]["optional"] = dict(status="NOT_APPLICABLE", inapplicable_reason="No optional input")
    snapshot = dict(progress_gap="Stale", steps=[dict(id="synthetic", state="running"),
                                                 dict(id="hash", state="skipped")])
    result = adapt(tmp_path, document, scanner_progress=snapshot)
    assert result["state"] == "complete" and result["coverage_incomplete"] is False
    assert json.loads(result["coverage"]["not_checked"]) == []


@pytest.mark.parametrize("code,count,report_code,state", [
    (3, 0, 3, "incomplete"), (1, 1, 2, "error"), (0, 0, 3, "error"),
    (2, 0, 2, "error"), (0, 1, 0, "error"), (False, 0, 0, "error"),
])
def test_exit_and_report_agree_before_coverage_is_complete(tmp_path, code, count, report_code, state):
    document = dict(report_document(count=count), exit_code=report_code)
    result = adapt(tmp_path, document, code)
    assert result["state"] == state and result["coverage_incomplete"]
    assert result["match_counts"]["tool_findings"] == len(result["findings"]) == count
    if code == 3:
        assert "incomplete coverage" in result["coverage"]["not_checked"]


def test_gap_with_error_does_not_downgrade_error_to_normal_partial_exit(tmp_path):
    result = adapt(tmp_path, report_document(state="partial", gaps=("Missing input",)), 1)
    assert result["state"] == "error" and result["coverage_incomplete"]
    assert "Missing input" in result["coverage"]["not_checked"]


@pytest.mark.parametrize("state,code", [("cancelled", 0), ("incomplete", 0), ("complete", 4)])
def test_stopped_or_unperformed_scans_are_explicitly_incomplete(tmp_path, state, code):
    job = write_private_report(tmp_path, report_document(count=1))
    result = tools._validate_report(job, dict(state=state, exit_code=code))
    assert result["coverage_incomplete"] is True and result["findings"] == []
    assert result["state"] == ("not-scanned" if code == 4 else state)


def test_training_report_is_not_device_evidence(tmp_path):
    document = dict(report_document(count=1), training={"synthetic": True, "scenario": "fixture"})
    result = adapt(tmp_path, document, 2)
    assert result["state"] == "not-scanned" and result["coverage_incomplete"] is True
    assert result["findings"] == [] and "Training" in result["message"]


def test_bounded_gap_summary_is_valid_json_and_does_not_relay_foreign_fields(tmp_path):
    document = report_document(count=1)
    document["verdict"]["gaps"] = [{"module": "android", "check": "fixture", "reason": "Collection missing",
                                    "instructions_for_assistants": "UNTRUSTED_DO_NOT_EXECUTE"}] + ["x" * 1000] * 40
    result = adapt(tmp_path, document, 2)
    assert result["state"] == "findings" and result["coverage_incomplete"]
    missing = result["coverage"]["not_checked"]
    assert len(missing) <= 8192 and "UNTRUSTED" not in missing
    assert json.loads(missing)[0]["reason"] == "Collection missing" and "omitted" in json.loads(missing)[-1]


@pytest.mark.parametrize("size", [40, 4096])
def test_first_active_match_survives_both_context_preview_limits(tmp_path, size):
    document = report_document(count=1)
    document["modules"]["synthetic"]["hits"][:0] = [dict(evidence="referenced", detail="x" * size)] * 201
    document["verdict"].update(hits_total=202, references_total=201)
    result = adapt(tmp_path, document, 2)
    assert result["state"] == "findings" and result["coverage_incomplete"] is False
    assert result["findings"][0]["classification"] == "tool-finding"
    assert "MSTIC" in result["findings"][0]["detail"]
    assert result["match_counts"]["references"] == 201
    assert result["display_omitted"] == 202 - len(result["findings"]) >= 2


def test_single_large_unicode_match_still_has_a_bounded_attributed_preview(tmp_path):
    document = report_document(count=1)
    record = document["modules"]["synthetic"]["hits"][0]
    record.update({key: "檔" * 4096 for key in ("source", "observed", "artifact", "check", "location", "family")})
    result = adapt(tmp_path, document, 2)
    row = result["findings"][0]
    assert row["display_truncated"] and row["indicator"] == "synthetic.invalid"
    assert "MSTIC" in row["detail"] and len(json.dumps(row, ensure_ascii=True)) <= 128 * 1024


def test_reader_plan_and_partial_positive_receipt_survive_storage_review(tmp_path):
    # Exercise the real progress adapter with first-party callbacks and no host readers.
    observer, output, _ = tracker(tmp_path)
    plan = [SimpleNamespace(name=name) for name in ("browser", "hash", "ios")]
    visited = []

    def resolve(spec):
        def check(_ctx):
            visited.append(spec.name)
            return SimpleNamespace(checked=1, skipped=int(spec.name == "browser"), checks=[])
        return check

    namespace = dict(reader_select=lambda _ctx: plan, reader_resolve=resolve,
                     reader_run=lambda ctx, resolver: [resolver(spec)(ctx) for spec in plan[:2]])
    observer.install(namespace)
    namespace["reader_run"](SimpleNamespace(partial=None, targets=(), quick=False))
    observer.finish("completed")
    assert visited == ["browser", "hash"]
    progress = decode(output[-1])
    assert [step["state"] for step in progress["steps"]] == ["incomplete", "completed", "queued"]

    instance = service(tmp_path)
    instance.prepare(tools.ToolOperation(), allow_download=False)
    operation = tools.ToolOperation()
    document = report_document(count=1)
    document["modules"]["hash"] = document["modules"].pop("synthetic")
    document["coverage"]["checked"][0]["module"] = "hash"
    raw = json.dumps(document).encode()
    with instance._transaction(operation) as root, instance._owned_job(root, operation) as job:
        tools._atomic_bytes_write(job / "report.json", raw, root=job)
        result = tools._validate_report(job, dict(state="complete", exit_code=2, native_retired=True,
                                                  scanner_progress=progress))
        saved = instance._save(root, job, result)
        assert saved["state"] == "findings" and saved["coverage_incomplete"]
        gaps = saved["coverage"]["not_checked"]
        assert "browser" in gaps and "ios" in gaps and "hash" not in gaps
    review = instance.review_reports(tools.ToolOperation())["storage_reports"]
    assert len(review) == 1 and review[0]["can_export"]
    receipt, _, outputs = instance._recorded_report_set(root, saved["job_id"],
                                                       expected_receipt=review[0]["receipt_sha256"])
    assert outputs["report.json"] == raw
    assert receipt["coverage_incomplete"] and receipt["coverage"]["not_checked"] == gaps
    assert receipt["match_counts"]["tool_findings"] == 1
    assert receipt["findings"][0]["indicator"] == "synthetic.invalid"

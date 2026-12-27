"""Coverage errors and retained worker tracebacks must remain honest and safe."""
from __future__ import annotations

import threading
from types import SimpleNamespace

import pytest

import angerona.core.security_scan_center as scan_module
from angerona.core.security_scan_center import SecurityScanCenter


@pytest.mark.parametrize("engine_status", ["unavailable", "rules-unavailable", "compile-error"])
def test_metadata_review_alone_keeps_signature_gap_visible(tmp_path, monkeypatch, engine_status):
    target = tmp_path / "inert.txt"
    target.write_bytes(b"ordinary document")
    center = SecurityScanCenter()
    monkeypatch.setattr(center, "_make_yara_scanner", lambda: (None, engine_status))
    progress = []
    result = center.scan_path(target, progress=progress.append)

    assert result.status == progress[-1].phase == "limited"
    assert result.executed and result.metrics["files_scanned"] == 1
    assert result.metrics["yara_status"] == engine_status
    assert result.metrics["signature_files_completed"] == 0
    assert result.metrics["signature_files_incomplete"] == 1
    assert "0 of 1" in result.summary and str(target) not in result.summary


def test_incomplete_results_do_not_count_as_empty_signature_results(tmp_path, monkeypatch):
    for text in ("complete", "missing", "failed", "interrupted"):
        (tmp_path / f"{text}.txt").write_text(text, encoding="ascii")

    def unfinished():
        yield SimpleNamespace(identifier="InertObserved")
        raise RuntimeError("internal fixture detail")

    class Scanner:
        def scan(self, content):
            if content == b"missing":
                return None
            if content == b"failed":
                raise RuntimeError("internal fixture detail")
            return SimpleNamespace(matching_rules=unfinished() if content == b"interrupted" else [])

    center = SecurityScanCenter()
    monkeypatch.setattr(center, "_make_yara_scanner", lambda: (Scanner(), "active"))
    monkeypatch.setattr(scan_module, "MAX_ERRORS", 1)
    result = center.scan_path(tmp_path)

    assert result.status == "limited"
    assert result.metrics["files_scanned"] == 4
    assert result.metrics["signature_files_completed"] == 1
    assert result.metrics["signature_files_incomplete"] == 3
    assert result.metrics["signature_failures"] == 3
    assert len(result.errors) == len(result.findings) == 1
    assert "internal fixture detail" not in str(result.to_dict())


@pytest.mark.parametrize("stop", ["none", "cancel", "deadline"])
def test_signature_count_requires_an_on_time_result(tmp_path, monkeypatch, stop):
    target = tmp_path / "sample.txt"
    target.write_bytes(b"ordinary document")
    token = scan_module.ScanCancellationToken()
    now = 0.0
    center = SecurityScanCenter(monotonic=lambda: now, max_duration_seconds=1)

    class Scanner:
        def scan(self, _content):
            nonlocal now
            if stop == "cancel":
                token.cancel()
            if stop == "deadline":
                now = 2.0
            return SimpleNamespace(matching_rules=[])

    monkeypatch.setattr(center, "_make_yara_scanner", lambda: (Scanner(), "active"))
    result = center.scan_path(target, cancellation=token)
    assert result.status == {"none": "completed", "cancel": "cancelled", "deadline": "limited"}[stop]
    assert result.metrics["files_scanned"] == 1
    assert result.metrics["signature_files_completed"] == int(stop == "none")
    assert result.metrics["signature_files_incomplete"] == int(stop != "none")
    assert result.metrics["signature_failures"] == 0


def test_full_finding_list_stops_unused_file_reads(tmp_path, monkeypatch):
    for index in range(5):
        (tmp_path / f"{index}.txt").write_bytes(b"inert")

    class Scanner:
        def scan(self, _content):
            return SimpleNamespace(matching_rules=[SimpleNamespace(identifier="Inert")])

    monkeypatch.setattr(scan_module, "MAX_FINDINGS", 2)
    center = SecurityScanCenter()
    monkeypatch.setattr(center, "_make_yara_scanner", lambda: (Scanner(), "active"))
    result = center.scan_path(tmp_path)

    assert result.status == "limited"
    assert len(result.findings) == result.metrics["files_scanned"] == 2
    assert result.metrics["bytes_scanned"] == 2 * len(b"inert")
    assert result.metrics["finding_limit_reached"] is True
    assert result.metrics["signature_files_completed"] == 1
    assert result.metrics["signature_files_incomplete"] == 1


@pytest.mark.parametrize("failure", ["read", "signature"])
def test_local_scan_failure_is_incomplete(tmp_path, monkeypatch, failure):
    target = tmp_path / "inert.txt"
    target.write_bytes(b"inert")
    center = SecurityScanCenter()

    class Scanner:
        def scan(self, _content):
            raise RuntimeError("signature engine failed")

    monkeypatch.setattr(center, "_make_yara_scanner", lambda: (Scanner(), "active"))
    if failure == "read":
        def unreadable(*_args, **_kwargs):
            raise PermissionError("read denied")
        monkeypatch.setattr(scan_module, "_read_scoped_file", unreadable)
    result = center.scan_path(target)
    assert result.status == "limited"
    assert result.errors
    assert result.metrics["unreadable_files"] == int(failure == "read")
    assert result.metrics["signature_failures"] == int(failure == "signature")


def test_retained_provider_traceback_releases_scanner_on_worker(tmp_path, monkeypatch):
    target = tmp_path / "inert.txt"
    target.write_bytes(b"inert")
    center = SecurityScanCenter()
    owners, finalized, retained = [], [], []

    class Scanner:
        def __init__(self):
            owners.append(threading.get_ident())

        def scan(self, _content):
            return SimpleNamespace(matching_rules=[])

        def __del__(self):
            finalized.append(threading.get_ident())

    def failed_result(*_args, **_kwargs):
        raise RuntimeError("result provider failed")

    monkeypatch.setattr(center, "_make_yara_scanner", lambda: (Scanner(), "active"))
    monkeypatch.setattr(center, "_result", failed_result)

    def worker():
        try:
            center.scan_path(target)
        except RuntimeError as exc:
            retained.append(exc)

    thread = threading.Thread(target=worker)
    thread.start()
    thread.join(10)
    assert not thread.is_alive()
    assert retained and retained[0].__traceback__ is not None
    assert finalized == owners


def test_match_enumeration_stops_at_cap_and_reports_incomplete(tmp_path, monkeypatch):
    target = tmp_path / "inert.txt"
    target.write_bytes(b"inert")
    center = SecurityScanCenter()
    consumed = []

    def matches():
        for index in range(32):
            consumed.append(index)
            yield SimpleNamespace(identifier=f"Inert_{index}")
        raise AssertionError("must not consume the unbounded tail")

    class Scanner:
        def scan(self, _content):
            return SimpleNamespace(matching_rules=matches())

    monkeypatch.setattr(center, "_make_yara_scanner", lambda: (Scanner(), "active"))
    result = center.scan_path(target)
    assert result.status == "limited"
    assert result.metrics["signature_limit_reached"] is True
    assert result.metrics["signature_files_incomplete"] == 1
    assert len(result.findings) == len(consumed) == 32
    assert not result.errors


def test_interrupted_scanner_setup_detaches_retained_native_owner(tmp_path, monkeypatch):
    (tmp_path / "rules.yar").write_text("rule inert { condition: false }", encoding="utf-8")
    monkeypatch.setattr(scan_module, "resource_root", lambda: tmp_path)
    owners, finalized, retained = [], [], []

    class Compiler:
        def add_include_dir(self, _path):
            pass

        def add_source(self, _source, **_kwargs):
            pass

        def build(self):
            return object()

    class Scanner:
        def __init__(self, _rules):
            owners.append(threading.get_ident())

        def set_timeout(self, _timeout):
            # Rust methods have no Python self frame; model that boundary.
            self = None
            raise KeyboardInterrupt("setup interrupted")

        def __del__(self):
            finalized.append(threading.get_ident())

    center = SecurityScanCenter(yara_module=SimpleNamespace(Compiler=Compiler, Scanner=Scanner))

    def worker():
        try:
            center._make_yara_scanner()
        except KeyboardInterrupt as exc:
            retained.append(exc)

    thread = threading.Thread(target=worker)
    thread.start()
    thread.join(10)
    assert not thread.is_alive()
    assert retained and retained[0].__traceback__ is not None
    assert finalized == owners


def test_unreadable_directory_is_incomplete_not_empty_success(tmp_path, monkeypatch):
    center = SecurityScanCenter()
    monkeypatch.setattr(center, "_make_yara_scanner", lambda: (None, "unavailable"))

    def denied(_path):
        raise PermissionError("directory listing denied")

    monkeypatch.setattr(scan_module.os, "scandir", denied)
    result = center.scan_path(tmp_path)
    assert result.status == "limited"
    assert result.metrics["files_scanned"] == 0
    assert result.metrics["unreadable_traversal_entries"] == 1
    assert result.errors == ("unreadable-traversal-entries:1",)

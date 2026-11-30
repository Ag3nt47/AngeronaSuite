"""APID consumes shared cached process candidates without hiding coverage loss."""
from __future__ import annotations

import ctypes
import time
from types import SimpleNamespace

import pytest

from angerona.modules import api_patch_detector as apid
from angerona.telemetry.sensors import ProcessSnapshot


def _snapshot(
    rows=(), *, complete=True, enumeration_complete=True, error="",
    enumerated=None, skipped=0, unreadable=0, identity_incomplete=0,
):
    return ProcessSnapshot(
        tuple(rows),
        time.time(),
        complete,
        len(rows) if enumerated is None else enumerated,
        skipped,
        unreadable,
        identity_incomplete,
        error,
        enumeration_complete,
    )


def _windows_inventory(monkeypatch, module, snapshot):
    ages = []
    monkeypatch.setattr(apid, "os", SimpleNamespace(name="nt", getpid=lambda: 999))
    monkeypatch.setattr(apid, "_wt", ctypes.wintypes)
    monkeypatch.setattr(
        apid,
        "cached_process_snapshot",
        lambda max_age: ages.append(max_age) or snapshot,
        raising=False,
    )
    monkeypatch.setattr(module, "_watched_addrs", lambda: {})
    return ages


@pytest.mark.parametrize(
    "snapshot",
    [
        _snapshot(
            complete=False,
            enumeration_complete=False,
            error="process cache unavailable",
        ),
        _snapshot(
            ({"pid": 41, "create_time": None},),
            complete=False,
            enumeration_complete=True,
            error="process identity incomplete",
            enumerated=2,
            skipped=1,
            unreadable=1,
            identity_incomplete=1,
        ),
    ],
    ids=("unavailable", "partial"),
)
def test_incomplete_shared_inventory_is_published_and_degrades_health(
    monkeypatch, snapshot,
):
    module = apid.ApiPatchDetectorModule()
    ages = _windows_inventory(monkeypatch, module, snapshot)
    module._coverage = {
        "expected": 2,
        "disk_ready": 2,
        "memory_ready": 2,
        "compared": 2,
        "missing_disk": [],
        "missing_memory": [],
    }

    assert module._scan_other_processes() == []
    module._update_coverage_health([])
    view = module.coverage_snapshot()["process_inventory"]

    assert ages == [5.0]
    assert view["complete"] is False
    assert view["enumeration_complete"] is snapshot.enumeration_complete
    assert view["enumerated"] == snapshot.enumerated
    assert view["skipped"] == snapshot.skipped
    assert view["unreadable"] == snapshot.unreadable
    assert view["identity_incomplete"] == snapshot.identity_incomplete
    assert view["candidates"] == len(snapshot.processes)
    assert view["error"] == snapshot.error
    assert module.health == 55
    assert "shared process inventory incomplete" in module.health_note


class _Function:
    def __init__(self, call):
        self.call = call
        self.argtypes = None
        self.restype = None

    def __call__(self, *args):
        return self.call(*args)


class _Kernel32:
    def __init__(self, memory):
        self.opened = []
        self.reads = []
        self.closed = []
        self.OpenProcess = _Function(self._open)
        self.ReadProcessMemory = _Function(self._read)
        self.CloseHandle = _Function(self._close)
        self.memory = memory

    def _open(self, _access, _inherit, pid):
        self.opened.append(pid)
        return pid + 1000

    def _read(self, handle, _address, buffer, _size, read):
        self.reads.append(handle.value)
        ctypes.memmove(buffer, self.memory, len(self.memory))
        read._obj.value = len(self.memory)
        return 1

    def _close(self, handle):
        self.closed.append(handle.value)
        return 1


def test_cached_pid_is_only_a_candidate_and_birth_comes_from_open_handle(
    monkeypatch,
):
    module = apid.ApiPatchDetectorModule()
    snapshot = _snapshot(({"pid": 321, "create_time": 111},))
    _windows_inventory(monkeypatch, module, snapshot)
    pristine = b"\x90" * apid._PROLOGUE
    hooked = b"\xe9" + pristine[1:]
    kernel32 = _Kernel32(hooked)
    births = []
    monkeypatch.setattr(apid.ctypes, "WinDLL", lambda *_a, **_kw: kernel32, raising=False)
    monkeypatch.setattr(
        module, "_watched_addrs", lambda: {("fixture.dll", "export"): 0x1234}
    )
    monkeypatch.setattr(module, "_disk_prologues", lambda _dll: {"export": pristine})
    monkeypatch.setattr(
        module,
        "_process_birth",
        lambda candidate, handle: births.append((candidate, handle)) or 222,
    )

    findings = module._scan_other_processes(max_procs=1)

    assert len(findings) == 1
    assert findings[0]["pid"] == 321
    assert findings[0]["process_birth"] == 222
    assert findings[0]["process_birth"] != snapshot.processes[0]["create_time"]
    assert births == [(kernel32, 1321)]
    assert kernel32.opened == [321]
    assert kernel32.reads == [1321]
    assert kernel32.closed == [1321]


def test_shutdown_interrupts_cross_process_scan_before_memory_reads(monkeypatch):
    module = apid.ApiPatchDetectorModule()
    snapshot = _snapshot((
        {"pid": 101, "create_time": 1},
        {"pid": 202, "create_time": 2},
    ))
    _windows_inventory(monkeypatch, module, snapshot)
    pristine = b"\x90" * apid._PROLOGUE
    kernel32 = _Kernel32(pristine)
    monkeypatch.setattr(apid.ctypes, "WinDLL", lambda *_a, **_kw: kernel32, raising=False)
    monkeypatch.setattr(
        module, "_watched_addrs", lambda: {("fixture.dll", "export"): 0x1234}
    )
    monkeypatch.setattr(module, "_disk_prologues", lambda _dll: {"export": pristine})

    def stop_after_open(candidate, handle):
        assert candidate is kernel32 and handle == 1101
        module.stop()
        return 333

    monkeypatch.setattr(module, "_process_birth", stop_after_open)

    assert module._scan_other_processes(max_procs=2) == []
    assert module.stopping
    assert kernel32.opened == [101]
    assert kernel32.reads == []
    assert kernel32.closed == [1101]


def test_incomplete_inventory_health_is_stable_and_recovers(monkeypatch):
    module = apid.ApiPatchDetectorModule()
    incomplete = _snapshot(
        complete=False,
        enumeration_complete=False,
        error="process cache unavailable",
    )
    _windows_inventory(monkeypatch, module, incomplete)
    module._coverage = {
        "expected": 2,
        "disk_ready": 2,
        "memory_ready": 2,
        "compared": 2,
        "missing_disk": [],
        "missing_memory": [],
    }

    warning = "shared process inventory incomplete"
    notes = []
    for _ in range(2):
        assert module._scan_other_processes() == []
        module._update_coverage_health([])
        assert module.health == 55
        assert module.health_note.count(warning) == 1
        notes.append(module.health_note)

    assert notes[0] == notes[1]

    complete = _snapshot()
    monkeypatch.setattr(
        apid, "cached_process_snapshot", lambda max_age: complete,
    )
    assert module._scan_other_processes() == []
    module._update_coverage_health([])

    assert module.coverage_snapshot()["process_inventory"]["complete"] is True
    assert module.health == 100
    assert warning not in module.health_note

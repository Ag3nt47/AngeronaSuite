"""api_patch_detector.py — API Patch & Anti-Blinding Detector (Code: APID).

Purpose
    Detect whether malware in the simulation has inline-hooked ("blinded")
    AngeronaSuite's own user-mode sensors by patching the prologues of critical
    ``ntdll.dll`` / ``kernel32.dll`` exports.

Method (read-only, defensive)
    1. Read the pristine DLLs straight from ``C:\\Windows\\System32\\`` on disk and
       parse their export table to locate each watched function's byte prologue.
    2. Resolve the SAME functions in our own loaded address space
       (GetModuleHandle → GetProcAddress) and read their live prologue bytes.
    3. If the live prologue differs from disk AND begins with a known inline-hook
       stub — ``E9`` (rel JMP), ``FF 25`` (indirect JMP), or ``68 … C3``
       (push/ret) — raise a CRITICAL integrity alert to
       ``shared_logs/soar_events.json``.

    This module never writes to another process, never installs or removes a
    hook, and never unmaps memory. It only reads and compares.

Drop-in contract: BaseModule subclass + CODE/NAME/state/health_pct/self_test +
module-level register().
"""
from __future__ import annotations

import ctypes
import json
import os
import random
import stat
import struct
import threading
import time
from collections import OrderedDict
from pathlib import Path

from angerona.core.assurance_receipts import (
    DetectorReceiptIssuer,
    assurance_target_digest,
)
from angerona.core.module_base import BaseModule, Severity
from angerona.telemetry.sensors import cached_process_snapshot
try:
    import ctypes.wintypes as _wt
except Exception:                       # non-Windows
    _wt = None

_WATCH = {
    "ntdll.dll": ["NtProtectVirtualMemory", "NtWriteVirtualMemory",
                  "NtReadVirtualMemory", "NtCreateThreadEx", "NtMapViewOfSection",
                  "NtQuerySystemInformation", "NtResumeThread"],
    "kernel32.dll": ["CreateRemoteThread", "WriteProcessMemory",
                     "VirtualProtectEx", "LoadLibraryA", "LoadLibraryW",
                     "GetProcAddress"],
}
_PROLOGUE = 16
_MAX_DLL_BYTES = 128 * 1024 * 1024


def _system32_dir() -> Path:
    """Resolve Windows' trusted system directory without ambient environment input."""
    if os.name != "nt":
        raise OSError("Windows system directory is unavailable on this platform")
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.GetSystemDirectoryW.argtypes = [ctypes.c_wchar_p, ctypes.c_uint]
    kernel32.GetSystemDirectoryW.restype = ctypes.c_uint
    buffer = ctypes.create_unicode_buffer(32_768)
    length = int(kernel32.GetSystemDirectoryW(buffer, len(buffer)))
    if length <= 0 or length >= len(buffer):
        raise OSError(ctypes.get_last_error(), "GetSystemDirectoryW failed")
    path = Path(buffer.value).resolve(strict=True)
    if not path.is_dir():
        raise OSError("GetSystemDirectoryW did not return a directory")
    return path


def _repo_root() -> Path:
    from angerona.core.data_paths import data_dir
    return data_dir()


# ── minimal PE export-table parser (stdlib struct only) ──────────────────────
class _PE:
    def __init__(self, data: bytes) -> None:
        self.data = data
        if data[:2] != b"MZ":
            raise ValueError("not a PE (no MZ)")
        e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
        if data[e_lfanew:e_lfanew + 4] != b"PE\x00\x00":
            raise ValueError("no PE signature")
        coff = e_lfanew + 4
        self.n_sections = struct.unpack_from("<H", data, coff + 2)[0]
        opt = coff + 20
        self.magic = struct.unpack_from("<H", data, opt)[0]     # 0x10b=PE32, 0x20b=PE32+
        # export dir is data directory entry 0; the DataDirectory array sits at a
        # different optional-header offset per format: PE32+ (0x20b) at +112,
        # PE32 (0x10b) at +96. (ImageBase is 8 bytes in PE32+, shifting the rest.)
        dd = opt + (112 if self.magic == 0x20b else 96)
        self.exp_rva, self.exp_size = struct.unpack_from("<II", data, dd)
        sec = opt + struct.unpack_from("<H", data, coff + 16)[0]  # SizeOfOptionalHeader
        self.sections = []
        for i in range(self.n_sections):
            base = sec + i * 40
            vsize, vaddr, rawsize, rawptr = struct.unpack_from("<IIII", data, base + 8)
            self.sections.append((vaddr, vsize, rawptr, rawsize))

    def rva_to_off(self, rva: int) -> int | None:
        for vaddr, vsize, rawptr, rawsize in self.sections:
            if vaddr <= rva < vaddr + max(vsize, rawsize):
                return rawptr + (rva - vaddr)
        return None

    def exports(self) -> dict[str, int]:
        """name -> function RVA."""
        out: dict[str, int] = {}
        if not self.exp_rva:
            return out
        off = self.rva_to_off(self.exp_rva)
        if off is None:
            return out
        n_names = struct.unpack_from("<I", self.data, off + 24)[0]
        funcs_rva = struct.unpack_from("<I", self.data, off + 28)[0]
        names_rva = struct.unpack_from("<I", self.data, off + 32)[0]
        ords_rva = struct.unpack_from("<I", self.data, off + 36)[0]
        fo, no, oo = (self.rva_to_off(funcs_rva), self.rva_to_off(names_rva),
                      self.rva_to_off(ords_rva))
        if None in (fo, no, oo):
            return out
        for i in range(n_names):
            name_rva = struct.unpack_from("<I", self.data, no + i * 4)[0]
            name_off = self.rva_to_off(name_rva)
            if name_off is None:
                continue
            end = self.data.index(b"\x00", name_off)
            name = self.data[name_off:end].decode("ascii", "ignore")
            ordn = struct.unpack_from("<H", self.data, oo + i * 2)[0]
            frva = struct.unpack_from("<I", self.data, fo + ordn * 4)[0]
            out[name] = frva
        return out

    def prologue(self, name: str, exports: dict[str, int]) -> bytes | None:
        rva = exports.get(name)
        if rva is None:
            return None
        off = self.rva_to_off(rva)
        if off is None:
            return None
        return self.data[off:off + _PROLOGUE]


def _looks_hooked(mem: bytes) -> str | None:
    if not mem:
        return None
    if mem[0] == 0xE9:
        return "E9 rel-JMP"
    if mem[:2] == b"\xff\x25":
        return "FF25 indirect-JMP"
    if mem[0] == 0x68 and 0xC3 in mem[:8]:
        return "68…C3 push-ret"
    return None


class ApiPatchDetectorModule(BaseModule):
    CODE = "APID"
    NAME = "API Patch / Anti-Blinding Detector"
    name = "API Patch / Anti-Blinding Detector"
    description = ("Reads pristine ntdll/kernel32 from disk and compares export "
                   "prologues against live memory to catch inline sensor hooks.")
    category = "Integrity"
    version = "1.14.0"
    enabled_by_default = True

    # BL-14: a much shorter (jittered) interval shrinks the hook→act→unhook window
    # an attacker could exploit against a predictable 30s scan. Env-tunable.
    _INTERVAL = float(os.environ.get("ANGERONA_APID_INTERVAL", "12") or 12)
    _MAX_FLAGGED = 1024
    _ALERT_TTL = 300.0

    def __init__(self) -> None:
        super().__init__()
        self.state_lock = threading.Lock()
        self._soar = _repo_root() / "shared_logs" / "soar_events.json"
        self._disk_cache: dict[str, dict[str, bytes]] = {}
        self._baseline_errors: dict[str, str] = {}
        self._coverage: dict[str, object] = {
            "expected": sum(len(items) for items in _WATCH.values()),
            "disk_ready": 0,
            "memory_ready": 0,
            "compared": 0,
            "missing_disk": [],
            "missing_memory": [],
        }
        self._flagged: OrderedDict[tuple, float] = OrderedDict()
        self._addr_cache = None            # {(dll, fn): local export address}
        self._proc_cursor = 0              # rotates cross-process coverage
        self._assurance_issuer: DetectorReceiptIssuer | None = None
        self._process_inventory_coverage: dict[str, object] | None = None

    def bind_assurance_receipt_issuer(self, issuer: DetectorReceiptIssuer) -> None:
        self._assurance_issuer = issuer

    def _publish_assurance_receipts(self) -> None:
        issuer = self._assurance_issuer
        expected = sum(len(functions) for functions in _WATCH.values())
        if issuer is None or getattr(self, "_last_checked", 0) != expected:
            return
        target_digest = assurance_target_digest(
            "apid", "ntdll-kernel32-prologues-v1"
        )
        for challenge in issuer.active(self, "apid"):
            receipt = issuer.issue(
                self,
                challenge.probe_id,
                observation="api_prolog_integrity_observed",
                observed_target_digest=target_digest,
            )
            if receipt is not None:
                self.emit(
                    "APID object-bound assurance receipt: complete prologue scan observed.",
                    Severity.INFO,
                    **receipt,
                )

    @property
    def state(self) -> str:
        return self.status

    @property
    def health_pct(self) -> int:
        return self.health

    # ── disk baseline ────────────────────────────────────────────────────────
    def _disk_prologues(self, dll: str) -> dict[str, bytes]:
        if dll in self._disk_cache:
            return self._disk_cache[dll]
        result: dict[str, bytes] = {}
        try:
            if dll not in _WATCH:
                raise ValueError("DLL is outside the fixed APID watch set")
            system32 = _system32_dir()
            candidate = system32 / dll
            resolved = candidate.resolve(strict=True)
            if resolved.parent != system32 or resolved.name.casefold() != dll.casefold():
                raise OSError("system DLL resolved outside the trusted system directory")
            link_info = candidate.lstat()
            if (
                not stat.S_ISREG(link_info.st_mode)
                or bool(getattr(link_info, "st_file_attributes", 0) & 0x400)
            ):
                raise OSError("system DLL is not a direct regular file")
            with candidate.open("rb") as handle:
                before = os.fstat(handle.fileno())
                if not 0 < int(before.st_size) <= _MAX_DLL_BYTES:
                    raise OSError("system DLL size is outside the parser bound")
                data = handle.read(int(before.st_size) + 1)
                after = os.fstat(handle.fileno())
            if len(data) != int(before.st_size) or len(data) > _MAX_DLL_BYTES:
                raise OSError("system DLL read was incomplete or exceeded the bound")
            before_identity = (
                int(before.st_dev), int(before.st_ino), int(before.st_size), int(before.st_mtime_ns)
            )
            after_identity = (
                int(after.st_dev), int(after.st_ino), int(after.st_size), int(after.st_mtime_ns)
            )
            if before_identity != after_identity:
                raise OSError("system DLL changed during baseline acquisition")
            pe = _PE(data)
            exports = pe.exports()
            for fn in _WATCH[dll]:
                pr = pe.prologue(fn, exports)
                if pr is not None and len(pr) == _PROLOGUE:
                    result[fn] = pr
            missing = set(_WATCH[dll]).difference(result)
            if missing:
                raise ValueError(
                    f"missing required export prologues: {', '.join(sorted(missing))}"
                )
        except Exception as exc:
            self.last_error = f"{dll}: {exc}"
            self._baseline_errors[dll] = str(exc)[:500]
            return {}
        self._baseline_errors.pop(dll, None)
        # Cache only a complete exact baseline. A transient read/parser failure
        # remains retryable on the next bounded scan instead of becoming an
        # empty process-lifetime truth.
        self._disk_cache[dll] = result
        return result

    # ── live memory ────────────────────────────────────────────────────────
    def _mem_prologue(self, dll: str, fn: str) -> bytes | None:
        if os.name != "nt":
            return None
        try:
            k32 = ctypes.WinDLL("kernel32", use_last_error=True)
            k32.GetModuleHandleW.restype = ctypes.c_void_p
            k32.GetModuleHandleW.argtypes = [ctypes.c_wchar_p]
            h = k32.GetModuleHandleW(dll)
            if not h:
                k32.LoadLibraryW.restype = ctypes.c_void_p
                k32.LoadLibraryW.argtypes = [ctypes.c_wchar_p]
                h = k32.LoadLibraryW(dll)
            if not h:
                return None
            k32.GetProcAddress.restype = ctypes.c_void_p
            k32.GetProcAddress.argtypes = [ctypes.c_void_p, ctypes.c_char_p]
            addr = k32.GetProcAddress(ctypes.c_void_p(h), fn.encode("ascii"))
            if not addr:
                return None
            return ctypes.string_at(addr, _PROLOGUE)
        except Exception as exc:
            self.last_error = f"mem {dll}!{fn}: {exc}"
            return None

    def scan_once(self) -> list[dict]:
        """Compare disk vs live prologues; return a list of hook findings."""
        findings: list[dict] = []
        compared = 0
        disk_ready = 0
        memory_ready = 0
        missing_disk: list[str] = []
        missing_memory: list[str] = []
        for dll, functions in _WATCH.items():
            disk = self._disk_prologues(dll)
            for fn in functions:
                disk_bytes = disk.get(fn)
                if disk_bytes is None or len(disk_bytes) != _PROLOGUE:
                    missing_disk.append(f"{dll}!{fn}")
                    continue
                disk_ready += 1
                mem = self._mem_prologue(dll, fn)
                if mem is None or len(mem) != _PROLOGUE:
                    missing_memory.append(f"{dll}!{fn}")
                    continue
                memory_ready += 1
                compared += 1
                if mem == disk_bytes:
                    self._forget_clean_export(None, None, dll, fn)
                    continue
                indicator = _looks_hooked(mem)
                if indicator is None:
                    continue   # differs but not a known hook stub → ignore (reloc/hotpatch)
                findings.append({
                    "dll": dll, "function": fn, "indicator": indicator,
                    "disk": disk_bytes[:8].hex(), "memory": mem[:8].hex(),
                })
        self._last_checked = compared
        self._coverage = {
            "expected": sum(len(items) for items in _WATCH.values()),
            "disk_ready": disk_ready,
            "memory_ready": memory_ready,
            "compared": compared,
            "missing_disk": missing_disk,
            "missing_memory": missing_memory,
            "baseline_errors": dict(self._baseline_errors),
        }
        return findings

    # ── BL-14: cross-process hook scan ───────────────────────────────────────
    @staticmethod
    def _process_birth(k32, handle) -> int | None:
        """Read identity from the same open handle used for memory reads."""
        try:
            k32.GetProcessTimes.argtypes = [ctypes.c_void_p] + [
                ctypes.POINTER(_wt.FILETIME)
            ] * 4
            k32.GetProcessTimes.restype = _wt.BOOL
            created, exited, kernel, user = (_wt.FILETIME() for _ in range(4))
            if k32.GetProcessTimes(
                ctypes.c_void_p(handle), ctypes.byref(created), ctypes.byref(exited),
                ctypes.byref(kernel), ctypes.byref(user),
            ):
                return (int(created.dwHighDateTime) << 32) | int(created.dwLowDateTime)
        except Exception:
            pass
        return None

    def _forget_clean_export(self, pid, birth, dll, function) -> None:
        # Only an actual clean comparison ends an episode; inaccessible memory
        # and processes outside this cycle's rotating window prove no recovery.
        with self.state_lock:
            self._flagged.pop((pid or 0, birth, dll, function), None)

    def _watched_addrs(self) -> dict:
        """{(dll, fn): local export address}. ntdll/kernel32 load at the SAME base
        in every process this boot session, so a locally-resolved export address is
        valid to read in a remote process too — no remote module walk needed."""
        if self._addr_cache is not None:
            return self._addr_cache
        out: dict = {}
        if os.name == "nt":
            try:
                k32 = ctypes.WinDLL("kernel32", use_last_error=True)
                k32.GetModuleHandleW.restype = ctypes.c_void_p
                k32.GetModuleHandleW.argtypes = [ctypes.c_wchar_p]
                k32.GetProcAddress.restype = ctypes.c_void_p
                k32.GetProcAddress.argtypes = [ctypes.c_void_p, ctypes.c_char_p]
                for dll, fns in _WATCH.items():
                    h = k32.GetModuleHandleW(dll)
                    if not h:
                        continue
                    for fn in fns:
                        a = k32.GetProcAddress(ctypes.c_void_p(h), fn.encode("ascii"))
                        if a:
                            out[(dll, fn)] = a
            except Exception as exc:
                self.last_error = f"addr resolve: {exc}"
        expected = sum(len(items) for items in _WATCH.values())
        self._addr_cache = out if len(out) == expected else None
        return out

    def _scan_other_processes(self, max_procs: int = 40) -> list[dict]:
        """Read the watched export prologues in OTHER live processes and compare to
        the pristine on-disk bytes. Catches malware that hooked ntdll in its own or
        a victim process (not just ours). Rotates coverage across cycles; best-effort
        per process (access-denied is skipped, never fatal)."""
        findings: list[dict] = []
        if os.name != "nt":
            return findings
        self._process_inventory_coverage = {
            "complete": False,
            "error": "shared process inventory not read",
        }
        if self.stopping:
            self._process_inventory_coverage["error"] = "scan stopped"
            return findings
        if _wt is None:
            self._process_inventory_coverage["error"] = (
                "Windows process API unavailable"
            )
            return findings
        snapshot = cached_process_snapshot(max_age=5.0)
        pids = sorted({
            row["pid"] for row in snapshot.processes
            if type(row.get("pid")) is int and row["pid"] >= 0
        })
        self._process_inventory_coverage = {
            "complete": bool(
                snapshot.complete and snapshot.enumeration_complete
            ),
            "enumeration_complete": snapshot.enumeration_complete,
            "enumerated": snapshot.enumerated,
            "skipped": snapshot.skipped,
            "unreadable": snapshot.unreadable,
            "identity_incomplete": snapshot.identity_incomplete,
            "candidates": len(pids),
            "error": str(snapshot.error)[:240],
        }
        if not pids:
            return findings
        addrs = self._watched_addrs()
        if not addrs:
            return findings
        try:
            k32 = ctypes.WinDLL("kernel32", use_last_error=True)
            k32.OpenProcess.restype = ctypes.c_void_p
            k32.OpenProcess.argtypes = [_wt.DWORD, _wt.BOOL, _wt.DWORD]
            k32.ReadProcessMemory.argtypes = [ctypes.c_void_p, ctypes.c_void_p,
                                              ctypes.c_void_p, ctypes.c_size_t,
                                              ctypes.POINTER(ctypes.c_size_t)]
            k32.CloseHandle.argtypes = [ctypes.c_void_p]
        except Exception:
            return findings
        PROCESS_VM_READ, PROCESS_QUERY_INFORMATION = 0x0010, 0x0400
        self_pid = os.getpid()
        start = self._proc_cursor % len(pids)
        window = pids[start:start + max_procs]
        self._proc_cursor = start + max_procs
        for pid in window:
            if self.stopping:
                break
            if pid == self_pid or pid <= 4:
                continue
            h = k32.OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, False, pid)
            if not h:
                continue                    # access denied / protected → skip
            try:
                birth = self._process_birth(k32, h)
                for (dll, fn), addr in addrs.items():
                    if self.stopping:
                        break
                    disk = self._disk_prologues(dll).get(fn)
                    if not disk:
                        continue
                    buf = ctypes.create_string_buffer(_PROLOGUE)
                    read = ctypes.c_size_t(0)
                    ok = k32.ReadProcessMemory(ctypes.c_void_p(h), ctypes.c_void_p(addr),
                                               buf, _PROLOGUE, ctypes.byref(read))
                    if not ok or read.value < _PROLOGUE:
                        continue
                    mem = buf.raw[:_PROLOGUE]
                    if mem == disk:
                        self._forget_clean_export(pid, birth, dll, fn)
                        continue
                    indicator = _looks_hooked(mem)
                    if indicator is None:
                        continue
                    findings.append({"pid": pid, "dll": dll, "function": fn,
                                     "process_birth": birth,
                                     "indicator": indicator, "disk": disk[:8].hex(),
                                     "memory": mem[:8].hex()})
            finally:
                try:
                    k32.CloseHandle(ctypes.c_void_p(h))
                except Exception:
                    pass
        return findings

    def _raise_alert(self, finding: dict) -> None:
        pid = finding.get("pid")
        scope = f"pid {pid}" if pid else "self"
        key = f"{scope}:{finding['dll']}!{finding['function']}"
        birth = finding.get("process_birth")
        identity = (pid or 0, birth, finding["dll"], finding["function"])
        with self.state_lock:
            now = time.monotonic()
            while self._flagged and now - next(iter(self._flagged.values())) >= self._ALERT_TTL:
                self._flagged.popitem(last=False)
            # A PID alone can name a different process by the next scan. If its
            # birth identity is unavailable, prefer a repeat alert to suppression.
            if not pid or type(birth) is int:
                if identity in self._flagged:
                    return
                if len(self._flagged) >= self._MAX_FLAGGED:
                    self._flagged.popitem(last=False)
                self._flagged[identity] = now
        ev = {"ts": time.time(), "type": "SENSOR_INTEGRITY_HOOK", "severity": "Critical",
              "code": self.CODE, "detail": finding,
              "recommend": "isolate host + dump hooking module; sensors may be blinded",
              "auto_applied": False}
        try:
            self._soar.parent.mkdir(parents=True, exist_ok=True)
            with self.state_lock, open(self._soar, "a", encoding="utf-8") as f:
                f.write(json.dumps(ev) + "\n")
        except Exception as exc:
            self.last_error = str(exc)
        self.emit(f"🚨 Inline hook on {key} ({finding['indicator']}) — possible sensor "
                  f"blinding.", Severity.CRITICAL, **finding)

    def _update_coverage_health(self, findings: list[dict]) -> None:
        expected = int(self._coverage.get("expected", 0))
        compared = int(self._coverage.get("compared", 0))
        disk_ready = int(self._coverage.get("disk_ready", 0))
        missing_memory = len(self._coverage.get("missing_memory", []))
        if findings:
            self.set_health(20, f"{len(findings)} hooked export(s)")
        elif compared == expected and expected > 0:
            self.set_health(100, f"all {expected} required local exports compared clean")
        elif disk_ready < expected:
            self.set_health(
                30,
                f"APID baseline incomplete: {disk_ready}/{expected} required disk "
                f"exports ready; failures are retryable",
            )
        else:
            self.set_health(
                45,
                f"APID live-memory coverage incomplete: {compared}/{expected} "
                f"exports compared, {missing_memory} unreadable",
            )
        inventory = self._process_inventory_coverage
        if inventory is not None and not inventory.get("complete", False):
            self.set_health(
                min(self.health, 55),
                self.health_note + "; shared process inventory incomplete",
            )

    # ── lifecycle ────────────────────────────────────────────────────────────
    def run(self) -> None:
        try:
            os.nice(10)   # low priority (POSIX); harmless no-op resolution on Windows
        except Exception:
            pass
        self.emit("APID online — watching ntdll/kernel32 export integrity.", Severity.INFO)
        while not self.stopping:
            try:
                findings = self.scan_once()                     # our own process
                findings += self._scan_other_processes()        # BL-14: other processes
                self._publish_assurance_receipts()
                for f in findings:
                    self._raise_alert(f)
                self._update_coverage_health(findings)
            except Exception as exc:
                self.last_error = str(exc)
                self.set_health(50, "scan error")
            # Jitter the cadence so an attacker can't time an unhook to the scan.
            self.sleep(self._INTERVAL * (0.7 + 0.6 * random.random()))

    def coverage_snapshot(self) -> dict[str, object]:
        """Return detached local-export and shared-inventory coverage."""
        coverage = {
            key: (list(value) if isinstance(value, list) else dict(value)
                  if isinstance(value, dict) else value)
            for key, value in self._coverage.items()
        }
        if self._process_inventory_coverage is not None:
            coverage["process_inventory"] = dict(
                self._process_inventory_coverage
            )
        return coverage

    def self_test(self) -> tuple[bool, str]:
        """Verify the hook classifier and separately inspect local PE exports."""
        if (_looks_hooked(b"\xe9\x00\x00\x00\x00") != "E9 rel-JMP"
                or _looks_hooked(b"\xff\x25\x00\x00\x00\x00") != "FF25 indirect-JMP"
                or _looks_hooked(b"\x4c\x8b\xd1\xb8\x00\x00\x00\x00") is not None):
            return False, "API prologue sample failed known hook or clean control classification"
        detail = "Offline API prologue sample: direct and indirect hooks flagged; clean bytes ignored. "
        if os.name != "nt":
            return True, detail + "Windows PE export availability was not tested."
        probe = ApiPatchDetectorModule()
        disk = probe._disk_prologues("ntdll.dll")
        expected = len(_WATCH["ntdll.dll"])
        if len(disk) == expected:
            return True, detail + f"Parsed all {expected} required ntdll export prologues from disk."
        return False, detail + f"Could not parse ntdll exports ({probe.last_error})"


def register() -> ApiPatchDetectorModule:
    return ApiPatchDetectorModule()

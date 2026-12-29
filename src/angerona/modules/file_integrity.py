"""File Integrity Monitoring (FIM).

Baselines a set of watched directories (SHA-256 per file) and reports any
create / modify / delete against that baseline. Ported from the original
Angerona FIM worker, cleaned into a self-contained module.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import stat
import threading
import time
from collections import deque
from dataclasses import dataclass
from functools import lru_cache
from itertools import islice
from pathlib import Path
from typing import Dict, Optional, Tuple

from angerona.core.assurance_receipts import (
    DetectorReceiptIssuer,
    assurance_target_digest,
)
from angerona.core.data_paths import data_dir
from angerona.core.module_base import BaseModule, Severity
from angerona.core.atomic_io import replace_with_retry
# Ring 1 interlock (direct cross-module, no orchestrator): FIM asks INTL whether
# a dropped driver is known-vulnerable / the benign drill marker.
from angerona.modules.intel_sync import is_known_bad_driver

def _user_folder(name: str, known_folder_id: str) -> str:
    """Return the user's real Documents/Downloads directory.

    A relocated or OneDrive-redirected profile can leave ``%USERPROFILE%\\name``
    as a link, which the scanner correctly refuses as a watch root. The shell's
    known-folder record names the directory the user actually writes to. Any
    failure keeps the historical profile-relative path; this lookup is
    read-only and never creates the folder.
    """
    fallback = os.path.join(os.environ.get("USERPROFILE", str(Path.home())), name)
    if os.name != "nt":
        return fallback
    try:
        import ctypes
        from ctypes import wintypes

        class _GUID(ctypes.Structure):
            _fields_ = [("a", wintypes.DWORD), ("b", wintypes.WORD),
                        ("c", wintypes.WORD), ("d", ctypes.c_ubyte * 8)]

        ole32 = ctypes.WinDLL("ole32", use_last_error=True)
        shell32 = ctypes.WinDLL("shell32", use_last_error=True)
        ole32.CLSIDFromString.argtypes = [wintypes.LPCWSTR, ctypes.POINTER(_GUID)]
        ole32.CLSIDFromString.restype = ctypes.c_long
        ole32.CoTaskMemFree.argtypes = [ctypes.c_void_p]
        ole32.CoTaskMemFree.restype = None
        shell32.SHGetKnownFolderPath.argtypes = [
            ctypes.POINTER(_GUID), wintypes.DWORD, wintypes.HANDLE,
            ctypes.POINTER(ctypes.c_void_p)]
        shell32.SHGetKnownFolderPath.restype = ctypes.c_long
        guid = _GUID()
        if ole32.CLSIDFromString(known_folder_id, ctypes.byref(guid)) != 0:
            return fallback
        raw = ctypes.c_void_p()
        try:
            # KF_FLAG_DONT_VERIFY: report the configured path without creating it.
            if shell32.SHGetKnownFolderPath(ctypes.byref(guid), 0x4000, None,
                                            ctypes.byref(raw)) != 0 or not raw.value:
                return fallback
            resolved = ctypes.wstring_at(raw.value)
        finally:
            if raw.value:
                ole32.CoTaskMemFree(raw)
        if (resolved and len(resolved) < 1024 and os.path.isabs(resolved)
                and os.path.isdir(resolved)):
            return resolved
    except Exception:
        pass
    return fallback


# Sensible high-value defaults; users can extend via a watchlist file later.
DEFAULT_WATCH = [
    os.path.join(os.environ.get("WINDIR", r"C:\Windows"), "System32", "drivers", "etc"),
    _user_folder("Documents", "{FDD39AD0-238F-46AF-ADB4-6C85480369C7}"),
    _user_folder("Downloads", "{374DE290-123F-4565-9164-39C4925E467B}"),
    str(data_dir() / "drill-sandbox"),
]
_RUNTIME_WATCH: set[str] = set()
_RUNTIME_WATCH_LOCK = threading.RLock()


def _combat_intervals() -> tuple[float, float]:
    """Return driver/file cadences for the selected standing-response policy.

    Maximum Adversary Combat is explicitly an availability-overhead tradeoff:
    it keeps FIM at a one-second detection cadence instead of the quiet 30-second
    maintenance cadence.
    """
    enabled = os.environ.get("ANGERONA_ADVERSARY_COMBAT_ENABLED", "0").strip().lower()
    mode = os.environ.get("ANGERONA_ADVERSARY_COMBAT_MODE", "").strip().lower()
    if enabled in {"1", "true", "yes", "on"} and mode == "maximum":
        return 0.5, 1.0
    if enabled in {"1", "true", "yes", "on"}:
        return 2.0, 5.0
    return 10.0, 30.0


def _registered_benign_noise(
    path: str, *, observed_content_sha256: str = "",
    observed_file_identity: dict | None = None,
) -> bool:
    """Ignore only the exact in-memory registered Red Team noise artifact."""
    name = os.path.basename(path).casefold()
    if not (name.startswith("_redteam_benign_note_") and name.endswith(".txt")):
        return False
    try:
        from types import SimpleNamespace

        from angerona.core.practice_scope import provenance_for_event

        provenance = provenance_for_event(SimpleNamespace(details={
            "path": path,
            "observed_content_sha256": observed_content_sha256,
            "observed_file_identity": observed_file_identity,
        }))
        return provenance is not None and provenance.kind == "red-team"
    except Exception:
        return False


def _combat_file_contract(
    path: str,
    *,
    observed_content_sha256: str = "",
    observed_file_identity: dict | None = None,
    allow_host_isolation: bool = False,
    allow_deception: bool = False,
) -> dict:
    """Return authority only for the bundled deterministic driver verdicts.

    A generic Documents/Downloads change, or even an unexpected ``.sys`` name,
    is detection evidence rather than a known-bad classification.  Those
    events remain visible but cannot directly quarantine or isolate the host.
    """
    match = is_known_bad_driver(os.path.basename(str(path)))
    if match is None:
        return {}
    if match.get("drill"):
        try:
            from types import SimpleNamespace

            from angerona.core.practice_scope import provenance_for_event

            provenance = provenance_for_event(
                SimpleNamespace(details={
                    "path": str(path),
                    "observed_content_sha256": observed_content_sha256,
                    "observed_file_identity": observed_file_identity,
                })
            )
            if provenance is None or provenance.kind != "red-team":
                return {}
        except Exception:
            return {}
    else:
        # The bundled legacy driver table is filename-oriented and therefore
        # detection evidence only. A same-name legitimate driver must never be
        # quarantined. Real-driver response remains closed until a reviewed,
        # signed exact-hash/version catalog can bind this file; ``sha256`` is
        # retained in the API for that future catalog without trusting an
        # operator-configured live IOC feed as mutation authority.
        return {}
    actions = ["quarantine_file"]
    targets: dict[str, object] = {"path": str(path)}
    if allow_host_isolation:
        actions.append("isolate_host")
        targets["host"] = "local"
    if allow_deception:
        actions.append("activate_honeypots")
        targets["deception"] = "Smart Deception"
    return {
        "response_authorized": True,
        "response_classification": (
            "reviewed-practice-byovd"
        ),
        "response_contract": {
            "version": 1,
            "actions": actions,
            "targets": targets,
        },
    }


def register_runtime_watch(path) -> bool:
    """Add a drill-selected directory for this process lifetime only."""
    if not path:
        return False
    try:
        root = os.path.normcase(os.path.abspath(os.path.expandvars(str(path))))
    except Exception:
        return False
    if not root or any(ch in root for ch in "*?"):
        return False
    with _RUNTIME_WATCH_LOCK:
        _RUNTIME_WATCH.add(root)
    return True


def unregister_runtime_watch(path) -> None:
    if not path:
        return
    try:
        root = os.path.normcase(os.path.abspath(os.path.expandvars(str(path))))
    except Exception:
        return
    with _RUNTIME_WATCH_LOCK:
        _RUNTIME_WATCH.discard(root)


def watch_roots() -> list[str]:
    # A bounded validation or incident-response session may deliberately scope
    # FIM to one path.  This is an explicit operator setting (never enabled by
    # the normal app) and keeps proof campaigns from spending minutes hashing
    # unrelated personal files before the first detector cycle is armed.
    only = os.environ.get("ANGERONA_FIM_WATCH_ONLY", "").strip()
    configured = [p.strip() for p in only.split(os.pathsep) if p.strip()]
    with _RUNTIME_WATCH_LOCK:
        extra = sorted(_RUNTIME_WATCH)
    roots, seen = [], set()
    for root in [*(configured or DEFAULT_WATCH), *extra]:
        key = os.path.normcase(os.path.abspath(str(root)))
        if key not in seen:
            roots.append(str(root))
            seen.add(key)
    return roots
# The kernel driver pool — watched by NAME only (cheap: no hashing of hundreds of
# MB of .sys every cycle). A new .sys appearing here is the classic BYOVD staging
# step, so it is treated as a CRITICAL Ring 1 event.
DRIVER_DIR = os.path.join(os.environ.get("WINDIR", r"C:\Windows"), "System32", "drivers")
SKIP_EXT = {".tmp", ".log", ".lock"}
_BASELINE_SCHEMA = 2
_BASELINE_HMAC_FIELD = "hmac_sha256"
_BASELINE_KEY_DOMAIN = b"Angerona-FIM-Baseline-v2"
_MAX_BASELINE_BYTES = 32 * 1024 * 1024
_MAX_SCAN_FILES = 100_000
_MAX_FILE_BYTES = 1024 * 1024 * 1024
_MAX_SCAN_CONTENT_BYTES = 8 * 1024 * 1024 * 1024
_MAX_SCAN_SECONDS = 300.0  # Cooperative; a blocked filesystem call is unbounded.
_FSCTL_READ_FILE_USN_DATA = 0x000900EB
_WINDOWS_USN_OUTPUT_BYTES = 1024

# ── Temp-directory executable drops ───────────────────────────────────────────
# A temp directory churns constantly, so it is never a hashed watch root and
# never joins the reviewed baseline. Only executable/script files that newly
# appear there are reported, inside fixed per-pass bounds. Modified and deleted
# temp files are deliberately not reported.
TEMP_EXECUTABLE_EXTENSIONS = frozenset({
    ".exe", ".dll", ".scr", ".com", ".msi", ".ps1", ".bat", ".cmd",
    ".vbs", ".js", ".jse", ".wsf", ".hta", ".lnk",
})
_TEMP_MAX_DEPTH = 2             # the temp directory plus two directory levels
_TEMP_MAX_ENTRIES = 20_000      # directory entries examined per pass
_TEMP_MAX_TRACKED = 65_536      # remembered candidate paths
_TEMP_MAX_ALERTS_PER_PASS = 8   # individual alerts; the rest are summarized
_TEMP_MAX_HASH_BYTES = 64 * 1024 * 1024
_TEMP_DROP_HISTORY = 256        # reported drops retained for the YARA scanner
_TEMP_DROPS: deque[tuple[int, str]] = deque(maxlen=_TEMP_DROP_HISTORY)
_TEMP_DROP_SEQUENCE = 0
_TEMP_DROP_LOCK = threading.Lock()


def temp_drop_roots() -> list[str]:
    """Return the temp directories of the account running Angerona.

    Resolution follows the operating system: ``TMP``/``TEMP`` on Windows (the
    order ``GetTempPath`` consults) and ``TMPDIR``/``TEMP``/``TMP`` elsewhere,
    with the platform default only when none is set. An explicit
    ``ANGERONA_FIM_WATCH_ONLY`` session names the only paths it wants observed,
    so this supplemental watch stays off there.
    """
    if os.environ.get("ANGERONA_FIM_WATCH_ONLY", "").strip():
        return []
    names = ("TMP", "TEMP") if os.name == "nt" else ("TMPDIR", "TEMP", "TMP")
    candidates = [os.environ.get(name, "").strip() for name in names]
    if not any(candidates):
        if os.name == "nt":
            local = os.environ.get("LOCALAPPDATA", "").strip() or os.path.join(
                os.environ.get("USERPROFILE", str(Path.home())), "AppData", "Local")
            candidates = [os.path.join(local, "Temp")]
        else:
            candidates = ["/tmp"]
    roots, seen = [], set()
    for candidate in candidates:
        if not candidate or len(candidate) > 1024 or any(ch in candidate for ch in "*?\x00"):
            continue
        root = os.path.abspath(os.path.expandvars(candidate))
        key = os.path.normcase(root)
        if os.path.isabs(root) and key not in seen:
            roots.append(root)
            seen.add(key)
    return roots


def scan_temp_executables(
    roots, *, excluded=(), max_entries: int | None = None,
    max_depth: int | None = None, checkpoint=None,
) -> tuple[list[str], dict[str, int]]:
    """List executable/script files under temp roots, breadth first and bounded.

    Returns ``(paths, gaps)``. ``gaps`` counts what this pass could not observe
    (``root-unavailable``, ``unreadable-directory``, ``entry-budget``); an empty
    mapping means every directory within ``max_depth`` was listed. The top
    level is always listed before any subdirectory, links and reparse points
    are never followed, and anything inside ``excluded`` belongs to another
    watch and is left to it. Names only: no file is opened here.
    """
    max_entries = _TEMP_MAX_ENTRIES if max_entries is None else max_entries
    max_depth = _TEMP_MAX_DEPTH if max_depth is None else max_depth
    blocked = []
    for item in excluded:
        try:
            blocked.append(os.path.normcase(os.path.abspath(str(item))))
        except (OSError, TypeError, ValueError):
            continue

    def _excluded(path: str) -> bool:
        candidate = os.path.normcase(path)
        for root in blocked:
            try:
                if os.path.commonpath((candidate, root)) == root:
                    return True
            except ValueError:
                continue
        return False

    reparse = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
    paths: list[str] = []
    gaps: dict[str, int] = {}
    examined = 0
    pending: deque[tuple[str, int]] = deque()
    for root in roots:
        root = os.path.abspath(str(root))
        if _excluded(root):
            continue
        try:
            info = os.lstat(root)
            usable = (stat.S_ISDIR(info.st_mode) and not stat.S_ISLNK(info.st_mode)
                      and not getattr(info, "st_file_attributes", 0) & reparse)
        except OSError:
            usable = False
        if usable:
            pending.append((root, 0))
        else:
            gaps["root-unavailable"] = gaps.get("root-unavailable", 0) + 1
    while pending:
        directory, depth = pending.popleft()
        if examined >= max_entries:
            # Directories left unlisted (this one and any still queued).
            gaps["entry-budget"] = gaps.get("entry-budget", 0) + 1 + len(pending)
            break
        files: list[str] = []
        children: list[str] = []
        try:
            with os.scandir(directory) as iterator:
                for entry in iterator:
                    if examined >= max_entries:
                        gaps["entry-budget"] = gaps.get("entry-budget", 0) + 1
                        break
                    examined += 1
                    if checkpoint is not None and not checkpoint(examined):
                        gaps["stopped"] = 1
                        return paths, gaps
                    try:
                        if entry.is_symlink():
                            continue
                        if os.name == "nt" and entry.stat(
                                follow_symlinks=False).st_file_attributes & reparse:
                            continue
                        if entry.is_dir(follow_symlinks=False):
                            if depth < max_depth and not _excluded(entry.path):
                                children.append(entry.path)
                        elif (os.path.splitext(entry.name)[1].lower() in TEMP_EXECUTABLE_EXTENSIONS
                              and entry.is_file(follow_symlinks=False)
                              and not _excluded(entry.path)):
                            files.append(entry.path)
                    except OSError:
                        gaps["unreadable-entry"] = gaps.get("unreadable-entry", 0) + 1
                        continue
        except OSError:
            gaps["unreadable-directory"] = gaps.get("unreadable-directory", 0) + 1
            continue
        paths.extend(sorted(files, key=lambda item: (item.casefold(), item)))
        pending.extend((child, depth + 1) for child in sorted(children))
    return paths, gaps


def temp_drops_since(sequence: int) -> tuple[int, tuple[str, ...], int]:
    """Return ``(latest sequence, paths reported after sequence, missed count)``.

    The YARA scanner reads this to inspect exactly the files this monitor
    reported as new temp executables, after the report. The history is bounded;
    ``missed`` counts reports that aged out before the caller read them.
    """
    with _TEMP_DROP_LOCK:
        latest = _TEMP_DROP_SEQUENCE
        rows = [row for row in _TEMP_DROPS if row[0] > sequence]
    missed = max(0, latest - max(0, int(sequence)) - len(rows))
    return latest, tuple(path for _number, path in rows), missed


def temp_drop_sequence() -> int:
    """Return the sequence of the latest reported temp drop (0 when none)."""
    with _TEMP_DROP_LOCK:
        return _TEMP_DROP_SEQUENCE


def _record_temp_drop(path: str) -> None:
    global _TEMP_DROP_SEQUENCE
    with _TEMP_DROP_LOCK:
        _TEMP_DROP_SEQUENCE += 1
        _TEMP_DROPS.append((_TEMP_DROP_SEQUENCE, path))


@lru_cache(maxsize=1)
def _windows_reader_api():
    import ctypes
    from ctypes import wintypes
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    create = kernel.CreateFileW
    create.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD,
                       ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE]
    create.restype = wintypes.HANDLE
    kernel.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel.CloseHandle.restype = wintypes.BOOL
    return ctypes, kernel, create


def _open_read_descriptor(path: str) -> int:
    """Let response retain/delete its object while the sensor holds a read handle."""
    if os.name != "nt":
        return os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    import msvcrt
    ctypes, kernel, create = _windows_reader_api()
    handle = create(str(path), 0x80000000, 0x1 | 0x2 | 0x4,
                    None, 3, 0x00200000, None)
    if handle in (None, ctypes.c_void_p(-1).value):
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        return msvcrt.open_osfhandle(int(handle), os.O_RDONLY | os.O_BINARY)
    except Exception:
        kernel.CloseHandle(handle)
        raise


@lru_cache(maxsize=1)
def _windows_usn_api():
    """Return the cached ctypes USN binding on Windows only."""
    if os.name != "nt":
        return None
    import ctypes
    import msvcrt
    from ctypes import wintypes

    class READ_FILE_USN_DATA(ctypes.Structure):
        _fields_ = [
            ("MinMajorVersion", wintypes.WORD),
            ("MaxMajorVersion", wintypes.WORD),
        ]

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    device_io = kernel32.DeviceIoControl
    device_io.restype = wintypes.BOOL
    device_io.argtypes = [
        wintypes.HANDLE,
        wintypes.DWORD,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
        ctypes.c_void_p,
    ]
    return ctypes, msvcrt, wintypes, READ_FILE_USN_DATA, device_io


def _parse_windows_file_usn(raw: bytes) -> int | None:
    """Validate and parse one V2/V3 ``FSCTL_READ_FILE_USN_DATA`` record."""
    if len(raw) < 8:
        return None
    record_length = int.from_bytes(raw[0:4], "little")
    major_version = int.from_bytes(raw[4:6], "little")
    layout = {
        2: (60, 24),
        3: (76, 40),
    }.get(major_version)
    if layout is None:
        return None
    fixed_length, usn_offset = layout
    if (
        record_length < fixed_length
        or record_length > len(raw)
        or record_length % 8
    ):
        return None
    usn = int.from_bytes(
        raw[usn_offset : usn_offset + 8], "little", signed=True
    )
    return usn if usn > 0 else None


def _fim_proof_digest(value: object) -> str:
    """Return the canonical digest used by internal FIM scan receipts."""
    return hashlib.sha256(
        json.dumps(
            value,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        ).encode("utf-8")
    ).hexdigest()


class _FIMScanSnapshot(dict[str, str]):
    """One exact, single-evaluation result produced by ``_scan`` itself.

    A plain mapping remains valid input for ordinary change evaluation, but it
    cannot carry detector proof. Only the exact object retained by its producer
    can claim the generation, coverage, baseline, and object-identity receipt.
    """

    def __init__(
        self,
        values: dict[str, str],
        *,
        owner_token: object,
        identities: dict[str, tuple[int, int, int, int, int]],
        baseline: dict[str, str],
        receipt: dict[str, object],
        coverage_sha256: str,
    ) -> None:
        super().__init__(values)
        self._fim_owner_token = owner_token
        self._fim_identities = identities
        self._fim_baseline = baseline
        self._fim_receipt = receipt
        self._fim_coverage_sha256 = coverage_sha256
        self._fim_consumed = False


@dataclass(frozen=True, slots=True)
class _FIMScanCustody:
    """Producer-owned canonical bytes for one current scan generation.

    The evaluator-facing ``_FIMScanSnapshot`` is compatibility data only.  No
    receipt authority is reconstructed from its writable mapping or fields.
    """

    scan_generation: int
    producer_generation: int
    snapshot_items: tuple[tuple[str, str], ...]
    identity_items: tuple[tuple[str, tuple[int, int, int, int, int]], ...]
    baseline_items: tuple[tuple[str, str], ...]
    receipt_bytes: bytes
    coverage_sha256: str

# ── BL-13: paranoid content-hash for high-value paths ─────────────────────────
# The fast path in _scan() reuses a file's cached hash only when its complete
# object identity and a filesystem-owned mutation token remain unchanged. On
# Windows that token must be a nonzero per-file USN; timestamp equality is not
# accepted as proof. High-value targets are ALWAYS re-read and re-hashed.
_HIGH_VALUE_DIRS = [
    # the hosts / networks files — a classic silent-redirect target
    os.path.join(os.environ.get("WINDIR", r"C:\Windows"), "System32", "drivers", "etc"),
]
# Force EVERY watched path to always re-hash (max paranoia, higher CPU).
_FIM_PARANOID_ALL = os.environ.get("ANGERONA_FIM_PARANOID", "").strip().lower() in (
    "1", "true", "yes", "on")


def _extra_paranoid_dirs() -> "list[str]":
    """Operator-marked always-hash paths (os.pathsep-separated)."""
    raw = os.environ.get("ANGERONA_FIM_PARANOID_PATHS", "")
    return [p.strip() for p in raw.split(os.pathsep) if p.strip()]


class FileIntegrityModule(BaseModule):
    CODE = "FIM"
    name = "File Integrity Monitor"
    version = "1.14.0"
    description = "Detects unauthorized creation, modification, or deletion of watched files."
    category = "Integrity"

    def __init__(self) -> None:
        super().__init__()
        self._baseline: Dict[str, str] = {}
        self._driver_baseline: set = set()   # basenames of *.sys in DRIVER_DIR
        # Stable object identity/change token plus its separately paired digest.
        # Reuse requires both to still match the adopted baseline; an incomplete
        # scan may observe new content without adopting that root.
        self._stat_cache: Dict[str, Tuple[int, int, int, int, int]] = {}
        # A stat tuple alone cannot borrow a different adopted baseline digest.
        self._stat_cache_digests: Dict[str, str] = {}
        self._assurance_issuer: DetectorReceiptIssuer | None = None
        self._last_scan_receipt: dict[str, object] = {
            "complete": False,
            "reason": "not scanned",
        }
        self._baseline_status = "not-loaded"
        self._baseline_path_override: Path | None = None
        self._baseline_key_override: bytes | None = None
        self._driver_collection_ok = False
        self._redteam_receipt_capability: object | None = None
        self._redteam_receipt_lock = threading.RLock()
        self._scan_proof_lock = threading.RLock()
        self._scan_owner_token = object()
        self._scan_generation = 0
        self._pending_scan_snapshot: _FIMScanSnapshot | None = None
        self._pending_scan_custody: _FIMScanCustody | None = None
        self._consumed_scan_generation = 0
        self._scan_work = threading.local()
        self._incomplete_scan_attempts = 0
        self._scan_retry_floor = 0.0
        self._coverage_notice_digest = ""
        self._coverage_notice_at = 0.0
        self._coverage_suppressed = 0
        # Temp executable watch: names seen so far (None until the first pass
        # adopts what already exists), kept apart from the reviewed baseline.
        self._temp_seen: set[str] | None = None
        self._temp_watch_started = 0.0
        self._temp_prior_truncated = False
        self._temp_gap_notice = ""
        self._temp_watch_receipt: dict[str, object] = {"enabled": False, "reason": "not swept"}

    def bind_assurance_receipt_issuer(self, issuer: DetectorReceiptIssuer) -> None:
        self._assurance_issuer = issuer

    def bind_redteam_receipt_capability(
        self,
        capability: object | None,
        *,
        expected: object | None = None,
    ) -> None:
        """Bind/revoke one lease-owned receipt capability by exact identity."""
        with self._redteam_receipt_lock:
            if expected is not None and self._redteam_receipt_capability is not expected:
                return
            self._redteam_receipt_capability = capability

    @staticmethod
    def _assurance_path_is_watched(path: str) -> bool:
        candidate = os.path.normcase(os.path.abspath(path))
        for root in watch_roots():
            try:
                watched = os.path.normcase(os.path.abspath(root))
                if os.path.commonpath((candidate, watched)) == watched:
                    return True
            except (OSError, TypeError, ValueError):
                continue
        return False

    def _publish_assurance_receipts(self) -> None:
        issuer = self._assurance_issuer
        if issuer is None:
            return
        stop_event = self.generation_stop_event()
        for challenge in issuer.active(self, "fim"):
            if stop_event.is_set():
                break
            path = os.path.abspath(challenge.target_ref)
            if not self._assurance_path_is_watched(path):
                continue
            digest = self._hash(path)
            if not digest or stop_event.is_set():
                continue
            target_digest = assurance_target_digest("fim", path, digest)
            receipt = issuer.issue(
                self,
                challenge.probe_id,
                observation="file_content_observed",
                observed_target_digest=target_digest,
            )
            if receipt is not None:
                self.emit(
                    "FIM object-bound assurance receipt: exact marker content observed.",
                    Severity.INFO,
                    **receipt,
                )

    @property
    def _baseline_path(self) -> Path:
        return self._baseline_path_override or (
            data_dir() / "sensor-baselines" / "file-integrity-v2.json"
        )

    def _baseline_key(self) -> bytes | None:
        key = self._baseline_key_override
        if key is None:
            try:
                key = bytes.fromhex(
                    (data_dir() / "bus.key").read_text(encoding="ascii").strip()
                )
            except (OSError, ValueError):
                return None
        if len(key) != 32:
            return None
        return hmac.new(key, _BASELINE_KEY_DOMAIN, hashlib.sha256).digest()

    @staticmethod
    def _baseline_body(value: dict[str, object]) -> bytes:
        unsigned = {
            key: item for key, item in value.items() if key != _BASELINE_HMAC_FIELD
        }
        return json.dumps(
            unsigned,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        ).encode("utf-8")

    @staticmethod
    def _canonical_roots() -> list[str]:
        # Preserve the operating-system spelling for evidence and event paths.
        # Policy comparisons normalize separately; using normcase here leaked
        # Windows' lower-cased comparison form into baseline keys and alerts.
        return sorted(
            {
                os.path.abspath(os.path.expandvars(root))
                for root in watch_roots()
            }
        )

    @staticmethod
    def _root_policy_identity(roots: object) -> tuple[str, ...] | None:
        if not isinstance(roots, list) or any(
            not isinstance(root, str) or not root or len(root) > 32_768
            for root in roots
        ):
            return None
        return tuple(sorted(os.path.normcase(os.path.abspath(root)) for root in roots))

    def _load_approved_baseline(
        self,
    ) -> tuple[dict[str, str], set[str]] | None:
        path = self._baseline_path
        key = self._baseline_key()
        if key is None:
            self._baseline_status = "key-unavailable"
            return None
        try:
            raw = path.read_bytes()
        except FileNotFoundError:
            self._baseline_status = "approval-required"
            return None
        except OSError:
            self._baseline_status = "unreadable"
            return None
        try:
            if len(raw) > _MAX_BASELINE_BYTES:
                raise ValueError("baseline exceeds byte limit")
            value = json.loads(raw.decode("utf-8"))
            if not isinstance(value, dict) or set(value) != {
                "schema",
                "approved_at",
                "roots",
                "files",
                "drivers",
                _BASELINE_HMAC_FIELD,
            }:
                raise ValueError("baseline schema mismatch")
            if value["schema"] != _BASELINE_SCHEMA:
                raise ValueError("baseline version mismatch")
            roots = value["roots"]
            files = value["files"]
            drivers = value["drivers"]
            if self._root_policy_identity(roots) != self._root_policy_identity(
                self._canonical_roots()
            ):
                raise ValueError("watch-root policy changed")
            if not isinstance(files, dict) or len(files) > _MAX_SCAN_FILES:
                raise ValueError("baseline file inventory invalid")
            if (
                not isinstance(drivers, list)
                or len(drivers) > 4096
                or any(
                    not isinstance(name, str)
                    or len(name) > 260
                    or not name.casefold().endswith(".sys")
                    for name in drivers
                )
            ):
                raise ValueError("baseline driver inventory invalid")
            clean: dict[str, str] = {}
            for path_text, digest in files.items():
                if (
                    not isinstance(path_text, str)
                    or not isinstance(digest, str)
                    or len(path_text) > 32_768
                    or len(digest) != 64
                ):
                    raise ValueError("baseline entry invalid")
                int(digest, 16)
                clean[path_text] = digest
            supplied = str(value[_BASELINE_HMAC_FIELD])
            expected = hmac.new(
                key, self._baseline_body(value), hashlib.sha256
            ).hexdigest()
            if len(supplied) != 64 or not hmac.compare_digest(supplied, expected):
                raise ValueError("baseline authentication failed")
        except (TypeError, ValueError, UnicodeError, json.JSONDecodeError):
            self._baseline_status = "invalid"
            return None
        self._baseline_status = "approved"
        return clean, {name.casefold() for name in drivers}

    def approve_current_baseline(self, *, approved: bool = False) -> Path:
        """Persist the last complete scan only after explicit operator approval."""
        if not approved:
            raise PermissionError("explicit FIM baseline approval is required")
        if not bool(self._last_scan_receipt.get("complete")):
            raise RuntimeError("cannot approve an incomplete FIM scan")
        if not self._baseline:
            raise RuntimeError("cannot approve an empty FIM inventory")
        if self._baseline_status in {"invalid", "unreadable"}:
            raise RuntimeError("refusing to overwrite invalid baseline evidence")
        key = self._baseline_key()
        if key is None:
            raise RuntimeError("FIM baseline authentication key unavailable")
        document: dict[str, object] = {
            "schema": _BASELINE_SCHEMA,
            "approved_at": time.time(),
            "roots": self._canonical_roots(),
            "files": dict(sorted(self._baseline.items())),
            "drivers": sorted(self._driver_baseline),
        }
        document[_BASELINE_HMAC_FIELD] = hmac.new(
            key, self._baseline_body(document), hashlib.sha256
        ).hexdigest()
        body = json.dumps(
            document,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        ).encode("utf-8")
        if len(body) > _MAX_BASELINE_BYTES:
            raise RuntimeError("FIM baseline exceeds its durable byte limit")
        destination = self._baseline_path
        destination.parent.mkdir(parents=True, exist_ok=True)
        temporary = destination.with_name(
            f".{destination.name}.{os.getpid()}.{threading.get_ident()}.tmp"
        )
        try:
            with temporary.open("xb") as handle:
                handle.write(body)
                handle.flush()
                os.fsync(handle.fileno())
            replace_with_retry(temporary, destination)
            try:
                destination.chmod(0o600)
            except OSError:
                pass
        finally:
            try:
                temporary.unlink(missing_ok=True)
            except OSError:
                pass
        self._baseline_status = "approved"
        return destination

    @staticmethod
    def _file_identity(info: os.stat_result) -> tuple[int, int, int, int]:
        return (
            int(info.st_dev),
            int(info.st_ino),
            int(info.st_size),
            int(info.st_mtime_ns),
        )

    @staticmethod
    def _handle_usn(descriptor: int) -> int | None:
        """Return a nonzero per-file Windows USN, or ``None`` when unavailable.

        ``FILE_BASIC_INFO.ChangeTime`` is a timestamp, not a collision-free
        mutation counter. Rapid writes can therefore retain an equal value.
        ``FSCTL_READ_FILE_USN_DATA`` returns the file's latest journal USN and
        supports both the V2 and V3 layouts used by NTFS/ReFS. Cache reuse is
        disabled whenever this proof is absent, zero, malformed, or unsupported.
        """
        api = _windows_usn_api()
        if api is None:
            return None
        ctypes, msvcrt, wintypes, read_file_usn_data, device_io = api
        versions = read_file_usn_data(2, 3)
        output = ctypes.create_string_buffer(_WINDOWS_USN_OUTPUT_BYTES)
        returned = wintypes.DWORD()
        handle = wintypes.HANDLE(msvcrt.get_osfhandle(descriptor))
        if not device_io(
            handle,
            _FSCTL_READ_FILE_USN_DATA,
            ctypes.byref(versions),
            ctypes.sizeof(versions),
            output,
            ctypes.sizeof(output),
            ctypes.byref(returned),
            None,
        ):
            return None
        raw = output.raw[: int(returned.value)]
        return _parse_windows_file_usn(raw)

    @staticmethod
    def _handle_change_token(descriptor: int) -> int:
        info_stat = os.fstat(descriptor)
        if os.name != "nt":
            return int(info_stat.st_ctime_ns)
        import ctypes
        import msvcrt
        from ctypes import wintypes

        class FILE_BASIC_INFO(ctypes.Structure):
            _fields_ = [
                ("CreationTime", ctypes.c_longlong),
                ("LastAccessTime", ctypes.c_longlong),
                ("LastWriteTime", ctypes.c_longlong),
                ("ChangeTime", ctypes.c_longlong),
                ("FileAttributes", wintypes.DWORD),
            ]

        handle = wintypes.HANDLE(msvcrt.get_osfhandle(descriptor))
        info = FILE_BASIC_INFO()
        get_info = ctypes.windll.kernel32.GetFileInformationByHandleEx
        get_info.restype = wintypes.BOOL
        get_info.argtypes = [
            wintypes.HANDLE,
            ctypes.c_int,
            ctypes.c_void_p,
            wintypes.DWORD,
        ]
        if not get_info(handle, 0, ctypes.byref(info), ctypes.sizeof(info)):
            raise OSError(ctypes.get_last_error(), "GetFileInformationByHandleEx")
        return int(info.ChangeTime)

    def _scan_resource_limit(self) -> str:
        deadline = getattr(self._scan_work, "deadline", None)
        if deadline is not None and time.monotonic() >= deadline:
            return "global scan deadline exhausted"
        progress = getattr(self._scan_work, "progress", None)
        if progress is not None:
            if progress["bytes"] >= _MAX_SCAN_CONTENT_BYTES:
                return "global content-byte budget exhausted"
            root_limit = getattr(self._scan_work, "root_byte_limit", None)
            if root_limit is not None and progress["bytes"] >= root_limit:
                return "root content-byte share exhausted"
        return ""

    def _hash(self, path: str) -> str:
        # Antivirus/indexer metadata touches can race the first identity sample
        # on Windows. Retry a small fixed number of times, but accept only one
        # individually stable, handle-bound read.
        stop_event = getattr(self._scan_work, "stop_event", self.generation_stop_event())
        for _attempt in range(3):
            if stop_event.is_set() or self._scan_resource_limit():
                return ""
            digest = self._hash_once(path)
            if digest:
                return digest
        return ""

    def _hash_once(self, path: str) -> str:
        h = hashlib.sha256()
        stop_event = getattr(self._scan_work, "stop_event", self.generation_stop_event())
        if stop_event.is_set():
            return ""
        try:
            before = os.lstat(path)
            attributes = getattr(before, "st_file_attributes", 0)
            reparse = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
            if (
                not stat.S_ISREG(before.st_mode)
                or stat.S_ISLNK(before.st_mode)
                or bool(attributes & reparse)
                or before.st_size > _MAX_FILE_BYTES
            ):
                return ""
            with os.fdopen(_open_read_descriptor(path), "rb") as f:
                opened = os.fstat(f.fileno())
                if self._file_identity(opened) != self._file_identity(before):
                    return ""
                opened_change = self._handle_change_token(f.fileno())
                opened_usn = self._handle_usn(f.fileno())
                chunks_read = 0
                file_bytes_read = 0
                while not stop_event.is_set():
                    if file_bytes_read == opened.st_size:
                        break
                    if self._scan_resource_limit():
                        return ""
                    if not self.background_checkpoint(chunks_read, batch_size=128):
                        return ""
                    progress = getattr(self._scan_work, "progress", None)
                    read_budget = 65536
                    if progress is not None:
                        read_budget = min(read_budget, _MAX_SCAN_CONTENT_BYTES - progress["bytes"],
                            getattr(self._scan_work, "root_byte_limit", _MAX_SCAN_CONTENT_BYTES)
                            - progress["bytes"])
                    if read_budget <= 0:
                        return ""
                    chunk = f.read(read_budget)
                    if not chunk:
                        break
                    h.update(chunk)
                    chunks_read += 1
                    file_bytes_read += len(chunk)
                    self._report_scan_work(bytes_read=len(chunk))
                if stop_event.is_set():
                    return ""
                after = os.fstat(f.fileno())
                if self._file_identity(after) != self._file_identity(opened):
                    return ""
                if self._handle_change_token(f.fileno()) != opened_change:
                    return ""
                after_usn = self._handle_usn(f.fileno())
                if (
                    (opened_usn is not None or after_usn is not None)
                    and after_usn != opened_usn
                ):
                    return ""
            return h.hexdigest()
        except Exception:
            return ""

    def _stat(
        self, path: str
    ) -> Optional[Tuple[int, int, int, int, int]]:
        try:
            before = os.lstat(path)
            descriptor = _open_read_descriptor(path)
            try:
                opened = os.fstat(descriptor)
                identity = self._file_identity(opened)
                if identity != self._file_identity(before):
                    return None
                if os.name == "nt":
                    change_time = self._handle_change_token(descriptor)
                    usn = self._handle_usn(descriptor)
                    final_change_time = self._handle_change_token(descriptor)
                    final_usn = self._handle_usn(descriptor)
                    if final_change_time != change_time or final_usn != usn:
                        return None
                    token = (
                        (final_usn << 64)
                        | (final_change_time & ((1 << 64) - 1))
                        if final_usn is not None
                        else -1
                    )
                else:
                    token = int(opened.st_ctime_ns)
                after = os.fstat(descriptor)
                if self._file_identity(after) != identity:
                    return None
            finally:
                os.close(descriptor)
            current = os.lstat(path)
            if self._file_identity(current) != identity:
                return None
            return (*identity, token)
        except Exception:
            return None

    def _is_high_value(self, path: str) -> bool:
        """True if ``path`` must be content-hashed every scan (BL-13), ignoring the
        mtime/size fast-path. Covers the built-in high-value dirs, any operator-
        marked paranoid paths, and global paranoid mode."""
        if _FIM_PARANOID_ALL:
            return True
        try:
            cand = os.path.normcase(os.path.abspath(path))
        except Exception:
            return False
        for root in [*_HIGH_VALUE_DIRS, *_extra_paranoid_dirs()]:
            try:
                r = os.path.normcase(os.path.abspath(root))
                if os.path.commonpath((cand, r)) == r:
                    return True
            except (ValueError, TypeError):
                continue
        return False

    def _report_scan_work(self, *, bytes_read: int = 0, files: int = 0) -> None:
        progress = getattr(self._scan_work, "progress", None)
        if progress is None:
            return
        progress["bytes"] += bytes_read
        progress["files"] += files
        now = time.monotonic()
        stop_event = self._scan_work.stop_event
        if (
            now < progress["next_report"]
            or stop_event.is_set()
            or self.status != "running"
        ):
            return
        progress["next_report"] = now + 1.0
        self.set_health(
            35,
            f"FIM scan in progress: {progress['files']} file(s) examined, "
            f"{progress['bytes']} bytes read; coverage and content verification pending",
        )
        # A bounded chunk of real scan work proves worker liveness, not a
        # completed detection snapshot. Only the final receipt may authorize
        # baseline adoption, comparison, or assurance evaluation.
        self.mark_cycle_complete(interval_seconds=0.0)
        stop_event.wait(0.005)

    def _scan(self) -> Dict[str, str]:
        self._scan_work.stop_event = self.generation_stop_event()
        self._scan_work.deadline = time.monotonic() + _MAX_SCAN_SECONDS
        self._scan_work.invocation_files = 0
        self._scan_work.invocation_estimated_bytes = 0
        self._scan_work.progress = {
            "bytes": 0,
            "files": 0,
            "next_report": time.monotonic() + 1.0,
        }
        try:
            result = self._scan_snapshot()
            receipt = self._last_scan_receipt
            # A responder can remove a leaf between directory enumeration and
            # hashing. Retry one small snapshot instead of waiting for the
            # incomplete-scan backoff. The first snapshot remains ineligible;
            # only an independently complete second scan can earn receipts.
            churn = int(getattr(self._scan_work, "transient_leaf_disappearances", 0))
            if (
                churn > 0 and churn == receipt.get("error_count")
                and int(receipt.get("files_visited", 0)) <= 256
                and int(receipt.get("content_bytes_hashed", 0)) <= 16 * 1024 * 1024
                and not self._scan_work.stop_event.wait(0.05)
            ):
                result = self._scan_snapshot()
            return result
        finally:
            if hasattr(self._scan_work, "transient_leaf_disappearances"):
                del self._scan_work.transient_leaf_disappearances
            for name in ("deadline", "root_byte_limit", "invocation_files", "invocation_estimated_bytes"):
                if hasattr(self._scan_work, name):
                    delattr(self._scan_work, name)
            del self._scan_work.progress
            del self._scan_work.stop_event

    def _scan_snapshot(self) -> Dict[str, str]:
        """Return a bounded recursive snapshot plus an honest coverage receipt.

        The fast path is bound to device/inode/size/mtime/ctime rather than only
        mtime+size. High-value roots always hash. Any missing root, denied item,
        link/reparse object, hash race, or resource limit makes the receipt
        incomplete and therefore prevents green health/baseline approval.
        """
        from angerona.core.data_paths import _is_reparse_point

        stop_event = self._scan_work.stop_event
        started_monotonic_ns = time.monotonic_ns()
        with self._scan_proof_lock:
            self._scan_generation += 1
            scan_generation = self._scan_generation
            baseline_at_start = dict(self._baseline)
            stat_cache_at_start = dict(self._stat_cache)
            cached_digests_at_start = dict(self._stat_cache_digests)

        snap: Dict[str, str] = {}
        new_stat_cache: Dict[str, Tuple[int, int, int, int, int]] = {}
        errors: list[str] = []
        error_count_total = 0
        transient_leaf_disappearances = 0
        covered_roots: list[str] = []
        root_coverage: list[dict[str, object]] = []
        root_first_error = ""
        root_blocking_object = ""
        visited = 0
        hashed = 0
        reused = 0
        content_bytes = 0
        stopped_for_budget = False

        def _error(message: str, blocking_object: str = "") -> None:
            nonlocal error_count_total, root_first_error, root_blocking_object
            error_count_total += 1
            if not root_first_error:
                root_first_error, root_blocking_object = message[:500], blocking_object[:500]
            if len(errors) < 32:
                errors.append(message[:500])

        def _vanished(path: str) -> bool:
            nonlocal transient_leaf_disappearances
            try:
                os.lstat(path)
            except FileNotFoundError:
                transient_leaf_disappearances += 1
                return True
            except OSError:
                pass
            return False

        scan_roots = self._canonical_roots()
        invocation_files = getattr(self._scan_work, "invocation_files", 0)
        invocation_bytes = getattr(self._scan_work, "invocation_estimated_bytes", 0)
        for root_index, root in enumerate(scan_roots):
            root_first_error = root_blocking_object = ""
            root_error_count = error_count_total
            root_visited, root_bytes = visited, content_bytes
            root_budget_exhausted = False
            root_path = Path(root)

            def _finish_root() -> None:
                nonlocal root_budget_exhausted, stopped_for_budget
                deadline_now = getattr(self._scan_work, "deadline", None)
                if (stop_event.is_set() or deadline_now is not None and time.monotonic() >= deadline_now):
                    if not root_first_error:
                        _error("scan stopped before coverage completed" if stop_event.is_set()
                               else "global scan deadline exhausted", str(root_path))
                    stopped_for_budget = root_budget_exhausted = True
                root_complete = error_count_total == root_error_count and not root_budget_exhausted
                if root_complete:
                    covered_roots.append(str(root_path))
                root_coverage.append({"root": str(root_path), "complete": root_complete,
                    "reason": root_first_error or "complete", "blocking_object": root_blocking_object,
                    "files_visited": visited - root_visited,
                    "content_bytes_hashed": content_bytes - root_bytes,
                    "budget_exhausted": root_budget_exhausted})

            deadline = getattr(self._scan_work, "deadline", None)
            if stop_event.is_set() or deadline is not None and time.monotonic() >= deadline:
                stopped_for_budget = root_budget_exhausted = True
                _error("scan stopped before coverage completed" if stop_event.is_set()
                       else "global scan deadline exhausted; root not measured", str(root_path))
                _finish_root()
                continue
            remaining_roots = len(scan_roots) - root_index
            available_files = max(0, _MAX_SCAN_FILES - invocation_files - visited)
            available_bytes = max(0, _MAX_SCAN_CONTENT_BYTES - invocation_bytes - content_bytes)
            root_file_share = available_files // remaining_roots
            root_byte_share = available_bytes // remaining_roots
            progress = getattr(self._scan_work, "progress", None)
            if progress is not None:
                actual_remaining = max(0, _MAX_SCAN_CONTENT_BYTES - progress["bytes"])
                self._scan_work.root_byte_limit = progress["bytes"] + min(
                    root_byte_share, actual_remaining // remaining_roots)
            if not available_files:
                stopped_for_budget = root_budget_exhausted = True
                _error("global file inventory budget exhausted; root not measured", str(root_path))
                _finish_root()
                continue
            try:
                if (not root_path.is_dir() or root_path.is_symlink()
                        or _is_reparse_point(root_path)):
                    _error(f"watch root unavailable or unsafe: {root_path}", str(root_path))
                    _finish_root()
                    continue
            except OSError as exc:
                _error(f"watch root unreadable: {root_path}: {exc}", str(root_path))
                _finish_root()
                continue

            def _walk_error(exc: OSError) -> None:
                _error(f"directory traversal failed: {exc}", str(getattr(exc, "filename", "") or root_path))

            for dirpath, directories, files in os.walk(root_path, followlinks=False, onerror=_walk_error):
                if stop_event.is_set() or deadline is not None and time.monotonic() >= deadline:
                    _error("scan stopped before coverage completed" if stop_event.is_set()
                           else "global scan deadline exhausted", str(dirpath))
                    stopped_for_budget = root_budget_exhausted = True
                    break
                directory = Path(dirpath)
                safe_directories: list[str] = []
                for name in directories:
                    if stop_event.is_set() or deadline is not None and time.monotonic() >= deadline:
                        _error("scan stopped before coverage completed" if stop_event.is_set()
                               else "global scan deadline exhausted", str(directory))
                        stopped_for_budget = root_budget_exhausted = True
                        break
                    child = directory / name
                    try:
                        if child.is_symlink() or _is_reparse_point(child):
                            _error(f"linked/reparse directory excluded: {child}", str(child))
                            continue
                        safe_directories.append(name)
                    except OSError as exc:
                        _error(f"directory identity failed: {child}: {exc}", str(child))
                    self._report_scan_work()
                directories[:] = safe_directories
                for file_index, fn in enumerate(files):
                    self.background_checkpoint(file_index, batch_size=16)
                    full = os.path.join(dirpath, fn)
                    if stop_event.is_set() or deadline is not None and time.monotonic() >= deadline:
                        _error("scan stopped before coverage completed" if stop_event.is_set()
                               else "global scan deadline exhausted", full)
                        stopped_for_budget = root_budget_exhausted = True
                        break
                    if visited - root_visited >= root_file_share:
                        _error("root file inventory share exhausted: " + full, full)
                        stopped_for_budget = root_budget_exhausted = True
                        break
                    visited += 1  # Rejected metadata also consumes enumeration budget.
                    st = self._stat(full)
                    self._report_scan_work(files=1)
                    if st is None:
                        _vanished(full)
                        _error(f"file metadata unavailable: {full}", full)
                        continue
                    try:
                        info = os.lstat(full)
                        attributes = getattr(info, "st_file_attributes", 0)
                        reparse = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
                        if (not stat.S_ISREG(info.st_mode) or stat.S_ISLNK(info.st_mode)
                                or bool(attributes & reparse)):
                            _error(f"non-regular/link file excluded: {full}", full)
                            continue
                        if info.st_size > _MAX_FILE_BYTES:
                            _error(f"file exceeds per-object hash budget: {full}", full)
                            continue
                    except OSError as exc:
                        _vanished(full)
                        _error(f"file identity failed: {full}: {exc}", full)
                        continue
                    cached_st = stat_cache_at_start.get(full)
                    if (st[4] > 0 and cached_st == st and full in baseline_at_start
                            and cached_digests_at_start.get(full) == baseline_at_start[full]
                            and not self._is_high_value(full)):
                        digest = baseline_at_start[full]
                        reused += 1
                    else:
                        if content_bytes - root_bytes + max(0, st[2]) > root_byte_share:
                            _error("root content-byte share exhausted: " + full, full)
                            stopped_for_budget = root_budget_exhausted = True
                            break
                        digest = self._hash(full)
                        content_bytes += max(0, st[2])
                        hashed += 1
                        if stop_event.is_set() or deadline is not None and time.monotonic() >= deadline:
                            _error("scan stopped before coverage completed" if stop_event.is_set()
                                   else "global scan deadline exhausted", full)
                            stopped_for_budget = root_budget_exhausted = True
                            break
                        if not digest:
                            limit = self._scan_resource_limit()
                            if limit:
                                _error(limit + ": " + full, full)
                                stopped_for_budget = root_budget_exhausted = True
                                break
                            _vanished(full)
                            _error(f"stable content hash unavailable: {full}", full)
                    if digest:
                        snap[full], new_stat_cache[full] = digest, st
                if root_budget_exhausted:
                    break
                if stop_event.is_set():
                    _error("scan stopped before coverage completed", str(dirpath))
                    stopped_for_budget = root_budget_exhausted = True
                    break
            _finish_root()

        self._scan_work.invocation_files = invocation_files + visited
        self._scan_work.invocation_estimated_bytes = invocation_bytes + content_bytes
        if hasattr(self._scan_work, "root_byte_limit"):
            del self._scan_work.root_byte_limit

        completed_monotonic_ns = time.monotonic_ns()
        self._scan_work.transient_leaf_disappearances = transient_leaf_disappearances
        complete = not errors and not stopped_for_budget
        receipt: dict[str, object] = {
            "schema": "angerona.fim-scan-receipt.v1",
            "scan_generation": scan_generation,
            "producer_generation": int(self.lifecycle_generation),
            "started_monotonic_ns": started_monotonic_ns,
            "completed_monotonic_ns": completed_monotonic_ns,
            "watch_roots_sha256": _fim_proof_digest(scan_roots),
            "covered_roots": sorted(covered_roots),
            "root_coverage": root_coverage,
            "deadline_scope": "cooperative checks; individual filesystem I/O may block",
            "complete": complete,
            "reason": "complete" if complete else errors[0],
            "files_visited": visited,
            "files_recorded": len(snap),
            "files_hashed": hashed,
            "hashes_reused": reused,
            "content_bytes_hashed": content_bytes,
            "errors": tuple(errors),
            "error_count": error_count_total,
            "errors_sha256": _fim_proof_digest(errors),
            "snapshot_sha256": _fim_proof_digest(dict(sorted(snap.items()))),
            "baseline_sha256": _fim_proof_digest(
                dict(sorted(baseline_at_start.items()))
            ),
            "cache_assurance": (
                "full-content"
                if _FIM_PARANOID_ALL
                else (
                    "usn-backed-or-full-content"
                    if os.name == "nt"
                    else "identity-bound-cache"
                )
            ),
        }
        coverage_sha256 = _fim_proof_digest(receipt)
        result = _FIMScanSnapshot(
            snap,
            owner_token=self._scan_owner_token,
            identities=dict(new_stat_cache),
            baseline=baseline_at_start,
            receipt=receipt,
            coverage_sha256=coverage_sha256,
        )
        custody = _FIMScanCustody(
            scan_generation=scan_generation,
            producer_generation=int(self.lifecycle_generation),
            snapshot_items=tuple(sorted(snap.items())),
            identity_items=tuple(sorted(new_stat_cache.items())),
            baseline_items=tuple(sorted(baseline_at_start.items())),
            receipt_bytes=json.dumps(
                receipt,
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=False,
                allow_nan=False,
            ).encode("utf-8"),
            coverage_sha256=coverage_sha256,
        )
        with self._scan_proof_lock:
            self._stat_cache = new_stat_cache
            self._stat_cache_digests = dict(snap)
            self._last_scan_receipt = {
                **receipt,
                "coverage_sha256": coverage_sha256,
            }
            self._pending_scan_snapshot = result
            self._pending_scan_custody = custody
        return result

    def _record_scan_outcome(self) -> None:
        receipt = self._last_scan_receipt
        if receipt.get("complete") is True:
            self._coverage_notice_digest = ""
            self._coverage_suppressed = 0
            self._incomplete_scan_attempts = 0
            self._scan_retry_floor = 0.0
            return
        blocked = [dict(row) for row in receipt.get("root_coverage", ())
                   if isinstance(row, dict) and row.get("complete") is not True]
        examples = [{"root": row.get("root", ""), "reason": row.get("reason", ""),
                     "blocking_object": row.get("blocking_object", "")} for row in blocked[:32]]
        signature = _fim_proof_digest({"examples": examples, "blocked_root_count": len(blocked),
                                       "reason": receipt.get("reason", "unknown")})
        now = time.monotonic()
        if signature != self._coverage_notice_digest or now - self._coverage_notice_at >= 900.0:
            self.emit("FIM coverage incomplete: " + str(receipt.get("reason", "unknown")),
                      Severity.HIGH, blocked_roots=examples, blocked_root_count=len(blocked),
                      omitted_blocked_roots=max(0, len(blocked) - len(examples)),
                      complete=False, suppressed_observations=self._coverage_suppressed,
                      count_unit="scan coverage opportunities, not distinct file changes",
                      disposition="health", active_attack=False, response_authorized=False)
            self._coverage_notice_digest, self._coverage_notice_at = signature, now
            self._coverage_suppressed = 0
        else:
            self._coverage_suppressed += 1
        self._incomplete_scan_attempts = min(self._incomplete_scan_attempts + 1, 5)
        self._scan_retry_floor = min(
            300.0, 30.0 * (2 ** (self._incomplete_scan_attempts - 1))
        )

    # ── Ring 1: driver-shield classifier + cheap driver-pool scan ────────────
    def _driver_alert(self, path: str):
        """Classify a path for the Driver-Intel Shield. Returns (Severity, msg)
        or None. Pure — no I/O — so it is unit-testable. A known-vulnerable or
        drill driver, or ANY unexpected .sys write, is CRITICAL (BYOVD staging)."""
        base = os.path.basename(str(path)).lower()
        hit = is_known_bad_driver(base)
        if hit:
            kind = "BYOVD drill marker" if hit.get("drill") else "KNOWN-VULNERABLE driver"
            return (Severity.CRITICAL, f"{kind} written: {base} — {hit['reason']}")
        if base.endswith(".sys"):
            return (Severity.CRITICAL,
                    f"Unexpected kernel driver written: {base} "
                    f"(review — possible BYOVD staging)")
        return None

    def _list_driver_names(self) -> set:
        """Names of *.sys in the driver pool — listing only, never hashed."""
        try:
            names = {e.name.lower() for e in os.scandir(DRIVER_DIR)
                     if e.is_file() and e.name.lower().endswith(".sys")}
            self._driver_collection_ok = True
            return names
        except Exception:
            self._driver_collection_ok = False
            return set()

    def _sweep_drivers(self) -> None:
        """BL-13: cheap name-only sweep of the kernel driver pool. Run more often
        than the full FIM cycle so BYOVD staging (a new *.sys) is caught fast."""
        cur_drivers = self._list_driver_names()
        if not self._driver_collection_ok:
            self.set_health(35, "driver inventory unavailable; prior baseline retained")
            return
        for name in cur_drivers - self._driver_baseline:
            alert = self._driver_alert(name)
            sev, msg = alert if alert else (Severity.HIGH, f"New driver present: {name}")
            path = os.path.join(DRIVER_DIR, name)
            self.emit(
                msg,
                sev,
                driver=name,
                path=path,
                **_combat_file_contract(
                    path,
                    allow_host_isolation=True,
                    allow_deception=True,
                ),
            )
        self._driver_baseline = cur_drivers

    # ── Temp directory: newly dropped executables/scripts only ───────────────
    def _hash_temp_candidate(self, path: str) -> str:
        """SHA-256 one bounded temp file; empty when oversize, moving or unreadable."""
        for _attempt in range(2):
            try:
                digest = hashlib.sha256()
                with os.fdopen(_open_read_descriptor(path), "rb") as handle:
                    opened = os.fstat(handle.fileno())
                    if (not stat.S_ISREG(opened.st_mode)
                            or opened.st_size > _TEMP_MAX_HASH_BYTES):
                        return ""
                    total = chunks = 0
                    while True:
                        if not self.background_checkpoint(chunks, batch_size=128):
                            return ""
                        chunk = handle.read(65536)
                        if not chunk:
                            break
                        total += len(chunk)
                        if total > _TEMP_MAX_HASH_BYTES:
                            return ""
                        digest.update(chunk)
                        chunks += 1
                    after = os.fstat(handle.fileno())
                    if (total == opened.st_size
                            and self._file_identity(after) == self._file_identity(opened)):
                        return digest.hexdigest()
            except OSError:
                return ""
        return ""

    def _sweep_temp_executables(self, *, emit: bool = True) -> None:
        """Report executable/script files that newly appeared in a temp directory.

        The first pass of a run only adopts what is already there. Later passes
        report a name not seen before; nothing is reported for a temp file that
        changed or disappeared. Detection evidence only: no response authority.
        """
        details: dict[str, object] = {}
        try:
            gaps = self._sweep_temp_once(emit, details)
        except Exception as exc:
            # This supplemental watch must never stop the reviewed-baseline
            # loop, and a pass that failed is a gap, never a clean result.
            gaps = {"sweep-error": 1}
            details = {"error": type(exc).__name__}
            self._temp_watch_receipt = {
                "enabled": True, "complete": False, "gaps": dict(gaps), **details}
        if gaps is None:
            return
        signature = ",".join(sorted(gaps))
        if signature and signature != self._temp_gap_notice:
            self.emit(
                "Temp executable watch is partial: " + signature,
                Severity.INFO, event_type="temp_executable_watch_coverage",
                complete=False, gaps=dict(gaps), disposition="health",
                active_attack=False, response_authorized=False, **details,
            )
        # The name sweep can run while full scans are backing off. Propagate
        # both a new gap and its recovery without waiting for another full scan.
        changed = signature != self._temp_gap_notice
        self._temp_gap_notice = signature
        if emit and changed:
            self._set_coverage_health()

    def _sweep_temp_once(self, emit: bool, notice: dict[str, object]) -> dict[str, int] | None:
        """Run one pass; return its coverage gaps, or ``None`` when stopped."""
        roots = temp_drop_roots()
        if not roots:
            self._temp_seen = None
            if os.environ.get("ANGERONA_FIM_WATCH_ONLY", "").strip():
                self._temp_watch_receipt = {"enabled": False, "reason": "explicit watch scope"}
                return {}
            gaps = {"root-unavailable": 1}
            self._temp_watch_receipt = {"enabled": True, "complete": False,
                                        "reason": "no temp directory resolved", "gaps": gaps}
            return gaps
        stop_event = self.generation_stop_event()
        found, gaps = scan_temp_executables(
            roots, excluded=watch_roots(),
            checkpoint=lambda count: self.background_checkpoint(count, batch_size=256),
        )
        if stop_event.is_set() or "stopped" in gaps:
            return None
        notice.update(roots=list(roots), entry_limit=_TEMP_MAX_ENTRIES,
                      depth_limit=_TEMP_MAX_DEPTH)
        previous = self._temp_seen
        if previous is None:
            self._temp_watch_started = time.time()
        fresh = [path for path in found if path not in previous] if (
            emit and previous is not None) else []
        reported: list[str] = []
        overflow: list[str] = []
        withdrawn: set[str] = set()
        for path in fresh:
            try:
                info = os.lstat(path)
            except OSError:
                # A vanished or unreadable new file was never handed to YARA.
                # Keep it eligible for a retry if it is visible next time.
                gaps["metadata-unavailable"] = gaps.get("metadata-unavailable", 0) + 1
                withdrawn.add(path)
                continue
            if not stat.S_ISREG(info.st_mode):
                continue
            if self._temp_prior_truncated and max(
                    info.st_mtime, info.st_ctime) < self._temp_watch_started - 2.0:
                # The previous pass ran out of listing budget, and this file's
                # own times predate the watch: it was out of view, not dropped.
                continue
            if len(reported) >= _TEMP_MAX_ALERTS_PER_PASS:
                overflow.append(path)
                continue
            details: dict[str, object] = {
                "path": path, "event_type": "temp_executable_created",
                "mitre": "T1105", "size": int(info.st_size),
            }
            digest = self._hash_temp_candidate(path)
            if stop_event.is_set():
                return None
            if digest:
                details["sha256"] = digest
            else:
                details["hash_unavailable"] = (
                    "file exceeds the temp hash bound" if info.st_size > _TEMP_MAX_HASH_BYTES
                    else "content was unreadable or still changing")
            self.emit(f"New executable in temp directory: {path}", Severity.MEDIUM, **details)
            reported.append(path)
        if overflow:
            self.emit(
                f"{len(overflow)} more new executable/script file(s) in temp directory "
                "were not reported individually",
                Severity.MEDIUM, event_type="temp_executable_overflow", mitre="T1105",
                count=len(overflow), examples=overflow[:16],
                per_pass_limit=_TEMP_MAX_ALERTS_PER_PASS,
            )
        for path in (*reported, *overflow):
            _record_temp_drop(path)

        current = set(found) - withdrawn
        if gaps and previous is not None:
            # An unlisted name is not a deleted one: keep what was seen before.
            current |= set(islice(previous - current, max(0, _TEMP_MAX_TRACKED - len(current))))
        self._temp_seen = current
        self._temp_prior_truncated = "entry-budget" in gaps
        self._temp_watch_receipt = {
            "enabled": True, "roots": list(roots), "tracked": len(current),
            "complete": not gaps, "gaps": dict(gaps),
            "new_reported": len(reported), "new_summarized": len(overflow),
        }
        return gaps

    def _set_coverage_health(self) -> None:
        receipt = self._last_scan_receipt
        temp = self._temp_watch_receipt
        temp_note = ""
        if temp.get("enabled") and temp.get("complete") is not True:
            gaps = ", ".join(sorted(temp.get("gaps", {}))) or "unknown"
            temp_note = "; temp executable watch partial: " + gaps
        if not bool(receipt.get("complete")):
            self.set_health(
                35,
                "FIM coverage incomplete: " + str(receipt.get("reason", "unknown"))
                + (f"; full-scan retry in {self._scan_retry_floor:g}s; driver checks remain active"
                   if self._scan_retry_floor else "") + temp_note,
            )
            return
        if not self._driver_collection_ok:
            self.set_health(55, "file scan complete; driver inventory unavailable" + temp_note)
            return
        if self._baseline_status != "approved":
            self.set_health(
                45,
                f"complete candidate captured; reviewed baseline {self._baseline_status}" + temp_note,
            )
            return
        if temp_note:
            self.set_health(60, "approved baseline" + temp_note)
            return
        self.set_health(
            100,
            "approved baseline; complete change-token-bound content coverage",
        )

    def _claim_scan_evaluation(
        self, current: object
    ) -> dict[str, object] | None:
        """Consume the exact current producer-owned scan generation once."""
        if type(current) is not _FIMScanSnapshot:
            return None
        snapshot = current
        with self._scan_proof_lock:
            custody = self._pending_scan_custody
            if (
                self._pending_scan_snapshot is not snapshot
                or custody is None
                or snapshot._fim_owner_token is not self._scan_owner_token
            ):
                return None
            try:
                receipt = json.loads(custody.receipt_bytes.decode("utf-8"))
                canonical_snapshot = dict(custody.snapshot_items)
                canonical_identities = dict(custody.identity_items)
                canonical_baseline = dict(custody.baseline_items)
                valid = (
                    isinstance(receipt, dict)
                    and receipt.get("schema") == "angerona.fim-scan-receipt.v1"
                    and type(receipt.get("scan_generation")) is int
                    and receipt.get("scan_generation")
                    == custody.scan_generation
                    == self._scan_generation
                    and custody.scan_generation > self._consumed_scan_generation
                    and receipt.get("producer_generation")
                    == custody.producer_generation
                    == int(self.lifecycle_generation)
                    and type(receipt.get("started_monotonic_ns")) is int
                    and type(receipt.get("completed_monotonic_ns")) is int
                    and 0 < int(receipt["started_monotonic_ns"])
                    <= int(receipt["completed_monotonic_ns"])
                    <= time.monotonic_ns()
                    and receipt.get("snapshot_sha256")
                    == _fim_proof_digest(canonical_snapshot)
                    and dict(snapshot) == canonical_snapshot
                    and receipt.get("baseline_sha256")
                    == _fim_proof_digest(dict(sorted(self._baseline.items())))
                    == _fim_proof_digest(canonical_baseline)
                    and custody.coverage_sha256
                    == _fim_proof_digest(receipt)
                    and isinstance(receipt.get("covered_roots"), list)
                )
            except (
                AttributeError,
                MemoryError,
                RecursionError,
                TypeError,
                UnicodeError,
                ValueError,
            ):
                valid = False
            # Burn the issuer generation whether validation succeeds or fails;
            # a mutated public view can never be repaired and replayed.
            self._consumed_scan_generation = max(
                self._consumed_scan_generation,
                custody.scan_generation,
            )
            snapshot._fim_consumed = True
            self._pending_scan_snapshot = None
            self._pending_scan_custody = None
            if not valid:
                return None
            return {
                "receipt": {
                    **receipt,
                    "covered_roots": list(receipt["covered_roots"]),
                    "errors": tuple(receipt.get("errors") or ()),
                },
                "coverage_sha256": custody.coverage_sha256,
                "identities": canonical_identities,
                "baseline": canonical_baseline,
            }

    def _scan_path_proof(
        self,
        context: dict[str, object] | None,
        *,
        path: str,
        digest: str,
        change_kind: str,
    ) -> dict[str, object]:
        """Bind one changed path to the claimed scan's identity and coverage."""
        if context is None:
            return {}
        try:
            receipt = context["receipt"]
            identities = context["identities"]
            baseline = context["baseline"]
            if (
                not isinstance(receipt, dict)
                or receipt.get("complete") is not True
                or not isinstance(identities, dict)
                or not isinstance(baseline, dict)
            ):
                return {}
            identity = identities.get(path)
            if (
                not isinstance(identity, tuple)
                or len(identity) != 5
                or any(type(value) is not int for value in identity)
                or self._stat(path) != identity
            ):
                return {}
            old_digest = baseline.get(path)
            expected_kind = "created" if old_digest is None else "modified"
            if (
                expected_kind != change_kind
                or (old_digest is not None and old_digest == digest)
            ):
                return {}
            candidate = os.path.normcase(os.path.abspath(path))
            coverage_root = ""
            for raw_root in receipt.get("covered_roots", []):
                root = os.path.normcase(os.path.abspath(str(raw_root)))
                try:
                    if os.path.commonpath((candidate, root)) == root and len(root) > len(
                        coverage_root
                    ):
                        coverage_root = root
                except (OSError, TypeError, ValueError):
                    continue
            if not coverage_root:
                return {}
            path_identity: dict[str, object] = {
                "path": str(Path(path).resolve(strict=False)),
                "device": identity[0],
                "inode": identity[1],
                "size": identity[2],
                "mtime_ns": identity[3],
                "change_token": identity[4],
                "observed_content_sha256": digest,
                "baseline_content_sha256": str(old_digest or ""),
            }
            return {
                "fim_scan_receipt": receipt,
                "fim_scan_coverage_sha256": str(context["coverage_sha256"]),
                "fim_scan_coverage_root": coverage_root,
                "fim_scan_path_identity": path_identity,
                "fim_scan_path_identity_sha256": _fim_proof_digest(path_identity),
            }
        except (OSError, RuntimeError, TypeError, ValueError):
            return {}

    def _evaluate_snapshot(self, current: Dict[str, str], *, adopt_covered: bool = False,
                           emit_changes: bool = True) -> None:
        """Evaluate current producer-covered roots; adopt only those exact roots."""
        scan_context = self._claim_scan_evaluation(current)
        if adopt_covered and scan_context is None:
            # Legacy mappings and retained flags cannot grant partial adoption.
            return
        current_view = dict(current)
        def _observed_practice_proof(path: str) -> dict[str, object]:
            # Only the exact scan custody can describe the object observed.
            # This metadata grants no native receipt or response authority.
            if scan_context is None:
                return {}
            identities = scan_context.get("identities")
            identity = identities.get(path) if isinstance(identities, dict) else None
            if (
                not isinstance(identity, tuple) or len(identity) != 5
                or any(type(value) is not int for value in identity)
            ):
                return {}
            return {
                "observed_file_identity": {
                    "device": identity[0], "inode": identity[1],
                    "birthtime_ns": 0,
                },
                "observed_content_sha256": current_view[path],
            }

        active_roots = sorted({os.path.normcase(os.path.abspath(root)) for root in watch_roots()},
                              key=len, reverse=True)
        covered = ({os.path.normcase(os.path.abspath(root))
                    for root in scan_context["receipt"]["covered_roots"]}
                   if scan_context is not None else set(active_roots))

        def _still_watched(path: str) -> bool:
            candidate = os.path.normcase(os.path.abspath(path))
            for root in active_roots:
                try:
                    if os.path.commonpath((candidate, root)) == root:
                        # The most specific watch owns its files. A covered
                        # parent never authorizes an incomplete nested root.
                        return root in covered
                except ValueError:
                    continue
            return False

        def _redteam_scan_receipt(
            path: str,
            digest: str,
            change_kind: str,
            message: str,
            severity: Severity,
        ) -> dict[str, object]:
            try:
                with self._redteam_receipt_lock:
                    capability = self._redteam_receipt_capability
                issue = getattr(capability, "issue_fim_observation", None)
                if not callable(issue):
                    return {}
                return issue(
                    self,
                    message=message,
                    severity=severity,
                    path=path,
                    observed_content_sha256=digest,
                    change_kind=change_kind,
                    scan_proof=self._scan_path_proof(
                        scan_context,
                        path=path,
                        digest=digest,
                        change_kind=change_kind,
                    ),
                )
            except Exception:
                # Receipt metadata must never suppress the underlying FIM
                # security event when a simulation lease has degraded.
                return {}

        base_keys = {path for path in self._baseline if _still_watched(path)}
        cur_keys = {path for path in current_view if _still_watched(path)}
        for path in (cur_keys - base_keys if emit_changes else ()):

            observed = _observed_practice_proof(path)
            if _registered_benign_noise(path, **observed):
                continue
            alert = self._driver_alert(path)
            if alert:
                receipt = _redteam_scan_receipt(
                    path, current_view[path], "created", alert[1], alert[0]
                )
                self.emit(
                    alert[1],
                    alert[0],
                    path=path,
                    **_combat_file_contract(
                        path,
                        **observed,
                        allow_host_isolation=True,
                        allow_deception=True,
                    ),
                    **{**observed, **receipt},
                )
            else:
                message = f"New file created: {path}"
                receipt = _redteam_scan_receipt(
                    path, current_view[path], "created", message, Severity.MEDIUM
                )
                self.emit(
                    message,
                    Severity.MEDIUM,
                    path=path,
                    **_combat_file_contract(path, **observed),
                    **{**observed, **receipt},
                )
        for path in (base_keys - cur_keys if emit_changes else ()):
            self.emit(
                f"Watched file deleted: {path}",
                Severity.HIGH,
                path=path,
                **_combat_file_contract(path, allow_host_isolation=True),
            )
        for path in (base_keys & cur_keys if emit_changes else ()):
            if self._baseline[path] == current_view[path]:
                continue
            observed = _observed_practice_proof(path)
            alert = self._driver_alert(path)
            if alert:
                receipt = _redteam_scan_receipt(
                    path, current_view[path], "modified", alert[1], alert[0]
                )
                self.emit(
                    alert[1],
                    alert[0],
                    path=path,
                    **_combat_file_contract(
                        path,
                        **observed,
                        allow_host_isolation=True,
                        allow_deception=True,
                    ),
                    **{**observed, **receipt},
                )
            else:
                message = f"Watched file modified: {path}"
                receipt = _redteam_scan_receipt(
                    path, current_view[path], "modified", message, Severity.HIGH
                )
                self.emit(
                    message,
                    Severity.HIGH,
                    path=path,
                    **_combat_file_contract(path, **observed, allow_host_isolation=True),
                    **{**observed, **receipt},
                )

        if adopt_covered and scan_context is not None:
            with self._scan_proof_lock:
                # Events may run synchronous callbacks. Never overwrite a
                # concurrently replaced baseline with this earlier generation.
                if dict(self._baseline) == scan_context["baseline"]:
                    retained = {path: digest for path, digest in self._baseline.items()
                                if not _still_watched(path)}
                    retained.update({path: current_view[path] for path in cur_keys})
                    self._baseline = retained

    def self_test(self) -> tuple[bool, str]:
        a = self._driver_alert(r"C:\x\rtcore64.sys")                # known-vulnerable
        b = self._driver_alert(r"C:\x\angerona_byovd_drill.sys")    # benign drill
        c = self._driver_alert(r"C:\Users\me\notes.txt")           # benign non-driver
        ok = (a and a[0] == Severity.CRITICAL
              and b and b[0] == Severity.CRITICAL and c is None)
        # BL-13: an operator-marked paranoid path is always content-hashed.
        import tempfile
        _prev = os.environ.get("ANGERONA_FIM_PARANOID_PATHS")
        try:
            d = tempfile.mkdtemp(prefix="fim_hv_")
            os.environ["ANGERONA_FIM_PARANOID_PATHS"] = d
            hv = self._is_high_value(os.path.join(d, "sub", "secret.bin"))
            nv = self._is_high_value(os.path.join(tempfile.gettempdir(), "unrelated", "x.txt"))
        finally:
            if _prev is None:
                os.environ.pop("ANGERONA_FIM_PARANOID_PATHS", None)
            else:
                os.environ["ANGERONA_FIM_PARANOID_PATHS"] = _prev
        ok = bool(ok and hv and not nv)
        return (ok, "driver-shield classifier + BL-13 paranoid high-value hashing verified"
                if ok else f"failed: a={a} b={b} c={c} hv={hv} nv={nv}")

    def run(self) -> None:
        with self._scan_proof_lock:
            self._stat_cache.clear()
            self._stat_cache_digests.clear()
        self.emit("Loading reviewed file-integrity baseline…", Severity.INFO)
        approved = self._load_approved_baseline()
        if approved is not None:
            self._baseline, self._driver_baseline = approved
        else:
            self._baseline = {}
            self._driver_baseline = set()

        # Adopt the temp executables that already exist before the long first
        # scan, so a drop during that scan is still new on the next pass.
        self._temp_seen = None
        self._temp_prior_truncated = False
        self._temp_gap_notice = ""
        self._sweep_temp_executables(emit=False)
        temp_elapsed = 0.0

        current = self._scan()
        if self.stopping:
            return
        self._publish_assurance_receipts()
        current_drivers = self._list_driver_names()
        if approved is not None:
            self._evaluate_snapshot(current, adopt_covered=True)
            if self._driver_collection_ok:
                for name in current_drivers - self._driver_baseline:
                    alert = self._driver_alert(name)
                    severity, message = alert if alert else (
                        Severity.HIGH,
                        f"New driver present at startup: {name}",
                    )
                    self.emit(
                        message,
                        severity,
                        driver=name,
                        path=os.path.join(DRIVER_DIR, name),
                    )
        else:
            self._evaluate_snapshot(current, adopt_covered=True, emit_changes=False)
            # Candidate state is useful for immediate change detection but is
            # never described as trusted and is never persisted automatically.
            self.emit(
                "FIM captured a candidate inventory; explicit reviewed approval "
                "is required before it becomes a trusted baseline.",
                Severity.MEDIUM,
                baseline_status=self._baseline_status,
            )
        if self._driver_collection_ok:
            self._driver_baseline = current_drivers
        self._record_scan_outcome()
        self._set_coverage_health()
        self.emit(
            f"FIM armed: {len(self._baseline)} files, "
            f"{len(self._driver_baseline)} drivers; baseline={self._baseline_status}.",
            Severity.INFO,
            baseline_status=self._baseline_status,
            coverage=dict(self._last_scan_receipt),
        )

        while not self.stopping:
            _DRIVER_INTERVAL, _FILE_INTERVAL = _combat_intervals()
            # The temp name sweep keeps the file cadence (and its Chill pacing)
            # even while an incomplete full scan is backing off.
            _TEMP_INTERVAL = self.background_interval(_FILE_INTERVAL)
            _FILE_INTERVAL = self.background_interval(max(_FILE_INTERVAL, self._scan_retry_floor))
            # Sweep the (cheap, name-only) driver pool every _DRIVER_INTERVAL for a
            # fast BYOVD catch, while the full file-integrity scan runs every
            # _FILE_INTERVAL. BL-13: shorter driver-pool interval.
            slept = 0.0
            while slept < _FILE_INTERVAL and not self.stopping:
                self.sleep(_DRIVER_INTERVAL)
                slept += _DRIVER_INTERVAL
                temp_elapsed += _DRIVER_INTERVAL
                if not self.stopping:
                    self._sweep_drivers()
                    self._publish_assurance_receipts()
                    if temp_elapsed >= _TEMP_INTERVAL:
                        temp_elapsed = 0.0
                        self._sweep_temp_executables()
            if self.stopping:
                break
            current = self._scan()
            if self.stopping:
                break
            self._publish_assurance_receipts()
            self._evaluate_snapshot(current, adopt_covered=True)
            self._record_scan_outcome()
            self._set_coverage_health()

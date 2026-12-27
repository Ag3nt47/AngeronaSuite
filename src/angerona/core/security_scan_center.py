"""Bounded, local-only defensive scanning services for the Angerona GUI.

The Scan Center intentionally has no remote-address input, packet capture,
credential testing, exploitation, quarantine, or automatic remediation.  It
produces privacy-minimized findings and guidance for an operator to review.
"""
from __future__ import annotations

import hashlib
import heapq
import ipaddress
import math
import os
import platform
import re
import socket
import stat
import subprocess
import threading
import time
from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import asdict, dataclass, field
from functools import lru_cache
from itertools import islice
from pathlib import Path
from typing import Any

from angerona.core.background_pacing import RoutineWorkPacer
from angerona.core.data_paths import resource_root


MAX_SCAN_FILES = 10_000
MAX_SCAN_BYTES = 512 * 1024 * 1024
MAX_FILE_BYTES = 64 * 1024 * 1024
MAX_SCAN_SECONDS = 120.0
MAX_DEFENDER_SCAN_SECONDS = 30.0 * 60.0
MAX_FINDINGS = 256
MAX_SIGNATURE_MATCHES_PER_FILE = 32
MAX_ERRORS = 32
MAX_SCAN_DIRECTORY_ENTRIES = 50_000
MAX_SCAN_DIRECTORIES = 20_000
MAX_CONNECTIONS = 2_048
MAX_INTERFACES = 64
MAX_INTERFACE_ADDRESSES = 256
_REPARSE_POINT = 0x400
_REMOTE_FILESYSTEMS = frozenset(
    {"9p", "afpfs", "cifs", "fuse.sshfs", "nfs", "nfs4", "smbfs", "sshfs"}
)
_EXECUTABLE_SUFFIXES = frozenset(
    {".bat", ".cmd", ".com", ".dll", ".exe", ".hta", ".js", ".jse", ".msi", ".ps1", ".scr", ".vbe", ".vbs", ".wsf"}
)
_DOCUMENT_SUFFIXES = frozenset(
    {".doc", ".docm", ".docx", ".jpeg", ".jpg", ".pdf", ".png", ".ppt", ".pptx", ".txt", ".xls", ".xlsx"}
)
_MACRO_SUFFIXES = frozenset({".docm", ".dotm", ".ppam", ".pptm", ".xlam", ".xlsm"})
_BIDI_CONTROLS = frozenset("\u061c\u200e\u200f\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069")
_SEVERITIES = frozenset({"critical", "high", "medium", "low", "info"})
_HIGH_RISK_PORTS = {
    135: "Windows RPC",
    139: "NetBIOS",
    445: "SMB",
    3389: "Remote Desktop",
    5985: "WinRM",
    5986: "WinRM TLS",
}
_DEVELOPMENT_PORTS = {3000, 5000, 8000, 8080, 8888}
_SAFE_PROCESS = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 ._()+-]{0,79}$")


class _UnsafeScanPath(OSError):
    """An opened object could not be proven to remain inside the selected root."""


@dataclass
class _TraversalState:
    """Mutable, scan-local accounting shared with the traversal generator."""

    entries_seen: int = 0
    directories_seen: int = 0
    directories_discovered: int = 0
    unreadable_entries: int = 0
    limited: bool = False
    timed_out: bool = False
    cancelled: bool = False
    limit_reason: str = ""


ProgressCallback = Callable[["ScanProgress"], None]
UsbAuthorizationCallback = Callable[[Path], tuple[bool | None, str]]


@dataclass(frozen=True)
class ScanFinding:
    """One bounded, presentation-ready defensive observation."""

    finding_id: str
    severity: str
    category: str
    title: str
    evidence: tuple[str, ...] = ()
    remediation: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if self.severity not in _SEVERITIES:
            raise ValueError("unsupported finding severity")
        if not re.fullmatch(r"[a-z0-9][a-z0-9_.-]{2,63}", self.finding_id):
            raise ValueError("invalid finding id")
        for value, limit in ((self.category, 80), (self.title, 200)):
            if not value or len(value) > limit or any(ch in value for ch in "\r\n"):
                raise ValueError("finding text is invalid")
        if len(self.evidence) > 12 or len(self.remediation) > 12:
            raise ValueError("finding cardinality exceeds its bound")
        if any(len(item) > 500 or "\x00" in item for item in (*self.evidence, *self.remediation)):
            raise ValueError("finding detail exceeds its bound")

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


@dataclass(frozen=True)
class ScanProgress:
    """Small progress record safe to dispatch to a GUI thread."""

    phase: str
    completed: int
    total_limit: int
    detail: str = ""

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


@dataclass(frozen=True)
class ScanResult:
    """Complete bounded result for one Scan Center operation."""

    operation: str
    status: str
    supported: bool
    executed: bool
    started_at: float
    finished_at: float
    summary: str
    findings: tuple[ScanFinding, ...] = ()
    metrics: Mapping[str, object] = field(default_factory=dict)
    errors: tuple[str, ...] = ()
    privacy: str = (
        "Local-only collection; no packets, credentials, usernames, full process paths, "
        "interface identifiers, MAC addresses, SSIDs, or IP addresses are returned."
    )

    def to_dict(self) -> dict[str, object]:
        return {
            "operation": self.operation,
            "status": self.status,
            "supported": self.supported,
            "executed": self.executed,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "summary": self.summary,
            "findings": [item.to_dict() for item in self.findings],
            "metrics": dict(self.metrics),
            "errors": list(self.errors),
            "privacy": self.privacy,
        }


class ScanCancellationToken:
    """Thread-safe cooperative cancellation token."""

    def __init__(self) -> None:
        self._event = threading.Event()

    def cancel(self) -> None:
        self._event.set()

    def wait(self, timeout: float) -> bool:
        return self._event.wait(timeout)

    @property
    def cancelled(self) -> bool:
        return self._event.is_set()


def _bounded_int(value: int, ceiling: int, name: str) -> int:
    result = int(value)
    if result <= 0:
        raise ValueError(f"{name} must be positive")
    return min(result, ceiling)


def _is_reparse_or_link(path: Path) -> bool:
    try:
        if path.is_symlink():
            return True
        info = path.stat(follow_symlinks=False)
        return bool(getattr(info, "st_file_attributes", 0) & _REPARSE_POINT)
    except OSError:
        return True


def _is_within(path: Path, root: Path) -> bool:
    try:
        path.relative_to(root)
        return True
    except ValueError:
        return False


def _private_location(relative_path: Path) -> str:
    """Return a useful but bounded location without exposing the selected root."""
    rendered = relative_path.as_posix().replace("\r", "_").replace("\n", "_")
    if len(rendered) <= 240:
        return rendered or "."
    digest = hashlib.sha256(rendered.encode("utf-8", errors="replace")).hexdigest()[:12]
    return f"<long-relative-path:{digest}>"


def _finding_id(prefix: str, *parts: object) -> str:
    body = "\x1f".join(str(part) for part in parts)
    return f"{prefix}.{hashlib.sha256(body.encode('utf-8')).hexdigest()[:16]}"


@lru_cache(maxsize=1)
def _windows_final_path_api() -> tuple[Any, Any, Any] | None:
    """Initialize the immutable Windows handle-path API once per process."""
    try:
        import ctypes
        import msvcrt
        from ctypes import wintypes

        function = ctypes.WinDLL("kernel32", use_last_error=True).GetFinalPathNameByHandleW
        function.argtypes = (
            wintypes.HANDLE,
            wintypes.LPWSTR,
            wintypes.DWORD,
            wintypes.DWORD,
        )
        function.restype = wintypes.DWORD
        return ctypes, msvcrt, function
    except (AttributeError, ImportError, OSError, RuntimeError, ValueError):
        return None


def _final_path_for_handle(file_descriptor: int) -> Path | None:
    """Return the OS-resolved path for an already-open file handle."""
    if os.name == "nt":
        try:
            api = _windows_final_path_api()
            if api is None:
                return None
            ctypes, msvcrt, function = api
            # Ordinary paths avoid a 64 KiB allocation per scanned file.  The
            # API reports the required size when the small buffer is not
            # enough, so long paths retain the same 32,768-character ceiling.
            buffer = ctypes.create_unicode_buffer(1_024)
            count = function(msvcrt.get_osfhandle(file_descriptor), buffer, len(buffer), 0)
            if not count:
                return None
            if count >= len(buffer):
                if count >= 32_768:
                    return None
                buffer = ctypes.create_unicode_buffer(count + 1)
                count = function(
                    msvcrt.get_osfhandle(file_descriptor), buffer, len(buffer), 0
                )
                if not count or count >= len(buffer):
                    return None
            rendered = buffer.value
            if rendered.startswith("\\\\?\\UNC\\"):
                rendered = "\\\\" + rendered[8:]
            elif rendered.startswith("\\\\?\\"):
                rendered = rendered[4:]
            return Path(rendered)
        except (OSError, RuntimeError, ValueError):
            return None
    descriptor_link = Path("/proc/self/fd") / str(file_descriptor)
    try:
        rendered = os.readlink(descriptor_link)
        if rendered.endswith(" (deleted)"):
            return None
        return Path(rendered).resolve(strict=True)
    except (OSError, RuntimeError):
        return None


def _handle_is_within_root(
    file_descriptor: int, normalized_root: str, *, root_is_file: bool
) -> bool:
    final_path = _final_path_for_handle(file_descriptor)
    if final_path is None:
        return False
    try:
        final = os.path.normcase(os.path.abspath(os.fspath(final_path)))
        if root_is_file:
            return final == normalized_root
        return os.path.commonpath((final, normalized_root)) == normalized_root
    except (OSError, ValueError):
        return False


def _stat_is_reparse_or_link(info: os.stat_result) -> bool:
    """Classify one no-follow stat result without another pathname lookup."""
    return bool(
        stat.S_ISLNK(info.st_mode)
        or getattr(info, "st_file_attributes", 0) & _REPARSE_POINT
    )


def _root_identity_matches(root: Path, expected: os.stat_result) -> bool:
    try:
        current = root.stat(follow_symlinks=False)
        return (
            current.st_dev == expected.st_dev
            and current.st_ino == expected.st_ino
            and not _stat_is_reparse_or_link(current)
        )
    except OSError:
        return False


def _read_scoped_file(
    root: Path,
    root_identity: os.stat_result,
    candidate: Path,
    file_limit: int,
    total_remaining: int,
    normalized_root: str,
    *,
    root_is_file: bool,
    cancellation: ScanCancellationToken | None,
    deadline: float,
    monotonic: Callable[[], float],
) -> tuple[bytes | None, os.stat_result, str | None]:
    """Read one handle-bound snapshot or reject it before needless I/O.

    The returned disposition is ``oversize`` or ``budget`` when a stable
    descriptor-bound size proves the object cannot be scanned.  Both cases are
    revalidated before returning, so the fast path does not trade away any of
    the identity or mutation checks used by a full read.
    """
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_CLOEXEC", 0)
    no_follow = getattr(os, "O_NOFOLLOW", 0)

    def stop_reason() -> str | None:
        if cancellation is not None and cancellation.cancelled:
            return "cancelled"
        if monotonic() >= deadline:
            return "timed-out"
        return None

    stopped = stop_reason()
    if stopped is not None:
        return None, root_identity, stopped
    if os.name != "nt" and not no_follow:
        raise _UnsafeScanPath("no-follow-open-unavailable")
    if not _root_identity_matches(root, root_identity):
        raise _UnsafeScanPath("selected-root-identity-changed")
    try:
        descriptor = os.open(candidate, flags | no_follow)
    except OSError as exc:
        if _is_reparse_or_link(candidate):
            raise _UnsafeScanPath("candidate-became-link-or-reparse-point") from exc
        raise
    try:
        before = os.fstat(descriptor)
        if not stat.S_ISREG(before.st_mode):
            raise _UnsafeScanPath("opened-object-is-not-regular")
        if before.st_dev != root_identity.st_dev:
            raise _UnsafeScanPath("opened-object-left-selected-volume")
        # A pathname inside the selected root is not proof that the underlying
        # file object originated there: a same-volume hard link can alias an
        # otherwise unselected object.  Until Angerona has a handle-bound
        # file-ID/parent-chain proof for the active platform, accept only an
        # exact single-link regular file and do so before reading one byte.
        if int(getattr(before, "st_nlink", 0)) != 1:
            raise _UnsafeScanPath("opened-object-link-provenance-unavailable")
        if not _handle_is_within_root(
            descriptor, normalized_root, root_is_file=root_is_file
        ):
            raise _UnsafeScanPath("opened-object-left-selected-root")

        disposition: str | None = stop_reason()
        if disposition is None and before.st_size > file_limit:
            disposition = "oversize"
        elif disposition is None and before.st_size > total_remaining:
            disposition = "budget"

        if disposition is None:
            # Read at most one proof byte beyond the tighter active bound.
            # Stable regular files normally allocate exactly once; the extra
            # byte preserves growth/odd-filesystem detection before scanning.
            read_limit = min(file_limit, total_remaining)
            chunks: list[bytes] = []
            remaining = read_limit + 1
            while remaining > 0:
                disposition = stop_reason()
                if disposition is not None:
                    break
                chunk = os.read(descriptor, min(1024 * 1024, remaining))
                disposition = stop_reason()
                if disposition is not None:
                    break
                if not chunk:
                    break
                chunks.append(chunk)
                remaining -= len(chunk)
            content: bytes | None = (
                b"".join(chunks) if disposition is None else None
            )
        else:
            content = None
        after = os.fstat(descriptor)
        if not _root_identity_matches(root, root_identity):
            raise _UnsafeScanPath("selected-root-identity-changed")
        if (
            before.st_dev != after.st_dev
            or before.st_ino != after.st_ino
            or before.st_size != after.st_size
            or before.st_mtime_ns != after.st_mtime_ns
        ):
            raise _UnsafeScanPath("opened-object-changed-during-read")
        if content is not None:
            if len(content) > file_limit:
                disposition = "oversize"
                content = None
            elif len(content) > total_remaining:
                disposition = "budget"
                content = None
        stopped = stop_reason()
        if stopped is not None:
            disposition = stopped
            content = None
        return content, after, disposition
    finally:
        os.close(descriptor)


class SecurityScanCenter:
    """GUI-neutral local defensive scanner with strict resource limits."""

    def __init__(
        self,
        *,
        max_files: int = MAX_SCAN_FILES,
        max_total_bytes: int = MAX_SCAN_BYTES,
        max_file_bytes: int = MAX_FILE_BYTES,
        max_directory_entries: int = MAX_SCAN_DIRECTORY_ENTRIES,
        max_directories: int = MAX_SCAN_DIRECTORIES,
        max_duration_seconds: float = MAX_SCAN_SECONDS,
        sample_recent_root_directories: bool = False,
        defender_timeout_seconds: float = MAX_DEFENDER_SCAN_SECONDS,
        psutil_module: Any | None = None,
        yara_module: Any | None = None,
        defender_runner: Callable[..., subprocess.CompletedProcess[str]] | None = None,
        defender_process_factory: Callable[..., Any] | None = None,
        trusted_defender_executable: Path | None = None,
        trusted_defender_roots: Sequence[Path] | None = None,
        platform_system: str | None = None,
        usb_authorizer: UsbAuthorizationCallback | None = None,
        monotonic: Callable[[], float] = time.monotonic,
        wall_clock: Callable[[], float] = time.time,
    ) -> None:
        self.max_files = _bounded_int(max_files, MAX_SCAN_FILES, "max_files")
        self.max_total_bytes = _bounded_int(max_total_bytes, MAX_SCAN_BYTES, "max_total_bytes")
        self.max_file_bytes = _bounded_int(max_file_bytes, MAX_FILE_BYTES, "max_file_bytes")
        self.max_directory_entries = _bounded_int(
            max_directory_entries,
            MAX_SCAN_DIRECTORY_ENTRIES,
            "max_directory_entries",
        )
        self.max_directories = _bounded_int(
            max_directories, MAX_SCAN_DIRECTORIES, "max_directories"
        )
        duration = float(max_duration_seconds)
        if not 0 < duration <= MAX_SCAN_SECONDS:
            raise ValueError("max_duration_seconds is outside its allowed range")
        defender_duration = float(defender_timeout_seconds)
        if not 0 < defender_duration <= MAX_DEFENDER_SCAN_SECONDS:
            raise ValueError("defender_timeout_seconds is outside its allowed range")
        self.max_duration_seconds = duration
        self._sample_recent_root_directories = sample_recent_root_directories is True
        self.defender_timeout_seconds = defender_duration
        self._psutil = psutil_module
        self._yara = yara_module
        # ``defender_runner`` remains an injectable compatibility seam for unit
        # tests. Production uses Popen so the exact child can be polled,
        # cancelled, and reaped instead of becoming an orphan after the GUI
        # closes or a scan exceeds its time budget.
        self._runner = defender_runner
        self._process_factory = defender_process_factory or subprocess.Popen
        self._trusted_defender_executable = trusted_defender_executable
        self._trusted_defender_roots = (
            tuple(Path(item) for item in trusted_defender_roots)
            if trusted_defender_roots is not None else None
        )
        self._platform = platform_system or platform.system()
        if usb_authorizer is None:
            from angerona.core.usb_policy import active_usb_scan_authorization

            usb_authorizer = active_usb_scan_authorization
        self._usb_authorizer = usb_authorizer
        self._monotonic = monotonic
        self._wall_clock = wall_clock

    @staticmethod
    def _notify(callback: ProgressCallback | None, progress: ScanProgress) -> None:
        if callback is None:
            return
        try:
            callback(progress)
        except Exception:
            # Presentation callbacks must never collapse a defensive scan.
            return

    @staticmethod
    def _cancelled(token: ScanCancellationToken | None) -> bool:
        return bool(token and token.cancelled)

    @staticmethod
    def _stop_defender_process(process: Any) -> bool:
        """Stop and reap only the Defender child launched by this scan."""
        try:
            if process.poll() is not None:
                return True
            process.terminate()
            try:
                process.wait(timeout=3.0)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=2.0)
            return process.poll() is not None
        except Exception:
            return False

    def _supervise_defender_process(
        self,
        argv: list[str],
        *,
        executable: Path,
        creationflags: int,
        cancellation: ScanCancellationToken | None,
        progress: ProgressCallback | None,
    ) -> tuple[str, int | None, float, bool]:
        """Run Defender with liveness updates and bounded child cleanup."""
        process = self._process_factory(
            argv,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            creationflags=creationflags,
            cwd=str(executable.parent),
            close_fds=True,
        )
        began = self._monotonic()
        last_second = -1
        while True:
            elapsed = max(0.0, self._monotonic() - began)
            return_code = process.poll()
            if return_code is not None:
                return "completed", int(return_code), elapsed, True
            if self._cancelled(cancellation):
                stopped = self._stop_defender_process(process)
                return "cancelled", None, elapsed, stopped
            if elapsed >= self.defender_timeout_seconds:
                stopped = self._stop_defender_process(process)
                return "timeout", None, elapsed, stopped
            current_second = int(elapsed)
            if current_second != last_second:
                last_second = current_second
                self._notify(
                    progress,
                    ScanProgress(
                        "defender_active",
                        current_second,
                        0,
                        f"Microsoft Defender is active · {current_second}s elapsed",
                    ),
                )
            time.sleep(0.2)

    def _result(
        self,
        operation: str,
        started: float,
        *,
        status: str,
        supported: bool,
        executed: bool,
        summary: str,
        findings: Sequence[ScanFinding] = (),
        metrics: Mapping[str, object] | None = None,
        errors: Sequence[str] = (),
        privacy: str | None = None,
    ) -> ScanResult:
        kwargs: dict[str, object] = {}
        if privacy is not None:
            kwargs["privacy"] = privacy
        return ScanResult(
            operation=operation,
            status=status,
            supported=supported,
            executed=executed,
            started_at=started,
            finished_at=self._wall_clock(),
            summary=summary[:500],
            findings=tuple(findings[:MAX_FINDINGS]),
            metrics=dict(metrics or {}),
            errors=tuple(errors[:MAX_ERRORS]),
            **kwargs,
        )

    def _psutil_module(self):
        if self._psutil is not None:
            return self._psutil
        try:
            import psutil
        except ImportError:
            return None
        return psutil

    def _remote_mount(self, target: Path) -> bool:
        if str(target).startswith(("\\\\", "//")):
            return True
        psutil = self._psutil_module()
        if psutil is None:
            return False
        try:
            mounts = psutil.disk_partitions(all=True)
        except Exception:
            return False
        best: tuple[int, str, str] | None = None
        for mount in mounts[:256]:
            try:
                point = Path(str(mount.mountpoint)).resolve(strict=True)
                if _is_within(target, point):
                    candidate = (len(point.parts), str(mount.fstype).casefold(), str(mount.device))
                    if best is None or candidate[0] > best[0]:
                        best = candidate
            except (OSError, RuntimeError):
                continue
        return bool(
            best
            and (best[1] in _REMOTE_FILESYSTEMS or best[2].startswith(("//", "\\\\")))
        )

    def _path_is_reported_removable(self, target: Path) -> bool:
        """Best-effort metadata-only removable-volume classification."""
        psutil = self._psutil_module()
        if psutil is not None:
            try:
                mounts = psutil.disk_partitions(all=True)
            except Exception:
                mounts = ()
            best: tuple[int, str] | None = None
            for mount in mounts[:256]:
                try:
                    point = Path(str(mount.mountpoint)).resolve(strict=True)
                    if _is_within(target, point):
                        marker = " ".join(
                            (
                                str(getattr(mount, "opts", "")),
                                str(getattr(mount, "fstype", "")),
                            )
                        ).casefold()
                        candidate = (len(point.parts), marker)
                        if best is None or candidate[0] > best[0]:
                            best = candidate
                except (OSError, RuntimeError):
                    continue
            if best is not None and any(
                token in best[1] for token in ("removable", "cdrom")
            ):
                return True
        rendered = str(target).replace("\\", "/").casefold()
        return rendered.startswith(("/media/", "/run/media/"))

    def _enforce_usb_authorization(self, target: Path) -> None:
        """Fail closed before an Angerona workflow reads removable media."""
        try:
            authorized, state = self._usb_authorizer(target)
        except Exception as exc:
            if self._path_is_reported_removable(target):
                raise ValueError(
                    "removable-media authorization is unavailable; reconnect and approve it"
                ) from exc
            return
        if authorized is False:
            raise ValueError(
                "removable media is not approved for Angerona scanning "
                f"(state: {state})"
            )
        if authorized is None and self._path_is_reported_removable(target):
            raise ValueError(
                "removable media must be approved with the USB PIN before scanning"
            )

    def _validated_local_target(self, value: str | os.PathLike[str]) -> Path:
        raw = os.fspath(value)
        if not raw or "\x00" in raw or raw.startswith(("\\\\", "//")):
            raise ValueError("a local filesystem path is required")
        candidate = Path(raw).expanduser()
        # Consult the live gate before link resolution/stat so unapproved media
        # content is not opened merely to validate a Scan Center selection.
        self._enforce_usb_authorization(candidate)
        if _is_reparse_or_link(candidate):
            raise ValueError("symlink and reparse-point scan roots are not allowed")
        try:
            target = candidate.resolve(strict=True)
        except (OSError, RuntimeError) as exc:
            raise ValueError("selected scan path does not exist") from exc
        try:
            mode = target.stat().st_mode
        except OSError as exc:
            raise ValueError("selected scan path is unavailable") from exc
        if not (stat.S_ISDIR(mode) or stat.S_ISREG(mode)):
            raise ValueError("only a regular file or local directory can be scanned")
        if self._remote_mount(target):
            raise ValueError("remote and network-mounted scan paths are not allowed")
        # Re-check the canonical path to prevent an internal-path alias from
        # crossing onto removable media after resolution.
        self._enforce_usb_authorization(target)
        return target

    def _iter_local_files(
        self,
        root: Path,
        *,
        cancellation: ScanCancellationToken | None = None,
        deadline: float | None = None,
        traversal: _TraversalState | None = None,
        pacer: RoutineWorkPacer | None = None,
    ) -> Iterator[tuple[Path, Path]]:
        """Yield local files while bounding even file-free traversal work."""
        state = traversal if traversal is not None else _TraversalState()
        work_pacer = pacer if pacer is not None else RoutineWorkPacer(clock=self._monotonic)

        def should_stop() -> bool:
            if self._cancelled(cancellation):
                state.cancelled = True
                return True
            if deadline is not None and self._monotonic() >= deadline:
                state.timed_out = True
                return True
            return False

        if should_stop():
            return
        if root.is_file():
            yield root, Path(root.name)
            return
        stack = [root]
        state.directories_discovered = 1
        root_lookahead = self.max_directory_entries // 2
        root_shortlist_limit = min(12, self.max_directories // 2)
        while stack:
            if should_stop():
                return
            if state.directories_seen >= self.max_directories:
                state.limited = True
                state.limit_reason = "directory-limit"
                return
            current = stack.pop()
            state.directories_seen += 1
            root_shortlist: list[tuple[int, int, Path]] | None = None
            if self._sample_recent_root_directories:
                if current == root:
                    root_shortlist = []
                elif _is_reparse_or_link(current):
                    state.unreadable_entries += 1
                    state.limited = True
                    continue
            try:
                with os.scandir(current) as entries:
                    iterator = iter(entries)
                    while True:
                        if should_stop():
                            return
                        if state.entries_seen >= self.max_directory_entries:
                            state.limited = True
                            state.limit_reason = "directory-entry-limit"
                            return
                        if root_shortlist is not None and state.entries_seen >= root_lookahead:
                            # Reserve entries for the sampled child directories.
                            state.limited = True
                            state.limit_reason = "directory-entry-limit"
                            break
                        try:
                            entry = next(iterator)
                        except StopIteration:
                            break
                        # ``next()`` itself may be slow on a filesystem. Account
                        # for that elapsed time before inspecting the returned
                        # entry or adding more work to the queue.
                        if should_stop():
                            return
                        state.entries_seen += 1
                        self._cooperative_pause(
                            cancellation, deadline, pacer=work_pacer,
                            completed=state.entries_seen, batch_size=256,
                        )
                        if should_stop():
                            return
                        path = Path(entry.path)
                        try:
                            if entry.is_symlink() or _is_reparse_or_link(path):
                                continue
                            if entry.is_dir(follow_symlinks=False):
                                if root_shortlist is not None:
                                    if len(root_shortlist) == root_shortlist_limit:
                                        state.limited = True
                                        state.limit_reason = "directory-queue-limit"
                                    if root_shortlist_limit:
                                        info = entry.stat(follow_symlinks=False)
                                        if _stat_is_reparse_or_link(info) or not stat.S_ISDIR(info.st_mode):
                                            continue
                                        # Break timestamp ties by existing enumeration order.
                                        sample = (info.st_mtime_ns, -state.entries_seen, path)
                                        if len(root_shortlist) < root_shortlist_limit:
                                            heapq.heappush(root_shortlist, sample)
                                        else:
                                            heapq.heappushpop(root_shortlist, sample)
                                    continue
                                if state.directories_discovered >= self.max_directories:
                                    state.limited = True
                                    state.limit_reason = "directory-queue-limit"
                                    # Save the remaining entry budget for already-admitted directories.
                                    if stack:
                                        break
                                    continue
                                state.directories_discovered += 1
                                stack.append(path)
                            elif entry.is_file(follow_symlinks=False):
                                yield path, path.relative_to(root)
                        except (OSError, ValueError):
                            state.unreadable_entries += 1
                            state.limited = True
                            continue
            except OSError:
                state.unreadable_entries += 1
                state.limited = True
            if root_shortlist:
                state.directories_discovered += len(root_shortlist)
                stack.extend(path for _mtime, _ordinal, path in sorted(root_shortlist))

    def _cooperative_pause(
        self, cancellation, deadline, *, pacer: RoutineWorkPacer, completed: int, batch_size: int,
    ) -> None:
        """Yield routine scan work under GUI pressure; preserve wall deadlines."""
        delay = pacer.pause_seconds(completed, batch_size=batch_size)
        if delay > 0 and deadline is not None:
            delay = min(delay, max(0.0, deadline - self._monotonic()))
        if delay > 0:
            try:
                if cancellation is not None:
                    cancellation.wait(delay)
                else:
                    time.sleep(delay)
            finally:
                pacer.resume()

    def _make_yara_scanner(self) -> tuple[Any | None, str]:
        module = self._yara
        if module is None:
            try:
                import yara_x as module
            except ImportError:
                return None, "unavailable"
        rules = resource_root() / "rules.yar"
        scanner = None
        try:
            if not rules.is_file() or rules.stat().st_size > 2 * 1024 * 1024:
                return None, "rules-unavailable"
            compiler = module.Compiler()
            compiler.add_include_dir(str(rules.parent.resolve()))
            compiler.add_source(
                rules.read_text(encoding="utf-8", errors="strict"), origin=str(rules.resolve())
            )
            scanner = module.Scanner(compiler.build())
            scanner.set_timeout(min(10, max(1, int(self.max_duration_seconds))))
            scanner.max_matches_per_pattern(64)
            scanner.fast_scan(True)
            return scanner, "active"
        except BaseException as exc:
            # Native scanners must be dropped on their creating thread, even
            # when a caller retains the configuration failure traceback.
            scanner = None
            if not isinstance(exc, Exception):
                raise
            return None, "compile-error"

    @staticmethod
    def _metadata_findings(path: Path, relative: Path, mode: int, header: bytes) -> list[ScanFinding]:
        findings: list[ScanFinding] = []
        location = _private_location(relative)
        suffixes = [part.casefold() for part in path.suffixes]
        suffix = suffixes[-1] if suffixes else ""
        if any(ch in path.name for ch in _BIDI_CONTROLS):
            findings.append(ScanFinding(
                _finding_id("file.bidi-name", location), "medium", "File metadata",
                "Filename uses bidirectional text controls",
                (f"Selected-root relative location: {location}",),
                ("Verify the file source and rename or remove it if it is unexpected.",),
            ))
        if len(suffixes) >= 2 and suffix in _EXECUTABLE_SUFFIXES and suffixes[-2] in _DOCUMENT_SUFFIXES:
            findings.append(ScanFinding(
                _finding_id("file.double-extension", location), "medium", "File metadata",
                "Executable uses a document-style double extension",
                (f"Selected-root relative location: {location}",),
                ("Do not open it until its publisher and signature have been independently verified.",),
            ))
        if suffix in _MACRO_SUFFIXES:
            findings.append(ScanFinding(
                _finding_id("file.macro-enabled", location), "low", "File metadata",
                "Macro-enabled document requires review",
                (f"Selected-root relative location: {location}",),
                ("Keep Office macros disabled and validate the document source before use.",),
            ))
        if os.name != "nt" and suffix in _EXECUTABLE_SUFFIXES and mode & stat.S_IWOTH:
            findings.append(ScanFinding(
                _finding_id("file.world-writable", location), "medium", "File permissions",
                "Executable content is writable by every local account",
                (f"Selected-root relative location: {location}",),
                ("Remove world-write permission and verify ownership before execution.",),
            ))
        if header.startswith(b"MZ") and suffix not in {".com", ".dll", ".exe", ".scr"}:
            findings.append(ScanFinding(
                _finding_id("file.pe-mismatch", location), "medium", "File metadata",
                "Portable executable content has a misleading extension",
                (f"Selected-root relative location: {location}",),
                ("Treat the file as executable and verify its signature and source.",),
            ))
        return findings

    def scan_path(
        self,
        path: str | os.PathLike[str],
        *,
        cancellation: ScanCancellationToken | None = None,
        progress: ProgressCallback | None = None,
    ) -> ScanResult:
        """Scan one selected local path without following links or leaving its root."""
        operation = "local_path_scan"
        started = self._wall_clock()
        deadline = self._monotonic() + self.max_duration_seconds
        try:
            root = self._validated_local_target(path)
        except ValueError as exc:
            return self._result(
                operation, started, status="rejected", supported=True, executed=False,
                summary=str(exc), errors=("invalid-local-scope",),
            )
        try:
            root_identity = root.stat(follow_symlinks=False)
            normalized_root = os.path.normcase(os.path.abspath(os.fspath(root)))
            root_is_file = stat.S_ISREG(root_identity.st_mode)
        except (OSError, ValueError):
            return self._result(
                operation, started, status="rejected", supported=True, executed=False,
                summary="selected scan root changed during validation",
                errors=("invalid-local-scope",),
            )
        scanner, yara_status = self._make_yara_scanner()
        result = match = None
        try:
            findings: list[ScanFinding] = []
            errors: list[str] = []
            files = 0
            scanned_bytes = 0
            unreadable_files = 0
            signature_files_completed = 0
            signature_failures = 0
            skipped_oversize = 0
            skipped_budget = 0
            unsafe_scope_skips = 0
            timed_out = False
            signature_limit_reached = False
            traversal = _TraversalState()
            pacer = RoutineWorkPacer(clock=self._monotonic)
            for index, (candidate, relative) in enumerate(self._iter_local_files(
                root,
                cancellation=cancellation,
                deadline=deadline,
                traversal=traversal,
                pacer=pacer,
            )):
                self._cooperative_pause(
                    cancellation, deadline, pacer=pacer, completed=index, batch_size=8,
                )
                if self._cancelled(cancellation):
                    break
                if self._monotonic() >= deadline:
                    timed_out = True
                    break
                if files >= self.max_files:
                    break
                try:
                    content, info, disposition = _read_scoped_file(
                        root,
                        root_identity,
                        candidate,
                        self.max_file_bytes,
                        self.max_total_bytes - scanned_bytes,
                        normalized_root,
                        root_is_file=root_is_file,
                        cancellation=cancellation,
                        deadline=deadline,
                        monotonic=self._monotonic,
                    )
                    if disposition == "cancelled":
                        break
                    if disposition == "timed-out":
                        timed_out = True
                        break
                    if disposition == "oversize":
                        skipped_oversize += 1
                        continue
                    if disposition == "budget":
                        skipped_budget += 1
                        break
                    if content is None:
                        raise _UnsafeScanPath("validated-content-snapshot-missing")
                    files += 1
                    scanned_bytes += len(content)
                    if len(findings) < MAX_FINDINGS:
                        findings.extend(
                            self._metadata_findings(candidate, relative, info.st_mode, content[:4096])[
                                : MAX_FINDINGS - len(findings)
                            ]
                        )
                    if scanner is not None and len(findings) < MAX_FINDINGS:
                        if self._cancelled(cancellation):
                            break
                        if self._monotonic() >= deadline:
                            timed_out = True
                            break
                        try:
                            # Scan the already validated, bounded snapshot. Reopening
                            # by pathname would reintroduce a link/reparse swap race.
                            result = scanner.scan(content)
                            if self._cancelled(cancellation):
                                break
                            if self._monotonic() >= deadline:
                                timed_out = True
                                break
                            # An absent result is not an empty set of matches. Count
                            # only fully consumed results, including empty ones.
                            for match_index, match in enumerate(result.matching_rules, start=1):
                                rule = re.sub(r"[^A-Za-z0-9_.-]", "_", str(match.identifier))[:80]
                                findings.append(ScanFinding(
                                    _finding_id("yara.match", _private_location(relative), rule),
                                    "high", "Malware signatures", "YARA-X rule matched selected content",
                                    (
                                        f"Rule: {rule or '<unnamed>'}",
                                        f"Selected-root relative location: {_private_location(relative)}",
                                    ),
                                    (
                                        "Do not execute the file.",
                                        "Validate the detection, file origin, and signature before a separately approved containment action.",
                                    ),
                                ))
                                if match_index >= MAX_SIGNATURE_MATCHES_PER_FILE:
                                    signature_limit_reached = True
                                    break
                                if len(findings) >= MAX_FINDINGS:
                                    break
                            else:
                                signature_files_completed += 1
                        except Exception as exc:
                            signature_failures += 1
                            if len(errors) < MAX_ERRORS:
                                errors.append(f"yara-file-scan:{type(exc).__name__}")
                except _UnsafeScanPath as exc:
                    unsafe_scope_skips += 1
                    if len(errors) < MAX_ERRORS:
                        errors.append(f"unsafe-file-scope:{exc}")
                except OSError as exc:
                    unreadable_files += 1
                    if len(errors) < MAX_ERRORS:
                        errors.append(f"unreadable-file:{type(exc).__name__}")
                if files == 1 or files % 25 == 0:
                    self._notify(
                        progress,
                        ScanProgress("scanning", files, self.max_files, "Selected local content"),
                    )
                if self._cancelled(cancellation):
                    break
                if self._monotonic() >= deadline:
                    timed_out = True
                    break
                # Both metadata and signature checks stop at the reporting
                # limit. Do not read or count additional files after that.
                if len(findings) >= MAX_FINDINGS:
                    break
            timed_out = timed_out or traversal.timed_out or self._monotonic() >= deadline
            if traversal.unreadable_entries and len(errors) < MAX_ERRORS:
                errors.append(f"unreadable-traversal-entries:{traversal.unreadable_entries}")
            cancelled = traversal.cancelled or self._cancelled(cancellation)
            limited = (
                files >= self.max_files or scanned_bytes >= self.max_total_bytes
                or skipped_oversize > 0 or skipped_budget > 0 or unsafe_scope_skips > 0
                or len(findings) >= MAX_FINDINGS or timed_out or traversal.limited or bool(errors)
                or signature_files_completed != files or signature_limit_reached
            )
            status = "cancelled" if cancelled else "limited" if limited else "completed"
            self._notify(progress, ScanProgress(status, files, self.max_files, "Scan finished"))
            coverage = (
                f"Signature results complete for {signature_files_completed} of {files} "
                f"{'file' if files == 1 else 'files'} read."
                if files else "No files were read for signature review."
            )
            return self._result(
                operation, started, status=status, supported=True, executed=True,
                summary=(
                    f"{coverage} YARA-X status: {yara_status}. "
                    f"{len(findings)} finding(s) for review. No containment or remediation was performed."
                ),
                findings=findings,
                metrics={
                    "files_scanned": files,
                    "bytes_scanned": scanned_bytes,
                    "unreadable_files": unreadable_files,
                    "signature_files_completed": signature_files_completed,
                    "signature_files_incomplete": files - signature_files_completed,
                    "signature_failures": signature_failures,
                    "oversize_files_skipped": skipped_oversize,
                    "budget_skips": skipped_budget,
                    "unsafe_scope_skips": unsafe_scope_skips,
                    "directory_entries_seen": traversal.entries_seen,
                    "directories_seen": traversal.directories_seen,
                    "directories_discovered": traversal.directories_discovered,
                    "unreadable_traversal_entries": traversal.unreadable_entries,
                    "file_limit": self.max_files,
                    "byte_limit": self.max_total_bytes,
                    "per_file_limit": self.max_file_bytes,
                    "directory_entry_limit": self.max_directory_entries,
                    "directory_limit": self.max_directories,
                    "traversal_limit_reason": traversal.limit_reason,
                    "finding_limit": MAX_FINDINGS,
                    "finding_limit_reached": len(findings) >= MAX_FINDINGS,
                    "signature_limit_reached": signature_limit_reached,
                    "duration_limit_seconds": self.max_duration_seconds,
                    "timed_out": timed_out,
                    "deadline_enforcement": (
                        "cooperative; a blocking platform read or YARA call is marked late after "
                        "it returns and is never reported completed"
                    ),
                    "yara_status": yara_status,
                },
                errors=errors,
                privacy=(
                    "The operator-selected root stays local and is never returned; findings use only "
                    "bounded relative locations. File contents are not retained or logged."
                ),
            )
        finally:
            # A callback or provider can retain a traceback containing this
            # frame. Detach native objects before the worker returns or raises.
            match = result = scanner = None

    @staticmethod
    def _endpoint(endpoint: object) -> tuple[str, int]:
        if not endpoint:
            return "", 0
        if isinstance(endpoint, str):
            # Shared telemetry retains a compact address:port representation.
            # Split from the right for IPv6, and accept its bracketed form too.
            if len(endpoint) > 128:
                return "", 0
            if endpoint.startswith("["):
                closing = endpoint.find("]")
                if closing <= 1 or endpoint[closing + 1:closing + 2] != ":":
                    return "", 0
                host, raw_port = endpoint[1:closing], endpoint[closing + 2:]
            else:
                host, separator, raw_port = endpoint.rpartition(":")
                if not separator or "[" in host or "]" in host:
                    return "", 0
            if not host or not raw_port.isascii() or not raw_port.isdecimal() or len(raw_port) > 5:
                return "", 0
            port = int(raw_port)
            return (host, port) if 0 < port <= 65535 else ("", 0)
        if hasattr(endpoint, "ip") and hasattr(endpoint, "port"):
            return str(endpoint.ip), int(endpoint.port)
        try:
            return str(endpoint[0]), int(endpoint[1])  # type: ignore[index]
        except (IndexError, TypeError, ValueError):
            return "", 0

    @staticmethod
    def _bind_scope(host: str) -> str:
        value = host.strip("[]").casefold()
        # Passive classification only: this module never creates or binds a socket.
        if value in {"", "0.0.0.0", "::", "*"}:  # nosec B104
            return "all-interfaces"
        try:
            return "loopback" if ipaddress.ip_address(value).is_loopback else "one-interface"
        except ValueError:
            return "unknown"

    @staticmethod
    def _safe_process_name(value: object) -> str:
        text = str(value or "").strip()
        return text if _SAFE_PROCESS.fullmatch(text) else "<redacted-process>"

    def audit_listening_exposure(
        self,
        *,
        cancellation: ScanCancellationToken | None = None,
        progress: ProgressCallback | None = None,
    ) -> ScanResult:
        """Passively inventory this host's listening sockets; no packets are sent."""
        operation = "listening_exposure_audit"
        started = self._wall_clock()
        deadline = self._monotonic() + self.max_duration_seconds
        if self._cancelled(cancellation):
            return self._result(operation, started, status="cancelled", supported=True,
                                executed=False, summary="Listener audit canceled before collection.")
        psutil = self._psutil_module()
        if psutil is None:
            return self._result(
                operation, started, status="unsupported", supported=False, executed=False,
                summary="Listening-port audit requires psutil; no network activity was attempted.",
            )
        receipt = None
        reuse_age = 1.5
        try:
            if self._psutil is None:
                from angerona.telemetry import sensors

                # Honor cache disabling/shorter operator TTLs, with a hard
                # 1.5-second reuse ceiling for this on-demand advisory audit.
                configured = float(sensors._CACHE_TTL)
                reuse_age = min(1.5, max(0.0, configured)) if math.isfinite(configured) else 0.0
                receipt = sensors.connection_snapshot(max_age=reuse_age)
                connections = receipt.connections[:MAX_CONNECTIONS]
            else:
                # Keep the explicit provider seam independent for embedded
                # callers/tests; it never populates the production sensor cache.
                connections = tuple(islice(psutil.net_connections(kind="inet"), MAX_CONNECTIONS))
        except Exception as exc:
            return self._result(
                operation, started, status="error", supported=True, executed=True,
                summary="The operating system did not permit a passive listener inventory.",
                errors=(f"listener-inventory:{type(exc).__name__}",),
            )
        findings: list[ScanFinding] = []
        listeners = 0
        all_interfaces = 0
        timed_out = self._monotonic() >= deadline
        process_cache: dict[int, str] = {}
        listen_constant = str(getattr(psutil, "CONN_LISTEN", "LISTEN")).casefold()
        for connection in connections:
            if self._cancelled(cancellation):
                break
            if self._monotonic() >= deadline:
                timed_out = True
                break
            row = connection.get if isinstance(connection, Mapping) else lambda key, default=None: getattr(connection, key, default)
            if str(row("status", "")).casefold() not in {"listen", listen_constant}:
                continue
            host, port = self._endpoint(row("laddr", ()))
            if not 0 < port <= 65535:
                continue
            scope = self._bind_scope(host)
            listeners += 1
            if scope == "all-interfaces":
                all_interfaces += 1
            pid = row("pid", None)
            process_name = "unknown"
            if isinstance(pid, int) and pid > 0:
                if pid not in process_cache and len(process_cache) < 128:
                    try:
                        process_cache[pid] = self._safe_process_name(psutil.Process(pid).name())
                    except Exception:
                        process_cache[pid] = "unknown"
                process_name = process_cache.get(pid, "unknown")
            severity = "info"
            title = "Local-only listening service observed"
            if scope != "loopback":
                severity = "high" if port in _HIGH_RISK_PORTS else "medium"
                title = (
                    f"{_HIGH_RISK_PORTS[port]} is reachable beyond loopback"
                    if port in _HIGH_RISK_PORTS else "Listening service is reachable beyond loopback"
                )
            elif port in _DEVELOPMENT_PORTS:
                severity = "low"
                title = "Development-style service is listening locally"
            if severity != "info" and len(findings) < MAX_FINDINGS:
                findings.append(ScanFinding(
                    _finding_id("listener.exposure", port, scope, process_name), severity,
                    "Listening exposure", title,
                    (f"Port: {port}", f"Bind scope: {scope}", f"Process: {process_name}"),
                    (
                        "Confirm the service is expected and fully patched.",
                        "Restrict the bind address and host firewall scope to the minimum required.",
                        "Disable the service if it is unnecessary.",
                    ),
                ))
            if listeners == 1 or listeners % 25 == 0:
                self._notify(
                    progress,
                    ScanProgress("listeners", listeners, MAX_CONNECTIONS, "Passive local inventory"),
                )
        cancelled = self._cancelled(cancellation)
        timed_out = timed_out or self._monotonic() >= deadline
        coverage_complete = True
        source_metrics: dict[str, object] = {}
        source_errors: list[str] = []
        if receipt is not None:
            try:
                collected_at = float(receipt.collected_at)
                if not math.isfinite(collected_at) or collected_at <= 0:
                    raise ValueError("invalid source timestamp")
                age = self._wall_clock() - collected_at
                age_valid = math.isfinite(age) and 0 <= age <= 1.5
            except (TypeError, ValueError, OverflowError):
                collected_at = None
                age, age_valid = None, False
            source_complete = receipt.complete is True and not receipt.error
            coverage_complete = source_complete and age_valid
            source_metrics = {
                "inventory_source": "shared-connection-snapshot",
                "source_complete": source_complete,
                "source_enumerated": receipt.enumerated, "source_skipped": receipt.skipped,
                "source_collected_at": collected_at,
                "source_age_seconds": age if age is not None and math.isfinite(age) else None,
                "source_reuse_limit_seconds": reuse_age,
                "source_age_valid": age_valid,
            }
            if not source_complete:
                source_errors.append("listener-inventory:incomplete-source")
            if not age_valid:
                source_errors.append("listener-inventory:source-age-unverified")
        status = (
            "cancelled" if cancelled else "limited"
            if len(connections) >= MAX_CONNECTIONS or timed_out else
            ("limited" if connections else "error") if not coverage_complete else "completed"
        )
        return self._result(
            operation, started, status=status, supported=True, executed=True,
            summary=(
                ("Partial or unverified listener evidence. " if not coverage_complete else "")
                +
                f"Reviewed {listeners} listening socket(s); {all_interfaces} bind to all interfaces. "
                "No packets were captured or transmitted."
            ),
            findings=findings,
            metrics={
                "listeners_reviewed": listeners,
                "all_interface_listeners": all_interfaces,
                "connections_examined": len(connections),
                "connection_limit": MAX_CONNECTIONS,
                "finding_limit": MAX_FINDINGS,
                "duration_limit_seconds": self.max_duration_seconds,
                "timed_out": timed_out,
                **source_metrics,
            },
            errors=source_errors,
        )

    def summarize_network_posture(
        self,
        *,
        cancellation: ScanCancellationToken | None = None,
        progress: ProgressCallback | None = None,
    ) -> ScanResult:
        """Summarize local interface posture without returning network identifiers."""
        operation = "network_posture_summary"
        started = self._wall_clock()
        psutil = self._psutil_module()
        if psutil is None:
            return self._result(
                operation, started, status="unsupported", supported=False, executed=False,
                summary="Network posture summary requires psutil; no network activity was attempted.",
            )
        try:
            stats = dict(psutil.net_if_stats())
            addresses = dict(psutil.net_if_addrs())
        except Exception as exc:
            return self._result(
                operation, started, status="error", supported=True, executed=True,
                summary="The operating system did not permit local interface inspection.",
                errors=(f"interface-inventory:{type(exc).__name__}",),
            )
        active = 0
        external = 0
        wireless = 0
        global_addresses = 0
        address_count = 0
        limited = len(stats) > MAX_INTERFACES
        deadline = self._monotonic() + self.max_duration_seconds
        timed_out = False
        for index, (name, state) in enumerate(islice(stats.items(), MAX_INTERFACES), start=1):
            if self._cancelled(cancellation):
                break
            if self._monotonic() >= deadline:
                timed_out = True
                break
            if not bool(getattr(state, "isup", False)):
                continue
            active += 1
            low_name = str(name).casefold()
            if any(token in low_name for token in ("wi-fi", "wifi", "wireless", "wlan", "airport")):
                wireless += 1
            interface_non_loopback = False
            for address in islice(addresses.get(name, ()), 16):
                if address_count >= MAX_INTERFACE_ADDRESSES:
                    limited = True
                    break
                family = getattr(address, "family", None)
                if family not in {socket.AF_INET, socket.AF_INET6}:
                    continue
                address_count += 1
                raw = str(getattr(address, "address", "")).split("%", 1)[0]
                try:
                    parsed = ipaddress.ip_address(raw)
                except ValueError:
                    continue
                if not parsed.is_loopback:
                    interface_non_loopback = True
                if parsed.is_global:
                    global_addresses += 1
            if interface_non_loopback:
                external += 1
            self._notify(
                progress,
                ScanProgress("interfaces", index, min(len(stats), MAX_INTERFACES), "Aggregate posture"),
            )
        findings: list[ScanFinding] = []
        if active == 0:
            findings.append(ScanFinding(
                "network.no-active-interface", "low", "Network posture",
                "No active interface was observed",
                ("Active interface count: 0",),
                ("If connectivity is expected, verify adapter state and system network controls.",),
            ))
        if global_addresses:
            findings.append(ScanFinding(
                "network.global-address", "medium", "Network posture",
                "A globally routable local address is present",
                (f"Global address count: {global_addresses}",),
                (
                    "Confirm direct internet addressing is intended.",
                    "Keep the host firewall enabled and expose only required services.",
                ),
            ))
        if wireless:
            findings.append(ScanFinding(
                "network.wireless-limits", "info", "Network posture",
                "Wireless interface is active; encryption cannot be proven from this passive view",
                (f"Active wireless interface count: {wireless}",),
                ("Verify WPA2/WPA3, certificate validation, and router firmware in the trusted network UI.",),
            ))
        cancelled = self._cancelled(cancellation)
        status = "cancelled" if cancelled else "limited" if limited or timed_out else "completed"
        return self._result(
            operation, started, status=status, supported=True, executed=True,
            summary=(
                f"Observed {active} active interface(s), including {external} non-loopback interface(s). "
                "No SSID, MAC address, IP address, packet, or traffic content was retained."
            ),
            findings=findings,
            metrics={
                "interfaces_seen": min(len(stats), MAX_INTERFACES),
                "active_interfaces": active,
                "non_loopback_interfaces": external,
                "active_wireless_interfaces": wireless,
                "global_address_count": global_addresses,
                "interface_limit": MAX_INTERFACES,
                "address_limit": MAX_INTERFACE_ADDRESSES,
                "duration_limit_seconds": self.max_duration_seconds,
                "timed_out": timed_out,
            },
        )

    def _defender_roots(self) -> tuple[Path, ...]:
        if self._trusted_defender_roots is not None:
            return self._trusted_defender_roots
        system_drive = Path(os.environ.get("SystemRoot", r"C:\Windows")).anchor or "C:\\"
        return (
            Path(system_drive) / "Program Files" / "Windows Defender",
            Path(system_drive) / "ProgramData" / "Microsoft" / "Windows Defender",
        )

    def _find_defender_executable(self) -> Path | None:
        roots: list[Path] = []
        for raw_root in self._defender_roots():
            try:
                root = raw_root.resolve(strict=True)
                if not _is_reparse_or_link(root):
                    roots.append(root)
            except (OSError, RuntimeError):
                continue
        candidates: list[Path] = []
        if self._trusted_defender_executable is not None:
            candidates.append(self._trusted_defender_executable)
        for root in roots:
            candidates.append(root / "MpCmdRun.exe")
            platform_dir = root / "Platform"
            try:
                versions = sorted(
                    (
                        item for item in platform_dir.iterdir()
                        if item.is_dir() and not _is_reparse_or_link(item)
                    ),
                    key=lambda item: item.name,
                    reverse=True,
                )[:16]
                candidates.extend(item / "MpCmdRun.exe" for item in versions)
            except OSError:
                pass
        for candidate in candidates[:64]:
            try:
                if candidate.name.casefold() != "mpcmdrun.exe" or _is_reparse_or_link(candidate):
                    continue
                resolved = candidate.resolve(strict=True)
                if not resolved.is_file() or not any(_is_within(resolved, root) for root in roots):
                    continue
                return resolved
            except (OSError, RuntimeError):
                continue
        return None

    def run_microsoft_defender_scan(
        self,
        target: str | os.PathLike[str] | None = None,
        *,
        execute: bool = False,
        quick: bool = False,
        cancellation: ScanCancellationToken | None = None,
        progress: ProgressCallback | None = None,
    ) -> ScanResult:
        """Preview or explicitly run Defender; custom scans disable remediation.

        Microsoft Defender's command-line interface supports
        ``-DisableRemediation`` only for custom (ScanType 3) scans. Quick and
        full scans therefore follow the host's configured Defender threat
        actions, which is stated in both preview and completion results.
        """
        operation = "microsoft_defender_scan"
        started = self._wall_clock()
        if self._platform.casefold() != "windows":
            return self._result(
                operation, started, status="unsupported", supported=False, executed=False,
                summary="Microsoft Defender orchestration is available only on Windows.",
                privacy="No command was run and no data left this host.",
            )
        selected: Path | None = None
        if target is not None:
            try:
                selected = self._validated_local_target(target)
            except ValueError as exc:
                return self._result(
                    operation, started, status="rejected", supported=True, executed=False,
                    summary=str(exc), errors=("invalid-local-scope",),
                )
        executable = self._find_defender_executable()
        if executable is None:
            return self._result(
                operation, started, status="unsupported", supported=False, executed=False,
                summary="A trusted Microsoft Defender command-line executable was not found.",
            )
        scan_type = "3" if selected is not None else "1" if quick else "2"
        argv = [str(executable), "-Scan", "-ScanType", scan_type]
        preview = ["MpCmdRun.exe", "-Scan", "-ScanType", scan_type]
        remediation_disabled = selected is not None
        if remediation_disabled:
            argv.append("-DisableRemediation")
            preview.append("-DisableRemediation")
        if selected is not None:
            argv.extend(["-File", str(selected)])
            preview.extend(["-File", "<selected-local-target>"])
        metrics: dict[str, object] = {
            "mode": "custom" if selected is not None else "quick" if quick else "full",
            "remediation_disabled": remediation_disabled,
            "configured_threat_actions_possible": not remediation_disabled,
            "preview_argv": preview,
            "timeout_seconds": self.defender_timeout_seconds,
            "process_supervision": self._runner is None,
            "live_cancellation": self._runner is None,
        }
        if not execute:
            return self._result(
                operation, started, status="preview", supported=True, executed=False,
                summary=(
                    "Microsoft Defender custom scan is ready. Execution requires an explicit "
                    "confirmation; remediation and quarantine are disabled for this scan."
                    if remediation_disabled else
                    "Microsoft Defender scan is ready. Execution requires an explicit confirmation. "
                    "Quick and full scans may apply the host's configured Defender threat actions."
                ),
                metrics=metrics,
                privacy="The preview contains no selected path, command output, or network data.",
            )
        if self._cancelled(cancellation):
            return self._result(
                operation, started, status="cancelled", supported=True, executed=False,
                summary="Microsoft Defender scan was cancelled before launch.", metrics=metrics,
            )
        self._notify(
            progress,
            ScanProgress("defender_active", 0, 0, "Starting Microsoft Defender scan…"),
        )
        creationflags = int(getattr(subprocess, "CREATE_NO_WINDOW", 0))
        try:
            outcome = "completed"
            stopped = True
            elapsed = 0.0
            if self._runner is not None:
                completed = self._runner(
                    argv,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    timeout=self.defender_timeout_seconds,
                    check=False,
                    creationflags=creationflags,
                )
                return_code = int(completed.returncode)
            else:
                outcome, return_code, elapsed, stopped = self._supervise_defender_process(
                    argv,
                    executable=executable,
                    creationflags=creationflags,
                    cancellation=cancellation,
                    progress=progress,
                )
            metrics.update({
                "exit_code": return_code,
                "duration_seconds": round(elapsed, 2),
                "child_stopped": stopped,
                "output_capture": "disabled",
            })
            if outcome == "cancelled":
                return self._result(
                    operation,
                    started,
                    status="cancelled",
                    supported=True,
                    executed=True,
                    summary=(
                        "Microsoft Defender scan was cancelled and its scan process was stopped."
                        if stopped else
                        "Cancellation was requested, but the Defender process could not be "
                        "confirmed stopped. Review Windows Security."
                    ),
                    metrics=metrics,
                    errors=() if stopped else ("defender-cancel-cleanup-unconfirmed",),
                )
            if outcome == "timeout":
                return self._result(
                    operation,
                    started,
                    status="limited",
                    supported=True,
                    executed=True,
                    summary=(
                        "Microsoft Defender exceeded the Scan Center time limit; its scan "
                        "process was stopped."
                        if stopped else
                        "Microsoft Defender exceeded the Scan Center time limit and could not "
                        "be confirmed stopped. Review Windows Security."
                    ),
                    metrics=metrics,
                    errors=("defender-timeout",),
                )
            success = return_code == 0
            findings = () if success else (
                ScanFinding(
                    "defender.scan-failed", "medium", "Microsoft Defender",
                    "Microsoft Defender did not complete the requested scan",
                    (f"Exit code: {int(return_code or 0)}",),
                    (
                        "Open Windows Security and review Protection history and service health.",
                        "Update Defender signatures, then retry the scan.",
                    ),
                ),
            )
            self._notify(progress, ScanProgress("completed", 1, 1, "Defender scan finished"))
            return self._result(
                operation, started, status="completed" if success else "error",
                supported=True, executed=True,
                summary=(
                    (
                        "Microsoft Defender completed the no-remediation custom scan."
                        if remediation_disabled else
                        "Microsoft Defender completed the scan; configured Defender threat actions "
                        "may have been applied."
                    )
                    if success else "Microsoft Defender returned an error; no remediation was requested."
                ),
                findings=findings, metrics=metrics,
                privacy=(
                    "Defender output capture is disabled; selected paths and command output are not "
                    "returned or retained."
                ),
            )
        except subprocess.TimeoutExpired:
            return self._result(
                operation, started, status="limited", supported=True, executed=True,
                summary=(
                    "Microsoft Defender exceeded the Scan Center time limit; the compatibility "
                    "runner stopped its process."
                ),
                metrics=metrics,
                errors=("defender-timeout",),
            )
        except Exception as exc:
            return self._result(
                operation, started, status="error", supported=True, executed=True,
                summary="Microsoft Defender could not be started through its trusted executable.",
                metrics=metrics, errors=(f"defender-start:{type(exc).__name__}",),
            )

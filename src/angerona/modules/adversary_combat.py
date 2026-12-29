"""Unattended adversary containment with durable, reversible action receipts.

``AdversaryCombat`` is the standing-authority response tier.  It consumes
authenticated local detector events and acts immediately; it never opens an
approval dialog.  The operator chooses the policy once in Settings and can
later change it or undo reversible actions.

Maximum mode intentionally accepts availability risk.  Evidence is still
bound to the exact process, file, executable, or remote address named by the
detector so a response cannot drift onto an unrelated target.
"""
from __future__ import annotations

import copy
import base64
import ipaddress
import hashlib
import hmac
import json
import math
import os
import platform
import queue
import re
import secrets
import stat
import sys
import threading
import time
import uuid
from collections import deque
from contextlib import contextmanager, nullcontext
from dataclasses import asdict, dataclass
from pathlib import Path, PureWindowsPath
from typing import Any, Callable, Iterator

from angerona.core.authorization import AuthorizationDecision, AuthorizationPolicy
from angerona.core.data_paths import data_dir as canonical_data_dir
from angerona.core.eventbus import Event, Severity, is_remote_observe_only
from angerona.core.module_base import BaseModule
from angerona.core.threat import event_disposition

# The UGCAP bootstrap cannot import an ordinary response module before source
# attestation. This immutable policy matches SOAR's protected-process set; its
# equality is checked by the offline integration regression.
_SYSTEM32_NEVER_CONTAIN = frozenset({
    "lsass.exe", "csrss.exe", "smss.exe", "wininit.exe", "winlogon.exe",
    "services.exe", "svchost.exe", "ntoskrnl.exe", "system", "registry",
})

try:
    import psutil
except Exception:  # pragma: no cover - the module still blocks/quarantines
    psutil = None


_TRUE = frozenset({"1", "true", "yes", "on"})
_MODES = frozenset({"contain", "aggressive", "maximum"})
_PROCESS_ACTIONS = frozenset({"suspend", "terminate"})
_WINDOWS_PROCESS_CUSTODY = os.name == "nt"
_SELF_MODULES = frozenset({
    "Adversary Combat",
    "Active Response SOAR",
    "SOAR Automation",
    "Console",
})
_REMOTE_FIELDS = (
    "remote_ip", "destination_ip", "dest_ip", "dst_ip", "ip", "raddr",
)
_PATH_FIELDS = ("path", "artifact_path", "file_path", "exe", "process_path", "image")
_CORRELATION_FIELDS = (
    "correlation_id", "incident_id", "event_id", "run_id", "probe_id",
    "drill_id", "correlation_token",
)
_CRITICAL_ROOT_FILES = frozenset({
    "bootmgr", "bootnxt", "hiberfil.sys", "pagefile.sys", "swapfile.sys",
})
_JOURNAL_VERSION = 1
_JOURNAL_GENESIS = "0" * 64
_JOURNAL_CONTEXT = b"angerona-adversary-combat-journal-v1"
_SIGNED_RECORD_TYPES = frozenset({
    "intent", "commit", "failure", "undo_intent", "undo_commit",
    "undo_failure", "orphan", "recovery_challenge", "operator_disposition",
})
_RECOVERY_AUTHORIZATION_SCOPE = "response/adversary-combat"
_RECOVERY_AUTHORIZATION_MAX_AGE_S = 300.0
_STARTUP_REQUEST_MAX_AGE_S = 30.0
_REOBSERVATION_JOURNAL_WAIT_S = 0.20
_RECOVERY_DISPOSITIONS = frozenset({"confirmed_applied", "confirmed_not_applied"})
_MUTATION_GENERATION = re.compile(r"[0-9a-f]{32}\Z")
_HEX64 = re.compile(r"[0-9a-f]{64}\Z")
_RECOVERY_ANCHOR_SCHEMA = 2
_RECOVERY_ANCHOR_CONTEXT = b"angerona-adversary-combat-recovery-anchor-v1"
_RECOVERY_WITNESS_SCHEMA = 1
_RECOVERY_WITNESS_CONTEXT = b"angerona-adversary-combat-recovery-witness-v1"
_MAX_RECOVERY_ANCHOR_BYTES = 16 * 1024
_MAX_RECOVERY_WITNESS_BYTES = 16 * 1024
_MAX_JOURNAL_BYTES = 32 * 1024 * 1024
_MAX_JOURNAL_LINE_BYTES = 64 * 1024
_MAX_JOURNAL_RECORDS = 32_768
_MAX_JOURNAL_JSON_DEPTH = 16
# An intent may need a commit, orphan, undo intent/terminal, final failure and
# one recovery receipt. Reserve every one of those slots at the admission
# boundary so accounting cannot run out only after the host effect.
_JOURNAL_MUTATION_RESERVE_RECORDS = 8
_JOURNAL_UNDO_RESERVE_RECORDS = 3
_RECOVERY_CHALLENGE_NONCE = re.compile(r"[0-9a-f]{32}\Z")
_RECOVERY_ANCHOR_FIELDS = frozenset({
    "schema", "host_binding", "install_epoch", "challenge_counter",
    "active_action_id", "active_challenge_sequence", "active_challenge_nonce",
    "last_journal_sequence", "last_journal_hmac", "consumed_terminal_sequence",
    "record_hmac",
})
_RECOVERY_WITNESS_FIELDS = frozenset({
    "schema", "host_binding", "authority_fingerprint", "install_epoch",
    "last_journal_sequence", "last_journal_hmac", "anchor_record_hmac",
    "record_hmac",
})
_RECOVERY_CHALLENGE_FIELDS = frozenset({
    "record_type", "action_id", "combat_id", "action", "status",
    "disposition", "reason_digest", "bound_record_hmac",
    "bound_record_sequence", "mutation_generation", "challenge_counter",
    "challenge_nonce", "install_epoch", "issued_at", "journal_version",
    "sequence", "previous_hmac", "record_hmac",
})
_OPERATOR_DISPOSITION_FIELDS = frozenset({
    "record_type", "action_id", "combat_id", "action", "status",
    "disposition", "reason", "reason_digest", "disposed_at",
    "operator_principal", "authorization_request_id",
    "authorization_request_digest", "authorization_policy_hash",
    "authorization_resource", "authorization_decision", "bound_record_hmac",
    "bound_record_sequence", "mutation_generation", "bound_challenge_hmac",
    "bound_challenge_sequence", "bound_challenge_counter",
    "bound_challenge_nonce", "install_epoch", "journal_version", "sequence",
    "previous_hmac", "record_hmac",
})
_JOURNAL_CHAIN_FIELDS = frozenset({
    "journal_version", "sequence", "previous_hmac", "record_hmac",
})
_ACTION_RECORD_FIELDS = frozenset({
    "action_id", "combat_id", "action", "applied_at", "reversible",
    "target", "details", "trigger_module", "trigger_ts", "status",
})
_JOURNAL_FIELDS_BY_TYPE: dict[str, tuple[frozenset[str], frozenset[str]]] = {
    "intent": (
        _JOURNAL_CHAIN_FIELDS | _ACTION_RECORD_FIELDS | {"record_type", "intent_at"},
        _JOURNAL_CHAIN_FIELDS | _ACTION_RECORD_FIELDS | {"record_type", "intent_at"},
    ),
    "commit": (
        _JOURNAL_CHAIN_FIELDS
        | _ACTION_RECORD_FIELDS
        | {"record_type", "committed_at"},
        _JOURNAL_CHAIN_FIELDS
        | _ACTION_RECORD_FIELDS
        | {"record_type", "committed_at"},
    ),
    "failure": (
        _JOURNAL_CHAIN_FIELDS
        | {
            "record_type", "action_id", "combat_id", "action", "failed_at",
            "status", "error",
        },
        _JOURNAL_CHAIN_FIELDS
        | {
            "record_type", "action_id", "combat_id", "action", "failed_at",
            "status", "error",
        },
    ),
    "orphan": (
        _JOURNAL_CHAIN_FIELDS
        | _ACTION_RECORD_FIELDS
        | {"record_type", "orphaned_at", "error", "rollback_state"},
        _JOURNAL_CHAIN_FIELDS
        | _ACTION_RECORD_FIELDS
        | {
            "record_type", "orphaned_at", "error", "rollback_state",
            "mutation_started", "rollback_error",
        },
    ),
    "recovery_challenge": (
        _RECOVERY_CHALLENGE_FIELDS,
        _RECOVERY_CHALLENGE_FIELDS,
    ),
    "operator_disposition": (
        _OPERATOR_DISPOSITION_FIELDS,
        _OPERATOR_DISPOSITION_FIELDS,
    ),
}
_UNDO_RECORD_FIELDS = (
    _JOURNAL_CHAIN_FIELDS
    | {
        "record_type", "undo_id", "undo_of", "action", "phase_at", "status",
        "error", "recovery", "bound_record_hmac",
    }
)
for _undo_record_type in ("undo_intent", "undo_commit", "undo_failure"):
    _JOURNAL_FIELDS_BY_TYPE[_undo_record_type] = (
        _UNDO_RECORD_FIELDS,
        _UNDO_RECORD_FIELDS,
    )
_CONTRACT_ACTIONS = frozenset({
    "block_remote_ip",
    "isolate_program",
    "suspend_process",
    "terminate_process",
    "quarantine_file",
    "isolate_host",
    "activate_honeypots",
})
_CONTRACT_TARGETS = frozenset({
    "path", "pid", "process_create_time", "remote_ips", "host", "deception",
})
_MANAGED_RULE_PATTERNS = {
    "block_remote_ip": re.compile(
        r"\AAngerona-Combat-IP-[0-9a-f]{12}-(?:in|out)\Z"
    ),
    "isolate_program": re.compile(
        r"\AAngerona-Combat-Program-[1-9][0-9]*-[0-9a-f]{8}\Z"
    ),
    "isolate_host": re.compile(
        r"\AAngerona-Combat-Host-[0-9a-f]{10}-(?:in|out)\Z"
    ),
}

_COMBAT_WRITER_LEASES_GUARD = threading.Lock()
_COMBAT_WRITER_LEASES: dict[str, threading.RLock] = {}
_COMBAT_WRITER_LEASE_LOCAL = threading.local()


def _shared_combat_writer_lock(path: Path) -> threading.RLock:
    key = os.path.normcase(str(path.resolve(strict=False)))
    with _COMBAT_WRITER_LEASES_GUARD:
        return _COMBAT_WRITER_LEASES.setdefault(key, threading.RLock())


@contextmanager
def _exclusive_combat_writer_lease(path: Path) -> Iterator[None]:
    """Take one re-entrant process lock plus a non-blocking OS file lease."""
    key = os.path.normcase(str(path.resolve(strict=False)))
    lock = _shared_combat_writer_lock(path)
    if not lock.acquire(blocking=False):
        raise JournalSnapshotBusy("combat journal writer lease is already held")
    depths = getattr(_COMBAT_WRITER_LEASE_LOCAL, "depths", None)
    if depths is None:
        depths = {}
        _COMBAT_WRITER_LEASE_LOCAL.depths = depths
    depth = int(depths.get(key, 0))
    if depth:
        depths[key] = depth + 1
        try:
            yield
        finally:
            depths[key] -= 1
            lock.release()
        return

    descriptor: int | None = None
    windows_locked = False
    posix_locked = False
    try:
        from angerona.core.hardening import ensure_sensitive_parent, key_acl_required

        required = key_acl_required()
        path.parent.mkdir(parents=True, exist_ok=True)
        ensure_sensitive_parent(path, required=required)
        descriptor = os.open(
            path,
            os.O_RDWR
            | os.O_CREAT
            | getattr(os, "O_BINARY", 0)
            | getattr(os, "O_NOFOLLOW", 0),
            0o600,
        )
        info = os.fstat(descriptor)
        attributes = int(getattr(info, "st_file_attributes", 0))
        if (
            not stat.S_ISREG(info.st_mode)
            or int(getattr(info, "st_nlink", 1)) != 1
            or bool(attributes & 0x400)
            or info.st_size > 1
        ):
            raise JournalIntegrityError("combat journal writer lease object is unsafe")
        if info.st_size == 0:
            os.write(descriptor, b"\0")
            os.fsync(descriptor)
        current = os.lstat(path)
        current_attributes = int(getattr(current, "st_file_attributes", 0))
        if (
            not stat.S_ISREG(current.st_mode)
            or stat.S_ISLNK(current.st_mode)
            or bool(current_attributes & 0x400)
            or int(getattr(current, "st_nlink", 1)) != 1
            or current.st_dev != info.st_dev
            or current.st_ino != info.st_ino
        ):
            raise JournalIntegrityError("combat journal writer lease identity changed")
        os.lseek(descriptor, 0, os.SEEK_SET)
        if os.name == "nt":
            import msvcrt

            msvcrt.locking(descriptor, msvcrt.LK_NBLCK, 1)
            windows_locked = True
        else:
            import fcntl

            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
            posix_locked = True
        depths[key] = 1
        yield
    except JournalIntegrityError:
        raise
    except (OSError, ValueError) as exc:
        raise JournalIntegrityError("combat journal writer lease is unavailable") from exc
    finally:
        depths.pop(key, None)
        if descriptor is not None:
            try:
                os.lseek(descriptor, 0, os.SEEK_SET)
                if windows_locked:
                    import msvcrt

                    msvcrt.locking(descriptor, msvcrt.LK_UNLCK, 1)
                elif posix_locked:
                    import fcntl

                    fcntl.flock(descriptor, fcntl.LOCK_UN)
            except OSError:
                pass
            try:
                os.close(descriptor)
            except OSError:
                pass
        lock.release()


class JournalIntegrityError(RuntimeError):
    """The combat journal cannot safely authorize another host mutation."""


class JournalSnapshotBusy(JournalIntegrityError):
    """An in-process journal owner currently holds the exact read boundary."""


class HostMutationHeld(JournalIntegrityError):
    """Current installed authority, response policy or lifecycle is held."""


@dataclass(frozen=True)
class _CanaryMutation:
    """Private original-event binding; never a host Protect authority receipt."""

    event: Event
    signature: str
    lease: Any
    operation: str
    target: str | int
    generation: int
    identity: dict[str, Any]


def _absolute_path(path: Path) -> Path:
    """Return an absolute lexical path without following attacker-controlled links."""
    return Path(os.path.abspath(os.fspath(path)))


class _PinnedFileMove:
    """Pin one regular file and move that exact object without following links.

    Windows holds non-reparse handles for every parent and denies delete/write
    sharing on the source before hashing it.  The rename is then performed on
    the file handle with ``SetFileInformationByHandle``.  POSIX uses no-follow
    ``openat`` traversal, pins the inode, and uses ``renameat2(RENAME_NOREPLACE)``
    where available.  Unsupported platforms fail closed instead of falling
    back to a path-based copy/delete operation.
    """

    def __init__(self, path: Path) -> None:
        self.path = _absolute_path(path)
        self._closed = False
        if os.name == "nt":
            self._impl: Any = _WindowsPinnedFileMove(self.path)
        else:
            self._impl = _PosixPinnedFileMove(self.path)

    @property
    def identity(self) -> str:
        return self._impl.identity

    @property
    def move_strategy(self) -> str:
        return str(getattr(self._impl, "last_move_strategy", "rename"))

    def require_single_link(self) -> int:
        """Prove that the retained object has no executable alias."""
        return int(self._impl.require_single_link())

    def sha256(self) -> str:
        return self._impl.sha256()

    def rename_to(self, destination: Path) -> str:
        return str(self._impl.rename_to(_absolute_path(destination)))

    def crosses_volume(self, destination: Path) -> bool:
        checker = getattr(self._impl, "crosses_volume", None)
        return bool(checker and checker(_absolute_path(destination)))

    def duplicate_custody_descriptor(self) -> int:
        return int(self._impl.duplicate_custody_descriptor())

    def close(self) -> None:
        if not self._closed:
            self._closed = True
            self._impl.close()

    def __enter__(self) -> "_PinnedFileMove":
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()


class _PosixPinnedFileMove:
    """No-follow dirfd implementation used on Linux and compatible POSIX hosts."""

    _RENAME_NOREPLACE = 1

    def __init__(self, path: Path) -> None:
        if not path.is_absolute() or not path.name:
            raise OSError("secure move requires an absolute file path")
        self.path = path
        self._parent_fd = self._open_dir(path.parent, create=False)
        # Do not wait for a writer on a FIFO before we can reject non-files.
        flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NONBLOCK", 0)
        flags |= getattr(os, "O_NOFOLLOW", 0)
        try:
            self._fd = os.open(path.name, flags, dir_fd=self._parent_fd)
            info = os.fstat(self._fd)
        except BaseException:
            self.close()
            raise
        if not stat.S_ISREG(info.st_mode):
            self.close()
            raise OSError("secure move source is not a regular file")
        if hasattr(os, "getuid") and info.st_uid != os.getuid():
            self.close()
            raise OSError("secure move source has a different owner")
        if int(getattr(info, "st_nlink", 0)) != 1:
            self.close()
            raise OSError("secure move source has one or more hard-link aliases")
        self._dev_ino = (int(info.st_dev), int(info.st_ino))
        self.identity = f"posix:{info.st_dev}:{info.st_ino}"
        self._destination_fd: int | None = None
        self._destination_name = ""

    @staticmethod
    def _open_dir(path: Path, *, create: bool) -> int:
        absolute = _absolute_path(path)
        parts = absolute.parts
        if not parts:
            raise OSError("invalid secure directory")
        flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
        flags |= getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
        current = os.open(parts[0], flags)
        try:
            for component in parts[1:]:
                try:
                    child = os.open(component, flags, dir_fd=current)
                except FileNotFoundError:
                    if not create:
                        raise
                    os.mkdir(component, mode=0o700, dir_fd=current)
                    child = os.open(component, flags, dir_fd=current)
                os.close(current)
                current = child
            return current
        except Exception:
            os.close(current)
            raise

    def _source_name_matches(self) -> bool:
        try:
            info = os.stat(
                self.path.name,
                dir_fd=self._parent_fd,
                follow_symlinks=False,
            )
        except OSError:
            return False
        return (int(info.st_dev), int(info.st_ino)) == self._dev_ino

    def duplicate_custody_descriptor(self) -> int:
        """Return a caller-owned, read-only duplicate of this exact inode.

        The duplicate shares its seek position with the original. It retains
        the object across close, but does not exclude other POSIX writers.
        """
        if self._fd is None:
            raise OSError("secure move custody has ended")
        self.require_single_link()
        if self._destination_fd is None and not self._source_name_matches():
            raise OSError("secure move source name no longer identifies pinned file")
        return os.dup(self._fd)

    @classmethod
    def _rename_noreplace(
        cls,
        source_fd: int,
        source_name: str,
        destination_fd: int,
        destination_name: str,
    ) -> None:
        import ctypes

        libc = ctypes.CDLL(None, use_errno=True)
        renameat2 = getattr(libc, "renameat2", None)
        if renameat2 is None:
            raise OSError("renameat2(RENAME_NOREPLACE) is unavailable")
        renameat2.argtypes = [
            ctypes.c_int,
            ctypes.c_char_p,
            ctypes.c_int,
            ctypes.c_char_p,
            ctypes.c_uint,
        ]
        renameat2.restype = ctypes.c_int
        result = renameat2(
            source_fd,
            os.fsencode(source_name),
            destination_fd,
            os.fsencode(destination_name),
            cls._RENAME_NOREPLACE,
        )
        if result != 0:
            error = ctypes.get_errno()
            raise OSError(error, os.strerror(error))

    def sha256(self) -> str:
        digest = hashlib.sha256()
        os.lseek(self._fd, 0, os.SEEK_SET)
        while True:
            chunk = os.read(self._fd, 1024 * 1024)
            if not chunk:
                break
            digest.update(chunk)
        os.lseek(self._fd, 0, os.SEEK_SET)
        return digest.hexdigest()

    def require_single_link(self) -> int:
        info = os.fstat(self._fd)
        if int(getattr(info, "st_nlink", 0)) != 1:
            raise OSError("secure move object has one or more hard-link aliases")
        if self._destination_fd is not None:
            try:
                named = os.stat(
                    self._destination_name,
                    dir_fd=self._destination_fd,
                    follow_symlinks=False,
                )
            except OSError as exc:
                raise OSError("secure move destination name lost custody") from exc
            if (
                (int(named.st_dev), int(named.st_ino)) != self._dev_ino
                or int(getattr(named, "st_nlink", 0)) != 1
            ):
                raise OSError("secure move destination name changed identity")
        return 1

    def rename_to(self, destination: Path) -> str:
        destination_fd = self._open_dir(destination.parent, create=True)
        retained = False
        try:
            self.require_single_link()
            if not self._source_name_matches():
                raise OSError("secure move source name no longer identifies pinned file")
            self._rename_noreplace(
                self._parent_fd,
                self.path.name,
                destination_fd,
                destination.name,
            )
            moved = os.stat(
                destination.name,
                dir_fd=destination_fd,
                follow_symlinks=False,
            )
            if (int(moved.st_dev), int(moved.st_ino)) != self._dev_ino:
                # A forced name swap won the narrow pre-rename race. Restore
                # that object to the source name and never authorize a commit.
                self._rename_noreplace(
                    destination_fd,
                    destination.name,
                    self._parent_fd,
                    self.path.name,
                )
                raise OSError("secure move destination is not the pinned file")
            self.require_single_link()
            if int(getattr(moved, "st_nlink", 0)) != 1:
                raise OSError("secure move destination acquired a hard-link alias")
            self._destination_fd = destination_fd
            self._destination_name = destination.name
            retained = True
            self.last_move_strategy = "rename"
        finally:
            if not retained:
                os.close(destination_fd)
        return self.identity

    def close(self) -> None:
        fd = getattr(self, "_fd", None)
        if fd is not None:
            os.close(fd)
            self._fd = None
        parent_fd = getattr(self, "_parent_fd", None)
        if parent_fd is not None:
            os.close(parent_fd)
            self._parent_fd = None
        destination_fd = getattr(self, "_destination_fd", None)
        if destination_fd is not None:
            os.close(destination_fd)
            self._destination_fd = None


class _WindowsPinnedFileMove:
    """Windows handle-pinned rename implementation (no path-based move)."""

    def __init__(self, path: Path) -> None:
        import ctypes
        from ctypes import wintypes

        self._ctypes = ctypes
        self._wintypes = wintypes
        self.path = path
        self._directory_handles = self._open_directory_chain(path.parent, create=False)
        self._handle = None
        try:
            self._handle = self._create_file(path)
            info = self._file_info(self._handle)
        except Exception:
            self.close()
            raise
        if info.dwFileAttributes & 0x400:  # FILE_ATTRIBUTE_REPARSE_POINT
            self.close()
            raise OSError("secure move source is a reparse point")
        if info.dwFileAttributes & 0x10:  # FILE_ATTRIBUTE_DIRECTORY
            self.close()
            raise OSError("secure move source is not a regular file")
        if int(info.nNumberOfLinks) != 1:
            self.close()
            raise OSError("secure move source has one or more hard-link aliases")
        index = (int(info.nFileIndexHigh) << 32) | int(info.nFileIndexLow)
        self._identity_tuple = (int(info.dwVolumeSerialNumber), index)
        self.identity = f"windows:{info.dwVolumeSerialNumber:08x}:{index:016x}"

    def _kernel32(self):
        kernel32 = self._ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.CreateFileW.argtypes = [
            self._wintypes.LPCWSTR,
            self._wintypes.DWORD,
            self._wintypes.DWORD,
            self._wintypes.LPVOID,
            self._wintypes.DWORD,
            self._wintypes.DWORD,
            self._wintypes.HANDLE,
        ]
        kernel32.CreateFileW.restype = self._wintypes.HANDLE
        kernel32.GetFileInformationByHandle.argtypes = [
            self._wintypes.HANDLE,
            self._wintypes.LPVOID,
        ]
        kernel32.GetFileInformationByHandle.restype = self._wintypes.BOOL
        kernel32.SetFilePointerEx.argtypes = [
            self._wintypes.HANDLE,
            self._ctypes.c_longlong,
            self._ctypes.POINTER(self._ctypes.c_longlong),
            self._wintypes.DWORD,
        ]
        kernel32.SetFilePointerEx.restype = self._wintypes.BOOL
        kernel32.ReadFile.argtypes = [
            self._wintypes.HANDLE,
            self._wintypes.LPVOID,
            self._wintypes.DWORD,
            self._ctypes.POINTER(self._wintypes.DWORD),
            self._wintypes.LPVOID,
        ]
        kernel32.ReadFile.restype = self._wintypes.BOOL
        kernel32.WriteFile.argtypes = [
            self._wintypes.HANDLE,
            self._wintypes.LPCVOID,
            self._wintypes.DWORD,
            self._ctypes.POINTER(self._wintypes.DWORD),
            self._wintypes.LPVOID,
        ]
        kernel32.WriteFile.restype = self._wintypes.BOOL
        kernel32.FlushFileBuffers.argtypes = [self._wintypes.HANDLE]
        kernel32.FlushFileBuffers.restype = self._wintypes.BOOL
        kernel32.SetFileInformationByHandle.argtypes = [
            self._wintypes.HANDLE,
            self._ctypes.c_int,
            self._wintypes.LPVOID,
            self._wintypes.DWORD,
        ]
        kernel32.SetFileInformationByHandle.restype = self._wintypes.BOOL
        kernel32.CloseHandle.argtypes = [self._wintypes.HANDLE]
        kernel32.CloseHandle.restype = self._wintypes.BOOL
        kernel32.GetFinalPathNameByHandleW.argtypes = [
            self._wintypes.HANDLE,
            self._wintypes.LPWSTR,
            self._wintypes.DWORD,
            self._wintypes.DWORD,
        ]
        kernel32.GetFinalPathNameByHandleW.restype = self._wintypes.DWORD
        return kernel32

    def _open_directory_chain(self, path: Path, *, create: bool) -> list[int]:
        handles: list[int] = []
        current = Path(path.anchor)
        parts = path.parts[1:]
        try:
            handles.append(self._create_directory(current))
            for part in parts:
                current /= part
                if create:
                    try:
                        os.mkdir(current)
                    except FileExistsError:
                        pass
                handles.append(self._create_directory(current))
            return handles
        except Exception:
            self._close_handles(handles)
            raise

    def _create_directory(self, path: Path) -> int:
        kernel32 = self._kernel32()
        kernel32.CreateFileW.restype = self._wintypes.HANDLE
        handle = kernel32.CreateFileW(
            str(path),
            0x0001 | 0x0080,  # FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES
            0x0001 | 0x0002,  # share read/write, deliberately deny delete
            None,
            3,
            0x02000000 | 0x00200000,  # BACKUP_SEMANTICS | OPEN_REPARSE_POINT
            None,
        )
        if handle == self._wintypes.HANDLE(-1).value:
            raise self._ctypes.WinError(self._ctypes.get_last_error())
        info = self._file_info(handle)
        if not (info.dwFileAttributes & 0x10) or info.dwFileAttributes & 0x400:
            kernel32.CloseHandle(handle)
            raise OSError(f"secure directory is missing or reparse-backed: {path}")
        return int(handle)

    def _create_file(self, path: Path) -> int:
        kernel32 = self._kernel32()
        kernel32.CreateFileW.restype = self._wintypes.HANDLE
        handle = kernel32.CreateFileW(
            str(path),
            0x80000000 | 0x00010000 | 0x0080,  # READ | DELETE | READ_ATTRIBUTES
            0,  # no sharing: Windows also denies hard-link creation while pinned
            None,
            3,
            0x00200000 | 0x08000000,  # OPEN_REPARSE_POINT | SEQUENTIAL_SCAN
            None,
        )
        if handle == self._wintypes.HANDLE(-1).value:
            raise self._ctypes.WinError(self._ctypes.get_last_error())
        return int(handle)

    def _open_verification_file(self, path: Path) -> int:
        kernel32 = self._kernel32()
        kernel32.CreateFileW.restype = self._wintypes.HANDLE
        handle = kernel32.CreateFileW(
            str(path),
            0x0080,  # FILE_READ_ATTRIBUTES
            0x0001,  # compatible with the pinned source's share-read policy
            None,
            3,
            0x00200000,
            None,
        )
        if handle == self._wintypes.HANDLE(-1).value:
            raise self._ctypes.WinError(self._ctypes.get_last_error())
        return int(handle)

    def _create_destination_file(self, path: Path) -> int:
        """Atomically create one non-reparse destination with no replacement."""
        handle = self._kernel32().CreateFileW(
            str(path),
            0x80000000 | 0x40000000 | 0x00010000 | 0x0080,
            0,  # no sharing: retain exclusive object/link custody while copying
            None,
            1,  # CREATE_NEW
            0x00000080 | 0x08000000,  # NORMAL | SEQUENTIAL_SCAN
            None,
        )
        if handle == self._wintypes.HANDLE(-1).value:
            raise self._ctypes.WinError(self._ctypes.get_last_error())
        return int(handle)

    def _file_info(self, handle: int):
        class ByHandleFileInformation(self._ctypes.Structure):
            _fields_ = [
                ("dwFileAttributes", self._wintypes.DWORD),
                ("ftCreationTime", self._wintypes.FILETIME),
                ("ftLastAccessTime", self._wintypes.FILETIME),
                ("ftLastWriteTime", self._wintypes.FILETIME),
                ("dwVolumeSerialNumber", self._wintypes.DWORD),
                ("nFileSizeHigh", self._wintypes.DWORD),
                ("nFileSizeLow", self._wintypes.DWORD),
                ("nNumberOfLinks", self._wintypes.DWORD),
                ("nFileIndexHigh", self._wintypes.DWORD),
                ("nFileIndexLow", self._wintypes.DWORD),
            ]

        info = ByHandleFileInformation()
        if not self._kernel32().GetFileInformationByHandle(handle, self._ctypes.byref(info)):
            raise self._ctypes.WinError(self._ctypes.get_last_error())
        return info

    def duplicate_custody_descriptor(self) -> int:
        """Retain this exact exclusive file object for an in-process lease."""
        import msvcrt

        kernel32 = self._kernel32()
        kernel32.GetCurrentProcess.argtypes = []
        kernel32.GetCurrentProcess.restype = self._wintypes.HANDLE
        kernel32.DuplicateHandle.argtypes = [
            self._wintypes.HANDLE,
            self._wintypes.HANDLE,
            self._wintypes.HANDLE,
            self._ctypes.POINTER(self._wintypes.HANDLE),
            self._wintypes.DWORD,
            self._wintypes.BOOL,
            self._wintypes.DWORD,
        ]
        kernel32.DuplicateHandle.restype = self._wintypes.BOOL
        process = kernel32.GetCurrentProcess()
        duplicate = self._wintypes.HANDLE()
        if not kernel32.DuplicateHandle(
            process, self._handle, process, self._ctypes.byref(duplicate),
            0, False, 0x00000002,  # DUPLICATE_SAME_ACCESS
        ):
            raise self._ctypes.WinError(self._ctypes.get_last_error())
        try:
            return msvcrt.open_osfhandle(
                int(duplicate.value), os.O_RDONLY | getattr(os, "O_BINARY", 0)
            )
        except Exception:
            kernel32.CloseHandle(duplicate)
            raise

    def _final_path(self, handle: int) -> Path:
        buffer = self._ctypes.create_unicode_buffer(32_768)
        count = self._kernel32().GetFinalPathNameByHandleW(
            handle, buffer, len(buffer), 0
        )
        if not count or count >= len(buffer):
            raise self._ctypes.WinError(self._ctypes.get_last_error())
        value = str(buffer.value)
        if value.casefold().startswith("\\\\?\\unc\\"):
            value = "\\\\" + value[8:]
        elif value.casefold().startswith("\\\\?\\"):
            value = value[4:]
        return _absolute_path(Path(value))

    def _sha256_handle(self, handle: int) -> str:
        kernel32 = self._kernel32()
        position = self._ctypes.c_longlong(0)
        if not kernel32.SetFilePointerEx(handle, 0, self._ctypes.byref(position), 0):
            raise self._ctypes.WinError(self._ctypes.get_last_error())
        digest = hashlib.sha256()
        buffer = self._ctypes.create_string_buffer(1024 * 1024)
        read = self._wintypes.DWORD()
        while True:
            if not kernel32.ReadFile(
                handle,
                buffer,
                len(buffer),
                self._ctypes.byref(read),
                None,
            ):
                raise self._ctypes.WinError(self._ctypes.get_last_error())
            if not read.value:
                break
            digest.update(buffer.raw[:read.value])
        if not kernel32.SetFilePointerEx(handle, 0, self._ctypes.byref(position), 0):
            raise self._ctypes.WinError(self._ctypes.get_last_error())
        return digest.hexdigest()

    def sha256(self) -> str:
        handle = getattr(self, "_moved_handle", None) or self._handle
        digest = self._sha256_handle(handle)
        self._expected_digest = digest
        return digest

    def require_single_link(self) -> int:
        handle = getattr(self, "_moved_handle", None) or self._handle
        info = self._file_info(handle)
        if int(info.nNumberOfLinks) != 1:
            raise OSError("secure move object has one or more hard-link aliases")
        return 1

    @staticmethod
    def _identity_from_info(info: Any) -> tuple[tuple[int, int], str]:
        index = (int(info.nFileIndexHigh) << 32) | int(info.nFileIndexLow)
        serial = int(info.dwVolumeSerialNumber)
        return (serial, index), f"windows:{serial:08x}:{index:016x}"

    def crosses_volume(self, destination: Path) -> bool:
        anchor = self._create_directory(Path(destination.anchor))
        try:
            info = self._file_info(anchor)
            return int(info.dwVolumeSerialNumber) != self._identity_tuple[0]
        finally:
            self._kernel32().CloseHandle(anchor)

    def _rename_same_volume(
        self,
        destination: Path,
        destination_handles: list[int],
    ) -> str:
        del destination_handles  # handles remain live in the caller
        self.require_single_link()
        class FileRenameInfo(self._ctypes.Structure):
            _fields_ = [
                ("ReplaceIfExists", self._wintypes.BOOLEAN),
                ("RootDirectory", self._wintypes.HANDLE),
                ("FileNameLength", self._wintypes.DWORD),
                ("FileName", self._wintypes.WCHAR * 1),
            ]

        encoded = str(destination).encode("utf-16-le")
        size = FileRenameInfo.FileName.offset + len(encoded) + 2
        buffer = self._ctypes.create_string_buffer(size)
        info = self._ctypes.cast(
            buffer,
            self._ctypes.POINTER(FileRenameInfo),
        ).contents
        info.ReplaceIfExists = 0
        info.RootDirectory = None
        info.FileNameLength = len(encoded)
        self._ctypes.memmove(
            self._ctypes.addressof(buffer) + FileRenameInfo.FileName.offset,
            encoded,
            len(encoded),
        )
        if not self._kernel32().SetFileInformationByHandle(
            self._handle,
            3,  # FileRenameInfo
            buffer,
            size,
        ):
            raise self._ctypes.WinError(self._ctypes.get_last_error())
        moved = self._file_info(self._handle)
        identity, identity_text = self._identity_from_info(moved)
        if (
            identity != self._identity_tuple
            or os.path.normcase(str(self._final_path(self._handle)))
            != os.path.normcase(str(destination))
        ):
            raise OSError("secure move destination is not the pinned file")
        if int(moved.nNumberOfLinks) != 1:
            raise OSError("secure move destination acquired a hard-link alias")
        self.require_single_link()
        self.path = destination
        self.last_move_strategy = "rename"
        return identity_text

    def _set_delete_pending(self, handle: int) -> None:
        class FileDispositionInfo(self._ctypes.Structure):
            _fields_ = [("DeleteFile", self._wintypes.BOOLEAN)]

        disposition = FileDispositionInfo(1)
        if not self._kernel32().SetFileInformationByHandle(
            handle,
            4,  # FileDispositionInfo
            self._ctypes.byref(disposition),
            self._ctypes.sizeof(disposition),
        ):
            raise self._ctypes.WinError(self._ctypes.get_last_error())

    def _copy_delete_cross_volume(self, destination: Path) -> str:
        """Copy from the pinned source into CREATE_NEW, then delete by handle."""
        destination_handle: int | None = self._create_destination_file(destination)
        source_deleted = False
        try:
            kernel32 = self._kernel32()
            expected_digest = getattr(self, "_expected_digest", None) or self.sha256()
            source_info = self._file_info(self._handle)
            if int(source_info.nNumberOfLinks) != 1:
                raise OSError("secure cross-volume source has a hard-link alias")
            expected_size = (
                (int(source_info.nFileSizeHigh) << 32)
                | int(source_info.nFileSizeLow)
            )
            position = self._ctypes.c_longlong(0)
            if not kernel32.SetFilePointerEx(
                self._handle, 0, self._ctypes.byref(position), 0
            ):
                raise self._ctypes.WinError(self._ctypes.get_last_error())
            if not kernel32.SetFilePointerEx(
                destination_handle, 0, self._ctypes.byref(position), 0
            ):
                raise self._ctypes.WinError(self._ctypes.get_last_error())

            digest = hashlib.sha256()
            buffer = self._ctypes.create_string_buffer(1024 * 1024)
            read = self._wintypes.DWORD()
            written = self._wintypes.DWORD()
            total = 0
            while True:
                if not kernel32.ReadFile(
                    self._handle,
                    buffer,
                    len(buffer),
                    self._ctypes.byref(read),
                    None,
                ):
                    raise self._ctypes.WinError(self._ctypes.get_last_error())
                if not read.value:
                    break
                if not kernel32.WriteFile(
                    destination_handle,
                    buffer,
                    read.value,
                    self._ctypes.byref(written),
                    None,
                ):
                    raise self._ctypes.WinError(self._ctypes.get_last_error())
                if written.value != read.value:
                    raise OSError("secure cross-volume copy was truncated")
                total += int(read.value)
                if total > expected_size:
                    raise OSError("secure cross-volume source size changed")
                digest.update(buffer.raw[:read.value])
            if total != expected_size or digest.hexdigest() != expected_digest:
                raise OSError("secure cross-volume source verification failed")
            if not kernel32.FlushFileBuffers(destination_handle):
                raise self._ctypes.WinError(self._ctypes.get_last_error())
            destination_info = self._file_info(destination_handle)
            destination_size = (
                (int(destination_info.nFileSizeHigh) << 32)
                | int(destination_info.nFileSizeLow)
            )
            if (
                destination_size != expected_size
                or self._sha256_handle(destination_handle) != expected_digest
                or int(destination_info.nNumberOfLinks) != 1
            ):
                raise OSError("secure cross-volume destination verification failed")

            _identity, identity_text = self._identity_from_info(destination_info)
            # Source removal is performed against the still-pinned source
            # object, never by a path that could have been exchanged.
            self._set_delete_pending(self._handle)
            source_deleted = True
            if int(self._file_info(destination_handle).nNumberOfLinks) != 1:
                raise OSError("secure destination acquired a hard-link alias")
            # Retain the exact copied destination object through the journal
            # terminal. ``sha256`` and ``require_single_link`` now operate on
            # this handle, while the source remains delete-pending by handle.
            self._moved_handle = destination_handle
            destination_handle = None
            self.last_move_strategy = "cross_volume_copy"
            return identity_text
        except Exception:
            if not source_deleted:
                try:
                    self._set_delete_pending(destination_handle)
                except Exception:
                    pass
            raise
        finally:
            if destination_handle:
                self._kernel32().CloseHandle(destination_handle)

    def rename_to(self, destination: Path) -> str:
        destination_handles = self._open_directory_chain(
            destination.parent,
            create=True,
        )
        try:
            try:
                return self._rename_same_volume(destination, destination_handles)
            except OSError as exc:
                if int(getattr(exc, "winerror", 0) or 0) != 17:
                    raise
                return self._copy_delete_cross_volume(destination)
        finally:
            self._close_handles(destination_handles)

    def _close_handles(self, handles: list[int]) -> None:
        kernel32 = self._kernel32()
        for handle in reversed(handles):
            if handle:
                kernel32.CloseHandle(handle)

    def close(self) -> None:
        moved_handle = getattr(self, "_moved_handle", None)
        if moved_handle:
            self._kernel32().CloseHandle(moved_handle)
            self._moved_handle = None
        handle = getattr(self, "_handle", None)
        if handle:
            self._kernel32().CloseHandle(handle)
            self._handle = None
        handles = getattr(self, "_directory_handles", [])
        self._close_handles(handles)
        self._directory_handles = []


def _bool(value: object, default: bool) -> bool:
    if isinstance(value, bool):
        return value
    if value is None:
        return default
    return str(value).strip().casefold() in _TRUE


def _severity(value: object, default: Severity = Severity.LOW) -> Severity:
    text = str(value or default.name).strip().upper()
    try:
        return Severity[text]
    except KeyError:
        return default


@dataclass(frozen=True)
class _BreachCommand:
    request_id: str
    case_id: str
    action: str
    event: Event | None
    automatic: bool
    reviewed_cases: tuple[str, ...] = ()
    # Operator-approved correlated-case commands only. ``case`` is the retained
    # signed lead evidence and ``target`` one exact target copied from it.
    case: Any = None
    target: tuple = ()
    requested_at: float = 0.0

    @property
    def pending_key(self) -> tuple:
        return (self.case_id, self.action, *self.target)


@dataclass(frozen=True)
class CombatPolicy:
    enabled: bool = True
    mode: str = "maximum"
    min_severity: Severity = Severity.LOW
    block_network: bool = True
    quarantine_files: bool = True
    process_action: str = "terminate"
    isolate_host: bool = True
    activate_honeypots: bool = True
    isolation_event_threshold: int = 3
    isolation_window_seconds: float = 30.0


@dataclass(frozen=True)
class CombatAction:
    action_id: str
    combat_id: str
    action: str
    applied_at: float
    reversible: bool
    target: str
    details: dict[str, Any]
    trigger_module: str
    trigger_ts: float
    status: str = "applied"


@dataclass(frozen=True)
class _RetainedProcessCustody:
    action_id: str
    operation: str
    lease: Any
    identity: Any


class _ResponseEventQueue(queue.Queue[Event | _BreachCommand]):
    """Keep short-lived process requests ahead of slower file mutations.

    This remains a bounded queue of events and private breach commands. Urgent
    requests retain arrival order among themselves, and ordinary requests retain their
    arrival order; admission and task accounting use Queue's own condition.
    """

    def __init__(self, maxsize: int) -> None:
        super().__init__(maxsize=maxsize)
        self._urgent_count = 0
        self._urgent_burst = 0
        self._max_urgent_burst = 4

    def put_urgent_nowait(self, event: Event | _BreachCommand) -> None:
        with self.not_full:
            if self.maxsize > 0 and self._qsize() >= self.maxsize:
                raise queue.Full
            self.queue.insert(self._urgent_count, event)
            self._urgent_count += 1
            self.unfinished_tasks += 1
            self.not_empty.notify()

    def _get(self) -> Event | _BreachCommand:
        if self._urgent_count and (
            self._urgent_burst < self._max_urgent_burst
            or self._urgent_count == len(self.queue)
        ):
            self._urgent_count -= 1
            self._urgent_burst = min(
                self._max_urgent_burst, self._urgent_burst + 1,
            )
            event = super()._get()
            if not self.queue:
                self._urgent_burst = 0
            return event
        self._urgent_burst = 0
        if self._urgent_count:
            # Queue's mutex is held by get(). Select the oldest ordinary
            # request without disturbing FIFO order within either lane.
            event = self.queue[self._urgent_count]
            del self.queue[self._urgent_count]
            return event
        return super()._get()


class AdversaryCombat(BaseModule):
    """Execute block/contain/isolate/deceive playbooks without incident prompts."""

    name = "Adversary Combat"
    description = (
        "Unattended maximum-response tier: blocks, contains, quarantines, "
        "isolates, and activates honeypots with undo receipts."
    )
    category = "Response"
    version = "1.14.1"
    supported_platforms = ('windows',)
    capability_mode = 'respond'
    maturity_channel = 'preview'
    platform_requirements = ('Windows process and firewall APIs; administrator rights are required for protected host '
     'mutations',
     'Protected local data/key custody and authenticated action journal are required before '
     'mutation; failures hold response',
     'Armed local EventBus provides event authentication; unarmed test/compatibility bus skips '
     'HMAC verification',
     'Existing policy and exact per-event response contract/identity checks remain the '
     'execution authority',
     'Windows termination retains the exact PID/birth/image handle with a bounded lifetime; '
     'rechecks follow intent and dispatch; no PID fallback')
    capability_inputs = ('local EventBus events with explicit response_authorized and exact typed action/target '
     'contract',
     'current saved/environment standing response policy and event disposition',
     'fresh process/file/firewall target identity and postcondition observations',
     'protected HMAC action journal, secure recovery checkpoint and local witness',
     'separately authorized undo/recovery requests and optional Smart Deception sibling',
     'retained Windows process-handle custody with native birth/image identity and terminal '
     'proof')
    capability_outputs = ('policy-gated exact process suspend/terminate, file quarantine and firewall '
     'block/isolation effects',
     'conditional Smart Deception module activation',
     'HMAC-chained durable intent/commit/failure/undo/recovery receipts with exact '
     'postconditions',
     'response readiness, queue-loss, recovery-required and action-outcome EventBus events')
    capability_permissions = ('event.subscribe',
     'event.emit',
     'process-metadata-read',
     'process-suspend',
     'process-terminate',
     'file-content-read',
     'file-quarantine-and-restore',
     'firewall-policy-read-write',
     'host-network-isolate',
     'sibling-deception-start-stop',
     'protected-journal-and-key-read-write',
     'protected-recovery-checkpoint-read-write')
    high_risk_permissions = ('process-suspend',
     'process-terminate',
     'file-quarantine-and-restore',
     'firewall-policy-read-write',
     'host-network-isolate',
     'sibling-deception-start-stop',
     'protected-journal-and-key-read-write',
     'protected-recovery-checkpoint-read-write')
    data_classes = ('security-finding',
     'process-identity',
     'file-path-and-content-hash',
     'quarantined-artifact-bytes',
     'remote-IP-and-firewall-rule',
     'response-decision-and-receipt',
     'recovery-authorization',
     'local-authentication-key-material')
    egress = 'none'
    retention = ('queue2048/dedup8192 in memory; local HMAC journal max32MiB/32768 records saturates to '
     'held response; plaintext quarantine and recovery state persist until governed '
     'undo/review')
    response_authority = 'typed-response'
    capability_dependencies = ('local EventBus',
     'psutil for process actions',
     'Windows firewall provider',
     'protected local data and secure store',
     'Smart Deception (optional delegated activation)')
    capability_conflicts = ()
    restart_policy = ('bounded-three-attempt-backoff-quarantine; authority/journal holds wait for explicit '
     'recovery')
    loss_behavior = ('queue overflow is counted/reported; stale startup requests discarded; journal saturation '
     'or uncertain mutation opens recovery circuit; no success inferred')
    resource_budget = {'throttle_min': 1.0,
     'throttle_max': 8.0,
     'startup_cycle_timeout_seconds': 30.0,
     'worker_model': 'single-lifecycle-response-worker-with-bounded-2048-event-priority-queue',
     'event_delivery': 'inline-bounded-admission; no historical replay; '
                       'durable-receipt-only-success'}
    settings_schema = {'type': 'object',
     'additionalProperties': False,
     'description': 'Existing Config fields; matching uppercase ANGERONA_ environment '
                    'variables take precedence. Declarations do not authorize execution.',
     'properties': {'adversary_combat_enabled': {'type': 'boolean', 'default': True},
                    'adversary_combat_mode': {'type': 'string',
                                              'enum': ['contain', 'aggressive', 'maximum'],
                                              'default': 'maximum'},
                    'adversary_combat_min_severity': {'type': 'string',
                                                      'enum': ['LOW',
                                                               'MEDIUM',
                                                               'HIGH',
                                                               'CRITICAL'],
                                                      'default': 'LOW'},
                    'adversary_combat_block_network': {'type': 'boolean', 'default': True},
                    'adversary_combat_quarantine_files': {'type': 'boolean', 'default': True},
                    'adversary_combat_process_action': {'type': 'string',
                                                        'enum': ['suspend', 'terminate'],
                                                        'default': 'terminate'},
                    'adversary_combat_isolate_host': {'type': 'boolean', 'default': True},
                    'adversary_combat_activate_honeypots': {'type': 'boolean', 'default': True},
                    'adversary_combat_isolation_threshold': {'type': 'integer',
                                                             'minimum': 1,
                                                             'maximum': 100,
                                                             'default': 3}}}
    enabled_by_default = True

    def __init__(
        self,
        data_root: Path | None = None,
        *,
        rollback_anchor: dict[str, str] | None = None,
    ) -> None:
        super().__init__()
        self._manager = None
        self._explicit_data_root = Path(data_root) if data_root is not None else None
        self._queue: queue.Queue[Event | _BreachCommand] = _ResponseEventQueue(maxsize=2048)
        self._receipt_lock = threading.RLock()
        # EventBus publishers must never wait behind journal fsync, firewall
        # commands or rollback. Admission owns only bounded in-memory state.
        self._admission_lock = threading.Lock()
        self._response_initialized = False
        self._startup_buffering = False
        self._startup_admitted_at: dict[int, float] = {}
        self._admitted_identities: dict[int, str] = {}
        self._file_reobservations_pending: dict[object, tuple[int, object]] = {}
        self._response_counts: dict[str, int] = {}
        self._last_response_decision = "waiting"
        self._breach_results: dict[str, dict[str, Any]] = {}
        self._breach_pending: set[tuple] = set()
        self._host_authority_reason = "Host response authority has not been sampled."
        self._host_authority_verified = False
        self._owned_process_hold_reason = "not-sampled"
        self._owned_process_hold_phase = ""
        self._owned_process_hold_failure_kind = ""
        self._response_dispatch_local = threading.local()
        self._lockdown_policy_reason = ""
        self._seen_order: deque[str] = deque(maxlen=8192)
        self._seen: set[str] = set()
        self._active_events: deque[tuple[float, str]] = deque(maxlen=256)
        self._host_isolated = False
        self._honeypot_started_by_combat = False
        self._dropped_events = 0
        self._blocked_ips: set[str] = set()
        self._blocked_programs: set[str] = set()
        self._journal_key_cache: bytes | None = None
        self._journal_session_local = threading.local()
        self._terminal_commit_local = threading.local()
        self._journal_cache_records: list[dict[str, Any]] | None = None
        self._journal_cache_legacy: tuple[dict[str, Any], ...] = ()
        self._journal_cache_fingerprint: tuple[int, ...] | None = None
        self._journal_cache_tail = b""
        self._journal_cache_authenticator: hmac.HMAC | None = None
        self._journal_cache_graph_authenticator: bytes | None = None
        self._journal_cache_commits: dict[str, dict[str, Any]] = {}
        self._journal_cache_undone: set[str] = set()
        self._journal_saturated = False
        self._rollback_anchor_override = rollback_anchor
        self._process_epoch = secrets.token_hex(16)
        self._recovery_challenges: dict[str, dict[str, Any]] = {}
        self._journal_error = ""
        # A response mutation may never continue after durable accounting or
        # exact rollback has failed.  This in-memory circuit is tripped at the
        # mutation boundary and is also rebuilt from the signed journal on
        # startup.  Read-only evidence collection continues while Combat is
        # disarmed for recovery.
        self._mutation_blocked = False
        self._recovery_required: dict[str, dict[str, Any]] = {}

    def bind_manager(self, manager) -> None:
        self._manager = manager

    @property
    def data_root(self) -> Path:
        if self._explicit_data_root is not None:
            return self._explicit_data_root
        config = getattr(self._manager, "config", None)
        configured = getattr(config, "data_dir", None)
        return Path(configured) if configured is not None else canonical_data_dir()

    @property
    def quarantine_root(self) -> Path:
        return self.data_root / "combat-quarantine"

    @property
    def receipt_path(self) -> Path:
        return self.data_root / "shared_logs" / "adversary_combat_actions.jsonl"

    @property
    def journal_key_path(self) -> Path:
        return self.data_root / "adversary_combat_journal.key"

    @property
    def recovery_witness_path(self) -> Path:
        """Signing-key-bound high-water kept apart from journal/anchor state."""
        return self.data_root / "adversary_combat_recovery_witness.json"

    @property
    def journal_writer_lease_path(self) -> Path:
        """State-root-scoped lease shared by every combat journal owner."""
        return self.data_root / "adversary_combat_journal.writer.lock"

    @contextmanager
    def _journal_writer_lease(self) -> Iterator[None]:
        with _exclusive_combat_writer_lease(self.journal_writer_lease_path):
            yield

    def policy(self) -> CombatPolicy:
        config = getattr(self._manager, "config", None)

        def setting(name: str, default: object) -> object:
            env_name = "ANGERONA_" + name.upper()
            if env_name in os.environ:
                return os.environ[env_name]
            return getattr(config, name.lower(), default) if config is not None else default

        mode = str(setting("ADVERSARY_COMBAT_MODE", "maximum")).strip().casefold()
        if mode not in _MODES:
            mode = "maximum"
        process_action = str(
            setting("ADVERSARY_COMBAT_PROCESS_ACTION", "terminate")
        ).strip().casefold()
        if process_action not in _PROCESS_ACTIONS:
            process_action = "terminate"
        try:
            threshold = max(1, min(100, int(
                setting("ADVERSARY_COMBAT_ISOLATION_THRESHOLD", 3)
            )))
        except (TypeError, ValueError, OverflowError):
            threshold = 3
        return CombatPolicy(
            enabled=_bool(setting("ADVERSARY_COMBAT_ENABLED", True), True),
            mode=mode,
            min_severity=_severity(setting("ADVERSARY_COMBAT_MIN_SEVERITY", "LOW")),
            block_network=_bool(
                setting("ADVERSARY_COMBAT_BLOCK_NETWORK", True), True
            ),
            quarantine_files=_bool(
                setting("ADVERSARY_COMBAT_QUARANTINE_FILES", True), True
            ),
            process_action=process_action,
            isolate_host=_bool(
                setting("ADVERSARY_COMBAT_ISOLATE_HOST", True), True
            ),
            activate_honeypots=_bool(
                setting("ADVERSARY_COMBAT_ACTIVATE_HONEYPOTS", True), True
            ),
            isolation_event_threshold=threshold,
        )

    def self_test(self) -> tuple[bool, str]:
        fixture = {
            "pid": 45001, "process_create_time": 100.25, "response_authorized": True,
            "response_contract": {
                "version": 1, "actions": ["terminate_process"],
                "targets": {"pid": 45001, "process_create_time": 100.25},
            },
        }
        allowed = self._response_actions(Event("Self-test fixture", "Inert contract", Severity.HIGH, details=fixture))
        refused = self._response_actions(Event("Self-test fixture", "Reused PID", Severity.HIGH,
                                               details={**fixture, "process_create_time": 101.25}))
        advisory = self._response_actions(Event("Self-test fixture", "Advisory", Severity.HIGH,
                                                details={**fixture, "response_authorized": False}))
        if allowed != frozenset({"terminate_process"}) or refused is not None or advisory is not None:
            return False, "Response contract fixture failed exact process identity or advisory refusal"
        policy = self.policy()
        snapshot = self.response_snapshot()
        ok = snapshot["ready"]
        state = "armed" if ok else snapshot["state"]
        detail = (
            f"{policy.mode.upper()} {state}; {policy.min_severity.label}+; "
            f"process={policy.process_action}; queue drops={self._dropped_events}"
        )
        if not ok:
            detail += f"; {snapshot['reason']}"
        return ok, f"{detail}; inert contract binding and refusal passed"

    def response_snapshot(self) -> dict[str, Any]:
        """Read worker readiness without touching keys, journals or the host.

        This is diagnostic state, never an authorization receipt. The mutation
        boundary continues to validate evidence, policy and journal custody.
        """
        policy = self.policy()
        if self._mutation_blocked:
            state = "RECOVERY REQUIRED"
            reason = self._journal_error or "An earlier response needs verified recovery."
        elif self._journal_saturated:
            state = "JOURNAL FULL"
            reason = "The action journal cannot reserve a complete response receipt."
        elif self.status != "running" or self.stopping:
            state = f"status={self.status}"
            reason = "The response worker is stopped or restarting."
        elif not policy.enabled:
            state = "DISABLED"
            reason = "Automatic response is disabled in the saved policy."
        elif not self._response_initialized:
            state = "STARTING"
            reason = "The worker has not completed journal reconciliation."
        elif not self._host_authority_verified:
            state = "AUTHORITY HELD"
            reason = self._host_authority_reason
        elif self._queue.full():
            state = "QUEUE FULL"
            reason = "The response queue is full; new requests cannot be admitted."
        else:
            state = "ARMED"
            reason = "Waiting for authenticated evidence with an exact response contract."
        with self._admission_lock:
            counts = dict(self._response_counts)
            last_decision = self._last_response_decision
            # Register, actual child put/ack, and terminal removal use this same
            # admission -> queue order. A deferred producer cannot appear quiet
            # in the gap between the old task retiring and its fresh child.
            producer_pending = len(self._file_reobservations_pending)
            with self._queue.all_tasks_done:
                queue_pending = int(self._queue.unfinished_tasks) + producer_pending
        return {
            "ready": state == "ARMED",
            "policy_armed": policy.enabled,
            "host_authority_verified": self._host_authority_verified,
            "owned_process_hold_reason": self._owned_process_hold_reason,
            "owned_process_hold_phase": self._owned_process_hold_phase,
            "owned_process_hold_failure_kind": self._owned_process_hold_failure_kind,
            "producer_proof_coverage": "native-hash-strict; existing-verifiers-rechecked; legacy-unmigrated",
            "canary_ready": (state in {"ARMED", "AUTHORITY HELD"} and not self._queue.full()
                             and not self.generation_stop_event().is_set()),
            "state": state,
            "reason": " ".join(str(reason).split())[:500],
            "queue_depth": self._queue.qsize(),
            "queue_pending": queue_pending,
            "producer_pending": producer_pending,
            "queue_capacity": self._queue.maxsize,
            "queue_drops": self._dropped_events,
            "counts": counts,
            "last_decision": last_decision,
        }

    def _response_decision(self, reason: str) -> None:
        # Callers supply fixed reason codes, never event text or target data.
        with self._admission_lock:
            self._response_counts[reason] = self._response_counts.get(reason, 0) + 1
            self._last_response_decision = reason

    def request_breach_action(self, event: Event | None, case_id: str, action: str,
                              request_id: str, *, automatic: bool = False,
                              reviewed_cases: tuple[str, ...] = (),
                              case: Any = None, target: tuple = ()) -> bool:
        """Admit a narrow command to this worker, never to a parallel engine.

        ``case``/``target`` carry an operator-approved correlated-case request:
        the retained signed leads and one exact target copied from them. Such
        a request is never automatic and is verified again at execution.
        """
        from angerona.core.breach_state import verified_breach
        correlated = case is not None
        if (type(action) is not str
                or action not in ({"isolate", "kill", "quarantine"} if correlated
                                  else {"isolate", "kill", "lift_lockdown"})
                or type(target) is not tuple or (target and not correlated)
                or type(case_id) is not str or not re.fullmatch(r"[0-9a-f]{32}", case_id)
                or type(request_id) is not str or not re.fullmatch(r"[0-9a-f]{32}", request_id)
                or type(automatic) is not bool or self.status != "running"
                or type(reviewed_cases) is not tuple or len(reviewed_cases) > 32
                or any(type(value) is not str or not re.fullmatch(r"[0-9a-f]{32}", value) for value in reviewed_cases)
                or self.stopping or not self._response_initialized):
            return False
        proof = None
        if correlated:
            # Explicit operator requests only: no automatic or batched form.
            if event is not None or automatic is not False or reviewed_cases:
                return False
            case_proof = self._case_command_proof(case, case_id, action, target)
            if case_proof is None:
                return False
            command = _BreachCommand(request_id, case_id, action, None, False, (),
                                     case=case_proof.case, target=target, requested_at=time.time())
        else:
            if action != "lift_lockdown":
                proof = verified_breach(event, self._bus, getattr(self._manager, "modules", {}))
                if proof is None or proof.case_id != case_id:
                    return False
            command = _BreachCommand(request_id, case_id, action, proof.event if proof else None, automatic, reviewed_cases)
        with self._admission_lock:
            if self.stopping or self.status != "running" or not self._response_initialized:
                return False
            key = command.pending_key
            if key in self._breach_pending or len(self._breach_pending) >= 16:
                return False
            if len(self._breach_results) >= 64:
                finished = next((key for key, value in self._breach_results.items()
                                 if value.get("state") != "queued"), None)
                if finished is None:
                    return False
                self._breach_results.pop(finished)
            self._breach_pending.add(key)
            self._breach_results[request_id] = {"state": "queued", "message": "Response queued; native completion is pending."}
            try:
                if isinstance(self._queue, _ResponseEventQueue):
                    self._queue.put_urgent_nowait(command)
                else:
                    self._queue.put_nowait(command)
            except queue.Full:
                self._breach_pending.discard(key)
                self._breach_results.pop(request_id, None)
                return False
        return True

    def breach_action_result(self, request_id: str) -> dict[str, Any]:
        with self._admission_lock:
            return copy.deepcopy(self._breach_results.get(request_id, {}))

    def _finish_breach_command(self, command: _BreachCommand, state: str,
                               message: str, **metadata) -> None:
        with self._admission_lock:
            self._breach_pending.discard(command.pending_key)
            self._breach_results[command.request_id] = dict(
                state=state, message=message, **metadata)

    def _case_command_proof(self, case: Any, case_id: str, action: str, target: tuple):
        """Re-verify correlated evidence and that ``target`` is one of its own."""
        from angerona.core.incidents import verify_case
        proof = verify_case(case, self._bus, getattr(self._manager, "modules", {}))
        if proof is None or proof.case_id != case_id or type(target) is not tuple:
            return None
        targets = proof.case.targets
        if action == "isolate":
            admitted = target == () and "isolate_host" in proof.authorized_actions
        elif action == "kill":
            admitted = (len(target) == 2 and type(target[0]) is int and type(target[1]) is float
                        and any(row[0] == target[0] and row[1] == target[1] for row in targets.processes))
        elif action == "quarantine":
            admitted = (len(target) == 2 and all(type(value) is str for value in target)
                        and target in targets.files)
        else:
            admitted = False
        return proof if admitted else None

    def _case_request_event(self, command: _BreachCommand) -> Event | None:
        """Sign one operator-approved case request as this worker's own record.

        Correlated leads may be older than the 30 second automatic-response
        window, so they are never handed to a mutation as its response event.
        The operator's request is instead recorded as a new bus-signed event
        stamped with the request's admission time and carrying one exact typed
        contract. Every existing freshness check then bounds the time from the
        operator's request to the host effect, and every existing identity
        check (live PID birth time, native custody, observed file hash,
        firewall scope read-back) still decides whether anything happens.
        Combat ignores its own events at admission, so this record can never
        re-enter the standing automatic queue.
        """
        from angerona.core.response_contract import authorize_response
        bus = self._bus
        if bus is None or not getattr(bus, "integrity_enabled", False):
            return None
        if command.action == "kill":
            pid, born = command.target
            response = authorize_response(("terminate_process",), pid=pid, process_create_time=born)
            subject = {"pid": pid, "process_create_time": born}
            label = f"terminate_process pid {pid}"
        elif command.action == "quarantine":
            path, digest = command.target
            response = authorize_response(("quarantine_file",), path=path)
            subject = {"path": path, "observed_content_sha256": digest}
            label = "quarantine_file by observed SHA-256"
        elif command.action == "isolate":
            response = authorize_response(("isolate_host",), local_host=True)
            subject = {}
            label = "isolate_host"
        else:
            return None
        if not response:
            return None
        request = Event(self.name,
            f"Operator-approved case response request: {label} (case {command.case_id}).",
            Severity.HIGH, command.requested_at,
            {"operator_approved": True, "breach_case_id": command.case_id,
             "case_request_id": command.request_id,
             "detector_policy": "operator-approved-correlated-case", **subject, **response})
        captured: list[Event] = []

        def capture(candidate: Event) -> None:
            details = candidate.details if isinstance(candidate.details, dict) else {}
            if (candidate.module == self.name and candidate.ts == command.requested_at
                    and details.get("case_request_id") == command.request_id):
                captured.append(candidate)

        bus.subscribe(capture)
        try:
            self.publish_event(request)
        finally:
            bus.unsubscribe(capture)
        signed = captured[0] if len(captured) == 1 else None
        if (signed is None or not (signed.hmac_sig or signed.mesh_sig)
                or signed.details != request.details or bus.verify(signed) is not True):
            return None
        return signed

    @staticmethod
    def _case_process_running(target: tuple) -> bool:
        """Read-only: is this exact process generation still present?"""
        if psutil is None:
            return True     # Unknown; the transaction's own checks still decide.
        try:
            return abs(float(psutil.Process(target[0]).create_time()) - target[1]) <= 0.001
        except psutil.NoSuchProcess:
            return False
        except Exception:
            return True

    def receipt_labels(self, action_ids) -> dict[str, str]:
        """Short operator labels (``A-0001``) for verified committed receipts.

        The number is the receipt's position among the signed commit records
        in journal ``sequence`` order. The journal is append-only, so a label
        never changes; the ``act-…`` id remains the authoritative identity.
        """
        wanted = {str(value) for value in action_ids}
        commits = sorted(
            (record for record in self.list_actions(limit=None)
             if record.get("integrity_status") == "verified"
             and record.get("record_type") == "commit" and type(record.get("sequence")) is int),
            key=lambda record: record["sequence"])
        return {str(record["action_id"]): f"A-{ordinal:04d}"
                for ordinal, record in enumerate(commits, 1)
                if str(record.get("action_id")) in wanted}

    def _breach_is_lifted(self, case_id: str) -> bool:
        values = getattr(getattr(self._manager, "config", None), "breach_lifted_cases", ())
        return type(values) in (list, tuple) and case_id in values

    def _record_breach_lift(self, case_ids: list[str]) -> None:
        config = getattr(self._manager, "config", None)
        existing = getattr(config, "breach_lifted_cases", ())
        values = [value for value in existing if type(value) is str and re.fullmatch(r"[0-9a-f]{32}", value)] if type(existing) in (list, tuple) else []
        config.breach_lifted_cases = list(dict.fromkeys([*values, *case_ids]))[-32:]
        saver = getattr(config, "save", None)
        if callable(saver):
            saver()

    def _execute_breach_command(self, command: _BreachCommand) -> None:
        from angerona.core.breach_state import protect_authority, verified_breach
        lifting = command.action == "lift_lockdown"
        if (self.stopping or not self._response_initialized
                or (not lifting and (self._mutation_blocked or self._journal_saturated or not self.policy().enabled))):
            self._finish_breach_command(command, "held", "Response policy, lifecycle or journal custody is unavailable.")
            return
        authorized, reason = protect_authority()
        if not authorized:
            self._finish_breach_command(command, "held", reason)
            return
        correlated = command.case is not None
        response_event = command.event
        if correlated:
            # Operator-approved correlated case: authority was checked above.
            # Verify the signed leads and the exact target again, then bind the
            # request to a current signed record for the existing transactions.
            proof = self._case_command_proof(command.case, command.case_id, command.action, command.target)
            if proof is None or command.automatic:
                self._finish_breach_command(command, "held", "Correlated case evidence, producer registration or the exact target no longer verifies.")
                return
            response_event = self._case_request_event(command)
            if response_event is None:
                self._finish_breach_command(command, "held", "The operator request could not be bound to a current signed record; nothing was changed.")
                return
        else:
            proof = None if lifting else verified_breach(command.event, self._bus, getattr(self._manager, "modules", {}))
        if not lifting and (proof is None or proof.case_id != command.case_id):
            self._finish_breach_command(command, "held", "Native evidence, freshness or exact target verification failed.")
            return
        try:
            if command.action == "lift_lockdown":
                records = [record for record in self.list_actions(limit=512)
                           if record.get("action") == "isolate_host" and not record.get("undone")
                           and record.get("status") in {"applied", "recovery_required"}
                           and record.get("integrity_status") == "verified"]
                if not records or not any((record.get("details") or {}).get("breach_case_id") == command.case_id for record in records):
                    self._finish_breach_command(command, "held", "No verified applied host lockdown receipt is available.")
                    return
                lifted = [command.case_id, *command.reviewed_cases]
                for record in records:
                    result = self.undo_action(str(record["action_id"]))
                    if result.get("ok") is not True:
                        self._finish_breach_command(command, "unknown", "Managed lockdown removal did not verify; remaining restrictions need review.")
                        return
                    recorded_case = (record.get("details") or {}).get("breach_case_id")
                    if type(recorded_case) is str and re.fullmatch(r"[0-9a-f]{32}", recorded_case):
                        lifted.append(recorded_case)
                try:
                    self._record_breach_lift(lifted)
                    preference_note = ""
                except Exception:
                    preference_note = " The durable suppression preference could not be saved; review before restarting."
                self._finish_breach_command(command, "lifted", "Verified managed lockdown rules were removed; existing firewall policy was preserved." + preference_note)
            elif command.action == "isolate":
                cfg = getattr(self._manager, "config", None)
                if ("isolate_host" not in proof.authorized_actions or not self.policy().isolate_host
                        or (command.automatic and (getattr(cfg, "breach_auto_isolate_enabled", True) is not True
                                                  or self._breach_is_lifted(command.case_id)))):
                    self._finish_breach_command(command, "held", "This case has no enabled detector-authorized host-isolation policy, or the operator lifted it.")
                    return
                if self._host_isolated:
                    self._finish_breach_command(command, "held", "An existing host restriction needs its own verified receipt review.")
                    return
                action = self._isolate_host(response_event, f"combat-{uuid.uuid4().hex[:12]}",
                                            breach_case_id=command.case_id, verify_scope=True,
                                            operator_relock=not command.automatic,
                                            case_proof=proof if correlated else None)
                if action is None or action.details.get("lockdown_scope_verified") is not True:
                    self._finish_breach_command(command, "unknown" if self._mutation_blocked else "held",
                        self._lockdown_policy_reason or "All-interface host isolation could not be verified; review response receipts.")
                    return
                # A manual re-isolation deliberately revokes this case's prior
                # suppression preference; it does not change another case.
                if not command.automatic:
                    values = getattr(cfg, "breach_lifted_cases", [])
                    cfg.breach_lifted_cases = [value for value in values if value != command.case_id]
                    saver = getattr(cfg, "save", None)
                    if callable(saver):
                        try:
                            saver()
                        except Exception:
                            self._finish_breach_command(command, "applied", "Lockdown scope and receipt verified, but durable preference revocation requires review.", scope_verified=True, action_id=action.action_id)
                            return
                self._finish_breach_command(command, "applied", "All-interface inbound/outbound block rules and their managed receipt verified.",
                                            scope_verified=True, action_id=action.action_id)
            elif command.action == "kill":
                if "terminate_process" not in proof.authorized_actions:
                    self._finish_breach_command(command, "held", "The native detector did not authorize exact-generation process termination.")
                    return
                from dataclasses import replace
                baseline_policy = self.policy()
                policy = replace(baseline_policy, mode="maximum", process_action="terminate",
                                 block_network=False, quarantine_files=False, isolate_host=False,
                                 activate_honeypots=False)
                if correlated and not self._case_process_running(command.target):
                    self._finish_breach_command(command, "absent", "The exact process generation is no longer running; nothing was terminated.")
                    return
                actions = self._act_on_process(response_event.details.get("pid"), policy, response_event,
                                               f"combat-{uuid.uuid4().hex[:12]}",
                                               allowed_actions=frozenset({"terminate_process"}),
                                               expected_policy=baseline_policy) or []
                receipt = next((action for action in actions
                                if action.action == "terminate_process" and action.status == "applied"
                                and action.details.get("postcondition_verified") is True), None)
                if receipt is not None:
                    self._finish_breach_command(command, "applied", "Exact native process retirement verified.",
                                                action_id=receipt.action_id)
                else:
                    self._finish_breach_command(command, "held", "Exact process identity, policy or retirement could not verify.")
            elif command.action == "quarantine":
                if not correlated or "quarantine_file" not in proof.authorized_actions:
                    self._finish_breach_command(command, "held", "No exact observed file target is bound to this case.")
                    return
                if self.policy().quarantine_files is not True:
                    self._finish_breach_command(command, "held", "File quarantine is disabled in the saved response policy.")
                    return
                path, digest = command.target
                # The existing transaction refuses unless the pinned file's
                # SHA-256 equals the observed digest carried by the request.
                receipt = self._quarantine_file(path, response_event, f"combat-{uuid.uuid4().hex[:12]}")
                if (receipt is not None and receipt.status == "applied"
                        and receipt.details.get("postcondition_verified") is True
                        and receipt.details.get("sha256") == digest):
                    self._finish_breach_command(command, "applied", "Exact observed-hash file quarantine verified; Undo restores it from this receipt.",
                                                action_id=receipt.action_id, undo_available=True)
                elif self._mutation_blocked:
                    self._finish_breach_command(command, "unknown", "File quarantine did not verify; review response receipts.")
                else:
                    try:
                        present = os.path.lexists(path)
                    except (OSError, ValueError):
                        present = True
                    self._finish_breach_command(command, "held" if present else "absent",
                        "The file no longer matches its observed SHA-256, is protected, or quarantine could not verify; nothing was moved."
                        if present else "The observed file is no longer at this path; nothing was moved.")
        except Exception as error:
            self._finish_breach_command(command, "unknown", f"Response or durable operator preference requires review ({type(error).__name__}).")

    def response_ready(self) -> bool:
        """Check worker/journal capacity; this grants no host mutation authority."""
        if not (
            self.status == "running"
            and self._response_initialized
            and self.policy().enabled
            and not self._mutation_blocked
            and not self._journal_saturated
        ):
            return False
        try:
            with self._receipt_lock:
                with self._journal_writer_lease():
                    with self._pinned_journal_session(create=True):
                        return self._journal_has_capacity(
                            _JOURNAL_MUTATION_RESERVE_RECORDS
                        )
        except (JournalIntegrityError, OSError, RuntimeError, ValueError):
            return False

    def run(self) -> None:
        self._response_initialized = False
        if self._bus is None:
            self.set_health(0, "event bus unavailable")
            return
        # Subscribe before journal I/O so detectors starting alongside Combat
        # cannot lose their first exact contracts. This only admits new events;
        # historical EventBus records are deliberately never replayed.
        bus = self._bus
        stop = self.generation_stop_event()
        # Overflow diagnostics publish inline and may re-enter this callback.
        admission_lock = threading.RLock()
        admission_open = True
        self._startup_buffering = True

        def submit_current(event: Event) -> None:
            with admission_lock:
                if admission_open and not stop.is_set():
                    self._submit(event)

        def close_admission() -> None:
            nonlocal admission_open
            with admission_lock:
                admission_open = False
                self._startup_buffering = False
                while not self._queue.empty():
                    try:
                        discarded = self._queue.get_nowait()
                    except queue.Empty:
                        break
                    else:
                        self._queue.task_done()
                        self._forget_unhandled_submission(discarded)
                        self._response_decision("generation_discarded")
                self._startup_admitted_at.clear()
                self._admitted_identities.clear()
            bus.unsubscribe(submit_current)

        bus.subscribe(submit_current)
        try:
            self._run_response_generation(stop, admission_lock, close_admission)
        finally:
            close_admission()
            self._response_initialized = False

    def _reconcile_startup_once(self) -> bool:
        """Permit one narrowly proven no-effect checkpoint repair at startup."""
        if self._reconcile_state():
            return True
        original_error = self._journal_error
        if (
            not self.policy().enabled
            or original_error != (
                "combat journal rollback or incomplete anchor transaction detected"
            )
            or self.stopping
        ):
            return False
        try:
            from angerona.core.combat_checkpoint_recovery import recover_drill_checkpoint

            def require_active_startup() -> None:
                if self.stopping or not self.policy().enabled:
                    raise RuntimeError("response startup is no longer armed")

            report = recover_drill_checkpoint(self, before_commit=require_active_startup)
            if report.get("recovered") is True and not self.stopping:
                # The helper never re-arms authority. Normal strict reconciliation
                # must independently validate the advanced checkpoint and journal.
                reconciled = self._reconcile_state()
                if reconciled:
                    self.emit(
                        "Adversary Combat repaired a proven no-effect drill "
                        "checkpoint and verified its action journal. No host "
                        "containment was performed by this accounting repair.",
                        Severity.INFO, disposition="health",
                        response_authorized=False,
                        event_type="combat_startup_checkpoint_recovered",
                    )
                return reconciled
        except Exception:
            pass
        self._journal_error = original_error
        return False

    def _run_response_generation(self, stop, admission_lock, close_admission) -> None:
        if not self._reconcile_startup_once():
            close_admission()
            self._mutation_blocked = True
            self.set_health(0, f"RECOVERY REQUIRED — {self._journal_error or 'journal unavailable'}")
            recovery_error = " ".join(
                (self._journal_error or "journal unavailable").split()
            )[:500]
            self.emit(
                "Adversary Combat refused to arm: action journal integrity failed. "
                f"{recovery_error}",
                Severity.CRITICAL,
                disposition="health",
                response_authorized=False,
                recovery_error=recovery_error,
            )
            # A failed authority prerequisite is a blocked capability, not a
            # crashed worker. Keep the original diagnosis and wait interruptibly
            # for shutdown/operator repair instead of triggering restart storms.
            while not stop.is_set():
                self.sleep(30.0)
            return
        if stop.is_set():
            return
        # This runs on the response worker after ordinary journal readiness,
        # never on the GUI. Publish Source/installed authority honestly before
        # the first memory-only ready snapshot can be observed.
        try:
            from angerona.core.breach_state import protect_authority
            authorized, authority_reason = protect_authority()
        except Exception:
            authorized, authority_reason = False, "Host response authority could not be verified."
        with self._admission_lock:
            self._host_authority_verified = authorized is True
            self._host_authority_reason = "" if authorized is True else str(authority_reason)[:500]
        with admission_lock:
            self._startup_buffering = False
            self._response_initialized = True
        policy = self.policy()
        if stop.is_set():
            return
        if policy.enabled and policy.activate_honeypots and not self._mutation_blocked:
            self._ensure_honeypots()
        if self._mutation_blocked or self._journal_saturated:
            # Keep evidence collection online, but never overwrite the recovery
            # circuit's red health state or imply mutation authority was restored.
            self.set_health(0, "RECOVERY REQUIRED — Combat mutation circuit open")
        elif policy.enabled and self._host_authority_reason:
            self.set_health(100, "host response held; practice canaries eligible")
            self.emit(
                "Adversary Combat host response is held. Only issuer-enrolled "
                "practice controls can qualify through fresh exact canary checks.",
                Severity.INFO, disposition="health", response_authorized=False,
            )
        elif policy.enabled:
            self.set_health(100, "standing authority armed")
            self.emit(
                "Adversary Combat online — standing authority is ARMED. Detector "
                "evidence is acted on automatically without per-incident approval.",
                Severity.INFO,
                action_policy=policy.mode,
                minimum_severity=policy.min_severity.name,
            )
        else:
            self.set_health(100, "automatic response disabled by policy")
        # Queue.get wakes immediately on arrival. A one-second idle wait cuts
        # empty wakeups without adding response latency, and each completed
        # wait/work cycle renews the watchdog's bounded liveness deadline.
        self.mark_cycle_complete(interval_seconds=1.0)
        expiry_reported = False
        try:
            while not stop.is_set():
                try:
                    event = self._queue.get(timeout=1.0)
                except queue.Empty:
                    self.mark_cycle_complete(interval_seconds=1.0)
                    continue
                try:
                    if type(event) is _BreachCommand:
                        if stop.is_set():
                            self._forget_unhandled_submission(event)
                            return
                        self._execute_breach_command(event)
                        self.mark_cycle_complete(interval_seconds=1.0)
                        continue
                    if stop.is_set():
                        self._forget_unhandled_submission(event)
                        self._response_decision("generation_discarded")
                        return
                    with self._admission_lock:
                        admitted_at = self._startup_admitted_at.pop(id(event), None)
                    if (
                        admitted_at is not None
                        and (
                            time.monotonic() - admitted_at > _STARTUP_REQUEST_MAX_AGE_S
                            or not isinstance(event.ts, (int, float))
                            or not math.isfinite(event.ts)
                            or not -1.0 <= time.time() - event.ts <= _STARTUP_REQUEST_MAX_AGE_S
                        )
                    ):
                        self._forget_unhandled_submission(event)
                        self._response_decision("startup_expired")
                        if not expiry_reported:
                            expiry_reported = True
                            self.emit(
                                "Adversary Combat discarded startup requests older "
                                "than 30 seconds; fresh detector evidence is required.",
                                Severity.MEDIUM, disposition="health",
                                response_authorized=False,
                            )
                        continue
                    if admitted_at is None and self._maybe_reobserve_queued_file(event):
                        with self._admission_lock:
                            self._admitted_identities.pop(id(event), None)
                        self._response_decision("file_reobservation_root_consumed")
                        self.mark_cycle_complete(interval_seconds=1.0)
                        continue
                    with self._admission_lock:
                        self._admitted_identities.pop(id(event), None)
                    self._handle(event)
                    self.mark_cycle_complete(interval_seconds=1.0)
                finally:
                    self._queue.task_done()
        finally:
            self._response_initialized = False

    @classmethod
    def _time_sensitive_process_request(cls, event: Event) -> bool:
        """Classify a signed exact-birth process contract without host I/O.

        A short-lived process may exit while durable file moves ahead of it
        fsync. This changes only scheduling; the worker still revalidates the
        full contract, producer receipt, PID birth identity and live target.
        """
        details = event.details if isinstance(event.details, dict) else {}
        contract = details.get("response_contract")
        if (
            not isinstance(contract, dict)
            or set(contract) != {"version", "actions", "targets"}
            or type(contract.get("version")) is not int
            or contract["version"] != 1
        ):
            return False
        actions = contract.get("actions")
        targets = contract.get("targets")
        if (
            not isinstance(actions, list)
            or not actions
            or len(actions) > len(_CONTRACT_ACTIONS)
            or not all(isinstance(action, str) for action in actions)
            or len(set(actions)) != len(actions)
            or not set(actions).issubset(_CONTRACT_ACTIONS)
            or not set(actions).issubset({
                "isolate_program", "suspend_process", "terminate_process",
            })
            or not isinstance(targets, dict)
            or not any(
                isinstance(action, str)
                and action in {
                    "isolate_program", "suspend_process", "terminate_process",
                }
                for action in actions
            )
            or type(details.get("pid")) is not int
            or details["pid"] <= 0
            or type(targets.get("pid")) is not int
            or targets["pid"] != details["pid"]
        ):
            return False
        supplied, start = cls._expected_process_start(details)
        try:
            contracted_start = float(targets.get("process_create_time"))
        except (TypeError, ValueError, OverflowError):
            return False
        return bool(
            supplied and start is not None
            and math.isfinite(contracted_start)
            and abs(start - contracted_start) <= 0.001
        )

    @staticmethod
    def _submission_identity(event: Event) -> str:
        details = event.details if isinstance(event.details, dict) else {}
        queue_request_id = str(details.get("queue_request_id") or "").casefold()
        return (
            f"soar:{queue_request_id}"
            if re.fullmatch(r"[0-9a-f]{32}", queue_request_id)
            else str(getattr(event, "hmac_sig", "") or "")
        ) or (
            f"{event.module}\0{event.ts:.9f}\0{event.message}\0"
            f"{json.dumps(event.details or {}, sort_keys=True, default=str)}"
        )

    def _forget_unhandled_submission(self, event: Event | _BreachCommand) -> None:
        """Discarding queued work must not poison a fresh authenticated retry."""
        if type(event) is _BreachCommand:
            self._finish_breach_command(event, "cancelled", "The owning response generation stopped before execution.")
            return
        with self._admission_lock:
            self._startup_admitted_at.pop(id(event), None)
            # Event.details is mutable. Release only the identity actually
            # reserved at admission, never a later caller-supplied replacement.
            identity = self._admitted_identities.pop(id(event), None)
            if identity is None:
                return
            self._seen.discard(identity)
            try:
                self._seen_order.remove(identity)
            except ValueError:
                pass

    def _queued_file_authority(self, event, *, create=False):
        if type(event) is not Event:
            return None
        details = event.details if type(event) is Event and isinstance(event.details, dict) else {}
        if (event.module != "Purple Remediation Guard"
                or details.get("receipt_type") != "purple_simulation_validation"
                or details.get("evidence_kind") != "inert_file_marker"):
            return None
        from angerona.modules.purple_guard import RedTeamValidationLease, _lease_authority
        modules = getattr(self._manager, "modules", {})
        producer = modules.get("Purple Remediation Guard") if isinstance(modules, dict) else None
        lease = getattr(producer, "_validation_lease", None)
        if type(lease) is not RedTeamValidationLease:
            return None
        try:
            return _lease_authority(lease)._queued_files(lease, create=create)
        except (AttributeError, OSError, RuntimeError, TypeError, ValueError):
            # A retired/missing issuer registry is a held capability, never a
            # new worker crash. Mandatory v3 checks still reject absent authority.
            return None

    def _queued_file_event_valid(self, event, *, admission=False):
        from angerona.modules.purple_guard import verify_queued_file_event
        modules = getattr(self._manager, "modules", {})
        producer = modules.get("Purple Remediation Guard") if isinstance(modules, dict) else None
        return verify_queued_file_event(getattr(producer, "_validation_lease", None),
                                        self, event, admission=admission)

    def _maybe_reobserve_queued_file(self, event):
        """Scheduling only: replace a never-handled aged queued file observation.

        The producer must read and classify the same native enrolled file anew.
        This does not renew an old proof or retry an attempted transaction.
        """
        details = event.details if type(event) is Event and isinstance(event.details, dict) else {}
        if (details.get("redteam_detector_receipt_version") != 2
                or type(event.ts) not in (int, float) or not math.isfinite(event.ts)
                or time.time() - event.ts < 20):
            return False
        try:
            authority = self._queued_file_authority(event, create=True)
            return bool(authority is not None and authority.request(self, event))
        except (AttributeError, KeyError, OSError, RuntimeError, TypeError, ValueError):
            # A scheduling failure grants nothing; the ordinary immutable proof
            # path still refuses expired or revoked evidence.
            return False

    def _submit(self, event: Event) -> None:
        if (
            self.status != "running" or self.stopping
            or (self._mutation_blocked and not self._startup_buffering)
        ):
            return
        policy = self.policy()
        if not policy.enabled or event.module in _SELF_MODULES:
            return
        # Cross-host evidence and explicitly non-response audit records have no
        # authority to mutate this endpoint or contribute to its isolation
        # threshold.  Enforce this before queue/dedup state is touched.
        if is_remote_observe_only(event):
            return
        if event.severity < policy.min_severity:
            self._response_decision("below_threshold")
            return
        details = event.details if isinstance(event.details, dict) else {}
        if (
            details.get("response_authorized") is not True
            or not isinstance(details.get("response_contract"), dict)
        ):
            self._response_decision("missing_contract")
            return
        # Authenticate before deduplication so a rejected event cannot claim
        # an operator request ID. Filesystem-dependent contract validation and
        # practice classification belong to the response worker, not publishers.
        if not self._integrity_ok(event):
            self._response_decision("integrity_failed")
            return
        try:
            # Bounded cached proof review only; no path resolution or native I/O.
            self._require_current_response_event(event, admission=True)
        except HostMutationHeld:
            self._response_decision("producer_proof_held")
            return
        details = event.details if isinstance(event.details, dict) else {}
        queue_request_id = str(details.get("queue_request_id") or "").casefold()
        identity = self._submission_identity(event)
        authority = self._queued_file_authority(event)
        with self._admission_lock:
            if (details.get("redteam_detector_receipt_version") == 3
                    and details.get("receipt_type") == "purple_simulation_validation"
                    and (authority is None or not self._queued_file_event_valid(event, admission=True))):
                return
            if identity in self._seen:
                return
            if len(self._seen_order) == self._seen_order.maxlen:
                self._seen.discard(self._seen_order[0])
            self._seen_order.append(identity)
            self._seen.add(identity)
            # Register bookkeeping before queue visibility. A ready worker can
            # dequeue immediately, and must not leave a late map entry behind.
            self._admitted_identities[id(event)] = identity
            if self._startup_buffering:
                self._startup_admitted_at[id(event)] = time.monotonic()
            saturated = False
            try:
                if (
                    isinstance(self._queue, _ResponseEventQueue)
                    and self._time_sensitive_process_request(event)
                ):
                    self._queue.put_urgent_nowait(event)
                else:
                    self._queue.put_nowait(event)
                if authority is not None and details.get("redteam_detector_receipt_version") == 3:
                    # Queue unfinished increments BEFORE the opaque producer
                    # pending entry can retire; bind the actual Bus-signed copy.
                    authority.acknowledge(self, event)
            except queue.Full:
                saturated = True
                self._admitted_identities.pop(id(event), None)
                self._startup_admitted_at.pop(id(event), None)
                self._seen.discard(identity)
                try:
                    self._seen_order.remove(identity)
                except ValueError:
                    pass
        if saturated:
            # Admission failed, so the dedup claim must fail with it. Keeping
            # the identity would poison this exact request forever even after
            # capacity returns.
            self._dropped_events += 1
            self._response_decision("queue_saturated")
            self.set_health(30, "combat event queue saturated")
            self.emit(
                "Adversary Combat could not admit a response request because "
                "its bounded queue was saturated.",
                Severity.HIGH,
                disposition="health",
                response_authorized=False,
                action_succeeded=False,
                mitigated=False,
                postcondition_verified=False,
                actions=[],
                action_ids=[],
                queue_request_id=(
                    queue_request_id
                    if re.fullmatch(r"[0-9a-f]{32}", queue_request_id)
                    else None
                ),
                failure_reason="combat_queue_saturated",
            )
        else:
            self._response_decision("queued")

    def _integrity_ok(self, event: Event) -> bool:
        if self._bus is None or not getattr(self._bus, "integrity_enabled", False):
            return True
        try:
            return bool(self._bus.verify(event))
        except Exception:
            return False

    @classmethod
    def _response_actions(cls, event: Event) -> frozenset[str] | None:
        details = event.details if isinstance(event.details, dict) else {}
        # Severity is evidence priority, never response authority.  A producer
        # must deliberately opt into the local mutation contract; omission is
        # default-deny so a generic HIGH/CRITICAL health or bridge event cannot
        # cascade into host isolation.
        if details.get("response_authorized") is not True:
            return None
        contract = details.get("response_contract")
        if not isinstance(contract, dict) or set(contract) != {
            "version", "actions", "targets"
        }:
            return None
        if type(contract.get("version")) is not int or contract["version"] != 1:
            return None
        raw_actions = contract.get("actions")
        targets = contract.get("targets")
        if (
            not isinstance(raw_actions, list)
            or not raw_actions
            or not all(isinstance(value, str) for value in raw_actions)
            or len(set(raw_actions)) != len(raw_actions)
            or not set(raw_actions).issubset(_CONTRACT_ACTIONS)
            or not isinstance(targets, dict)
            or not set(targets).issubset(_CONTRACT_TARGETS)
        ):
            return None
        actions = frozenset(raw_actions)

        if "quarantine_file" in actions:
            event_path = cls._event_path(event)
            contract_path = targets.get("path")
            if not event_path or not isinstance(contract_path, str):
                return None
            try:
                event_target = os.path.normcase(
                    str(Path(event_path).expanduser().resolve(strict=False))
                )
                contracted_target = os.path.normcase(
                    str(Path(contract_path).expanduser().resolve(strict=False))
                )
            except (OSError, RuntimeError, ValueError):
                return None
            if event_target != contracted_target:
                return None

        process_actions = actions.intersection({
            "isolate_program", "suspend_process", "terminate_process"
        })
        if process_actions:
            pid = details.get("pid")
            if (
                type(pid) is not int or pid <= 0
                or type(targets.get("pid")) is not int or targets["pid"] != pid
            ):
                return None
            supplied, event_start = cls._expected_process_start(details)
            try:
                contracted_start = float(targets.get("process_create_time"))
            except (TypeError, ValueError, OverflowError):
                return None
            if (
                not supplied
                or event_start is None
                or not math.isfinite(contracted_start)
                or abs(event_start - contracted_start) > 0.001
            ):
                return None

        if "block_remote_ip" in actions:
            event_ips = cls._remote_ips(event)
            raw_ips = targets.get("remote_ips")
            if not event_ips or not isinstance(raw_ips, list):
                return None
            try:
                contracted_ips = tuple(
                    dict.fromkeys(str(ipaddress.ip_address(str(value))) for value in raw_ips)
                )
            except ValueError:
                return None
            if contracted_ips != event_ips:
                return None

        if "isolate_host" in actions and targets.get("host") != "local":
            return None
        if (
            "activate_honeypots" in actions
            and targets.get("deception") != "Smart Deception"
        ):
            return None
        return actions

    @classmethod
    def _response_authorized(cls, event: Event) -> bool:
        return cls._response_actions(event) is not None

    @staticmethod
    def _causal_key(event: Event) -> str:
        details = event.details if isinstance(event.details, dict) else {}
        for key in _CORRELATION_FIELDS:
            value = details.get(key)
            if value not in (None, ""):
                return f"{key}:{str(value)[:256]}"
        signature = str(getattr(event, "hmac_sig", "") or "")
        if signature:
            return f"event:{signature}"
        return (
            f"event:{event.module}\0{event.ts:.9f}\0{event.message}\0"
            f"{json.dumps(details, sort_keys=True, default=str)}"
        )

    def _record_active_cause(
        self, event: Event, now: float, window_seconds: float
    ) -> int:
        while self._active_events and now - self._active_events[0][0] > window_seconds:
            self._active_events.popleft()
        cause = self._causal_key(event)
        if not any(existing == cause for _stamp, existing in self._active_events):
            self._active_events.append((now, cause))
        return len(self._active_events)

    @staticmethod
    def _event_path(event: Event) -> str:
        details = event.details or {}
        for key in _PATH_FIELDS:
            value = details.get(key)
            if value:
                return str(value)
        return ""

    @staticmethod
    def _is_within(path: Path, root: Path) -> bool:
        try:
            path_text = os.path.normcase(str(path.resolve(strict=False)))
            root_text = os.path.normcase(str(root.resolve(strict=False)))
            return os.path.commonpath((path_text, root_text)) == root_text
        except (OSError, RuntimeError, ValueError):
            return False

    @staticmethod
    def _system_root() -> Path | None:
        configured = os.environ.get("SystemRoot") or os.environ.get("WINDIR")
        if configured:
            return Path(configured)
        if os.name == "nt":
            return Path(r"C:\Windows")
        return None

    @classmethod
    def _is_system_path(cls, path: Path) -> bool:
        system_root = cls._system_root()
        return system_root is not None and cls._is_within(path, system_root)

    @classmethod
    def _is_protected_file(cls, path: Path) -> bool:
        """Immutable deny boundary for host- and Angerona-critical files."""
        if cls._is_system_path(path):
            return True
        package_root = Path(__file__).resolve(strict=False).parents[1]
        if cls._is_within(path, package_root):
            return True
        try:
            if path.samefile(Path(sys.executable)):
                return True
        except (OSError, RuntimeError, ValueError):
            if os.path.normcase(str(path)) == os.path.normcase(str(Path(sys.executable))):
                return True
        try:
            at_volume_root = path.parent == Path(path.anchor)
        except (OSError, RuntimeError, ValueError):
            at_volume_root = False
        return at_volume_root and path.name.casefold() in _CRITICAL_ROOT_FILES

    @staticmethod
    def _file_sha256(path: Path) -> str:
        digest = hashlib.sha256()
        with path.open("rb") as handle:
            for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                digest.update(chunk)
        return digest.hexdigest()

    def _valid_quarantine_binding(
        self, record: dict[str, Any]
    ) -> tuple[Path, Path] | None:
        details = record.get("details")
        if not isinstance(details, dict):
            return None
        try:
            source = _absolute_path(Path(str(details["quarantine"])))
            destination = _absolute_path(Path(str(details["original"])))
            combat_id = str(record["combat_id"])
            expected_dir = _absolute_path(self.quarantine_root / combat_id)
            target = _absolute_path(Path(str(record["target"])))
        except (KeyError, OSError, RuntimeError, ValueError):
            return None
        if (
            not re.fullmatch(r"combat-[0-9a-f]{12}|startup", combat_id)
            or source.parent != expected_dir
            or not self._is_within(source, self.quarantine_root)
            or destination != target
            or self._is_protected_file(destination)
        ):
            return None
        return source, destination

    @staticmethod
    def _expected_process_start(
        details: dict[str, Any],
    ) -> tuple[bool, float | None]:
        for key in (
            "process_create_time", "pid_create_time", "create_time",
            "process_start_time",
        ):
            value = details.get(key)
            if value in (None, ""):
                continue
            try:
                parsed = float(value)
            except (TypeError, ValueError, OverflowError):
                return True, None
            return True, parsed if math.isfinite(parsed) and parsed > 0 else None
        return False, None

    @staticmethod
    def _remote_ips(event: Event) -> tuple[str, ...]:
        details = event.details or {}
        found: list[str] = []
        for key in _REMOTE_FIELDS:
            raw = details.get(key)
            if not raw:
                continue
            value = str(raw).strip()
            try:
                address = str(ipaddress.ip_address(value.strip("[]")))
            except ValueError:
                # Sensor raddr values use host:port. IPv6 may be bracketed.
                candidate = value
                if value.startswith("[") and "]:" in value:
                    candidate = value[1:value.index("]:")]
                elif value.count(":") == 1:
                    candidate = value.rsplit(":", 1)[0]
                try:
                    address = str(ipaddress.ip_address(candidate))
                except ValueError:
                    continue
            if address not in found:
                found.append(address)
        return tuple(found)

    def _handle(self, event: Event) -> None:
        authority = self._queued_file_authority(event, create=True)
        if authority is not None and not authority.note_entered(self, event):
            self._response_decision("reobserved_root_consumed")
            return
        # Recheck at the execution boundary because tests and internal callers
        # may invoke _handle directly without passing through the queue.
        if self._mutation_blocked or self._journal_saturated:
            self._response_decision("recovery_required")
            return
        if is_remote_observe_only(event) or event.module in _SELF_MODULES:
            return
        if not self._integrity_ok(event):
            self._response_decision("integrity_failed")
            self.emit(
                "Adversary Combat refused a tampered detector event.",
                Severity.HIGH,
                disposition="health",
                response_authorized=False,
            )
            return
        policy = self.policy()
        if not policy.enabled:
            self._response_decision("policy_disabled")
            return
        if event.severity < policy.min_severity:
            self._response_decision("below_threshold")
            return
        disposition = event_disposition(event)
        if disposition not in {"active", "practice"}:
            self._response_decision("not_actionable")
            return
        response_actions = self._response_actions(event)
        if response_actions is None:
            self._response_decision("invalid_contract")
            return
        details = event.details or {}
        kind = details.get("evidence_kind")
        file_control = (kind == "inert_file_marker" or event.module == "YARA Scanner"
                        and bool(details.get("yara_control_claim_id")))
        # Shape selects only a stricter synchronous route, never authority.
        # The actual issuer/native proof and host policy must still validate.
        combined_file_admission = (disposition == "active"
            and event.module == "Purple Remediation Guard"
            and kind == "inert_file_marker"
            and type(details.get("redteam_detector_receipt_version")) is int
            and details["redteam_detector_receipt_version"] in {2, 3}
            and details.get("receipt_type") == "purple_simulation_validation"
            and response_actions == frozenset({"quarantine_file"}))
        if combined_file_admission:
            generation = self.lifecycle_generation
            try:
                # Ordinary current-event checks precede potentially blocking
                # issuer work. This does not use the weaker admission shortcut.
                self._require_current_response_event(event)
                canary = self._practice_mutation(event, "quarantine_file", require_host=True)
                if canary is None:
                    raise HostMutationHeld("Current issuer-owned canary proof is unavailable.")
                if (self.stopping or self.generation_stop_event().is_set()
                        or self.lifecycle_generation != generation):
                    raise HostMutationHeld("The owning response generation has stopped.")
                if self.policy() != policy:
                    raise HostMutationHeld("Response policy changed during current proof verification.")
                if (not self._integrity_ok(event) or canary.signature != event.hmac_sig):
                    raise HostMutationHeld("Original response event integrity is unavailable.")
                if (type(event.ts) not in (int, float) or not math.isfinite(event.ts)
                        or not -1 <= time.time() - event.ts <= 30):
                    raise HostMutationHeld("Original response evidence expired.")
            except HostMutationHeld:
                # A refused issuer proof must not become ordinary Protect.
                self._response_decision("producer_proof_held")
                return
        else:
            canary = self._practice_mutation(event, "quarantine_file" if file_control else "terminate_process")
            try:
                self._require_current_response_event(event, canary=canary)
            except HostMutationHeld:
                self._response_decision("producer_proof_held")
                return
            if not self._host_mutation_allowed(canary=canary):
                self._response_decision("authority_held")
                return
        combat_id = f"combat-{uuid.uuid4().hex[:12]}"
        actions: list[CombatAction] = []
        path = self._event_path(event)
        details = event.details or {}
        pid = details.get("pid")

        process_first = (
            policy.mode == "maximum"
            and policy.process_action == "terminate"
            and "terminate_process" in response_actions
        )
        if process_first:
            # A slow remote-firewall provider must not postpone an already
            # authorized exact-process termination. Existing native custody and
            # journal gates remain inside the process transaction.
            process_action = self._act_on_process(
                pid, policy, event, combat_id, allowed_actions=response_actions, expected_policy=policy
            )
            if process_action is not None:
                actions.extend(process_action)
            if self._mutation_blocked:
                return

        if policy.block_network and "block_remote_ip" in response_actions:
            for remote_ip in self._remote_ips(event):
                action = self._block_remote_ip(remote_ip, event, combat_id)
                if action is not None:
                    actions.append(action)
                if self._mutation_blocked:
                    return

        if not process_first:
            process_action = self._act_on_process(
                pid, policy, event, combat_id, allowed_actions=response_actions, expected_policy=policy
            )
            if process_action is not None:
                actions.extend(process_action)
            if self._mutation_blocked:
                return
        if (
            policy.quarantine_files
            and path
            and "quarantine_file" in response_actions
        ):
            action = self._quarantine_file(path, event, combat_id)
            if action is not None:
                actions.append(action)
        if self._mutation_blocked:
            return

        if disposition == "active":
            now = time.time()
            active_causes = self._record_active_cause(
                event, now, policy.isolation_window_seconds
            )
            isolate_now = (
                policy.isolate_host
                and "isolate_host" in response_actions
                and policy.mode == "maximum"
                and (
                    event.severity >= Severity.CRITICAL
                    or active_causes >= policy.isolation_event_threshold
                )
            )
            if isolate_now:
                action = self._isolate_host(event, combat_id)
                if action is not None:
                    actions.append(action)
        if self._mutation_blocked:
            return

        if policy.activate_honeypots and "activate_honeypots" in response_actions:
            action = self._ensure_honeypots(event=event, combat_id=combat_id)
            if action is not None:
                actions.append(action)
        if self._mutation_blocked:
            return

        succeeded = [action for action in actions if action.status == "applied"]
        postcondition_verified = bool(succeeded) and all(
            action.details.get("postcondition_verified") is True
            for action in succeeded
        )
        summary = ", ".join(action.action for action in succeeded) or "no eligible target"
        self._response_decision("executed" if succeeded else "no_eligible_target")
        self.emit(
            f"Adversary Combat executed {len(succeeded)} action(s) for "
            f"{event.module} {event.severity.label}: {summary}.",
            Severity.HIGH if succeeded else Severity.MEDIUM,
            combat_id=combat_id,
            actions=[action.action for action in succeeded],
            action_ids=[action.action_id for action in succeeded],
            verified_actions=[self._response_action_evidence(action) for action in succeeded],
            action_succeeded=bool(succeeded),
            mitigated=bool(succeeded),
            postcondition_verified=postcondition_verified,
            reversible_actions=sum(1 for action in succeeded if action.reversible),
            trigger_module=event.module,
            trigger_ts=event.ts,
            trigger_event_digest=event.hmac_sig,
            origin_module=(
                details.get("origin_module")
                if isinstance(details.get("origin_module"), str) else None
            ),
            origin_ts=(
                details.get("origin_ts")
                if type(details.get("origin_ts")) in {int, float} else None
            ),
            origin_event_digest=(
                details.get("origin_event_digest")
                if isinstance(details.get("origin_event_digest"), str) else None
            ),
            path=path or None,
            pid=pid if isinstance(pid, int) else None,
            process_create_time=self._expected_process_start(details)[1],
            run_id=(details.get("run_id") if isinstance(details.get("run_id"), str) else None),
            step_id=(details.get("step_id") if isinstance(details.get("step_id"), str) else None),
            response_mode=policy.mode,
            queue_request_id=(
                details.get("queue_request_id")
                if isinstance(details.get("queue_request_id"), str)
                else None
            ),
        )

    @staticmethod
    def _response_action_evidence(action: CombatAction) -> dict[str, Any]:
        """Expose committed target evidence without copying private journal state.

        An action against another target, or successful deception activation,
        cannot establish that the triggering file/process was contained. Keep
        each postcondition paired with the exact committed action identity.
        """
        identity: dict[str, Any] = {}
        if action.action == "quarantine_file":
            identity["path"] = action.target
            identity["sha256"] = action.details.get("sha256")
        elif action.action in {"suspend_process", "terminate_process", "isolate_program"}:
            identity["pid"] = action.details.get("pid")
            identity["process_create_time"] = action.details.get("create_time")
        return {
            "action": action.action,
            "action_id": action.action_id,
            "target": action.target,
            "postcondition_verified": action.details.get("postcondition_verified") is True,
            "details": identity,
        }

    @staticmethod
    def _canonical_record(value: dict[str, Any]) -> bytes:
        return json.dumps(
            value,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            default=str,
        ).encode("utf-8")

    def _recovery_host_binding(self) -> str:
        material = {
            "node": platform.node(),
            "machine": platform.machine(),
            "system": platform.system(),
            "state_root": str(self.data_root.resolve(strict=False)),
        }
        return hashlib.sha256(self._canonical_record(material)).hexdigest()

    def _recovery_anchor_name(self) -> str:
        return f"ANGERONA_COMBAT_RECOVERY_{self._recovery_host_binding()[:32]}"

    def _recovery_anchor_key(self) -> bytes:
        return hmac.new(
            self._journal_key(),
            _RECOVERY_ANCHOR_CONTEXT
            + b"\0"
            + self._recovery_host_binding().encode("ascii"),
            hashlib.sha256,
        ).digest()

    def _read_recovery_anchor_value(self) -> str:
        name = self._recovery_anchor_name()
        try:
            if self._rollback_anchor_override is not None:
                return str(self._rollback_anchor_override.get(name, ""))
            from angerona.core.secure_store import read_secret_values

            return str(
                read_secret_values((name,), self.data_root, strict=True).get(name, "")
            )
        except JournalIntegrityError:
            raise
        except Exception as exc:
            raise JournalIntegrityError(
                "recovery rollback anchor is unavailable"
            ) from exc

    def _write_recovery_anchor_value(self, value: str) -> None:
        name = self._recovery_anchor_name()
        try:
            if self._rollback_anchor_override is not None:
                self._rollback_anchor_override[name] = value
            else:
                from angerona.core.secure_store import write_secret_map

                write_secret_map({name: value}, self.data_root)
            if not hmac.compare_digest(self._read_recovery_anchor_value(), value):
                raise JournalIntegrityError(
                    "recovery rollback anchor verification failed"
                )
        except JournalIntegrityError:
            raise
        except Exception as exc:
            raise JournalIntegrityError(
                "recovery rollback anchor could not be committed"
            ) from exc

    @contextmanager
    def _recovery_anchor_transaction(self) -> Iterator[None]:
        """Admit protected-store publication before a journal phase is durable.

        Keep the existing credential transaction through anchor and witness
        publication. Its bounded admission must fail before journal append,
        rather than manufacturing a checkpoint gap during ordinary contention.
        Storage failures after append still require authenticated recovery.
        """
        if self._rollback_anchor_override is not None:
            yield
            return
        from angerona.core.secure_store import secret_transaction

        with secret_transaction(self.data_root):
            yield

    def _decode_recovery_anchor(self, raw: str) -> dict[str, Any]:
        value = self._bounded_authority_json(
            raw,
            label="recovery rollback anchor",
            max_bytes=_MAX_RECOVERY_ANCHOR_BYTES,
        )
        if not isinstance(value, dict) or set(value) != _RECOVERY_ANCHOR_FIELDS:
            raise JournalIntegrityError("recovery rollback anchor schema is invalid")
        try:
            supplied = str(value.pop("record_hmac"))
            expected = hmac.new(
                self._recovery_anchor_key(),
                self._canonical_record(value),
                hashlib.sha256,
            ).hexdigest()
            active_action = str(value.get("active_action_id") or "")
            active_nonce = str(value.get("active_challenge_nonce") or "")
            active_sequence = int(value.get("active_challenge_sequence") or 0)
            last_sequence = int(value.get("last_journal_sequence") or 0)
            last_hmac = str(value.get("last_journal_hmac") or "")
            consumed = int(value.get("consumed_terminal_sequence") or 0)
            challenge_counter = int(value.get("challenge_counter") or 0)
        except (TypeError, ValueError, OverflowError) as exc:
            raise JournalIntegrityError(
                "recovery rollback anchor values are invalid"
            ) from exc
        if (
            value.get("schema") not in (1, _RECOVERY_ANCHOR_SCHEMA)
            or value.get("host_binding") != self._recovery_host_binding()
            or not _RECOVERY_CHALLENGE_NONCE.fullmatch(
                str(value.get("install_epoch") or "")
            )
            or challenge_counter < 0
            or last_sequence < 0
            or consumed < 0
            or consumed > last_sequence
            or (
                last_hmac != _JOURNAL_GENESIS
                if last_sequence == 0
                else not bool(re.fullmatch(r"[0-9a-f]{64}", last_hmac))
            )
            or bool(active_action) != bool(active_sequence)
            or bool(active_action) != bool(active_nonce)
            or (active_action and not re.fullmatch(r"act-[0-9a-f]{16}", active_action))
            or (active_nonce and not _RECOVERY_CHALLENGE_NONCE.fullmatch(active_nonce))
            or active_sequence > last_sequence
            or not re.fullmatch(r"[0-9a-f]{64}", supplied)
            or not hmac.compare_digest(supplied, expected)
        ):
            raise JournalIntegrityError("recovery rollback anchor authentication failed")
        return {**value, "record_hmac": supplied}

    def _validated_recovery_anchor(self, raw: str) -> dict[str, Any]:
        """Decode authenticated bytes, then enforce non-coercible authority types."""
        value = self._decode_recovery_anchor(raw)
        integer_fields = (
            "schema",
            "challenge_counter",
            "active_challenge_sequence",
            "last_journal_sequence",
            "consumed_terminal_sequence",
        )
        if any(type(value.get(field)) is not int for field in integer_fields):
            raise JournalIntegrityError(
                "recovery rollback anchor values are invalid"
            )
        return value

    def _encode_recovery_anchor(self, core: dict[str, Any]) -> str:
        value = {
            **core,
            "record_hmac": hmac.new(
                self._recovery_anchor_key(),
                self._canonical_record(core),
                hashlib.sha256,
            ).hexdigest(),
        }
        return json.dumps(value, sort_keys=True, separators=(",", ":"))

    def _recovery_witness_key(self) -> bytes:
        return hmac.new(
            self._journal_key(),
            _RECOVERY_WITNESS_CONTEXT
            + b"\0"
            + self._recovery_host_binding().encode("ascii"),
            hashlib.sha256,
        ).digest()

    def _read_recovery_witness(self) -> dict[str, Any] | None:
        """Read one identity-pinned witness; missing is distinct from malformed."""
        path = self.recovery_witness_path
        flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
        descriptor: int | None = None
        try:
            descriptor = os.open(path, flags)
        except FileNotFoundError:
            return None
        except OSError as exc:
            raise JournalIntegrityError("recovery high-water witness is unreadable") from exc
        try:
            before = os.fstat(descriptor)
            attributes = int(getattr(before, "st_file_attributes", 0))
            if (
                not stat.S_ISREG(before.st_mode)
                or int(getattr(before, "st_nlink", 1)) != 1
                or bool(attributes & 0x400)
                or before.st_size > _MAX_RECOVERY_WITNESS_BYTES
            ):
                raise JournalIntegrityError("recovery high-water witness is unsafe")
            chunks: list[bytes] = []
            remaining = _MAX_RECOVERY_WITNESS_BYTES + 1
            while remaining > 0:
                chunk = os.read(descriptor, min(64 * 1024, remaining))
                if not chunk:
                    break
                chunks.append(chunk)
                remaining -= len(chunk)
            raw = b"".join(chunks)
            after = os.fstat(descriptor)
            current = os.lstat(path)
            if (
                len(raw) > _MAX_RECOVERY_WITNESS_BYTES
                or before.st_dev != after.st_dev
                or before.st_ino != after.st_ino
                or before.st_size != after.st_size
                or current.st_dev != after.st_dev
                or current.st_ino != after.st_ino
                or int(getattr(current, "st_nlink", 1)) != 1
            ):
                raise JournalIntegrityError(
                    "recovery high-water witness changed while being read"
                )
        except JournalIntegrityError:
            raise
        except OSError as exc:
            raise JournalIntegrityError("recovery high-water witness is unreadable") from exc
        finally:
            if descriptor is not None:
                try:
                    os.close(descriptor)
                except OSError:
                    pass
        value = self._bounded_authority_json(
            raw,
            label="recovery high-water witness",
            max_bytes=_MAX_RECOVERY_WITNESS_BYTES,
        )
        if not isinstance(value, dict) or set(value) != _RECOVERY_WITNESS_FIELDS:
            raise JournalIntegrityError("recovery high-water witness schema is invalid")
        if type(value.get("schema")) is not int or type(
            value.get("last_journal_sequence")
        ) is not int:
            raise JournalIntegrityError(
                "recovery high-water witness values are invalid"
            )
        try:
            supplied = str(value.pop("record_hmac"))
            expected = hmac.new(
                self._recovery_witness_key(),
                self._canonical_record(value),
                hashlib.sha256,
            ).hexdigest()
            sequence = int(value.get("last_journal_sequence") or 0)
            journal_hmac = str(value.get("last_journal_hmac") or "")
        except (
            MemoryError,
            RecursionError,
            TypeError,
            ValueError,
            OverflowError,
        ) as exc:
            raise JournalIntegrityError(
                "recovery high-water witness values are invalid"
            ) from exc
        if (
            value.get("schema") != _RECOVERY_WITNESS_SCHEMA
            or value.get("host_binding") != self._recovery_host_binding()
            or value.get("authority_fingerprint")
            != hashlib.sha256(self._journal_key()).hexdigest()
            or not _RECOVERY_CHALLENGE_NONCE.fullmatch(
                str(value.get("install_epoch") or "")
            )
            or sequence < 0
            or (
                journal_hmac != _JOURNAL_GENESIS
                if sequence == 0
                else not bool(_HEX64.fullmatch(journal_hmac))
            )
            or not _HEX64.fullmatch(str(value.get("anchor_record_hmac") or ""))
            or not _HEX64.fullmatch(supplied)
            or not hmac.compare_digest(supplied, expected)
        ):
            raise JournalIntegrityError(
                "recovery high-water witness authentication failed"
            )
        return {**value, "record_hmac": supplied}

    def _write_recovery_witness(self, anchor: dict[str, Any]) -> None:
        path = self.recovery_witness_path
        core: dict[str, Any] = {
            "schema": _RECOVERY_WITNESS_SCHEMA,
            "host_binding": self._recovery_host_binding(),
            "authority_fingerprint": hashlib.sha256(self._journal_key()).hexdigest(),
            "install_epoch": str(anchor["install_epoch"]),
            "last_journal_sequence": int(anchor["last_journal_sequence"]),
            "last_journal_hmac": str(anchor["last_journal_hmac"]),
            "anchor_record_hmac": str(anchor["record_hmac"]),
        }
        value = {
            **core,
            "record_hmac": hmac.new(
                self._recovery_witness_key(),
                self._canonical_record(core),
                hashlib.sha256,
            ).hexdigest(),
        }
        candidate = path.with_name(f".{path.name}.{secrets.token_hex(12)}.tmp")
        descriptor: int | None = None
        try:
            from angerona.core.atomic_io import replace_with_retry
            from angerona.core.hardening import (
                ensure_sensitive_parent,
                key_acl_required,
                secure_sensitive_file,
            )

            required = key_acl_required()
            path.parent.mkdir(parents=True, exist_ok=True)
            ensure_sensitive_parent(path, required=required)
            descriptor = os.open(
                candidate,
                os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0),
                0o600,
            )
            with os.fdopen(descriptor, "w", encoding="utf-8", newline="\n") as stream:
                descriptor = None
                stream.write(json.dumps(value, sort_keys=True, allow_nan=False) + "\n")
                stream.flush()
                os.fsync(stream.fileno())
            replace_with_retry(candidate, path)
            secure_sensitive_file(path, required=required)
            observed = self._read_recovery_witness()
            if observed is None or not hmac.compare_digest(
                str(observed["record_hmac"]), str(value["record_hmac"])
            ):
                raise JournalIntegrityError(
                    "recovery high-water witness verification failed"
                )
        except JournalIntegrityError:
            raise
        except Exception as exc:
            raise JournalIntegrityError(
                "recovery high-water witness could not be committed"
            ) from exc
        finally:
            if descriptor is not None:
                try:
                    os.close(descriptor)
                except OSError:
                    pass
            try:
                candidate.unlink(missing_ok=True)
            except OSError:
                pass

    def _verify_recovery_witness(self, anchor: dict[str, Any]) -> None:
        witness = self._read_recovery_witness()
        if witness is None:
            raise JournalIntegrityError(
                "recovery high-water witness is missing; mutation remains disarmed"
            )
        if (
            witness["install_epoch"] != anchor["install_epoch"]
            or int(witness["last_journal_sequence"])
            != int(anchor["last_journal_sequence"])
            or not hmac.compare_digest(
                str(witness["last_journal_hmac"]),
                str(anchor["last_journal_hmac"]),
            )
            or not hmac.compare_digest(
                str(witness["anchor_record_hmac"]),
                str(anchor["record_hmac"]),
            )
        ):
            raise JournalIntegrityError(
                "combat journal/anchor rollback violates the signing-key witness"
            )

    def _initial_recovery_anchor(self) -> dict[str, Any]:
        return {
            "schema": _RECOVERY_ANCHOR_SCHEMA,
            "host_binding": self._recovery_host_binding(),
            "install_epoch": secrets.token_hex(16),
            "challenge_counter": 0,
            "active_action_id": "",
            "active_challenge_sequence": 0,
            "active_challenge_nonce": "",
            "last_journal_sequence": 0,
            "last_journal_hmac": _JOURNAL_GENESIS,
            "consumed_terminal_sequence": 0,
        }

    def _recovery_anchor(
        self, *, allow_create: bool, journal_has_records: bool = False
    ) -> dict[str, Any]:
        raw = self._read_recovery_anchor_value()
        if not raw:
            if not allow_create or journal_has_records:
                raise JournalIntegrityError(
                    "recovery rollback anchor is missing; mutation remains disarmed"
                )
            with self._journal_writer_lease():
                # Recheck after acquiring the installation-wide lease. Two
                # startup owners must not enroll different install epochs.
                raw = self._read_recovery_anchor_value()
                if raw:
                    return self._validated_recovery_anchor(raw)
                if self._read_recovery_witness() is not None:
                    raise JournalIntegrityError(
                        "recovery rollback anchor is missing; signing-key witness "
                        "proves installation enrollment"
                    )
                core = self._initial_recovery_anchor()
                self._write_recovery_anchor_value(self._encode_recovery_anchor(core))
                raw = self._read_recovery_anchor_value()
                anchor = self._validated_recovery_anchor(raw)
                self._write_recovery_witness(anchor)
                return anchor
        return self._validated_recovery_anchor(raw)

    def _verify_recovery_anchor(self, records: list[dict[str, Any]]) -> None:
        anchor = self._recovery_anchor(
            allow_create=True, journal_has_records=bool(records)
        )
        sequence = len(records)
        record_hmac = str(records[-1]["record_hmac"]) if records else _JOURNAL_GENESIS
        if (
            int(anchor["last_journal_sequence"]) != sequence
            or not hmac.compare_digest(str(anchor["last_journal_hmac"]), record_hmac)
        ):
            raise JournalIntegrityError(
                "combat journal rollback or incomplete anchor transaction detected"
            )
        if int(anchor["schema"]) == 1:
            # Runtime state may never convert a legacy authority into current
            # mutation authority. Missing witness state is indistinguishable
            # from witness deletion after rollback. A separately audited,
            # explicit operator migration must establish schema 2 instead.
            raise JournalIntegrityError(
                "legacy recovery anchor is not runtime authority; explicit "
                "operator migration/recovery is required"
            )
        self._verify_recovery_witness(anchor)

    def _advance_recovery_anchor(self, record: dict[str, Any]) -> None:
        anchor = self._recovery_anchor(allow_create=False)
        self._verify_recovery_witness(anchor)
        sequence = int(record["sequence"])
        if (
            int(anchor["last_journal_sequence"]) != sequence - 1
            or anchor["last_journal_hmac"] != record["previous_hmac"]
        ):
            raise JournalIntegrityError("recovery rollback anchor did not advance")
        core = {key: value for key, value in anchor.items() if key != "record_hmac"}
        core["last_journal_sequence"] = sequence
        core["last_journal_hmac"] = str(record["record_hmac"])
        record_type = str(record.get("record_type") or "")
        if record_type == "recovery_challenge":
            counter = int(record.get("challenge_counter") or 0)
            if (
                counter != int(anchor["challenge_counter"]) + 1
                or record.get("install_epoch") != anchor["install_epoch"]
                or not _RECOVERY_CHALLENGE_NONCE.fullmatch(
                    str(record.get("challenge_nonce") or "")
                )
            ):
                raise JournalIntegrityError("recovery challenge sequence is invalid")
            core["challenge_counter"] = counter
            core["active_action_id"] = str(record["action_id"])
            core["active_challenge_sequence"] = sequence
            core["active_challenge_nonce"] = str(record["challenge_nonce"])
        elif record_type == "operator_disposition":
            if (
                str(record.get("action_id") or "") != anchor["active_action_id"]
                or int(record.get("bound_challenge_sequence") or 0)
                != int(anchor["active_challenge_sequence"])
                or int(record.get("bound_challenge_counter") or 0)
                != int(anchor["challenge_counter"])
                or str(record.get("bound_challenge_nonce") or "")
                != anchor["active_challenge_nonce"]
            ):
                raise JournalIntegrityError("recovery challenge consumption is invalid")
            core["active_action_id"] = ""
            core["active_challenge_sequence"] = 0
            core["active_challenge_nonce"] = ""
            core["consumed_terminal_sequence"] = sequence
        self._write_recovery_anchor_value(self._encode_recovery_anchor(core))
        advanced = self._validated_recovery_anchor(
            self._read_recovery_anchor_value()
        )
        self._write_recovery_witness(advanced)

    def _journal_key(self) -> bytes:
        """Return stable protected journal authority for this data root."""
        if self._journal_key_cache is not None:
            return self._journal_key_cache
        # Production can derive a purpose-separated key from the already
        # protected per-install bus authority. Explicit roots (tests/portable
        # instances) get their own create-only protected key.
        authority = getattr(self._bus, "_authority", None)
        bus_key = getattr(authority, "_key", None)
        if self._explicit_data_root is None and isinstance(bus_key, bytes):
            if len(bus_key) < 32:
                raise JournalIntegrityError("event-bus authority is malformed")
            key = hmac.new(bus_key, _JOURNAL_CONTEXT, hashlib.sha256).digest()
            self._journal_key_cache = key
            return key

        path = self.journal_key_path
        from angerona.core.hardening import (
            ensure_sensitive_parent,
            key_acl_required,
            prepare_sensitive_key,
            secure_sensitive_file,
        )

        required = key_acl_required()
        path.parent.mkdir(parents=True, exist_ok=True)
        ensure_sensitive_parent(path, required=required)
        if path.exists() and not prepare_sensitive_key(path, required=required):
            raise JournalIntegrityError("combat journal key custody failed")
        if not path.exists():
            candidate = secrets.token_bytes(32)
            try:
                fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            except FileExistsError:
                pass
            else:
                try:
                    with os.fdopen(fd, "w", encoding="ascii") as handle:
                        handle.write(candidate.hex())
                        handle.flush()
                        os.fsync(handle.fileno())
                    secure_sensitive_file(path, required=required)
                except Exception:
                    try:
                        path.unlink()
                    except OSError:
                        pass
                    raise
        try:
            key = bytes.fromhex(path.read_text(encoding="ascii").strip())
        except (OSError, ValueError) as exc:
            raise JournalIntegrityError("combat journal key is unreadable") from exc
        if len(key) != 32:
            raise JournalIntegrityError("combat journal key has invalid length")
        secure_sensitive_file(path, required=required)
        self._journal_key_cache = key
        return key

    def _record_hmac(self, core: dict[str, Any]) -> str:
        return hmac.new(
            self._journal_key(), self._canonical_record(core), hashlib.sha256
        ).hexdigest()

    def _journal_topology(
        self, *, create_parent: bool
    ) -> tuple[os.stat_result, os.stat_result] | None:
        """Pin the state root and receipt parent without following link objects."""
        root = _absolute_path(self.data_root)
        parent = _absolute_path(self.receipt_path.parent)
        if parent.parent != root:
            raise JournalIntegrityError("combat journal parent escaped the state root")
        if create_parent:
            parent.mkdir(parents=True, exist_ok=True)
        try:
            root_info = os.lstat(root)
            parent_info = os.lstat(parent)
        except FileNotFoundError:
            if not create_parent:
                return None
            raise JournalIntegrityError("combat journal parent is unavailable") from None
        for label, info in (("state root", root_info), ("receipt parent", parent_info)):
            attributes = int(getattr(info, "st_file_attributes", 0))
            if (
                not stat.S_ISDIR(info.st_mode)
                or stat.S_ISLNK(info.st_mode)
                or bool(attributes & 0x400)
            ):
                raise JournalIntegrityError(f"combat journal {label} is unsafe")
        return root_info, parent_info

    @staticmethod
    def _same_object(left: os.stat_result, right: os.stat_result) -> bool:
        return left.st_dev == right.st_dev and left.st_ino == right.st_ino

    def _active_journal_session(self) -> dict[str, Any] | None:
        session = getattr(self._journal_session_local, "session", None)
        return session if isinstance(session, dict) else None

    def _assert_journal_session(
        self, session: dict[str, Any]
    ) -> os.stat_result:
        """Prove that a pinned journal is still the one canonical path object."""
        descriptor = int(session["descriptor"])
        identity = session["identity"]
        topology = session["topology"]
        path = _absolute_path(self.receipt_path)
        try:
            current_descriptor = os.fstat(descriptor)
            current_path = os.lstat(path)
            current_topology = self._journal_topology(create_parent=False)
        except (FileNotFoundError, OSError) as exc:
            raise JournalIntegrityError(
                "combat journal custody was lost during the transaction"
            ) from exc
        attributes = int(getattr(current_descriptor, "st_file_attributes", 0))
        if current_descriptor.st_size > _MAX_JOURNAL_BYTES:
            raise JournalIntegrityError("combat journal byte budget exceeded")
        if current_topology is None or (
            not stat.S_ISREG(current_descriptor.st_mode)
            or bool(attributes & 0x400)
            or int(getattr(current_descriptor, "st_nlink", 1)) != 1
            or int(getattr(current_path, "st_nlink", 1)) != 1
            or not self._same_object(identity, current_descriptor)
            or not self._same_object(current_descriptor, current_path)
            or not self._same_object(topology[0], current_topology[0])
            or not self._same_object(topology[1], current_topology[1])
        ):
            raise JournalIntegrityError(
                "combat journal identity changed during the transaction"
            )
        return current_descriptor

    @contextmanager
    def _pinned_journal_session(self, *, create: bool) -> Iterator[None]:
        """Retain one identity-stable journal descriptor for a full transaction."""
        active = self._active_journal_session()
        if active is not None:
            self._assert_journal_session(active)
            try:
                yield
            finally:
                self._assert_journal_session(active)
            return

        path = _absolute_path(self.receipt_path)
        topology = self._journal_topology(create_parent=create)
        if topology is None:
            raise JournalIntegrityError("combat journal is missing")
        from angerona.core.hardening import ensure_sensitive_parent, key_acl_required

        required = key_acl_required()
        ensure_sensitive_parent(path, required=required)
        flags = (
            os.O_RDWR
            | os.O_APPEND
            | getattr(os, "O_BINARY", 0)
            | getattr(os, "O_NOFOLLOW", 0)
        )
        descriptor: int | None = None
        try:
            try:
                descriptor = os.open(path, flags)
            except FileNotFoundError:
                if not create:
                    raise JournalIntegrityError("combat journal is missing") from None
                descriptor = os.open(path, flags | os.O_CREAT | os.O_EXCL, 0o600)
            identity = os.fstat(descriptor)
            attributes = int(getattr(identity, "st_file_attributes", 0))
            current = os.lstat(path)
            if identity.st_size > _MAX_JOURNAL_BYTES:
                raise JournalIntegrityError("combat journal byte budget exceeded")
            if (
                not stat.S_ISREG(identity.st_mode)
                or bool(attributes & 0x400)
                or int(getattr(identity, "st_nlink", 1)) != 1
                or int(getattr(current, "st_nlink", 1)) != 1
                or not self._same_object(identity, current)
            ):
                raise JournalIntegrityError("combat journal object is unsafe")
            session = {
                "descriptor": descriptor,
                "identity": identity,
                "topology": topology,
            }
            self._journal_session_local.session = session
            self._assert_journal_session(session)
            try:
                yield
            finally:
                self._assert_journal_session(session)
        except JournalIntegrityError:
            raise
        except OSError as exc:
            raise JournalIntegrityError("combat journal custody is unavailable") from exc
        finally:
            self._journal_session_local.session = None
            if descriptor is not None:
                try:
                    os.close(descriptor)
                except OSError:
                    pass

    def _read_active_journal_bytes(self, session: dict[str, Any]) -> bytes:
        descriptor = int(session["descriptor"])
        before = self._assert_journal_session(session)
        if before.st_size > _MAX_JOURNAL_BYTES:
            raise JournalIntegrityError("combat journal byte budget exceeded")
        try:
            os.lseek(descriptor, 0, os.SEEK_SET)
            chunks: list[bytes] = []
            remaining = _MAX_JOURNAL_BYTES + 1
            while remaining > 0:
                chunk = os.read(descriptor, min(64 * 1024, remaining))
                if not chunk:
                    break
                chunks.append(chunk)
                remaining -= len(chunk)
            raw = b"".join(chunks)
        except (MemoryError, OSError) as exc:
            raise JournalIntegrityError("combat journal bounded read failed") from exc
        after = self._assert_journal_session(session)
        if (
            len(raw) > _MAX_JOURNAL_BYTES
            or before.st_size != after.st_size
            or len(raw) != after.st_size
        ):
            raise JournalIntegrityError("combat journal changed while being read")
        return raw

    @staticmethod
    def _json_depth_within_budget(raw: bytes) -> bool:
        depth = 0
        in_string = False
        escaped = False
        for value in raw:
            if in_string:
                if escaped:
                    escaped = False
                elif value == 0x5C:
                    escaped = True
                elif value == 0x22:
                    in_string = False
                continue
            if value == 0x22:
                in_string = True
            elif value in (0x7B, 0x5B):
                depth += 1
                if depth > _MAX_JOURNAL_JSON_DEPTH:
                    return False
            elif value in (0x7D, 0x5D):
                depth -= 1
                if depth < 0:
                    return False
        return depth == 0 and not in_string and not escaped

    @staticmethod
    def _strict_json_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        value: dict[str, Any] = {}
        for key, item in pairs:
            if key in value:
                raise ValueError("duplicate JSON member")
            value[key] = item
        return value

    @classmethod
    def _bounded_authority_json(
        cls,
        raw: str | bytes,
        *,
        label: str,
        max_bytes: int,
    ) -> dict[str, Any]:
        """Decode one small authority object without recursive parser escape."""
        try:
            encoded = (
                raw.encode("utf-8", errors="strict")
                if isinstance(raw, str)
                else bytes(raw)
            )
            if (
                not encoded
                or len(encoded) > max_bytes
                or not cls._json_depth_within_budget(encoded)
            ):
                raise ValueError("authority JSON exceeds its structural budget")

            def reject_constant(token: str) -> None:
                raise ValueError(f"invalid JSON constant: {token}")

            value = json.loads(
                encoded.decode("utf-8", errors="strict"),
                object_pairs_hook=cls._strict_json_pairs,
                parse_constant=reject_constant,
            )
            if not isinstance(value, dict) or not cls._bounded_json_value(value):
                raise ValueError("authority JSON value budget is invalid")
            return value
        except JournalIntegrityError:
            raise
        except (
            MemoryError,
            RecursionError,
            UnicodeError,
            TypeError,
            ValueError,
            OverflowError,
        ) as exc:
            raise JournalIntegrityError(f"{label} is malformed") from exc

    @classmethod
    def _bounded_json_value(cls, value: Any, *, depth: int = 0) -> bool:
        if depth > _MAX_JOURNAL_JSON_DEPTH:
            return False
        if value is None or isinstance(value, (str, bool)):
            return True
        if isinstance(value, int):
            return not isinstance(value, bool) and -(2**63) <= value < 2**63
        if isinstance(value, float):
            return math.isfinite(value)
        if isinstance(value, (list, tuple)):
            return len(value) <= 256 and all(
                cls._bounded_json_value(item, depth=depth + 1) for item in value
            )
        if isinstance(value, dict):
            return len(value) <= 64 and all(
                isinstance(key, str)
                and len(key) <= 128
                and cls._bounded_json_value(item, depth=depth + 1)
                for key, item in value.items()
            )
        return False

    @classmethod
    def _signed_journal_schema_valid(cls, value: dict[str, Any]) -> bool:
        record_type = str(value.get("record_type") or "")
        field_contract = _JOURNAL_FIELDS_BY_TYPE.get(record_type)
        if field_contract is None:
            return False
        required, allowed = field_contract
        fields = frozenset(value)
        return bool(
            required <= fields <= allowed
            and value.get("journal_version") == _JOURNAL_VERSION
            and isinstance(value.get("sequence"), int)
            and not isinstance(value.get("sequence"), bool)
            and int(value["sequence"]) > 0
            and _HEX64.fullmatch(str(value.get("previous_hmac") or ""))
            and _HEX64.fullmatch(str(value.get("record_hmac") or ""))
            and cls._bounded_json_value(value)
        )

    def _read_pinned_journal_bytes(self) -> bytes | None:
        """Read the exact single-link journal object and prove stable topology."""
        active = self._active_journal_session()
        if active is not None:
            return self._read_active_journal_bytes(active)
        path = _absolute_path(self.receipt_path)
        topology = self._journal_topology(create_parent=False)
        if topology is None:
            return None
        descriptor: int | None = None
        flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
        try:
            descriptor = os.open(path, flags)
        except FileNotFoundError:
            return None
        except OSError as exc:
            raise JournalIntegrityError("combat journal is unreadable") from exc
        try:
            before = os.fstat(descriptor)
            attributes = int(getattr(before, "st_file_attributes", 0))
            current = os.lstat(path)
            if before.st_size > _MAX_JOURNAL_BYTES:
                raise JournalIntegrityError("combat journal byte budget exceeded")
            if (
                not stat.S_ISREG(before.st_mode)
                or int(getattr(before, "st_nlink", 1)) != 1
                or bool(attributes & 0x400)
                or not self._same_object(before, current)
                or int(getattr(current, "st_nlink", 1)) != 1
            ):
                raise JournalIntegrityError("combat journal object is unsafe")
            chunks: list[bytes] = []
            remaining = _MAX_JOURNAL_BYTES + 1
            while remaining > 0:
                chunk = os.read(descriptor, min(64 * 1024, remaining))
                if not chunk:
                    break
                chunks.append(chunk)
                remaining -= len(chunk)
            raw = b"".join(chunks)
            after = os.fstat(descriptor)
            final = os.lstat(path)
            final_topology = self._journal_topology(create_parent=False)
            if final_topology is None or (
                len(raw) > _MAX_JOURNAL_BYTES
                or not self._same_object(before, after)
                or not self._same_object(after, final)
                or before.st_size != after.st_size
                or len(raw) != after.st_size
                or int(getattr(after, "st_nlink", 1)) != 1
                or int(getattr(final, "st_nlink", 1)) != 1
                or not self._same_object(topology[0], final_topology[0])
                or not self._same_object(topology[1], final_topology[1])
            ):
                raise JournalIntegrityError("combat journal changed while being read")
            return raw
        except JournalIntegrityError:
            raise
        except (MemoryError, OSError) as exc:
            raise JournalIntegrityError("combat journal is unreadable") from exc
        finally:
            if descriptor is not None:
                try:
                    os.close(descriptor)
                except OSError:
                    pass

    def _append_pinned_journal_bytes(self, payload: bytes) -> None:
        """Append through one pinned regular object and recheck its topology."""
        active = self._active_journal_session()
        if active is not None:
            before = self._assert_journal_session(active)
            if (
                len(payload) > _MAX_JOURNAL_LINE_BYTES + 1
                or before.st_size + len(payload) > _MAX_JOURNAL_BYTES
            ):
                raise JournalIntegrityError("combat journal byte budget exceeded")
            descriptor = int(active["descriptor"])
            try:
                written = 0
                while written < len(payload):
                    count = os.write(descriptor, payload[written:])
                    if count <= 0:
                        raise JournalIntegrityError(
                            "combat journal append was incomplete"
                        )
                    written += count
                os.fsync(descriptor)
            except JournalIntegrityError:
                raise
            except OSError as exc:
                raise JournalIntegrityError("combat journal append failed") from exc
            after = self._assert_journal_session(active)
            if after.st_size != before.st_size + len(payload):
                raise JournalIntegrityError("combat journal append was incomplete")
            return
        path = _absolute_path(self.receipt_path)
        topology = self._journal_topology(create_parent=True)
        if topology is None:  # pragma: no cover - create_parent makes this impossible
            raise JournalIntegrityError("combat journal parent is unavailable")
        from angerona.core.hardening import ensure_sensitive_parent, key_acl_required

        required = key_acl_required()
        ensure_sensitive_parent(path, required=required)
        if len(payload) > _MAX_JOURNAL_LINE_BYTES + 1:
            raise JournalIntegrityError("combat journal line budget exceeded")
        descriptor: int | None = None
        flags = (
            os.O_WRONLY
            | os.O_APPEND
            | getattr(os, "O_BINARY", 0)
            | getattr(os, "O_NOFOLLOW", 0)
        )
        try:
            try:
                descriptor = os.open(path, flags)
            except FileNotFoundError:
                descriptor = os.open(path, flags | os.O_CREAT | os.O_EXCL, 0o600)
            before = os.fstat(descriptor)
            attributes = int(getattr(before, "st_file_attributes", 0))
            current = os.lstat(path)
            if (
                not stat.S_ISREG(before.st_mode)
                or int(getattr(before, "st_nlink", 1)) != 1
                or bool(attributes & 0x400)
                or before.st_size + len(payload) > _MAX_JOURNAL_BYTES
                or not self._same_object(before, current)
                or int(getattr(current, "st_nlink", 1)) != 1
            ):
                raise JournalIntegrityError("combat journal object is unsafe")
            written = 0
            while written < len(payload):
                count = os.write(descriptor, payload[written:])
                if count <= 0:
                    raise JournalIntegrityError("combat journal append was incomplete")
                written += count
            os.fsync(descriptor)
            after = os.fstat(descriptor)
            final = os.lstat(path)
            final_topology = self._journal_topology(create_parent=False)
            if final_topology is None or (
                not self._same_object(before, after)
                or not self._same_object(after, final)
                or after.st_size != before.st_size + len(payload)
                or int(getattr(after, "st_nlink", 1)) != 1
                or int(getattr(final, "st_nlink", 1)) != 1
                or not self._same_object(topology[0], final_topology[0])
                or not self._same_object(topology[1], final_topology[1])
            ):
                raise JournalIntegrityError("combat journal changed during append")
        except JournalIntegrityError:
            raise
        except OSError as exc:
            raise JournalIntegrityError("combat journal append failed") from exc
        finally:
            if descriptor is not None:
                try:
                    os.close(descriptor)
                except OSError:
                    pass

    @staticmethod
    def _journal_fingerprint(info: os.stat_result) -> tuple[int, ...]:
        return (
            int(getattr(info, "st_dev", 0)),
            int(getattr(info, "st_ino", 0)),
            int(info.st_size),
            int(getattr(info, "st_mtime_ns", 0)),
            int(getattr(info, "st_ctime_ns", 0)),
            int(getattr(info, "st_nlink", 1)),
        )

    def _invalidate_journal_cache(self) -> None:
        self._journal_cache_records = None
        self._journal_cache_legacy = ()
        self._journal_cache_fingerprint = None
        self._journal_cache_tail = b""
        self._journal_cache_authenticator = None
        self._journal_cache_graph_authenticator = None
        self._journal_cache_commits.clear()
        self._journal_cache_undone.clear()

    def _journal_cache_graph_digest(
        self, records: list[dict[str, Any]]
    ) -> bytes:
        """Authenticate every nested value retained as in-memory authority."""
        try:
            encoded = json.dumps(
                records,
                sort_keys=True,
                allow_nan=False,
                separators=(",", ":"),
            ).encode("utf-8", errors="strict")
        except (TypeError, ValueError, UnicodeError) as exc:
            raise JournalIntegrityError(
                "combat journal cache authority is not canonical"
            ) from exc
        return hmac.new(
            self._journal_key(),
            b"angerona/combat-journal-cache/v1\x00" + encoded,
            hashlib.sha256,
        ).digest()

    def _journal_cache_indexes_are_exact(
        self, records: list[dict[str, Any]]
    ) -> bool:
        """Require indexes to retain the exact authenticated record objects."""
        commits = {
            str(record.get("action_id")): record
            for record in records
            if record.get("record_type") == "commit" and record.get("action_id")
        }
        undone = {
            str(record.get("undo_of"))
            for record in records
            if record.get("record_type") == "undo_commit"
            and record.get("status") == "undone"
            and record.get("undo_of")
        }
        return bool(
            commits.keys() == self._journal_cache_commits.keys()
            and all(
                self._journal_cache_commits[action_id] is record
                for action_id, record in commits.items()
            )
            and undone == self._journal_cache_undone
        )

    def _active_journal_tail_bytes(self, session: dict[str, Any]) -> bytes:
        """Read only the terminal bounded line from the retained descriptor."""
        before = self._assert_journal_session(session)
        size = int(before.st_size)
        if size == 0:
            return b""
        descriptor = int(session["descriptor"])
        window = min(size, _MAX_JOURNAL_LINE_BYTES + 2)
        try:
            os.lseek(descriptor, size - window, os.SEEK_SET)
            chunks: list[bytes] = []
            remaining = window
            while remaining:
                chunk = os.read(descriptor, remaining)
                if not chunk:
                    break
                chunks.append(chunk)
                remaining -= len(chunk)
            raw = b"".join(chunks)
        except OSError as exc:
            raise JournalIntegrityError("combat journal tail is unreadable") from exc
        after = self._assert_journal_session(session)
        if int(after.st_size) != size or len(raw) != window or not raw.endswith(b"\n"):
            raise JournalIntegrityError("combat journal terminal line is incomplete")
        previous_newline = raw.rfind(b"\n", 0, len(raw) - 1)
        tail = raw[previous_newline + 1 :]
        if not tail or len(tail) > _MAX_JOURNAL_LINE_BYTES + 1:
            raise JournalIntegrityError("combat journal terminal line is oversized")
        return tail

    def _store_active_journal_cache(
        self,
        signed: list[dict[str, Any]],
        legacy: list[dict[str, Any]],
        raw: bytes,
    ) -> None:
        session = self._active_journal_session()
        if session is None:
            return
        info = self._assert_journal_session(session)
        # The parsed records are caller-visible from _read_journal().  Retain a
        # completely independent authority graph so no nested diagnostic value
        # can mutate the commit/undo indexes in memory.
        self._journal_cache_records = copy.deepcopy(signed)
        self._journal_cache_legacy = tuple(copy.deepcopy(legacy))
        self._journal_cache_fingerprint = self._journal_fingerprint(info)
        self._journal_cache_tail = (
            raw[raw.rfind(b"\n", 0, len(raw) - 1) + 1 :]
            if raw
            else b""
        )
        self._journal_cache_authenticator = hmac.new(
            self._journal_key(), raw, hashlib.sha256
        )
        self._journal_cache_commits = {
            str(record.get("action_id")): record
            for record in self._journal_cache_records
            if record.get("record_type") == "commit" and record.get("action_id")
        }
        self._journal_cache_undone = {
            str(record.get("undo_of"))
            for record in signed
            if record.get("record_type") == "undo_commit"
            and record.get("status") == "undone"
            and record.get("undo_of")
        }
        self._journal_cache_graph_authenticator = self._journal_cache_graph_digest(
            self._journal_cache_records
        )

    def _validated_active_journal_cache(self) -> list[dict[str, Any]] | None:
        session = self._active_journal_session()
        records = self._journal_cache_records
        if session is None or records is None:
            return None
        info = self._assert_journal_session(session)
        if self._journal_cache_fingerprint != self._journal_fingerprint(info):
            self._invalidate_journal_cache()
            return None
        authenticator = self._journal_cache_authenticator
        graph_authenticator = self._journal_cache_graph_authenticator
        if authenticator is None or graph_authenticator is None:
            self._invalidate_journal_cache()
            return None
        try:
            graph_valid = hmac.compare_digest(
                self._journal_cache_graph_digest(records), graph_authenticator
            ) and self._journal_cache_indexes_are_exact(records)
        except JournalIntegrityError:
            self._invalidate_journal_cache()
            raise
        if not graph_valid:
            self._invalidate_journal_cache()
            raise JournalIntegrityError(
                "combat journal in-memory authority graph changed"
            )
        # Metadata plus the terminal line cannot authenticate an interior
        # record. Re-HMAC the exact pinned bytes before authority is admitted;
        # the bounded journal makes this deterministic and fail-closed even if
        # an attacker restores mtime/change-time after a same-size edit.
        raw = self._read_active_journal_bytes(session)
        actual = hmac.new(self._journal_key(), raw, hashlib.sha256).digest()
        if not hmac.compare_digest(actual, authenticator.copy().digest()):
            self._invalidate_journal_cache()
            raise JournalIntegrityError("combat journal interior checkpoint changed")
        if not hmac.compare_digest(
            self._active_journal_tail_bytes(session), self._journal_cache_tail
        ):
            self._invalidate_journal_cache()
            raise JournalIntegrityError("combat journal terminal checkpoint changed")
        self._verify_recovery_anchor(records)
        return records

    def _cached_active_journal(
        self,
    ) -> tuple[list[dict[str, Any]], list[dict[str, Any]]] | None:
        records = self._validated_active_journal_cache()
        if records is None:
            return None
        return (
            copy.deepcopy(records),
            copy.deepcopy(list(self._journal_cache_legacy)),
        )

    def _read_journal(
        self, *, strict: bool = False, wait_for_response_worker: bool = False,
    ) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
        """Read one journal/anchor/witness publication, or withhold a busy view.

        A row is fsynced before its protected checkpoint and witness advance.
        Readers must share the writer's custody through the complete comparison;
        otherwise a valid in-flight publication can look like a disk rollback.
        Contention grants no cached proof and must not latch an integrity error.
        A strict queued refresh on the response worker can briefly wait for
        this in-process lock. Other readers keep their nonblocking behavior.
        """
        response_wait = (strict and wait_for_response_worker
                         and self._thread is threading.current_thread())
        acquired = (self._receipt_lock.acquire(timeout=_REOBSERVATION_JOURNAL_WAIT_S)
                    if response_wait else self._receipt_lock.acquire(blocking=False))
        if not acquired:
            raise JournalSnapshotBusy("combat journal snapshot is busy")
        try:
            if response_wait and self.generation_stop_event().is_set():
                raise JournalIntegrityError("combat journal snapshot was cancelled")
            with self._journal_writer_lease():
                return self._read_journal_under_custody(strict=strict)
        finally:
            self._receipt_lock.release()

    def _read_journal_under_custody(
        self, *, strict: bool = False
    ) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
        """Verify bytes and checkpoints while retained reader/writer custody is held."""
        if strict:
            cached = self._cached_active_journal()
            if cached is not None:
                return cached
        try:
            raw = self._read_pinned_journal_bytes()
        except JournalIntegrityError as exc:
            if strict:
                raise
            self._journal_error = str(exc)
            return [], []
        if raw is None:
            if strict:
                self._verify_recovery_anchor([])
            return [], []
        if len(raw) > _MAX_JOURNAL_BYTES:
            error = "combat journal byte budget exceeded"
            self._journal_error = error
            if strict:
                raise JournalIntegrityError(error)
            return [], []
        lines = raw.splitlines()
        if len(lines) > _MAX_JOURNAL_RECORDS:
            error = "combat journal record budget exceeded"
            self._journal_error = error
            if strict:
                raise JournalIntegrityError(error)
            return [], []
        if strict and raw and not raw.endswith(b"\n"):
            raise JournalIntegrityError("combat journal has an incomplete terminal line")
        signed: list[dict[str, Any]] = []
        legacy: list[dict[str, Any]] = []
        previous = _JOURNAL_GENESIS
        expected_sequence = 1
        signed_started = False
        for line_number, raw_line in enumerate(lines, 1):
            if (
                not raw_line
                or len(raw_line) > _MAX_JOURNAL_LINE_BYTES
                or not self._json_depth_within_budget(raw_line)
            ):
                self._journal_error = (
                    f"journal resource/schema limit at line {line_number}"
                )
                if strict:
                    raise JournalIntegrityError(self._journal_error)
                break
            try:
                line = raw_line.decode("utf-8", errors="strict")
                value = json.loads(
                    line,
                    object_pairs_hook=self._strict_json_pairs,
                    parse_constant=lambda token: (_ for _ in ()).throw(
                        ValueError(f"invalid JSON constant: {token}")
                    ),
                )
            except (MemoryError, RecursionError, TypeError, UnicodeError, ValueError):
                if signed_started:
                    self._journal_error = f"broken journal record at line {line_number}"
                    if strict:
                        raise JournalIntegrityError(self._journal_error)
                    break
                if strict:
                    raise JournalIntegrityError(
                        f"untrusted journal prefix at line {line_number}"
                    ) from None
                continue
            if not isinstance(value, dict) or not self._bounded_json_value(value):
                if strict:
                    raise JournalIntegrityError(
                        f"journal schema failure at line {line_number}"
                    )
                continue
            is_signed = (
                value.get("journal_version") == _JOURNAL_VERSION
                and value.get("record_type") in _SIGNED_RECORD_TYPES
            )
            if not is_signed:
                if signed_started:
                    self._journal_error = f"unsigned journal tail at line {line_number}"
                    if strict:
                        raise JournalIntegrityError(self._journal_error)
                    break
                if strict:
                    raise JournalIntegrityError(
                        f"untrusted journal prefix at line {line_number}"
                    )
                legacy.append({**value, "integrity_status": "legacy-untrusted"})
                continue
            if not self._signed_journal_schema_valid(value):
                self._journal_error = f"journal schema failure at line {line_number}"
                if strict:
                    raise JournalIntegrityError(self._journal_error)
                break
            signed_started = True
            supplied = str(value.get("record_hmac") or "")
            core = {key: item for key, item in value.items() if key != "record_hmac"}
            valid = (
                value.get("sequence") == expected_sequence
                and value.get("previous_hmac") == previous
                and bool(re.fullmatch(r"[0-9a-f]{64}", supplied))
                and hmac.compare_digest(supplied, self._record_hmac(core))
            )
            if not valid:
                self._journal_error = f"journal integrity failure at line {line_number}"
                if strict:
                    raise JournalIntegrityError(self._journal_error)
                break
            signed.append(value)
            previous = supplied
            expected_sequence += 1
        if not self._journal_error:
            self._journal_error = ""
        try:
            self._verify_recovery_anchor(signed)
        except JournalIntegrityError as exc:
            self._journal_error = str(exc)
            if strict:
                raise
        if strict:
            self._store_active_journal_cache(signed, legacy, raw)
        return signed, legacy

    def _append_journal(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Append one authenticated, chained, fsynced journal phase."""
        with self._receipt_lock:
            with self._journal_writer_lease():
                with (
                    self._pinned_journal_session(create=True),
                    self._recovery_anchor_transaction(),
                ):
                    try:
                        records = self._validated_active_journal_cache()
                        if records is None:
                            self._read_journal(strict=True)
                            records = self._validated_active_journal_cache()
                        if records is None:  # pragma: no cover - strict read stores it
                            raise JournalIntegrityError(
                                "combat journal checkpoint is unavailable"
                            )
                        if len(records) >= _MAX_JOURNAL_RECORDS:
                            raise JournalIntegrityError(
                                "combat journal record budget exhausted"
                            )
                        previous = (
                            str(records[-1]["record_hmac"])
                            if records
                            else _JOURNAL_GENESIS
                        )
                        retained_payload = copy.deepcopy(payload)
                        if retained_payload.get("record_type") == "commit":
                            validator = getattr(
                                self._terminal_commit_local, "validator", None
                            )
                            if callable(validator):
                                candidate = validator()
                                if (
                                    not isinstance(candidate, dict)
                                    or not self._bounded_json_value(candidate)
                                ):
                                    raise JournalIntegrityError(
                                        "mutation terminal object proof is malformed"
                                    )
                                details = retained_payload.get("details")
                                if not isinstance(details, dict):
                                    raise JournalIntegrityError(
                                        "mutation terminal details are malformed"
                                    )
                                retained_payload["details"] = {
                                    **details,
                                    **copy.deepcopy(candidate),
                                    "postcondition_verified": True,
                                }
                        core = {
                            **retained_payload,
                            "journal_version": _JOURNAL_VERSION,
                            "sequence": len(records) + 1,
                            "previous_hmac": previous,
                        }
                        record = {**core, "record_hmac": self._record_hmac(core)}
                        if not self._signed_journal_schema_valid(record):
                            raise JournalIntegrityError(
                                "combat journal record schema is invalid"
                            )
                        encoded = (
                            json.dumps(
                                record,
                                sort_keys=True,
                                allow_nan=False,
                                separators=(",", ":"),
                            )
                            + "\n"
                        ).encode("utf-8", errors="strict")
                        self._append_pinned_journal_bytes(encoded)
                        self._advance_recovery_anchor(record)
                        session = self._active_journal_session()
                        if session is None or not hmac.compare_digest(
                            self._active_journal_tail_bytes(session), encoded
                        ):
                            raise JournalIntegrityError(
                                "combat journal transaction verification failed"
                            )
                        authenticator = self._journal_cache_authenticator
                        if authenticator is None:
                            raise JournalIntegrityError(
                                "combat journal interior checkpoint is unavailable"
                            )
                        authenticator.update(encoded)
                        retained_record = copy.deepcopy(record)
                        records.append(retained_record)
                        info = self._assert_journal_session(session)
                        self._journal_cache_fingerprint = (
                            self._journal_fingerprint(info)
                        )
                        self._journal_cache_tail = encoded
                        record_type = str(record.get("record_type") or "")
                        action_id = str(record.get("action_id") or "")
                        if record_type == "commit" and action_id:
                            self._journal_cache_commits[action_id] = retained_record
                        elif (
                            record_type == "undo_commit"
                            and record.get("status") == "undone"
                            and record.get("undo_of")
                        ):
                            self._journal_cache_undone.add(
                                str(record["undo_of"])
                            )
                        self._journal_cache_graph_authenticator = (
                            self._journal_cache_graph_digest(records)
                        )
                    except Exception:
                        self._invalidate_journal_cache()
                        raise
        return record

    def _journal_has_capacity(self, required_records: int) -> bool:
        """Check worst-case record and byte capacity under journal custody."""
        records = self._validated_active_journal_cache()
        if records is None:
            self._read_journal(strict=True)
            records = self._validated_active_journal_cache()
        if records is None:  # pragma: no cover - strict read stores it
            raise JournalIntegrityError("combat journal checkpoint is unavailable")
        session = self._active_journal_session()
        if session is None:
            raise JournalIntegrityError("combat journal capacity lacks custody")
        info = self._assert_journal_session(session)
        required = max(1, int(required_records))
        required_bytes = required * (_MAX_JOURNAL_LINE_BYTES + 1)
        return bool(
            len(records) + required <= _MAX_JOURNAL_RECORDS
            and int(info.st_size) + required_bytes <= _MAX_JOURNAL_BYTES
        )

    def _reserve_journal_capacity(self, required_records: int) -> None:
        if self._journal_has_capacity(required_records):
            self._journal_saturated = False
            return
        self._journal_saturated = True
        self._journal_error = (
            "combat journal terminal capacity reservation is unavailable"
        )
        self.set_health(0, self._journal_error)
        raise JournalIntegrityError(self._journal_error)

    @contextmanager
    def _journaled_mutation(self, action: CombatAction, *,
                            canary: _CanaryMutation | None = None,
                            pinned: _PinnedFileMove | None = None,
                            event: Event | None = None) -> Iterator[None]:
        """Keep exact journal custody from intent through effect and terminal."""
        self._require_host_mutation_authority(canary=canary, action=action, pinned=pinned)
        admitted_policy = self.policy()
        with self._receipt_lock:
            with self._journal_writer_lease():
                with self._pinned_journal_session(create=True):
                    self._reserve_journal_capacity(
                        _JOURNAL_MUTATION_RESERVE_RECORDS
                    )
                    self._journal_intent(action)
                    if self._validated_active_journal_cache() is None:
                        raise JournalIntegrityError(
                            "combat journal intent checkpoint is unavailable"
                        )
                    # Locks, protected-store admission and fsync can block.
                    # Retain this exact dispatch before its combined final guard;
                    # no native effect is admitted until current proof returns.
                    startup_deception = (event is None and action.action == "activate_honeypots"
                        and action.combat_id == "startup" and action.trigger_module == self.name
                        and action.details.get("module") == "Smart Deception")
                    previous_dispatch = getattr(self._response_dispatch_local, "context", None)
                    self._response_dispatch_local.context = None if startup_deception else (event, canary, action, pinned)
                    try:
                        self._require_host_mutation_authority(canary=canary, action=action, pinned=pinned)
                        if self.policy() != admitted_policy:
                            raise HostMutationHeld("Response policy changed while the durable intent was being persisted.")
                        yield
                    finally:
                        self._response_dispatch_local.context = previous_dispatch
                    if self._validated_active_journal_cache() is None:
                        raise JournalIntegrityError(
                            "combat journal terminal checkpoint is unavailable"
                        )

    def _journal_intent(self, action: CombatAction) -> None:
        self._append_journal({
            **asdict(action),
            "record_type": "intent",
            "status": "pending",
            "intent_at": time.time(),
        })

    @contextmanager
    def _terminal_commit_validator(
        self, validator: Callable[[], dict[str, Any]]
    ) -> Iterator[None]:
        """Bind an exact-object proof to the generic terminal writer.

        The validator is thread-local because the receipt lock serializes the
        transaction while nested helpers may still enter the journal writer.
        Calling it from the retained journal writer closes the former wrapper
        boundary where an alias could appear after the quarantine helper's
        final check but before the signed applied receipt.
        """
        previous = getattr(self._terminal_commit_local, "validator", None)
        self._terminal_commit_local.validator = validator
        try:
            yield
        finally:
            self._terminal_commit_local.validator = previous

    def _journal_commit(self, action: CombatAction) -> CombatAction:
        committed = CombatAction(
            **{
                **asdict(action),
                "details": {
                    **action.details,
                    "postcondition_verified": True,
                },
                "status": "applied",
            }
        )
        record = self._append_journal({
            **asdict(committed),
            "record_type": "commit",
            "committed_at": time.time(),
        })
        details = record.get("details")
        if not isinstance(details, dict):  # pragma: no cover - schema enforces this
            raise JournalIntegrityError("mutation terminal details are unavailable")
        return CombatAction(**{
            **asdict(committed),
            "details": copy.deepcopy(details),
        })

    def _commit_after_mutation(
        self,
        action: CombatAction,
        *,
        release_before_rollback: Callable[[], None] | None = None,
        canary: _CanaryMutation | None = None,
    ) -> CombatAction | None:
        """Commit a mutation or immediately roll back an explicit orphan.

        The original durable intent remains recoverable if any follow-up write
        also fails.  A successful immediate rollback is closed with a terminal
        failure record; a failed rollback remains non-terminal so startup
        reconciliation will retry it.
        """
        try:
            return self._journal_commit(action)
        except Exception as exc:
            self._journal_error = f"commit failed: {type(exc).__name__}"
            orphan_payload = {
                **asdict(action),
                "record_type": "orphan",
                "status": "orphaned",
                "orphaned_at": time.time(),
                "error": self._journal_error,
                "rollback_state": "pending",
            }
            try:
                orphan_record = self._append_journal(orphan_payload)
            except Exception:
                orphan_record = orphan_payload

            if not action.reversible:
                self._trip_mutation_circuit(
                    orphan_record,
                    f"{self._journal_error}; non-reversible mutation requires review",
                )
                return None

            # Some mutations retain an object handle that deliberately denies
            # a second delete/rename handle. Keep that custody through the
            # terminal commit attempt, then release it only if exact rollback
            # is required. The still-durable intent remains authoritative.
            if release_before_rollback is not None:
                try:
                    release_before_rollback()
                except Exception as release_exc:
                    self._trip_mutation_circuit(
                        orphan_record,
                        "mutation custody could not be released for rollback: "
                        f"{type(release_exc).__name__}",
                    )
                    return None

            undo_id = f"undo-{uuid.uuid4().hex[:16]}"
            try:
                self._append_undo_phase(
                    "undo_intent", orphan_record, undo_id, recovery=True
                )
            except Exception:
                pass
            ok, rollback_error = self._undo_record(orphan_record, canary=canary) if canary is not None else self._undo_record(orphan_record)
            try:
                self._append_undo_phase(
                    "undo_commit" if ok else "undo_failure",
                    orphan_record,
                    undo_id,
                    error=rollback_error,
                    recovery=True,
                )
            except Exception:
                pass
            if ok:
                self._journal_failure(
                    action,
                    f"{self._journal_error}; immediate rollback completed",
                )
            else:
                try:
                    recovery_record = self._append_journal({
                        **orphan_payload,
                        "orphaned_at": time.time(),
                        "rollback_state": "retry_on_startup",
                        "rollback_error": str(rollback_error)[:1000],
                    })
                except Exception:
                    recovery_record = orphan_record
                self._trip_mutation_circuit(
                    recovery_record,
                    f"rollback failed: {rollback_error}",
                )
            return None

    def _rollback_uncertain_reversible_mutation(
        self,
        action: CombatAction,
        reason: str,
        *,
        release_custody: Callable[[], None],
        canary: _CanaryMutation | None = None,
    ) -> None:
        """Durably orphan then reverse a mutation with an uncertain boundary."""
        orphan_payload = {
            **asdict(action),
            "record_type": "orphan",
            "status": "orphaned",
            "orphaned_at": time.time(),
            "error": str(reason)[:1000],
            "rollback_state": "pending",
        }
        try:
            orphan = self._append_journal(orphan_payload)
        except Exception:
            orphan = orphan_payload
        try:
            release_custody()
        except Exception as exc:
            self._trip_mutation_circuit(
                orphan,
                f"mutation custody release failed: {type(exc).__name__}",
            )
            return
        undo_id = f"undo-{uuid.uuid4().hex[:16]}"
        try:
            self._append_undo_phase(
                "undo_intent", orphan, undo_id, recovery=True
            )
        except Exception as exc:
            self._trip_mutation_circuit(
                orphan, "uncertain mutation rollback intent was not durable",
                cause=exc,
            )
            return
        ok, rollback_error = self._undo_record(orphan, canary=canary) if canary is not None else self._undo_record(orphan)
        try:
            self._append_undo_phase(
                "undo_commit" if ok else "undo_failure",
                orphan,
                undo_id,
                error=rollback_error,
                recovery=True,
            )
        except Exception:
            ok = False
            rollback_error = "uncertain mutation rollback terminal was not durable"
        if ok:
            self._journal_failure(
                action, f"{reason}; uncertain mutation rolled back"
            )
            return
        self._trip_mutation_circuit(
            orphan, f"uncertain mutation rollback failed: {rollback_error}"
        )

    def _trip_mutation_circuit(
        self, record: dict[str, Any], reason: str,
        *, cause: BaseException | None = None,
    ) -> None:
        """Disarm all later mutation until this exact orphan is recovered."""
        action_id = str(record.get("action_id") or "")
        if action_id:
            self._recovery_required[action_id] = dict(record)
        self._mutation_blocked = True
        self._journal_error = str(reason)[:1000]
        self.set_health(0, "RECOVERY REQUIRED — Combat mutation circuit open")
        # Original private alerts retain a bounded typed cause for this failure
        # boundary. Exception messages, paths, credentials and frame locals are
        # deliberately excluded; this detail grants no response authority.
        cause_types: list[str] = []
        cause_codes: list[dict[str, Any]] = []
        seen: set[int] = set()
        while isinstance(cause, BaseException) and len(cause_types) < 4:
            if id(cause) in seen:
                break
            seen.add(id(cause))
            name = type(cause).__name__
            cause_types.append(
                name if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,63}", name)
                else "Exception"
            )
            diagnostic: dict[str, Any] = {"cause_index": len(cause_types) - 1}
            for field, allowed_codes in (("winerror", {5, 32, 33}),
                                         ("errno", {1, 5, 13, 16, 26, 28})):
                try:
                    value = getattr(cause, field, None)
                except Exception:
                    value = None
                if type(value) is int and value in allowed_codes:
                    diagnostic[field] = value
            try:
                boundary = getattr(cause, "angerona_write_boundary", None)
            except Exception:
                boundary = None
            if type(boundary) is str and boundary == "credential-atomic-replace":
                diagnostic["boundary"] = boundary
            if len(diagnostic) > 1:
                cause_codes.append(diagnostic)
            cause = cause.__cause__
        self.emit(
            "Adversary Combat disarmed itself after a mutation could not be "
            "durably committed or immediately rolled back. No later response "
            "mutation will run until exact recovery succeeds.",
            Severity.CRITICAL,
            disposition="health",
            response_authorized=False,
            recovery_required=True,
            action_id=action_id or None,
            recovery_error=self._journal_error,
            **({"recovery_cause_types": cause_types} if cause_types else {}),
            **({"recovery_cause_codes": cause_codes} if cause_codes else {}),
        )

    def _journal_failure(self, action: CombatAction, error: str) -> None:
        try:
            self._append_journal({
                "record_type": "failure",
                "action_id": action.action_id,
                "combat_id": action.combat_id,
                "action": action.action,
                "failed_at": time.time(),
                "status": "failed",
                "error": str(error)[:1000],
            })
        except Exception:
            # The original journal exception remains the authoritative failure.
            pass

    def _mark_nonreversible_uncertain(
        self, action: CombatAction, reason: str
    ) -> None:
        """Keep a possibly completed irreversible mutation non-terminal."""
        generation = str(action.details.get("mutation_generation") or "")
        if not _MUTATION_GENERATION.fullmatch(generation):
            generation = secrets.token_hex(16)
            action = CombatAction(**{
                **asdict(action),
                "details": {**action.details, "mutation_generation": generation},
            })
        orphan_payload = {
            **asdict(action),
            "record_type": "orphan",
            "status": "orphaned",
            "orphaned_at": time.time(),
            "error": str(reason)[:1000],
            "mutation_started": True,
            "rollback_state": "operator_disposition_required",
        }
        try:
            record = self._append_journal(orphan_payload)
        except Exception:
            # The fsynced intent remains the durable pending record. Current-run
            # authority still fails closed even if the richer orphan phase could
            # not be appended; restart reconstructs the circuit from the intent.
            record = orphan_payload
        self._trip_mutation_circuit(
            record,
            f"uncertain non-reversible mutation: {str(reason)[:900]}",
        )

    @staticmethod
    def _action(
        action: str,
        target: str,
        event: Event,
        combat_id: str,
        *,
        reversible: bool,
        details: dict[str, Any],
    ) -> CombatAction:
        normalized_details = dict(details)
        trigger = event.details if isinstance(event.details, dict) else {}
        # These values become part of the signed terminal journal record.  A
        # later bus-signed response claim cannot borrow this action for a
        # different detector event or drill step.
        normalized_details.update({
            "aar_trigger_event_digest": event.hmac_sig,
            "aar_trigger_run_id": trigger.get("run_id"),
            "aar_trigger_step_id": trigger.get("step_id"),
            "aar_origin_event_digest": trigger.get("origin_event_digest"),
            "aar_origin_module": trigger.get("origin_module"),
            "aar_origin_ts": trigger.get("origin_ts"),
        })
        if not reversible:
            normalized_details["mutation_generation"] = secrets.token_hex(16)
        return CombatAction(
            action_id=f"act-{uuid.uuid4().hex[:16]}",
            combat_id=combat_id,
            action=action,
            applied_at=time.time(),
            reversible=reversible,
            target=target,
            details=normalized_details,
            trigger_module=event.module,
            trigger_ts=event.ts,
        )

    def _quarantine_file(
        self, raw_path: str, event: Event, combat_id: str
    ) -> CombatAction | None:
        if self.policy().quarantine_files is not True:
            return None
        try:
            canary = self._practice_mutation(event, "quarantine_file", require_host=True)
        except HostMutationHeld:
            # A recognized issuer proof was refused. Installed Protect must
            # not turn that refusal into an ordinary unbound file response.
            self._response_decision("issuer_canary_held")
            return None
        if canary is not None:
            try:
                if str(_absolute_path(Path(raw_path))) != canary.target:
                    return None
            except (OSError, TypeError, ValueError):
                return None
        if canary is None and not self._host_mutation_allowed():
            return None
        action: CombatAction | None = None
        handoff_lease: Any = None
        handoff_started = False
        handoff_succeeded = False
        yara_handoff = False
        source: Path | None = None
        try:
            source = _absolute_path(Path(raw_path).expanduser())
            quarantine = _absolute_path(self.quarantine_root)
            if quarantine == source or quarantine in source.parents:
                return None
            if self._is_protected_file(source):
                return None
            destination_dir = quarantine / combat_id
            destination = destination_dir / source.name
            if destination.exists():
                destination = destination_dir / f"{uuid.uuid4().hex[:8]}-{source.name}"
            yara_handoff = bool(canary is not None and event.module == "YARA Scanner"
                                and (event.details or {}).get("yara_control_claim_id"))
            if yara_handoff or os.name == "nt" and (event.details or {}).get(
                "receipt_type") == "purple_simulation_validation":
                from angerona.modules.purple_guard import RedTeamValidationLease

                modules = getattr(self._manager, "modules", {})
                guard = modules.get("Purple Remediation Guard") if isinstance(
                    modules, dict
                ) else None
                lease = getattr(guard, "_validation_lease", None)
                if type(lease) is not RedTeamValidationLease:
                    raise OSError("signed marker response has no live custody lease")
                if yara_handoff:
                    enrollment = RedTeamValidationLease.begin_yara_containment(
                        lease, self, event, source)
                else:
                    enrollment = RedTeamValidationLease.begin_marker_containment(
                        lease, self, event, source)
                handoff_lease = lease
                handoff_started = True
            with _PinnedFileMove(source) as pinned:
                def release_custody_before_rollback() -> None:
                    try:
                        if handoff_started:
                            RedTeamValidationLease.abort_marker_containment(
                                handoff_lease, self, source, recapture=False
                            )
                    finally:
                        pinned.close()

                if handoff_started:
                    descriptor = pinned.duplicate_custody_descriptor()
                    try:
                        held = os.fstat(descriptor)
                        if (
                            (held.st_dev, held.st_ino, held.st_size,
                             held.st_mtime_ns)
                            != tuple(enrollment.get(field) for field in
                                     ("device", "inode", "size", "mtime_ns"))
                            or int(getattr(held, "st_nlink", 1)) != 1
                            or pinned.crosses_volume(destination)
                        ):
                            raise OSError("marker handoff changed exact file identity")
                    finally:
                        os.close(descriptor)
                source_link_count = pinned.require_single_link()
                digest = pinned.sha256()
                # Bind response to the bytes the detector actually inspected.
                # A pathname can be replaced while a response waits in queue.
                # Do not quarantine that replacement on an earlier verdict.
                observed_digest = (event.details or {}).get("observed_content_sha256")
                if observed_digest is not None and (
                    not isinstance(observed_digest, str)
                    or not re.fullmatch(r"[0-9a-f]{64}", observed_digest)
                    or not hmac.compare_digest(digest, observed_digest)
                ):
                    self._response_decision("file_content_changed")
                    return None
                planned_strategy = (
                    "cross_volume_copy"
                    if pinned.crosses_volume(destination)
                    else "rename"
                )
                action = self._action(
                    "quarantine_file",
                    str(source),
                    event,
                    combat_id,
                    reversible=True,
                    details={
                        "original": str(source),
                        "quarantine": str(destination),
                        "sha256": digest,
                        "file_identity": pinned.identity,
                        "source_identity": pinned.identity,
                        "source_link_count": source_link_count,
                        "move_strategy": planned_strategy,
                    },
                )
                if yara_handoff:
                    binding = RedTeamValidationLease.bind_yara_containment_action(
                        handoff_lease, self, event, action, pinned)
                    action = CombatAction(**{**asdict(action),
                        "details": {**action.details, **binding}})
                with self._journaled_mutation(action, canary=canary, pinned=pinned, event=event):
                    destination_identity = ""
                    native_dispatch_started = False
                    try:
                        pinned.require_single_link()
                        if handoff_started:
                            with self._canary_dispatch_guard(canary):
                                with RedTeamValidationLease.marker_move_guard(
                                    handoff_lease, source,
                                ):
                                    self._require_host_mutation_authority(canary=canary, action=action, pinned=pinned)
                                    native_dispatch_started = True
                                    destination_identity = pinned.rename_to(destination)
                        else:
                            self._require_host_mutation_authority(canary=canary, action=action, pinned=pinned)
                            native_dispatch_started = True
                            destination_identity = pinned.rename_to(destination)
                        destination_link_count = pinned.require_single_link()
                        if pinned.sha256() != digest:
                            raise OSError("quarantine postcondition digest failed")
                        action = CombatAction(**{
                            **asdict(action),
                            "details": {
                                **action.details,
                                "file_identity": destination_identity,
                                "destination_link_count": destination_link_count,
                                "move_strategy": pinned.move_strategy,
                            },
                        })

                        def terminal_object_proof() -> dict[str, Any]:
                            link_count = pinned.require_single_link()
                            terminal_digest = pinned.sha256()
                            if terminal_digest != digest:
                                raise OSError(
                                    "quarantine terminal object digest drifted"
                                )
                            if handoff_started:
                                # Windows duplicates share a file cursor. Publish
                                # the witness only after Combat's last digest read.
                                descriptor = pinned.duplicate_custody_descriptor()
                                RedTeamValidationLease.complete_marker_containment(
                                    handoff_lease, self, source, descriptor
                                )
                            return {
                                "destination_link_count": link_count,
                                "terminal_object_sha256": terminal_digest,
                                "terminal_object_identity": pinned.identity,
                            }

                        # Retain exact object/directory custody and run the proof
                        # from inside the signed terminal writer. Any exception
                        # from the final check through the commit boundary is an
                        # orphaned moved object and follows exact rollback/recovery.
                        pinned.require_single_link()
                        if pinned.sha256() != digest:
                            raise OSError("quarantine pre-commit object drifted")
                        with self._terminal_commit_validator(terminal_object_proof):
                            committed = self._commit_after_mutation(
                                action,
                                release_before_rollback=release_custody_before_rollback,
                                canary=canary,
                            )
                            handoff_succeeded = bool(
                                committed is not None
                                and committed.status == "applied"
                            )
                            return committed
                    except Exception as exc:
                        if not native_dispatch_started:
                            # No rename/copy API was entered. Keep the ordinary
                            # durable failure path; there is no effect to undo.
                            raise
                        if destination_identity:
                            action = CombatAction(**{
                                **asdict(action),
                                "details": {
                                    **action.details,
                                    "file_identity": destination_identity,
                                    "move_strategy": pinned.move_strategy,
                                },
                            })
                        self._rollback_uncertain_reversible_mutation(
                            action,
                            f"quarantine mutation boundary failed: "
                            f"{type(exc).__name__}",
                            release_custody=release_custody_before_rollback,
                            canary=canary,
                        )
                        if handoff_started:
                            self.emit(
                                "Adversary Combat could not verify the drill marker move.",
                                Severity.MEDIUM,
                                disposition="health",
                                response_authorized=False,
                                response_failure_reason="marker_mutation_or_terminal_failed",
                            )
                        return None
        except (OSError, RuntimeError, ValueError, JournalIntegrityError) as exc:
            if action is not None:
                self._journal_failure(action, f"{type(exc).__name__}: {exc}")
            if (event.details or {}).get("receipt_type") == (
                "purple_simulation_validation"
            ):
                reason = (
                    "windows_sharing_conflict"
                    if int(getattr(exc, "winerror", 0) or 0) == 32
                    else "marker_custody_handoff_failed"
                )
                self.emit(
                    "Adversary Combat could not secure exact drill marker custody.",
                    Severity.MEDIUM,
                    disposition="health",
                    response_authorized=False,
                    response_failure_reason=reason,
                )
            return None
        finally:
            try:
                if handoff_started and not handoff_succeeded and source is not None:
                    RedTeamValidationLease.abort_marker_containment(
                        handoff_lease, self, source, recapture=True
                    )
            finally:
                # An abort/recapture failure must not leave an issued YARA
                # claim available for a second transaction. Custody uncertainty
                # stays with the existing journal; this grants no new effect.
                if handoff_started and yara_handoff:
                    RedTeamValidationLease.finish_yara_containment(
                        handoff_lease, self, event, action, succeeded=handoff_succeeded)

    def _acquire_termination_lease(
        self, action: CombatAction, *, canary: _CanaryMutation | None = None,
    ) -> Any:
        """Acquire object custody independently of psutil's cached PID view."""
        from angerona.core.windows_process_lease import WindowsProcessLease

        lease = WindowsProcessLease(
            action.details.get("pid"), action.details.get("create_time"),
            action.details.get("exe"),
        )
        try:
            image = Path(lease.identity.image)
            if (lease.identity.pid in {os.getpid(), os.getppid()}
                    or PureWindowsPath(lease.identity.image).name.casefold()
                    in _SYSTEM32_NEVER_CONTAIN
                    or self._is_system_path(image)):
                raise ValueError("native process image is protected")
            # Acquisition precedes journal admission: use only the explicit
            # issuer proof, never ambient dispatch context for another stage.
            self._require_not_owned_identity(lease.identity, canary=canary, action=action)
            return lease
        except BaseException:
            lease.close()
            raise

    def _terminate_process_transaction(
        self, process: Any, action: CombatAction, *, event: Event | None = None,
        expected_policy: CombatPolicy | None = None,
        canary: _CanaryMutation | None = None,
    ) -> CombatAction | None:
        """Serialize intent through commit/orphan for one irreversible kill.

        The same lock guards operator disposition.  A disposition therefore
        cannot observe or terminalize the bare in-flight intent while the host
        effect and its postcondition are still unresolved.
        """
        # Installed/canary authority precedes acquisition. Exact target ownership
        # is admitted below from the actual retained termination object.
        if not self._host_mutation_allowed(canary=canary):
            return None
        baseline = self.policy() if expected_policy is None else expected_policy
        def authorize_dispatch():
            self._require_host_mutation_authority(canary=canary, action=action)
            if self.policy() != baseline:
                raise HostMutationHeld("Response policy changed before process dispatch.")
            if event is not None:
                self._require_current_response_event(event, canary=canary)
                if lease is not None:
                    self._require_not_owned_identity(lease.identity, canary=canary, action=action)
                if not self._integrity_ok(event) or "terminate_process" not in (self._response_actions(event) or ()):
                    raise HostMutationHeld("Original producer proof or exact termination contract was revoked.")
                supplied, observed_birth = self._expected_process_start(event.details)
                if (event.details.get("pid") != action.details.get("pid") or not supplied or observed_birth is None
                        or abs(observed_birth - float(action.details.get("create_time", -1))) > .001):
                    raise HostMutationHeld("Original process generation no longer matches the admitted action.")
                from angerona.core.breach_state import verified_breach
                historical = verified_breach(event, self._bus, getattr(self._manager, "modules", {}), require_fresh=False)
                if historical is not None and verified_breach(event, self._bus, getattr(self._manager, "modules", {})) is None:
                    raise HostMutationHeld("Confirmed native evidence expired before dispatch.")
            # Producer/contract verification may itself perform bounded reads.
            self._require_host_mutation_authority(canary=canary, action=action)
            if self.policy() != baseline:
                raise HostMutationHeld("Response policy changed before process dispatch.")
        with self._receipt_lock:
            mutation_started = False
            lease = None
            committed = None
            try:
                if _WINDOWS_PROCESS_CUSTODY:
                    # Failure refuses this Windows operation. In particular,
                    # there is no fallback to a second PID-based kill.
                    lease = self._acquire_termination_lease(action, canary=canary)
                    action = CombatAction(**{
                        **asdict(action),
                        "details": {
                            **action.details,
                            "process_custody": "windows-retained-handle-v1",
                            "native_pid": lease.identity.pid,
                            "native_birth_ticks": lease.identity.birth_ticks,
                            "native_image": lease.identity.image,
                        },
                    })
                custody = (self._retained_process_custody(action, lease, canary=canary)
                           if lease is not None else nullcontext())
                with custody:
                    with self._journaled_mutation(action, canary=canary, event=event):
                        if lease is not None:
                            # Persistence can block. Recheck the same object and
                            # deadline after intent and again at native dispatch.
                            lease.validate(alive=True)
                            authorize_dispatch()
                            with self._canary_dispatch_guard(canary):
                                lease.terminate(before_dispatch=authorize_dispatch)
                            mutation_started = lease.dispatch_started
                            lease.wait_terminated(timeout=3.0)
                            with self._terminal_commit_validator(lease.terminal_proof):
                                committed = self._commit_after_mutation(action)
                        else:
                            # Cross the uncertainty boundary before kill(): an
                            # exception from the call cannot prove that no effect
                            # occurred.
                            authorize_dispatch()
                            mutation_started = True
                            with self._canary_dispatch_guard(canary):
                                authorize_dispatch()
                                process.kill()
                            try:
                                process.wait(timeout=3)
                            except Exception:
                                pass
                            if process.is_running():
                                self._mark_nonreversible_uncertain(
                                    action,
                                    "process termination postcondition was not proven",
                                )
                                return None
                            committed = self._commit_after_mutation(action)
            except Exception as exc:
                mutation_started = mutation_started or bool(
                    lease is not None and lease.dispatch_started
                )
                if mutation_started:
                    self._mark_nonreversible_uncertain(
                        action, f"{type(exc).__name__}: {exc}"
                    )
                else:
                    self._journal_failure(action, f"{type(exc).__name__}: {exc}")
                committed = None
            finally:
                if lease is not None:
                    try:
                        lease.close()
                    except Exception as exc:
                        if mutation_started or lease.dispatch_started:
                            self._mark_nonreversible_uncertain(
                                action, "process custody release failed: "
                                f"{type(exc).__name__}: {exc}",
                            )
                        else:
                            self._journal_failure(action, "process custody release failed")
                        committed = None
            return committed

    def _act_on_process(
        self,
        pid: object,
        policy: CombatPolicy,
        event: Event,
        combat_id: str,
        *,
        allowed_actions: frozenset[str] | None = None,
        expected_policy: CombatPolicy | None = None,
    ) -> list[CombatAction] | None:
        if type(pid) is not int or pid <= 0 or psutil is None:
            return None
        allowed = _CONTRACT_ACTIONS if allowed_actions is None else allowed_actions
        if ("terminate_process" not in allowed and "suspend_process" not in allowed
                and "isolate_program" not in allowed):
            return None
        canary = self._practice_mutation(event, "terminate_process")
        if canary is not None and pid != canary.target:
            return None
        if not self._host_mutation_allowed(canary=canary):
            return None
        baseline_policy = self.policy() if expected_policy is None else expected_policy
        if self.policy() != baseline_policy:
            return None
        # Killing the response engine itself ends autonomous defense.  Parent
        # exclusion prevents a child detector from terminating its launcher.
        if pid in {os.getpid(), os.getppid()}:
            return None
        actions: list[CombatAction] = []
        try:
            process = psutil.Process(pid)
            created = float(process.create_time())
            name = process.name()
            exe = process.exe() or ""
        except Exception:
            return None
        details = event.details if isinstance(event.details, dict) else {}
        start_supplied, expected_start = self._expected_process_start(details)
        if start_supplied and expected_start is None:
            return None
        if expected_start is not None and abs(created - expected_start) > 0.001:
            return None
        if name.casefold() in _SYSTEM32_NEVER_CONTAIN:
            return None
        if exe and self._is_system_path(Path(exe)):
            return None
        try:
            # Native companion admission belongs to the actual process/program
            # lease below; the psutil suspension guard uses query-only custody.
            self._require_current_response_event(event, canary=canary)
        except HostMutationHeld:
            self._response_decision("owned_process_held")
            return None
        # A sampled file hash cannot authorize a different current process image.
        if (details.get("observed_content_sha256") and self._event_path(event)
                and os.path.normcase(os.path.abspath(exe))
                != os.path.normcase(os.path.abspath(self._event_path(event)))):
            return None
        # Close the check/use window as far as psutil permits. A reused PID must
        # never inherit a response intended for the prior process instance.
        try:
            if abs(float(process.create_time()) - created) > 0.001:
                return None
        except Exception:
            return None
        exact_suspend_only = (
            "suspend_process" in allowed and "terminate_process" not in allowed
        )
        suspend_requested = (
            exact_suspend_only
            or policy.process_action == "suspend"
            or policy.mode == "contain"
        )
        terminate_first = (
            policy.mode == "maximum"
            and policy.process_action == "terminate"
            and "terminate_process" in allowed
            and not suspend_requested
        )
        if (not terminate_first and policy.block_network and exe
                and "isolate_program" in allowed):
            action = self._block_program(exe, pid, created, event, combat_id)
            if action is not None:
                actions.append(action)
        action: CombatAction | None = None
        suspend_started = False
        try:
            if suspend_requested:
                # The canary exception grants no suspension or program/network
                # authority, even when a tagged process contract lists them.
                if not self._host_mutation_allowed():
                    return actions
                if "suspend_process" not in allowed:
                    return actions
                action = self._action(
                    "suspend_process",
                    f"{name} ({pid})",
                    event,
                    combat_id,
                    reversible=True,
                    details={
                        "pid": pid,
                        "create_time": created,
                        "name": name,
                        "exe": exe,
                    },
                )
                with self._journaled_mutation(action, event=event):
                    self._require_host_mutation_authority()
                    suspend_started = True
                    process.suspend()
                    time.sleep(0.05)
                    verified = process.status() == getattr(
                        psutil, "STATUS_STOPPED", "stopped"
                    )
                    if not verified:
                        self._rollback_uncertain_reversible_mutation(
                            action, "process suspend postcondition failed",
                            release_custody=lambda: None,
                        )
                        return actions
                    committed = self._commit_after_mutation(action)
                    if committed is not None:
                        actions.append(committed)
                    return actions
            else:
                if "terminate_process" not in allowed:
                    return actions
                action = self._action(
                    "terminate_process",
                    f"{name} ({pid})",
                    event,
                    combat_id,
                    reversible=False,
                    details={
                        "pid": pid,
                        "create_time": created,
                        "name": name,
                        "exe": exe,
                    },
                )
                committed = self._terminate_process_transaction(process, action, event=event,
                    expected_policy=baseline_policy, canary=canary)
                if committed is not None:
                    actions.append(committed)
                    # This response targets one process generation. Once its
                    # exit is verified, a PID-bound program rule cannot pass
                    # the existing live-process postcondition. Do not delay
                    # the kill or install a persistent fence for a dead target.
                    return actions
                if (terminate_first and policy.block_network and exe
                        and "isolate_program" in allowed
                        and not self._mutation_blocked
                        and not self._recovery_required
                        and not self._journal_saturated
                        and not self.stopping):
                    # A pre-effect refusal may still permit the existing
                    # reversible response. Uncertain termination latches the
                    # mutation circuit and must never reach this fallback.
                    try:
                        identity_matches = (
                            process.is_running()
                            and abs(float(process.create_time()) - created) <= 0.001
                            and os.path.normcase(os.path.abspath(process.exe()))
                            == os.path.normcase(os.path.abspath(exe))
                        )
                    except Exception:
                        identity_matches = False
                    if identity_matches:
                        fenced = self._block_program(exe, pid, created, event, combat_id)
                        if fenced is not None:
                            actions.append(fenced)
                return actions
        except Exception as exc:
            if action is not None:
                if suspend_started:
                    self._rollback_uncertain_reversible_mutation(
                        action, f"process suspend boundary failed: {type(exc).__name__}",
                        release_custody=lambda: None,
                    )
                else:
                    self._journal_failure(action, f"{type(exc).__name__}: {exc}")
        return actions

    def _firewall_step_completed(self) -> None:
        """Record real bounded work only for the initialized current worker."""
        if (self._thread is threading.current_thread()
                and self.status == "running"
                and self._response_initialized
                and not self.stopping):
            self.mark_cycle_complete(interval_seconds=1.0)

    def _practice_mutation(self, event: Event, operation: str, *,
                           require_host: bool = False) -> _CanaryMutation | None:
        """Bind only an issuer-enrolled canary to its immutable original event."""
        if type(event) is not Event or operation not in {"quarantine_file", "terminate_process"}:
            return None
        try:
            from angerona.modules.purple_guard import RedTeamValidationLease, _lease_authority
            original = copy.deepcopy(event)
            modules = getattr(self._manager, "modules", {})
            guard = modules.get("Purple Remediation Guard") if isinstance(modules, dict) else None
            lease = getattr(guard, "_validation_lease", None)
            state = _lease_authority(lease)
            details = original.details
            with state.lock:
                if operation == "quarantine_file":
                    target = str(_absolute_path(Path(details["path"])))
                    record = (state.artifact_handles or {}).get(os.path.normcase(target))
                    if record is None or record[0] is None:
                        return None
                    identity = copy.deepcopy(record[1])
                    authority = RedTeamValidationLease._queued_file_reobservations(lease)
                    if not authority.note_mutation(self, original):
                        raise HostMutationHeld("The queued original was consumed for fresh observation.")
                else:
                    target = details["pid"]
                    identity = RedTeamValidationLease._validated_process_identity(
                        state, pid=target, token=details.get("correlation_token"),
                        process_create_time=details.get("process_create_time"), require_live=True,
                    )
                proof = _CanaryMutation(original, original.hmac_sig, lease, operation,
                                        target, self.lifecycle_generation, identity)
                if not require_host:
                    return proof if self._canary_mutation_valid(proof) else None
            # Bind proof and host admission in one synchronous check after
            # releasing construction custody. The required canary is verified
            # even under Protect; no result crosses later native acquisition.
            self._require_host_mutation_authority(canary=proof, require_canary=True)
            return proof
        except HostMutationHeld:
            if require_host:
                raise  # A refused recognized proof is not an absent canary.
            return None
        except (AttributeError, KeyError, OSError, RuntimeError, TypeError, ValueError):
            return None

    def _canary_mutation_valid(self, proof: _CanaryMutation, *,
                               action: CombatAction | None = None,
                               pinned: _PinnedFileMove | None = None,
                               restoring: bool = False) -> bool:
        """Recheck live issuer, original contract and exact held object/child."""
        try:
            from angerona.modules.purple_guard import (
                PurpleGuard, RedTeamValidationLease, _purple_simulation_receipt_core,
                _canonical_json, _lease_authority, verify_validation_purple_event,
                verify_queued_file_event,
            )
            if (type(proof) is not _CanaryMutation or type(self) is not AdversaryCombat
                    or proof.generation != self.lifecycle_generation
                    or proof.operation not in {"quarantine_file", "terminate_process"}
                    or self._bus is None or not self._bus.integrity_enabled
                    or proof.event.hmac_sig != proof.signature or not self._bus.verify(proof.event)
                    or proof.operation not in (self._response_actions(proof.event) or ())):
                return False
            policy = self.policy()
            if (restoring and proof.operation != "quarantine_file"
                    or (not restoring and proof.operation == "quarantine_file" and policy.quarantine_files is not True)
                    or (proof.operation == "terminate_process"
                        and (policy.process_action != "terminate" or policy.mode == "contain"))):
                return False
            if proof.event.module == "YARA Scanner":
                # The practice branch does not reach ordinary producer checks.
                # Its captured YARA verifier must run at every barrier itself.
                from angerona.modules.purple_guard import verify_yara_control_event
                return bool(proof.operation == "quarantine_file"
                    and verify_yara_control_event(proof.lease, self, proof.event,
                        action=action, pinned=pinned, restoring=restoring))
            state = _lease_authority(proof.lease)
            details = proof.event.details
            modules = getattr(self._manager, "modules", {})
            with state.lock:
                if (state.manager is not self._manager or state.bus is not self._bus
                        or not isinstance(modules, dict) or modules.get(self.name) is not self
                        or type(state.module) is not PurpleGuard
                        or modules.get(state.module.name) is not state.module
                        or getattr(state.module, "_validation_lease", None) is not proof.lease
                        or state.data_root != self.data_root.resolve(strict=False)
                        or state.released or not state.consumed or state.artifact_custody_failed
                        or time.monotonic() > state.run_deadline_monotonic
                        or (proof.operation == "quarantine_file"
                            and (_purple_simulation_receipt_core(details) is None
                                 or not verify_queued_file_event(proof.lease, self, proof.event)))
                        or (proof.operation == "terminate_process"
                            and details.get("redteam_detector_receipt_version") != 2)
                        or details.get("lease_id") != state.lease_id
                        or details.get("receipt_id") != state.receipt_id
                        or details.get("run_id") != state.bound_run_id
                        or details.get("target") != str(state.target)):
                    return False
                if action is not None:
                    if action.action != proof.operation:
                        return False
                    if proof.operation == "quarantine_file":
                        if (str(_absolute_path(Path(action.target))) != proof.target
                                or action.details.get("original") != proof.target
                                or action.details.get("sha256") != proof.identity.get("sha256")):
                            return False
                    elif (action.details.get("pid") != proof.target
                          or abs(float(action.details.get("create_time", -1))
                                 - float(details["process_create_time"])) > .001
                          or hashlib.sha256(os.path.normcase(str(action.details.get("exe", ""))).encode()).hexdigest()
                          != proof.identity.get("executable_sha256")):
                        return False
                if proof.operation == "terminate_process":
                    if details.get("evidence_kind") != "nonce_tagged_process" or details.get("pid") != proof.target:
                        return False
                    current = RedTeamValidationLease._validated_process_identity(
                        state, pid=proof.target, token=details.get("correlation_token"),
                        process_create_time=details.get("process_create_time"), require_live=True,
                    )
                    return bool(current and current.get("identity_sha256") == proof.identity.get("identity_sha256")
                                and verify_validation_purple_event(proof.lease, proof.event,
                                                                  {"attack_ids": [details.get("technique")]}))
                if (details.get("evidence_kind") != "inert_file_marker"
                        or str(_absolute_path(Path(details["path"]))) != proof.target
                        or Path(proof.target).parent != state.target):
                    return False
                key = os.path.normcase(proof.target)
                record = (state.artifact_handles or {}).get(key)
                if record is None or record[1] != proof.identity:
                    return False
                if key not in (state.artifact_handoffs or set()):
                    # The mandatory verifier rechecks the whole live scope.
                    return bool(verify_validation_purple_event(proof.lease, proof.event,
                                                              {"attack_ids": [details.get("technique")]}))
                # During the existing exclusive handoff the issuer deliberately
                # releases its read descriptor. Only Combat's actual pin may
                # bridge that interval; a path, label or registry entry cannot.
                # This branch cannot use that verifier, so retain its full
                # live-scope check before inspecting the exclusive native pin.
                if not RedTeamValidationLease._state_matches(proof.lease):
                    return False
                expected_pin = action.details.get("quarantine") if restoring and action is not None else proof.target
                if (restoring and (action is None or Path(str(expected_pin)).parent.parent != self.quarantine_root
                                   or Path(str(expected_pin)).parent.name != action.combat_id)):
                    return False
                if (record[0] is not None or type(pinned) is not _PinnedFileMove
                        or str(pinned.path) != expected_pin or pinned.require_single_link() != 1
                        or pinned.sha256() != proof.identity.get("sha256")):
                    return False
                descriptor = pinned.duplicate_custody_descriptor()
                try:
                    held = os.fstat(descriptor)
                    expected = tuple(proof.identity.get(field) for field in ("device", "inode", "size", "mtime_ns"))
                    if (held.st_dev, held.st_ino, held.st_size, held.st_mtime_ns) != expected:
                        return False
                    if restoring:
                        try:
                            Path(proof.target).lstat()
                        except FileNotFoundError:
                            pass
                        else:
                            return False
                    else:
                        named = Path(proof.target).lstat()
                        if (named.st_dev, named.st_ino, named.st_size, named.st_mtime_ns) != expected:
                            return False
                finally:
                    os.close(descriptor)
                return bool(state._verify_hmac(str(details.get("detector_receipt_mac") or ""),
                    _canonical_json(_purple_simulation_receipt_core(details))))
        except (AttributeError, KeyError, OSError, RuntimeError, TypeError, ValueError):
            return False

    @contextmanager
    def _canary_dispatch_guard(self, proof: _CanaryMutation | None):
        # Preserve the issuer's state-lock -> marker-move-lock ordering, and
        # prevent release from racing the final native canary dispatch.
        if proof is None:
            yield
            return
        from angerona.modules.purple_guard import _lease_authority
        state = _lease_authority(proof.lease)
        with state.lock:
            yield

    def _require_current_response_event(self, event, *, canary=None, admission=False,
                                        action=None, pinned=None, require_canary=False):
        """Current original proof, separate from source/installed authority.

        SpywareGuard's new native-hash path MUST retain producer proof. Existing
        immutable detector verifiers are rechecked where available. Other
        established exact-contract families retain their current policy while
        producer-owned monotonic receipt adoption remains an explicit gap.
        """
        if type(event) is not Event:
            raise HostMutationHeld("Original response event integrity is unavailable.")
        from angerona.core.response_proof import event_proof_digest
        try:
            event_proof_digest(event)  # Complete plain-tree bounds before verification.
        except (ValueError, TypeError, AttributeError, OverflowError, RecursionError):
            raise HostMutationHeld("Original response event exceeds proof bounds.") from None
        if not self._integrity_ok(event):
            raise HostMutationHeld("Original response event integrity is unavailable.")
        authority = self._queued_file_authority(event)
        details = event.details if isinstance(event.details, dict) else {}
        if ((authority is not None and not self._queued_file_event_valid(event, admission=admission))
                or (details.get("redteam_detector_receipt_version") == 3
                    and details.get("receipt_type") == "purple_simulation_validation"
                    and authority is None)):
            raise HostMutationHeld("Queued file observation lineage is unavailable or consumed.")
        if (type(event.ts) not in (int, float) or not math.isfinite(event.ts)
                or not -1 <= time.time() - event.ts <= 30):
            raise HostMutationHeld("Original response evidence expired.")
        # Legacy SOAR envelopes change module, timestamp and payload. A new
        # authenticated transport receipt cannot renew an original detector's
        # expired/revoked proof. Until an immutable-original adapter exists,
        # reject these envelopes at admission AND every dispatch recheck.
        if event.module == "Active Response SOAR Request":
            raise HostMutationHeld("Synthetic SOAR response has no retained exact original producer proof.")
        # Display classification is not an issuer/native contract. Bind the
        # requested live proof to this exact signed original; its full check
        # stays AFTER potentially blocking classification/producer work below.
        if require_canary and (type(canary) is not _CanaryMutation
                or canary.signature != event.hmac_sig):
            raise HostMutationHeld("Current issuer-owned canary proof is unavailable.")
        if event_disposition(event) == "practice":
            if admission and not require_canary and event.module == "YARA Scanner":
                # Ordinary practice admission is non-authorizing, but the new
                # YARA path also proves its captured native receipt here.
                if self._practice_mutation(event, "quarantine_file") is None:
                    raise HostMutationHeld("Current issuer-owned YARA proof is unavailable.")
                return
            # Admission makes no practice authority claim. The existing live
            # issuer/child/marker checks remain mandatory after durable intent.
            if admission and not require_canary:
                return
            if canary is None or not self._canary_mutation_valid(canary, action=action, pinned=pinned):
                raise HostMutationHeld("Current issuer-owned practice proof is unavailable.")
            return
        producer = getattr(self._manager, "modules", {}).get(event.module)
        verifier = getattr(producer, "verify_response_event", None)
        if event.module == "SpywareGuard" and not callable(verifier):
            raise HostMutationHeld("Current SpywareGuard native producer proof is unavailable.")
        if admission and callable(getattr(producer, "verify_response_admission", None)):
            verifier = producer.verify_response_admission
        if not callable(verifier):
            verifier = getattr(producer, "verify_detection_event", None)
        if callable(verifier):
            if (not isinstance(producer, BaseModule) or producer.name != event.module
                    or not type(producer).__module__.startswith("angerona.modules.")
                    or producer.stopping):
                raise HostMutationHeld("Original detector generation is unavailable.")
            try:
                current = verifier(event) is True
            except Exception:
                current = False
            if not current:
                raise HostMutationHeld("Original immutable producer proof expired or was revoked.")
        if require_canary and not self._canary_mutation_valid(canary, action=action, pinned=pinned):
            raise HostMutationHeld("Current issuer-owned canary proof is unavailable.")

    def _owned_inert_probe_admitted(self, identity, *, canary, action) -> bool:
        """Narrow issuer-owned termination of a Core-admitted tool probe only.

        This is evaluated only after a complete fresh exclusion snapshot. A
        child PID, UI/wrapper root, role label, copied token or public setting
        cannot create admission. Every existing native barrier calls it anew.
        """
        try:
            from angerona.gui.red_team_bridge import RedTeamBridge
            owner = getattr(self._manager, "red_team_tool_owner", None)
            if (type(owner) is not RedTeamBridge or type(canary) is not _CanaryMutation
                    or type(action) is not CombatAction
                    or action.action != canary.operation or action.action != "terminate_process"
                    or canary.target != identity.pid
                    or not self._canary_mutation_valid(canary, action=action)):
                return False
            details = canary.event.details
            return owner.validate_probe_identity(identity,
                token=details.get("correlation_token"), run_id=details.get("run_id"),
                lease=canary.lease) is True
        except (AttributeError, OSError, RuntimeError, TypeError, ValueError):
            return False

    def _require_not_owned_identity(self, identity, *, canary=None, action=None):
        from angerona.core.werfault_guard import OwnedProcessReadError, read_owned_process_snapshot
        import ntpath
        try:
            snapshot = read_owned_process_snapshot(
                getattr(self._manager, "owned_process_identities", None),
                not_before=time.monotonic(), clock=time.monotonic)
        except OwnedProcessReadError as error:
            with self._admission_lock:
                self._owned_process_hold_reason = error.reason_code
                self._owned_process_hold_phase = error.supplier_phase.phase if error.supplier_phase else ""
                self._owned_process_hold_failure_kind = error.supplier_phase.failure_kind if error.supplier_phase else ""
            suffix = (" (" + error.supplier_phase.phase + "/" + error.supplier_phase.failure_kind + ")"
                      if error.supplier_phase else "")
            raise HostMutationHeld("Current companion ownership is unknown: " + error.reason_code + suffix) from None
        image = ntpath.normcase(ntpath.normpath(identity.image))
        for row in snapshot.rows:
            if row.pid != identity.pid or row.birth_ticks != str(identity.birth_ticks):
                continue
            if (row.image == image and row.role == "redteam-tool"
                    and self._owned_inert_probe_admitted(identity, canary=canary, action=action)):
                # Retain the original short lease through the issuer/native
                # reads. This validation never renews the supplier's rows.
                try:
                    read_owned_process_snapshot(lambda: snapshot.rows,
                        not_before=snapshot.checked_monotonic, clock=time.monotonic)
                except OwnedProcessReadError as error:
                    with self._admission_lock:
                        self._owned_process_hold_reason = error.reason_code
                    raise HostMutationHeld("Companion ownership expired during exact probe admission: "
                        + error.reason_code) from None
                continue
            # A contradictory image for one exact process generation is unknown,
            # never an exemption or permission based only on a reused PID.
            reason = "owned-companion" if row.image == image else "owned-image-mismatch"
            with self._admission_lock:
                self._owned_process_hold_reason = reason
                self._owned_process_hold_phase = self._owned_process_hold_failure_kind = ""
            raise HostMutationHeld("Exact companion process generation is protected: " + reason)
        with self._admission_lock:
            self._owned_process_hold_reason = ""
            self._owned_process_hold_phase = self._owned_process_hold_failure_kind = ""

    @contextmanager
    def _retained_process_custody(self, action: CombatAction, lease, *, canary=None):
        """Bind the actual retained native object to this exact transaction.

        No report field, proof dictionary or caller observation flag can create
        custody. Native validation remains with the lease owner at its existing
        barriers; authority callbacks use only the already acquired identity.
        """
        from angerona.core.program_firewall_lease import ProgramFirewallLease
        from angerona.core.windows_process_lease import WindowsProcessLease

        if type(lease) not in {WindowsProcessLease, ProgramFirewallLease}:
            raise HostMutationHeld("Process custody requires the actual retained native lease.")
        previous = getattr(self._response_dispatch_local, "process_custody", None)
        self._response_dispatch_local.process_custody = _RetainedProcessCustody(
            action.action_id, action.action, lease, getattr(lease, "identity", None))
        try:
            self._retained_process_identity(action)
            self._require_not_owned_identity(lease.identity, canary=canary, action=action)
            yield
        finally:
            self._response_dispatch_local.process_custody = previous

    def _retained_process_identity(self, action: CombatAction):
        """Return cached real custody, or None only when no scope exists."""
        from angerona.core.program_firewall_lease import ProgramFirewallLease
        from angerona.core.windows_process_lease import (
            ProcessObjectIdentity, WindowsProcessLease, _image_path,
        )

        custody = getattr(self._response_dispatch_local, "process_custody", None)
        if custody is None:
            return None
        try:
            if (type(custody) is not _RetainedProcessCustody or type(action) is not CombatAction
                    or type(action.action_id) is not str or not 1 <= len(action.action_id) <= 128
                    or custody.action_id != action.action_id or custody.operation != action.action):
                raise ValueError("retained process transaction differs")
            lease = custody.lease
            if action.action == "terminate_process":
                if type(lease) is not WindowsProcessLease or lease.query_only is not False:
                    raise ValueError("termination requires its actual mutating lease")
                WindowsProcessLease.check_deadline(lease)
            elif action.action == "isolate_program":
                if type(lease) is not ProgramFirewallLease:
                    raise ValueError("program isolation requires its actual program lease")
                ProgramFirewallLease.check_deadline(lease)
            else:
                raise ValueError("process custody scope does not support this operation")
            identity = lease.identity
            details = action.details
            if type(details) is not dict:
                raise ValueError("exact process action details are unavailable")
            born = details.get("create_time")
            if (type(identity) is not ProcessObjectIdentity or identity != custody.identity
                    or type(identity.pid) is not int or not 0 < identity.pid <= 0xFFFFFFFF
                    or type(identity.birth_ticks) is not int
                    or not 116444736000000000 < identity.birth_ticks <= 0xFFFFFFFFFFFFFFFF
                    or type(identity.image) is not str or type(details.get("exe")) is not str
                    or type(details.get("pid")) is not int or details["pid"] != identity.pid
                    or type(born) not in (int, float) or not math.isfinite(born)
                    or abs(identity.create_time - born) > .001
                    or _image_path(details.get("exe")) != _image_path(identity.image)
                    or (action.action == "isolate_program"
                        and _image_path(action.target) != _image_path(identity.image))):
                raise ValueError("retained native identity differs from exact action")
            return identity
        except Exception:
            raise HostMutationHeld("The exact retained process custody no longer binds this action.") from None

    def _require_process_not_owned(self, pid, created, exe, *, canary=None, action=None):
        # Native identity is observed only on the existing response worker.
        # Failure is held; no float-to-FILETIME reconstruction or psutil fallback.
        # Observation never asks for PROCESS_TERMINATE access.
        from angerona.core.windows_process_lease import WindowsProcessLease
        lease = None
        try:
            lease = WindowsProcessLease(pid, created, exe, query_only=True)
            lease.validate(alive=True)
            self._require_not_owned_identity(lease.identity, canary=canary, action=action)
        except HostMutationHeld:
            raise
        except Exception:
            raise HostMutationHeld("Exact native process ownership could not be checked.") from None
        finally:
            if lease is not None:
                try:
                    lease.close()
                except Exception:
                    raise HostMutationHeld("Native ownership observation did not retire.") from None

    def _require_host_mutation_authority(self, *, check_policy: bool = True,
                                         canary: _CanaryMutation | None = None,
                                         action: CombatAction | None = None,
                                         pinned: _PinnedFileMove | None = None,
                                         restoring: bool = False, require_canary: bool = False) -> None:
        """No legacy/new queue route can turn Source Observe into Protect.

        This observes the existing native installed authority; it accepts no
        setting, report, environment flag or caller-supplied trust receipt.
        A private live canary binding may admit only its exact enrolled control;
        it never establishes installed host authority or a public Undo grant.
        Restorative Undo may run with automatic policy disabled, but still
        requires installed authority and a live, non-stopped generation.
        """
        from angerona.core.breach_state import protect_authority
        allowed, reason = protect_authority()
        host_reason = reason
        dispatch = (getattr(self._response_dispatch_local, "context", None)
                    if check_policy and not restoring else None)
        guard_policy = self.policy() if dispatch is not None else None
        # Only this exact retained issuer-file boundary can combine its two
        # synchronous checks. The final current-event guard below MUST perform
        # the full live issuer/native scope check before this call returns.
        # No proof result or deadline is retained across a native/effect barrier.
        deferred_canary = bool(allowed is not True and check_policy is True and restoring is False
            and require_canary is False
            and type(dispatch) is tuple and len(dispatch) == 4
            and type(canary) is _CanaryMutation and canary is dispatch[1]
            and type(action) is CombatAction and action is dispatch[2]
            and action.action == canary.operation == "quarantine_file"
            and type(pinned) is _PinnedFileMove and pinned is dispatch[3]
            and type(dispatch[0]) is Event and dispatch[0].hmac_sig == canary.signature)
        canary_valid = False
        if require_canary or (allowed is not True and canary is not None and not deferred_canary):
            canary_valid = self._canary_mutation_valid(
                canary, action=action, pinned=pinned, restoring=restoring)
        canary_only = bool(allowed is not True and canary is not None
                           and (deferred_canary or canary_valid))
        if require_canary and not canary_valid:
            allowed, reason = False, "Current issuer-owned canary proof is unavailable."
        elif canary_only:
            allowed, reason = True, "Only the exact live issuer-enrolled canary is admitted."
        if self.stopping or self.generation_stop_event().is_set():
            allowed, reason = False, "The owning response generation has stopped."
        elif check_policy and not self.policy().enabled:
            allowed, reason = False, "Automatic response policy is disabled."
        elif (check_policy and action is not None and action.action == "quarantine_file"
              and self.policy().quarantine_files is not True):
            allowed, reason = False, "File quarantine is disabled in the current response policy."
        with self._admission_lock:
            # A tentative canary premise is never installed host authority;
            # publish an observed Protect loss even if its final proof refuses.
            self._host_authority_verified = allowed is True and not canary_only
            self._host_authority_reason = "" if allowed is True and not canary_only else str(host_reason if canary_only else reason)[:500]
        if allowed is not True:
            raise HostMutationHeld(str(reason)[:500])
        # Exact restorative/rollback custody remains available after original
        # evidence expires; it retains every existing authority/receipt gate.
        if dispatch is not None:
            response_event, response_canary, response_action, response_pin = dispatch
            action = response_action if action is None else action
            canary = response_canary if canary is None else canary
        if (check_policy and not restoring and action is not None
                and action.action in {"terminate_process", "suspend_process", "isolate_program"}):
            identity = self._retained_process_identity(action)
            if identity is not None:
                self._require_not_owned_identity(identity, canary=canary, action=action)
            else:
                self._require_process_not_owned(action.details.get("pid"),
                    action.details.get("create_time"), action.details.get("exe"),
                    canary=canary, action=action)
        if dispatch is not None:
            # Recheck expiry after native lease/roster acquisition can block.
            if deferred_canary:
                self._require_current_response_event(response_event, canary=response_canary,
                    action=action, pinned=response_pin, require_canary=True)
            else:
                self._require_current_response_event(response_event, canary=response_canary,
                                                    action=action, pinned=response_pin)
            # Scope/native checks can themselves block. Preserve freshness,
            # generation and the complete policy immediately after they return.
            if self.stopping or self.generation_stop_event().is_set():
                raise HostMutationHeld("The owning response generation has stopped.")
            if self.policy() != guard_policy:
                raise HostMutationHeld("Response policy changed during current proof verification.")
            if not -1 <= time.time() - response_event.ts <= 30:
                raise HostMutationHeld("Original response evidence expired.")

    def _host_mutation_allowed(self, *, check_policy: bool = True,
                               canary: _CanaryMutation | None = None,
                               action: CombatAction | None = None,
                               pinned: _PinnedFileMove | None = None) -> bool:
        try:
            self._require_host_mutation_authority(check_policy=check_policy, canary=canary,
                                                  action=action, pinned=pinned)
            return True
        except HostMutationHeld:
            return False

    def _run_firewall(self, arguments: list[str]) -> bool:
        if os.name != "nt":
            return False
        try:
            self._require_host_mutation_authority(check_policy=arguments[:2] != ["delete", "rule"])
            from angerona.core.win import run_hidden
            executable = self._lockdown_netsh()

            try:
                result = run_hidden(
                    [executable, "advfirewall", "firewall", *arguments],
                    cwd=os.path.dirname(executable),
                    capture_output=True,
                    text=True,
                    timeout=15,
                )
            finally:
                self._firewall_step_completed()
            if int(getattr(result, "returncode", 1)) != 0:
                return False
            rule_name = next(
                (value[5:] for value in arguments if value.casefold().startswith("name=")),
                "",
            )
            if not rule_name:
                return True
            operation = tuple(value.casefold() for value in arguments[:2])
            if operation == ("add", "rule"):
                return self._firewall_rule_exists(rule_name) is True
            if operation == ("delete", "rule"):
                return self._firewall_rule_exists(rule_name) is False
            return True
        except Exception:
            return False

    @staticmethod
    def _lockdown_netsh() -> str:
        """Resolve the OS utility without PATH/current-directory discovery."""
        if os.name != "nt":
            raise OSError("Windows lockdown provider is unavailable")
        import ctypes
        from ctypes import wintypes
        kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel.GetSystemDirectoryW.argtypes = (wintypes.LPWSTR, wintypes.UINT)
        kernel.GetSystemDirectoryW.restype = wintypes.UINT
        buffer = ctypes.create_unicode_buffer(32768)
        length = kernel.GetSystemDirectoryW(buffer, len(buffer))
        if not 0 < length < len(buffer):
            raise OSError("The Windows system directory is unavailable")
        return os.path.join(buffer.value, "netsh.exe")

    def _owned_windows_output(self, command: list[str], *, encoding: str, cancel=None) -> tuple[int, str] | None:
        # The same atomic Windows job used for disposable startup probes owns
        # this fixed OS utility and descendants. No shell, PATH lookup, visible
        # console or unbounded pipe capture is involved; the temporary output
        # handle is deleted on close. A failed retirement cannot attest scope.
        probe = None
        try:
            if self.stopping or (cancel is not None and cancel.is_set()):
                return None
            import tempfile
            from angerona.startup import _WindowsProbe
            from angerona.core.privilege import sanitized_child_environment
            with tempfile.TemporaryFile(mode="w+b") as output:
                probe = _WindowsProbe(command, cwd=os.path.dirname(command[0]),
                                      env=sanitized_child_environment(), stdout=output)
                deadline = time.monotonic() + 10
                while probe.poll() is None:
                    if (self.stopping or (cancel is not None and cancel.is_set())
                            or time.monotonic() >= deadline or os.fstat(output.fileno()).st_size > 32768):
                        return None
                    time.sleep(.05)
                if not probe.wait_tree(timeout=1):
                    return None
                returncode = probe.returncode
                probe.close()
                probe = None
                output.seek(0)
                raw = output.read(32769)
                if len(raw) > 32768:
                    return None
                return returncode, raw.decode(encoding, errors="strict")
        except Exception:
            return None
        finally:
            if probe is not None:
                try:
                    probe.close()
                except Exception:
                    # Its retained native owner/reaper preserves custody.
                    pass
            self._firewall_step_completed()

    def _lockdown_query(self, arguments: list[str], *, cancel=None) -> str | None:
        if arguments[:2] in (["firewall", "add"], ["firewall", "delete"]):
            if not self._host_mutation_allowed(check_policy=arguments[:2] != ["firewall", "delete"]):
                return None
        try:
            result = self._owned_windows_output([self._lockdown_netsh(), "advfirewall", *arguments],
                                                encoding="oem", cancel=cancel)
        except Exception:
            return None
        if result is None:
            return None
        returncode, text = result
        if returncode != 0 and not (returncode == 1 and arguments[:3] == ["firewall", "show", "rule"]
                and text.strip().casefold() == "no rules match the specified criteria."):
            return None
        return text

    def _lockdown_effective_policy_query(self, *, cancel=None) -> str | None:
        """Read effective policy, never persistent/local settings in isolation.

        The script is a fixed literal and uses the OS-owned module manifest.
        No imported report, rule name or target is interpolated into code.
        ActiveStore covers Domain, Private and Public, including profiles that
        may become active later; COM's current-profile state alone is not proof.
        """
        from angerona.core.privilege import trusted_powershell_path
        script = r"""
$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'
[Console]::OutputEncoding=New-Object System.Text.UTF8Encoding($false)
Import-Module (Join-Path $PSHOME 'Modules\NetSecurity\NetSecurity.psd1') -ErrorAction Stop
$profiles=@(Get-NetFirewallProfile -PolicyStore ActiveStore -Name Domain,Private,Public -ErrorAction Stop | ForEach-Object {
    [ordered]@{name=[string]$_.Name; enabled=[string]$_.Enabled;
        local_rules=[string]$_.AllowLocalFirewallRules; inbound_rules=[string]$_.AllowInboundRules;
        disabled_interfaces=@($_.DisabledInterfaceAliases)}
})
$policy=New-Object -ComObject HNetCfg.FwPolicy2
[ordered]@{version=1; store='ActiveStore'; modify_state=[int]$policy.LocalPolicyModifyState; profiles=$profiles} |
    ConvertTo-Json -Depth 5 -Compress
"""
        try:
            result = self._owned_windows_output([str(trusted_powershell_path()), "-NoLogo", "-NoProfile",
                "-NonInteractive", "-EncodedCommand", base64.b64encode(script.encode("utf-16-le")).decode("ascii")],
                encoding="utf-8-sig", cancel=cancel)
            return result[1] if result is not None and result[0] == 0 else None
        except Exception:
            return None

    def _lockdown_effective_policy(self, *, cancel=None) -> bool:
        """Unknown, GPO override or any unmerged/disabled profile stays held."""
        self._lockdown_policy_reason = "Effective firewall policy cannot verify all-profile local-rule merge and enforcement permission; no lockdown is claimed."
        output = self._lockdown_effective_policy_query(cancel=cancel)
        if type(output) is not str or len(output) > 32768:
            return False
        def unique_pairs(pairs):
            values = {}
            for key, value in pairs:
                if key in values:
                    raise ValueError("duplicate effective-policy field")
                values[key] = value
            return values
        try:
            result = json.loads(output, object_pairs_hook=unique_pairs)
            if (type(result) is not dict or set(result) != {"version", "store", "modify_state", "profiles"}
                    or type(result["version"]) is not int or result["version"] != 1 or result["store"] != "ActiveStore"
                    or type(result["modify_state"]) is not int or result["modify_state"] != 0
                    or type(result["profiles"]) is not list or len(result["profiles"]) != 3):
                return False
            names = set()
            for profile in result["profiles"]:
                if (type(profile) is not dict or set(profile) != {"name", "enabled", "local_rules", "inbound_rules", "disabled_interfaces"}
                        or type(profile["name"]) is not str or profile["name"] not in {"Domain", "Private", "Public"}
                        or profile["name"] in names or profile["enabled"] != "True"
                        or profile["local_rules"] != "True" or profile["inbound_rules"] != "True"
                        or profile["disabled_interfaces"] != []):
                    return False
                names.add(profile["name"])
            valid = names == {"Domain", "Private", "Public"}
            if valid:
                self._lockdown_policy_reason = ""
            return valid
        except (ValueError, TypeError, RecursionError):
            return False

    @staticmethod
    def _lockdown_rule_fields(output: str, rule: str, direction: str) -> bool:
        """Strict English provider projection; unknown/localized data is held."""
        if type(output) is not str or len(output) > 32768:
            return False
        fields = {}
        for line in output.splitlines():
            if ":" not in line:
                continue
            key, value = line.split(":", 1)
            key = re.sub(r"[^a-z]", "", key.casefold())
            if key in fields:
                return False
            fields[key] = value.strip().casefold()
        profiles = fields.get("profiles", "")
        all_profiles = profiles in {"any", "all"} or set(re.split(r"[,\s]+", profiles)) == {"domain", "private", "public"}
        any_value = {"any", "all", "*"}
        return bool(fields.get("rulename") == rule.casefold()
                    and fields.get("enabled") == "yes"
                    and fields.get("direction") == direction
                    and all_profiles and fields.get("action") == "block"
                    and fields.get("interfacetypes") in any_value
                    and fields.get("localip") in any_value and fields.get("remoteip") in any_value
                    and fields.get("protocol") in {"any", "256"}
                    and fields.get("program") in any_value and fields.get("service") in any_value
                    and all(fields.get(key, "any") in any_value for key in ("localport", "remoteport")))

    def _lockdown_profiles_enabled(self, *, cancel=None) -> bool:
        arguments = ["show", "allprofiles", "state"]
        output = self._lockdown_query(arguments, cancel=cancel) if cancel is not None else self._lockdown_query(arguments)
        if output is None:
            return False
        profiles = re.findall(r"(?im)^\s*(Domain|Private|Public)\s+Profile\s+Settings\s*:", output)
        states = re.findall(r"(?im)^\s*State\s+(ON|OFF)\s*$", output)
        return len(profiles) == 3 and {value.casefold() for value in profiles} == {"domain", "private", "public"} and states == ["ON"] * 3

    def _lockdown_rule_scope(self, rule: str, direction: str, *, cancel=None) -> bool:
        if not self._managed_rule("isolate_host", rule):
            return False
        arguments = ["firewall", "show", "rule", f"name={rule}", "verbose"]
        output = self._lockdown_query(arguments, cancel=cancel) if cancel is not None else self._lockdown_query(arguments)
        return output is not None and self._lockdown_rule_fields(output, rule, direction)

    def _run_lockdown_firewall(self, arguments: list[str]) -> bool:
        rule = next((value[5:] for value in arguments if value.startswith("name=")), "")
        if (self.stopping or arguments[:2] not in (["add", "rule"], ["delete", "rule"])
                or not self._managed_rule("isolate_host", rule)):
            return False
        if not self._host_mutation_allowed(check_policy=arguments[:2] != ["delete", "rule"]):
            return False
        output = self._lockdown_query(["firewall", *arguments])
        if output is None:
            return False
        if arguments[:2] == ["add", "rule"]:
            direction = next((value[4:] for value in arguments if value.startswith("dir=")), "")
            return self._lockdown_rule_scope(rule, direction)
        if arguments[:2] == ["delete", "rule"]:
            return self._lockdown_rule_present(rule) is False
        return False

    def _lockdown_rule_present(self, rule: str) -> bool | None:
        if not self._managed_rule("isolate_host", rule):
            return None
        check = self._lockdown_query(["firewall", "show", "rule", f"name={rule}"])
        if check is None:
            return None
        if check.strip().casefold() == "no rules match the specified criteria.":
            return False
        names = re.findall(r"(?im)^\s*Rule\s+Name\s*:\s*(.+?)\s*$", check)
        return True if len(names) == 1 and names[0].casefold() == rule.casefold() else None

    def _firewall_rule_exists(self, rule_name: str) -> bool | None:
        """Return exact presence, proven absence, or unavailable evidence."""
        if os.name != "nt" or not rule_name:
            return None
        try:
            from angerona.core.win import run_hidden
            executable = self._lockdown_netsh()

            try:
                result = run_hidden(
                    [
                        executable, "advfirewall", "firewall", "show", "rule",
                        f"name={rule_name}",
                    ],
                    cwd=os.path.dirname(executable),
                    capture_output=True,
                    text=True,
                    timeout=15,
                )
            finally:
                self._firewall_step_completed()
            output = (
                str(getattr(result, "stdout", "") or "")
                + "\n"
                + str(getattr(result, "stderr", "") or "")
            ).casefold()
            code = int(getattr(result, "returncode", 1))
            if len(output) > 32768:
                return None
            if code in {0, 1} and output.strip() == "no rules match the specified criteria.":
                return False
            names = re.findall(r"(?im)^\s*Rule\s+Name\s*:\s*(.+?)\s*$", output)
            if code == 0 and names == [rule_name.casefold()]:
                return True
            # An error, empty response, or unsupported/localized output is not
            # proof that an intent-bound firewall mutation has disappeared.
            return None
        except Exception:
            return None

    @staticmethod
    def _managed_rule(action: str, rule: str) -> bool:
        pattern = _MANAGED_RULE_PATTERNS.get(action)
        return pattern is not None and pattern.fullmatch(rule) is not None

    @classmethod
    def _valid_rule_set(cls, action: str, rules: list[str]) -> bool:
        if not rules or len(set(rules)) != len(rules):
            return False
        if not all(cls._managed_rule(action, rule) for rule in rules):
            return False
        if action in {"block_remote_ip", "isolate_host"}:
            return (
                len(rules) == 2
                and {rule.rsplit("-", 1)[-1] for rule in rules} == {"in", "out"}
                and len({rule.rsplit("-", 1)[0] for rule in rules}) == 1
            )
        return action == "isolate_program" and len(rules) == 1

    @staticmethod
    def _combat_action_from_record(record: dict[str, Any]) -> CombatAction | None:
        fields = {
            "action_id", "combat_id", "action", "applied_at", "reversible",
            "target", "details", "trigger_module", "trigger_ts", "status",
        }
        try:
            return CombatAction(**{key: record[key] for key in fields})
        except (KeyError, TypeError, ValueError):
            return None

    @staticmethod
    def _mutation_generation_from_record(record: dict[str, Any]) -> str:
        details = record.get("details")
        if not isinstance(details, dict):
            return ""
        generation = str(details.get("mutation_generation") or "")
        return generation if _MUTATION_GENERATION.fullmatch(generation) else ""

    @classmethod
    def _valid_nonreversible_recovery_orphan(
        cls, record: dict[str, Any]
    ) -> bool:
        action = cls._combat_action_from_record(record)
        return bool(
            action is not None
            and not action.reversible
            and record.get("record_type") == "orphan"
            and record.get("status") == "orphaned"
            and record.get("mutation_started") is True
            and record.get("rollback_state") == "operator_disposition_required"
            and cls._mutation_generation_from_record(record)
            and isinstance(record.get("sequence"), int)
            and int(record["sequence"]) > 0
            and re.fullmatch(r"[0-9a-f]{64}", str(record.get("record_hmac") or ""))
        )

    @staticmethod
    def _normalized_recovery_reason(reason: object) -> str:
        return " ".join(str(reason).split())[:500]

    @classmethod
    def _valid_recovery_challenge(
        cls, challenge: dict[str, Any], orphan: dict[str, Any]
    ) -> bool:
        try:
            return bool(
                set(challenge) == _RECOVERY_CHALLENGE_FIELDS
                and cls._valid_nonreversible_recovery_orphan(orphan)
                and challenge.get("record_type") == "recovery_challenge"
                and challenge.get("action_id") == orphan.get("action_id")
                and challenge.get("combat_id") == orphan.get("combat_id")
                and challenge.get("action") == orphan.get("action")
                and challenge.get("status") == "authorization_pending"
                and challenge.get("disposition") in _RECOVERY_DISPOSITIONS
                and _HEX64.fullmatch(str(challenge.get("reason_digest") or ""))
                and challenge.get("bound_record_hmac") == orphan.get("record_hmac")
                and challenge.get("bound_record_sequence") == orphan.get("sequence")
                and challenge.get("mutation_generation")
                == cls._mutation_generation_from_record(orphan)
                and isinstance(challenge.get("challenge_counter"), int)
                and int(challenge["challenge_counter"]) > 0
                and _RECOVERY_CHALLENGE_NONCE.fullmatch(
                    str(challenge.get("challenge_nonce") or "")
                )
                and _RECOVERY_CHALLENGE_NONCE.fullmatch(
                    str(challenge.get("install_epoch") or "")
                )
                and isinstance(challenge.get("sequence"), int)
                and int(challenge["sequence"]) > int(orphan["sequence"])
                and math.isfinite(float(challenge.get("issued_at", -1)))
                and float(challenge["issued_at"]) >= 0
            )
        except (KeyError, TypeError, ValueError, OverflowError):
            return False

    @classmethod
    def _recovery_authorization_resource(
        cls,
        record: dict[str, Any],
        disposition: str,
        reason_digest: str,
        challenge: dict[str, Any],
    ) -> str:
        if (
            not cls._valid_recovery_challenge(challenge, record)
            or disposition not in _RECOVERY_DISPOSITIONS
            or not _HEX64.fullmatch(reason_digest)
            or challenge.get("disposition") != disposition
            or challenge.get("reason_digest") != reason_digest
        ):
            return ""
        state = {
            "contract": "angerona-combat-recovery-v2",
            "action_id": record["action_id"],
            "combat_id": record["combat_id"],
            "action": record["action"],
            "mutation_generation": cls._mutation_generation_from_record(record),
            "orphan_sequence": record["sequence"],
            "orphan_hmac": record["record_hmac"],
            "disposition": disposition,
            "reason_digest": reason_digest,
            "install_epoch": challenge["install_epoch"],
            "challenge_counter": challenge["challenge_counter"],
            "challenge_sequence": challenge["sequence"],
            "challenge_nonce": challenge["challenge_nonce"],
            "challenge_hmac": challenge["record_hmac"],
        }
        state_digest = hashlib.sha256(cls._canonical_record(state)).hexdigest()
        return (
            f"recovery:{record['action_id']}:{disposition}:"
            f"{reason_digest}:{state_digest[:24]}"
        )

    def _valid_operator_disposition(
        self,
        record: dict[str, Any],
        orphan: dict[str, Any],
        challenge: dict[str, Any] | None,
    ) -> bool:
        if (
            challenge is None
            or set(record) != _OPERATOR_DISPOSITION_FIELDS
            or not self._valid_recovery_challenge(challenge, orphan)
        ):
            return False
        disposition = str(record.get("disposition") or "")
        reason = self._normalized_recovery_reason(record.get("reason"))
        reason_digest = hashlib.sha256(reason.encode("utf-8", errors="strict")).hexdigest()
        expected_resource = self._recovery_authorization_resource(
            orphan, disposition, reason_digest, challenge
        )
        raw_decision = record.get("authorization_decision")
        if not isinstance(raw_decision, dict) or set(raw_decision) != set(
            AuthorizationDecision.__dataclass_fields__
        ):
            return False
        try:
            decision = AuthorizationDecision(
                **{
                    **raw_decision,
                    "matched_roles": tuple(raw_decision["matched_roles"]),
                }
            )
            disposed_at = float(record["disposed_at"])
        except (KeyError, TypeError, ValueError, OverflowError):
            return False
        policy = getattr(self._manager, "recovery_authorization_policy", None)
        try:
            verified = isinstance(policy, AuthorizationPolicy) and policy.verify_decision(
                decision
            )
        except Exception:
            verified = False
        return bool(
            record.get("record_type") == "operator_disposition"
            and record.get("action_id") == orphan.get("action_id")
            and record.get("combat_id") == orphan.get("combat_id")
            and record.get("action") == orphan.get("action")
            and record.get("status") == "operator_disposed"
            and disposition in _RECOVERY_DISPOSITIONS
            and len(reason) >= 12
            and record.get("reason") == reason
            and record.get("reason_digest") == reason_digest
            and math.isfinite(disposed_at)
            and disposed_at >= 0
            and record.get("bound_record_hmac") == orphan.get("record_hmac")
            and record.get("bound_record_sequence") == orphan.get("sequence")
            and record.get("mutation_generation")
            == self._mutation_generation_from_record(orphan)
            and record.get("bound_challenge_hmac") == challenge.get("record_hmac")
            and record.get("bound_challenge_sequence") == challenge.get("sequence")
            and record.get("bound_challenge_counter")
            == challenge.get("challenge_counter")
            and record.get("bound_challenge_nonce") == challenge.get("challenge_nonce")
            and record.get("install_epoch") == challenge.get("install_epoch")
            and record.get("authorization_resource") == expected_resource
            and verified
            and decision.allowed
            and decision.principal_kind == "human"
            and decision.permission == "response.execute"
            and decision.scope == _RECOVERY_AUTHORIZATION_SCOPE
            and decision.resource_id == expected_resource
            and record.get("operator_principal") == decision.principal_id
            and record.get("authorization_request_id") == decision.request_id
            and record.get("authorization_request_digest") == decision.request_digest
            and record.get("authorization_policy_hash") == decision.policy_hash
        )

    def _ordered_pending_phases(
        self, records: list[dict[str, Any]]
    ) -> dict[str, dict[str, Any]]:
        """Replay each action in journal order and validate disposition binding."""
        pending: dict[str, dict[str, Any]] = {}
        challenges: dict[str, dict[str, Any]] = {}
        for record in records:
            action_id = str(record.get("action_id") or "")
            if not action_id:
                continue
            record_type = str(record.get("record_type") or "")
            if record_type in {"intent", "orphan"}:
                # A later orphan always reopens uncertainty, even if an invalid
                # earlier disposition was written by an older implementation.
                pending[action_id] = record
            elif record_type in {"commit", "failure"}:
                current = pending.get(action_id)
                if current is not None and self._valid_nonreversible_recovery_orphan(
                    current
                ):
                    # Once uncertainty is durable, only an exact operator
                    # disposition may close it; later generic terminal phases
                    # are semantically stale and cannot re-arm mutation.
                    self._journal_error = (
                        "automatic terminal phase followed recovery-required orphan"
                    )
                    continue
                pending.pop(action_id, None)
            elif record_type == "recovery_challenge":
                orphan = pending.get(action_id)
                if orphan is not None and self._valid_recovery_challenge(record, orphan):
                    challenges[action_id] = record
                else:
                    self._journal_error = (
                        "recovery challenge is not bound to the latest recovery orphan"
                    )
            elif record_type == "operator_disposition":
                orphan = pending.get(action_id)
                if orphan is None or not self._valid_operator_disposition(
                    record, orphan, challenges.get(action_id)
                ):
                    # The record can be HMAC-authentic yet semantically stale
                    # (for example, written by an older racing implementation).
                    # Reject its terminal effect and retain/reopen uncertainty.
                    self._journal_error = (
                        "operator disposition is not bound to the latest "
                        "recovery-required orphan"
                    )
                    continue
                pending.pop(action_id, None)
                challenges.pop(action_id, None)
        return pending

    def _intent_effect_present(self, record: dict[str, Any]) -> bool:
        action = str(record.get("action") or "")
        details = record.get("details") if isinstance(record.get("details"), dict) else {}
        try:
            if action == "quarantine_file":
                binding = self._valid_quarantine_binding(record)
                return binding is not None and binding[0].is_file()
            if action in {"block_remote_ip", "isolate_program", "isolate_host"}:
                rules = [str(value) for value in details.get("rules", []) if value]
                if not self._valid_rule_set(action, rules):
                    raise JournalIntegrityError("pending firewall rule set is invalid")
                states = [self._firewall_rule_exists(rule) for rule in rules]
                if any(state is None for state in states):
                    raise JournalIntegrityError("pending firewall postcondition is unavailable")
                return any(states)
            if action == "suspend_process" and psutil is not None:
                process = psutil.Process(int(details["pid"]))
                return (
                    abs(float(process.create_time()) - float(details["create_time"]))
                    <= 0.001
                    and process.status()
                    == getattr(psutil, "STATUS_STOPPED", "stopped")
                )
            if action == "activate_honeypots":
                module = (
                    getattr(self._manager, "modules", {}).get("Smart Deception")
                    if self._manager else None
                )
                return module is not None and module.status == "running"
        except JournalIntegrityError:
            raise
        except Exception:
            return False
        return False

    def _recover_orphaned_journal(self) -> None:
        """Rollback crash-interrupted reversible work before accepting events."""
        records, _legacy = self._read_journal(strict=True)
        pending_phases = self._ordered_pending_phases(records)
        commits: dict[str, dict[str, Any]] = {}
        undo_intents: dict[str, dict[str, Any]] = {}
        undo_terminal: set[str] = set()
        for record in records:
            record_type = record.get("record_type")
            action_id = str(record.get("action_id") or "")
            if record_type == "commit" and action_id:
                commits[action_id] = record
            elif record_type == "undo_intent":
                undo_intents[str(record.get("undo_id") or "")] = record
            elif record_type in {"undo_commit", "undo_failure"}:
                undo_terminal.add(str(record.get("undo_id") or ""))

        for action_id, record in pending_phases.items():
            action = self._combat_action_from_record(record)
            if action is None:
                raise JournalIntegrityError("signed intent schema is invalid")
            if not action.reversible:
                # A crash after a terminate intent cannot prove whether the
                # non-reversible host mutation happened. Keep the authenticated
                # intent pending until a human-authorized disposition is durable.
                reason = (
                    "orphaned non-reversible intent requires authenticated "
                    "operator disposition"
                )
                if self._valid_nonreversible_recovery_orphan(record):
                    self._trip_mutation_circuit(record, reason)
                else:
                    self._mark_nonreversible_uncertain(action, reason)
            elif self._intent_effect_present(record):
                undo_id = f"undo-{uuid.uuid4().hex[:16]}"
                self._append_undo_phase(
                    "undo_intent", record, undo_id, recovery=True
                )
                ok, error = self._undo_record(record)
                self._append_undo_phase(
                    "undo_commit" if ok else "undo_failure",
                    record,
                    undo_id,
                    error=error,
                    recovery=True,
                )
                if not ok:
                    self._trip_mutation_circuit(
                        record,
                        f"orphan recovery failed: {error}",
                    )
                    raise JournalIntegrityError(
                        f"recovery required for {action_id}: {error}"
                    )
                self._journal_failure(action, "orphaned intent safely rolled back")
            else:
                self._journal_failure(
                    action, "orphaned intent had no observed postcondition"
                )

        # Reload after action-intent recovery, then finish any crash-interrupted
        # undo whose mutation may already be complete. Execution is idempotent.
        records, _legacy = self._read_journal(strict=True)
        commits = {
            str(record.get("action_id")): record
            for record in records
            if record.get("record_type") == "commit"
        }
        undo_terminal = {
            str(record.get("undo_id") or "")
            for record in records
            if record.get("record_type") in {"undo_commit", "undo_failure"}
        }
        for undo in records:
            if undo.get("record_type") != "undo_intent":
                continue
            undo_id = str(undo.get("undo_id") or "")
            if not undo_id or undo_id in undo_terminal:
                continue
            record = commits.get(str(undo.get("undo_of") or ""))
            if record is None:
                # Recovery undo for an uncommitted action was already handled
                # above and closed by its action failure record.
                continue
            if undo.get("bound_record_hmac") != record.get("record_hmac"):
                raise JournalIntegrityError("undo intent binding is invalid")
            ok, error = self._undo_record(record)
            self._append_undo_phase(
                "undo_commit" if ok else "undo_failure",
                record,
                undo_id,
                error=error,
                recovery=True,
            )

    def _reconcile_state(self) -> bool:
        """Rebuild in-memory response state from still-applied verified receipts."""
        self._host_isolated = False
        self._blocked_ips.clear()
        self._blocked_programs.clear()
        self._mutation_blocked = False
        self._recovery_required.clear()
        try:
            with self._receipt_lock:
                with self._journal_writer_lease():
                    with self._pinned_journal_session(create=True):
                        # Restart compensation is itself a host mutation.  Keep
                        # the exact journal object pinned from intent recovery
                        # through every effect and its durable terminal.
                        self._recover_orphaned_journal()
                        self._journal_saturated = not self._journal_has_capacity(
                            _JOURNAL_MUTATION_RESERVE_RECORDS
                        )
                        # Keep the final verified snapshot inside startup's
                        # existing custody and error boundary. A second read
                        # after release may legitimately be busy with a writer.
                        actions = self.list_actions(limit=None)
        except (JournalIntegrityError, OSError, RuntimeError, ValueError) as exc:
            self._journal_error = str(exc)
            self._journal_saturated = True
            self._mutation_blocked = True
            self.set_health(0, "combat journal integrity failure")
            return False
        for record in actions:
            if (
                record.get("integrity_status") != "verified"
                or record.get("undone")
                or record.get("status") != "applied"
            ):
                continue
            action = str(record.get("action") or "")
            details = record.get("details")
            if not isinstance(details, dict):
                continue
            rules = [str(value) for value in details.get("rules", []) if value]
            if (
                not rules
                or not self._valid_rule_set(action, rules)
                or not all(self._firewall_rule_exists(rule) for rule in rules)
            ):
                continue
            if action == "isolate_host":
                self._host_isolated = True
            elif action == "block_remote_ip":
                remote_ip = str(details.get("remote_ip") or "")
                try:
                    self._blocked_ips.add(str(ipaddress.ip_address(remote_ip)))
                except ValueError:
                    continue
            elif action == "isolate_program":
                executable = str(details.get("exe") or "")
                if executable:
                    self._blocked_programs.add(
                        os.path.normcase(os.path.abspath(executable))
                    )
        if self._journal_saturated:
            self.set_health(
                0,
                "combat journal cannot reserve a complete mutation terminal; "
                "new response mutations are disarmed",
            )
            return False
        return True

    def _pending_recovery_records(self) -> dict[str, dict[str, Any]]:
        """Return authenticated mutation intents that have no terminal phase."""
        signed, _legacy = self._read_journal(strict=True)
        return self._ordered_pending_phases(signed)

    def recovery_authorization_resource(
        self,
        action_id: str,
        *,
        disposition: str,
        reason: str,
    ) -> str:
        """Issue one process-local, monotonic, orphan-bound approval challenge."""
        action_token = str(action_id)
        disposition_token = str(disposition).strip().casefold()
        reason_text = self._normalized_recovery_reason(reason)
        reason_digest = hashlib.sha256(
            reason_text.encode("utf-8", errors="strict")
        ).hexdigest()
        if (
            not re.fullmatch(r"act-[0-9a-f]{16}", action_token)
            or disposition_token not in _RECOVERY_DISPOSITIONS
            or len(reason_text) < 12
        ):
            return ""
        with self._receipt_lock:
            try:
                record = self._pending_recovery_records().get(action_token)
            except JournalIntegrityError:
                return ""
            current = self._recovery_required.get(action_token)
            if (
                not self._mutation_blocked
                or record is None
                or current is None
                or current.get("record_hmac") != record.get("record_hmac")
            ):
                return ""
            active = self._recovery_challenges.get(action_token)
            if (
                active is not None
                and active.get("orphan_hmac") == record.get("record_hmac")
                and active.get("disposition") == disposition_token
                and active.get("reason_digest") == reason_digest
                and active.get("process_epoch") == self._process_epoch
                and time.monotonic() - float(active.get("issued_monotonic", -1.0))
                <= _RECOVERY_AUTHORIZATION_MAX_AGE_S
            ):
                return str(active.get("resource") or "")
            try:
                anchor = self._recovery_anchor(allow_create=False)
                challenge = self._append_journal({
                    "record_type": "recovery_challenge",
                    "action_id": action_token,
                    "combat_id": record["combat_id"],
                    "action": record["action"],
                    "status": "authorization_pending",
                    "disposition": disposition_token,
                    "reason_digest": reason_digest,
                    "bound_record_hmac": record["record_hmac"],
                    "bound_record_sequence": record["sequence"],
                    "mutation_generation": self._mutation_generation_from_record(record),
                    "challenge_counter": int(anchor["challenge_counter"]) + 1,
                    "challenge_nonce": secrets.token_hex(16),
                    "install_epoch": anchor["install_epoch"],
                    "issued_at": time.time(),
                })
            except Exception as exc:
                self._trip_mutation_circuit(
                    record,
                    f"recovery challenge was not durable: {type(exc).__name__}",
                )
                return ""
            resource = self._recovery_authorization_resource(
                record, disposition_token, reason_digest, challenge
            )
            if not resource:
                self._trip_mutation_circuit(record, "recovery challenge schema rejected")
                return ""
            self._recovery_challenges[action_token] = {
                "record": challenge,
                "resource": resource,
                "orphan_hmac": record["record_hmac"],
                "disposition": disposition_token,
                "reason_digest": reason_digest,
                "issued_monotonic": time.monotonic(),
                "process_epoch": self._process_epoch,
            }
            return resource

    def resolve_nonreversible_recovery(
        self,
        action_id: str,
        *,
        disposition: str,
        reason: str,
        decision: AuthorizationDecision,
    ) -> dict[str, Any]:
        """Durably close one uncertain mutation with fresh human authority.

        There is intentionally no automatic disposition path. The RBAC receipt
        must be HMAC-valid, allowed for ``response.execute``, bound to this exact
        action, issued to a human principal, and fresh when it is consumed.
        """
        action_token = str(action_id)
        disposition_token = str(disposition).strip().casefold()
        reason_text = self._normalized_recovery_reason(reason)
        if (
            not re.fullmatch(r"act-[0-9a-f]{16}", action_token)
            or disposition_token not in _RECOVERY_DISPOSITIONS
            or len(reason_text) < 12
        ):
            return {"ok": False, "error": "invalid recovery disposition request"}
        authorization_policy = getattr(
            self._manager, "recovery_authorization_policy", None
        )
        if not isinstance(authorization_policy, AuthorizationPolicy) or not isinstance(
            decision, AuthorizationDecision
        ):
            return {"ok": False, "error": "authenticated operator receipt required"}
        with self._receipt_lock:
            stamp = time.time()
            try:
                record = self._pending_recovery_records().get(action_token)
            except JournalIntegrityError as exc:
                return {"ok": False, "error": str(exc)}
            action = self._combat_action_from_record(record or {})
            current = self._recovery_required.get(action_token)
            if (
                record is None
                or action is None
                or action.reversible
                or not self._mutation_blocked
                or current is None
                or current.get("record_hmac") != record.get("record_hmac")
                or not self._valid_nonreversible_recovery_orphan(record)
            ):
                return {
                    "ok": False,
                    "error": "exact recovery-required orphan is not available",
                }
            reason_digest = hashlib.sha256(
                reason_text.encode("utf-8", errors="strict")
            ).hexdigest()
            active = self._recovery_challenges.get(action_token)
            challenge = active.get("record") if isinstance(active, dict) else None
            if (
                not isinstance(challenge, dict)
                or active.get("process_epoch") != self._process_epoch
                or active.get("orphan_hmac") != record.get("record_hmac")
                or active.get("disposition") != disposition_token
                or active.get("reason_digest") != reason_digest
                or time.monotonic() - float(active.get("issued_monotonic", -1.0))
                > _RECOVERY_AUTHORIZATION_MAX_AGE_S
            ):
                return {"ok": False, "error": "recovery challenge is absent or expired"}
            expected_resource = self._recovery_authorization_resource(
                record, disposition_token, reason_digest, challenge
            )
            try:
                verified = authorization_policy.verify_decision(decision)
            except Exception:
                verified = False
            if not (
                expected_resource
                and verified
                and decision.allowed
                and decision.principal_kind == "human"
                and decision.permission == "response.execute"
                and decision.scope == _RECOVERY_AUTHORIZATION_SCOPE
                and decision.resource_id == expected_resource
            ):
                return {"ok": False, "error": "operator authorization receipt rejected"}
            try:
                anchor = self._recovery_anchor(allow_create=False)
            except JournalIntegrityError as exc:
                self._trip_mutation_circuit(record, str(exc))
                return {"ok": False, "error": str(exc)}
            if (
                anchor.get("active_action_id") != action_token
                or anchor.get("active_challenge_sequence") != challenge.get("sequence")
                or anchor.get("active_challenge_nonce") != challenge.get("challenge_nonce")
                or anchor.get("challenge_counter") != challenge.get("challenge_counter")
            ):
                return {"ok": False, "error": "recovery challenge was superseded"}
            generation = self._mutation_generation_from_record(record)
            try:
                receipt = self._append_journal({
                    "record_type": "operator_disposition",
                    "action_id": action_token,
                    "combat_id": action.combat_id,
                    "action": action.action,
                    "status": "operator_disposed",
                    "disposition": disposition_token,
                    "reason": reason_text,
                    "reason_digest": reason_digest,
                    "disposed_at": stamp,
                    "operator_principal": decision.principal_id,
                    "authorization_request_id": decision.request_id,
                    "authorization_request_digest": decision.request_digest,
                    "authorization_policy_hash": decision.policy_hash,
                    "authorization_resource": expected_resource,
                    "authorization_decision": asdict(decision),
                    "bound_record_hmac": str(record.get("record_hmac") or ""),
                    "bound_record_sequence": int(record["sequence"]),
                    "mutation_generation": generation,
                    "bound_challenge_hmac": challenge["record_hmac"],
                    "bound_challenge_sequence": challenge["sequence"],
                    "bound_challenge_counter": challenge["challenge_counter"],
                    "bound_challenge_nonce": challenge["challenge_nonce"],
                    "install_epoch": challenge["install_epoch"],
                })
            except Exception as exc:
                self._trip_mutation_circuit(
                    record, f"operator disposition journal failed: {type(exc).__name__}"
                )
                return {"ok": False, "error": "operator disposition was not durable"}

            self._recovery_challenges.pop(action_token, None)
            self._recovery_required.pop(action_token, None)
            try:
                pending = self._pending_recovery_records()
            except JournalIntegrityError as exc:
                self._trip_mutation_circuit(record, str(exc))
                return {"ok": False, "error": str(exc)}
            if not pending:
                self._mutation_blocked = False
                self._journal_error = ""
                self.set_health(100, "standing authority armed by operator disposition")
            self.emit(
                "Adversary Combat recovery disposition recorded by an authenticated "
                "operator.",
                Severity.INFO,
                disposition="health",
                response_authorized=False,
                recovery_required=bool(pending),
                action_id=action_token,
                recovery_disposition=disposition_token,
                operator_principal=decision.principal_id,
            )
            return {
                "ok": True,
                "action_id": action_token,
                "disposition": disposition_token,
                "recovery_required": bool(pending),
                "receipt_hmac": receipt["record_hmac"],
            }

    def _block_remote_ip(
        self, remote_ip: str, event: Event, combat_id: str
    ) -> CombatAction | None:
        if not self._host_mutation_allowed():
            return None
        if remote_ip in self._blocked_ips:
            return None
        rule = f"Angerona-Combat-IP-{uuid.uuid4().hex[:12]}"
        expected = [f"{rule}-out", f"{rule}-in"]
        action = self._action(
            "block_remote_ip",
            remote_ip,
            event,
            combat_id,
            reversible=True,
            details={"remote_ip": remote_ip, "rules": expected},
        )
        try:
            with self._journaled_mutation(action, event=event):
                applied: list[str] = []
                for direction in ("out", "in"):
                    if self._run_firewall([
                        "add", "rule", f"name={rule}-{direction}",
                        f"dir={direction}", "action=block",
                        f"remoteip={remote_ip}", "enable=yes",
                    ]):
                        applied.append(f"{rule}-{direction}")
                if len(applied) != 2:
                    # A failed add/postcondition can still leave its rule.
                    # Reverse the complete intent-bound set and retain recovery
                    # authority until every rule is proven absent.
                    self._rollback_uncertain_reversible_mutation(
                        action, "firewall block postcondition was incomplete",
                        release_custody=lambda: None,
                    )
                    return None
                self._blocked_ips.add(remote_ip)
                return self._commit_after_mutation(action)
        except JournalIntegrityError:
            return None

    def _acquire_program_lease(self, pid: int, create_time: float, exe: str):
        """Acquire the real read-only program lease; injection stays in tests."""
        from angerona.core.program_firewall_lease import ProgramFirewallLease

        return ProgramFirewallLease(pid, create_time, exe)

    def _block_program(
        self,
        exe: str,
        pid: int,
        create_time: float,
        event: Event,
        combat_id: str,
    ) -> CombatAction | None:
        if not self._host_mutation_allowed() or not _WINDOWS_PROCESS_CUSTODY:
            return None
        from angerona.core.program_firewall_lease import ProgramFirewallLeaseError

        program_key = os.path.normcase(os.path.abspath(exe))
        if program_key in self._blocked_programs:
            return None
        rule = f"Angerona-Combat-Program-{pid}-{uuid.uuid4().hex[:8]}"
        action = self._action(
            "isolate_program",
            exe,
            event,
            combat_id,
            reversible=True,
            details={
                "pid": pid,
                "create_time": create_time,
                "exe": exe,
                "rules": [rule],
            },
        )
        baseline = self.policy()

        def authorize_dispatch() -> None:
            # Before acquisition this establishes host/producer authority only.
            # Actual target ownership is admitted from the retained lease below.
            self._require_host_mutation_authority(action=action if lease is not None else None)
            self._require_current_response_event(event)
            if self.policy() != baseline or baseline.block_network is not True:
                raise HostMutationHeld("Program isolation policy changed before dispatch.")
            supplied, expected_birth = self._expected_process_start(event.details)
            if (not self._integrity_ok(event)
                    or "isolate_program" not in (self._response_actions(event) or ())
                    or event.details.get("pid") != pid or not supplied or expected_birth is None
                    or abs(expected_birth - create_time) > .001):
                raise HostMutationHeld("Original program isolation contract is unavailable or changed.")

        with self._receipt_lock:
            lease = None
            possible_effect = False
            compensated = False
            committed = None
            try:
                authorize_dispatch()
                # Failure is a refusal, never a fallback to PID/path snapshots.
                # This is current acquired file identity, not an original mapped
                # image or a new detector-signed file-ID contract.
                lease = self._acquire_program_lease(pid, create_time, exe)
                action = CombatAction(**{**asdict(action), "details": {
                    **action.details, **lease.proof(),
                }})
                with self._retained_process_custody(action, lease):
                    authorize_dispatch()
                    with self._journaled_mutation(action, event=event):
                        lease.validate()  # Durable intent may have blocked.
                        authorize_dispatch()
                        lease.check_deadline()  # No native read after final authority.
                        possible_effect = True
                        if not self._run_firewall([
                            "add", "rule", f"name={rule}", "dir=out", "action=block",
                            f"program={lease.path}", "enable=yes",
                        ]):
                            raise ProgramFirewallLeaseError("program firewall postcondition failed")
                        lease.validate()

                        def terminal_proof() -> dict[str, Any]:
                            proof = lease.proof()
                            authorize_dispatch()
                            lease.check_deadline()
                            return proof

                        # The generic writer invokes this proof before encoding and
                        # fsync. Keep custody through its return AND recheck then.
                        with self._terminal_commit_validator(terminal_proof):
                            committed = self._commit_after_mutation(
                                action, release_before_rollback=lambda: None,
                            )
                        if committed is None:
                            compensated = True  # Commit helper owns rollback/recovery.
                        else:
                            lease.validate()
                            authorize_dispatch()
                            lease.check_deadline()
                            self._blocked_programs.add(program_key)
            except Exception as exc:
                if possible_effect and not compensated:
                    self._rollback_uncertain_reversible_mutation(
                        action, f"program custody/postcondition failed: {type(exc).__name__}",
                        release_custody=lambda: None,
                    )
                    compensated = True
                elif not possible_effect:
                    self._journal_failure(action, f"program custody refused: {type(exc).__name__}")
                committed = None
            finally:
                if lease is not None:
                    try:
                        lease.close()
                    except Exception as exc:
                        if possible_effect and not compensated:
                            self._rollback_uncertain_reversible_mutation(
                                action, "program custody close is unproven",
                                release_custody=lambda: None,
                            )
                        # A failed close is not retried against a reused raw
                        # handle. Keep the uncertainty durable and visible even
                        # if exact-rule compensation was independently proven.
                        orphan = {**asdict(action), "record_type": "orphan", "status": "orphaned",
                            "orphaned_at": time.time(), "error": "program custody close is unproven",
                            "rollback_state": "custody-release-unproven"}
                        try:
                            orphan = self._append_journal(orphan)
                        except Exception:
                            pass
                        self._trip_mutation_circuit(orphan, "program custody close is unproven", cause=exc)
                        committed = None
            return committed

    def _isolate_host(self, event: Event, combat_id: str, *,
                      breach_case_id: str = "", verify_scope: bool = False,
                      operator_relock: bool = False, case_proof: Any = None) -> CombatAction | None:
        from angerona.core.breach_state import protect_authority, verified_breach
        if not self._host_mutation_allowed():
            return None
        if case_proof is not None:
            # A correlated case is isolated only by the explicit operator
            # request its worker has just re-verified, never automatically.
            from angerona.core.incidents import VerifiedCase
            if (type(case_proof) is not VerifiedCase or operator_relock is not True
                    or verify_scope is not True or case_proof.case_id != breach_case_id):
                return None
            historical = proof = case_proof
        else:
            historical = verified_breach(event, self._bus, getattr(self._manager, "modules", {}), require_fresh=False)
            # A lifted case remains suppressed when the ordinary Maximum queue
            # encounters an older copy. Expiry must never downgrade it to the
            # legacy isolation path and thereby bypass the operator's decision.
            if historical is not None and self._breach_is_lifted(historical.case_id) and not operator_relock:
                return None
            proof = verified_breach(event, self._bus, getattr(self._manager, "modules", {}))
        if historical is not None and proof is None:
            return None
        if proof is not None:
            if (getattr(getattr(self._manager, "config", None), "breach_auto_isolate_enabled", True) is not True
                    and not operator_relock):
                return None
            if self._breach_is_lifted(proof.case_id) and not operator_relock:
                return None
            breach_case_id, verify_scope = proof.case_id, True
        if verify_scope:
            if (proof is None or proof.case_id != breach_case_id or protect_authority()[0] is not True
                    or "isolate_host" not in proof.authorized_actions):
                return None
        elif (not self._integrity_ok(event) or "isolate_host" not in (self._response_actions(event) or ())
              or event_disposition(event) != "active"):
            return None
        # Every host-isolation route uses the same fixed provider and scope
        # verification. A rejected breach classifier must never select a weaker
        # PATH-discovered firewall implementation or skip effective GPO policy.
        if not self._lockdown_profiles_enabled() or not self._lockdown_effective_policy():
            return None
        if self._host_isolated:
            return None
        base = f"Angerona-Combat-Host-{uuid.uuid4().hex[:10]}"
        expected = [f"{base}-out", f"{base}-in"]
        action = self._action(
            "isolate_host",
            "all remote network traffic",
            event,
            combat_id,
            reversible=True,
            details={"rules": expected, "lockdown_scope_version": 1,
                "lockdown_scope": "all-profiles/all-interfaces/all-protocols/ipv4+ipv6/in+out",
                **({"breach_case_id": breach_case_id} if breach_case_id else {})},
        )
        try:
            with self._journaled_mutation(action, event=event):
                rules: list[str] = []
                runner = self._run_lockdown_firewall
                for direction in ("out", "in"):
                    name = f"{base}-{direction}"
                    if runner([
                        "add", "rule", f"name={name}", f"dir={direction}",
                        "action=block", "remoteip=any", "enable=yes",
                        "profile=any", "interfacetype=any", "protocol=any", "localip=any",
                    ]):
                        rules.append(name)
                if len(rules) != 2:
                    self._rollback_uncertain_reversible_mutation(
                        action, "host isolation postcondition was incomplete",
                        release_custody=lambda: None,
                    )
                    return None
                self._host_isolated = True
                def verify_terminal_scope():
                    self._require_host_mutation_authority()
                    if (not self._lockdown_profiles_enabled() or not self._lockdown_effective_policy()
                            or any(not self._lockdown_rule_scope(rule, rule.rsplit("-", 1)[-1]) for rule in rules)):
                        raise JournalIntegrityError("All-interface effective lockdown scope changed before commit")
                    return {"lockdown_scope_verified": True, "lockdown_policy_verified": True}
                with self._terminal_commit_validator(verify_terminal_scope):
                    return self._commit_after_mutation(action)
        except JournalIntegrityError:
            return None

    def _ensure_honeypots(
        self, event: Event | None = None, combat_id: str = "startup"
    ) -> CombatAction | None:
        manager = self._manager
        module = getattr(manager, "modules", {}).get("Smart Deception") if manager else None
        if module is None or module.status == "running":
            return None
        trigger = event or Event(
            self.name,
            "startup deception policy",
            Severity.INFO,
            time.time(),
            {"response_authorized": False},
        )
        action = self._action(
            "activate_honeypots",
            "Smart Deception",
            trigger,
            combat_id,
            reversible=True,
            details={"module": "Smart Deception"},
        )
        try:
            with self._journaled_mutation(action, event=event):
                module.start()
                self._honeypot_started_by_combat = True
                if module.status != "running":
                    self._journal_failure(
                        action, "deception start postcondition failed"
                    )
                    return None
                if event is None:
                    # Startup actions are journalled too; callers do not need to
                    # count them as a response to a detector event.
                    self._commit_after_mutation(action)
                    return None
                return self._commit_after_mutation(action)
        except HostMutationHeld:
            self.set_health(100, "host mutation authority held")
            return None
        except JournalIntegrityError as exc:
            # An interrupted startup intent can leave the journal ahead of its
            # checkpoint before module.start() runs. Report the hold now, not
            # "ARMED" until the next process restart discovers the mismatch.
            self._trip_mutation_circuit(asdict(action), str(exc))
            return None
        except Exception as exc:
            self._journal_failure(action, f"{type(exc).__name__}: {exc}")
            return None

    def list_actions(self, limit: int | None = 100) -> list[dict[str, Any]]:
        signed, legacy = self._read_journal()
        commits: dict[str, dict[str, Any]] = {}
        pending = self._ordered_pending_phases(signed)
        undone: set[str] = set()
        for record in signed:
            record_type = record.get("record_type")
            action_id = str(record.get("action_id") or "")
            if record_type == "commit" and action_id:
                commits[action_id] = record
            elif record_type == "undo_commit" and record.get("status") == "undone":
                undone.add(str(record.get("undo_of") or ""))
        trusted = [
            {
                **record,
                "undone": action_id in undone,
                "integrity_status": "verified",
            }
            for action_id, record in commits.items()
        ]
        recovery_actions = [
            {
                **record,
                "record_type": "recovery_required",
                "status": "recovery_required",
                "recovery_required": True,
                "undone": False,
                "integrity_status": "verified",
            }
            for action_id, record in pending.items()
        ]
        # Historical unsigned lines remain visible for migration/forensics but
        # can never be selected by undo or startup reconciliation.
        legacy_actions = [
            {
                **record,
                "undone": False,
                "reversible": False,
                "integrity_status": "legacy-untrusted",
            }
            for record in legacy
            if record.get("action_id") and record.get("action")
        ]
        combined = trusted + recovery_actions + legacy_actions
        if limit is None:
            return combined[::-1]
        return combined[-max(1, int(limit)):][::-1]

    def _trusted_action(self, action_id: str) -> tuple[dict[str, Any] | None, bool]:
        records = self._validated_active_journal_cache()
        if records is None:
            self._read_journal(strict=True)
            records = self._validated_active_journal_cache()
        if records is not None:
            record = self._journal_cache_commits.get(action_id)
            return (
                copy.deepcopy(record) if record is not None else None,
                action_id in self._journal_cache_undone,
            )
        # Direct diagnostic callers outside retained journal custody keep the
        # historical behavior; mutation callers always use the O(1) index.
        signed, _legacy = self._read_journal(strict=True)
        record = next(
            (
                item
                for item in reversed(signed)
                if item.get("record_type") == "commit"
                and item.get("action_id") == action_id
            ),
            None,
        )
        undone = any(
            item.get("record_type") == "undo_commit"
            and item.get("undo_of") == action_id
            and item.get("status") == "undone"
            for item in signed
        )
        return record, undone

    def _append_undo_phase(
        self,
        phase: str,
        record: dict[str, Any],
        undo_id: str,
        *,
        error: str = "",
        recovery: bool = False,
    ) -> None:
        status = {
            "undo_intent": "pending",
            "undo_commit": "undone",
            "undo_failure": "undo_failed",
        }[phase]
        self._append_journal({
            "record_type": phase,
            "undo_id": undo_id,
            "undo_of": str(record.get("action_id") or ""),
            "action": str(record.get("action") or ""),
            "phase_at": time.time(),
            "status": status,
            "error": str(error)[:1000],
            "recovery": bool(recovery),
            "bound_record_hmac": str(record.get("record_hmac") or ""),
        })

    @contextmanager
    def _marker_target_rename_guard(self, target: Path) -> Iterator[None]:
        """Keep rollback/undo restores coherent with a live drill scan."""
        from angerona.modules.purple_guard import (
            RedTeamValidationError, RedTeamValidationLease,
        )

        modules = getattr(self._manager, "modules", None)
        guard = modules.get("Purple Remediation Guard") if isinstance(modules, dict) else None
        lease = getattr(guard, "_validation_lease", None)
        if type(lease) is RedTeamValidationLease:
            try:
                matches_target = target.parent == lease.target
            except RedTeamValidationError:
                # An expired lease cannot be an active scoring authority.
                matches_target = False
            if matches_target:
                with RedTeamValidationLease.marker_move_guard(lease, target):
                    yield
                return
        yield

    def _undo_record(self, record: dict[str, Any], *,
                     canary: _CanaryMutation | None = None) -> tuple[bool, str]:
        """Execute one exact, revalidated reverse mutation idempotently."""
        action = str(record.get("action") or "")
        details = record.get("details") if isinstance(record.get("details"), dict) else {}
        try:
            bound_action = None
            if canary is None:
                self._require_host_mutation_authority(check_policy=False)
            else:
                # Only the current private immediate-rollback call chain has a
                # proof. Public Undo/restart recovery never reconstruct one.
                if action != "quarantine_file" or canary.operation != action:
                    return False, "canary rollback action is outside its scope"
                bound_action = CombatAction(**{key: record[key] for key in CombatAction.__dataclass_fields__})
            if action == "quarantine_file":
                binding = self._valid_quarantine_binding(record)
                if binding is None:
                    return False, "quarantine binding failed validation"
                source, destination = binding
                expected_hash = str(details.get("sha256") or "")
                expected_identity = str(details.get("file_identity") or "")
                move_strategy = str(details.get("move_strategy") or "rename")
                if not re.fullmatch(r"[0-9a-f]{64}", expected_hash):
                    return False, "quarantine digest is invalid"
                if not re.fullmatch(
                    r"(?:windows:[0-9a-f]{8}:[0-9a-f]{16}|posix:[0-9]+:[0-9]+)",
                    expected_identity,
                ):
                    return False, "quarantine identity is invalid"
                if source.exists():
                    # Pin the exact quarantined object before validating its
                    # receipt identity and content. The handle/dirfd remains
                    # authoritative through the non-replacing rename.
                    with _PinnedFileMove(source) as pinned:
                        pending_cross_volume = (
                            record.get("record_type") == "intent"
                            and move_strategy == "cross_volume_copy"
                        )
                        if (
                            pinned.identity != expected_identity
                            and not pending_cross_volume
                        ):
                            return False, "quarantined file identity no longer matches receipt"
                        if pinned.sha256() != expected_hash:
                            return False, "quarantined content no longer matches receipt"
                        if destination.exists() or self._is_protected_file(destination):
                            return False, "original target is occupied or protected"
                        with self._canary_dispatch_guard(canary):
                            with self._marker_target_rename_guard(destination):
                                self._require_host_mutation_authority(check_policy=False, canary=canary,
                                    action=bound_action, pinned=pinned, restoring=canary is not None)
                                restored_identity = pinned.rename_to(destination)
                        if pinned.sha256() != expected_hash:
                            return False, "quarantine restore postcondition failed"
                else:
                    restored_identity = expected_identity
                if source.exists():
                    return False, "quarantine restore left the receipt-bound source in place"
                try:
                    with _PinnedFileMove(destination) as restored:
                        if (
                            (
                                restored.identity == restored_identity
                                or move_strategy == "cross_volume_copy"
                            )
                            and restored.sha256() == expected_hash
                        ):
                            return True, ""
                except OSError:
                    pass
                return False, "quarantine restore postcondition failed"

            if action == "suspend_process" and psutil is not None:
                pid = int(details["pid"])
                created = float(details["create_time"])
                process = psutil.Process(pid)
                if abs(float(process.create_time()) - created) > 0.001:
                    return False, "PID was reused; process was not resumed"
                stopped = getattr(psutil, "STATUS_STOPPED", "stopped")
                if process.status() == stopped:
                    self._require_host_mutation_authority(check_policy=False)
                    process.resume()
                if (
                    abs(float(process.create_time()) - created) <= 0.001
                    and process.status() != stopped
                ):
                    return True, ""
                return False, "process resume postcondition failed"

            if action in {"block_remote_ip", "isolate_program", "isolate_host"}:
                rules = [str(value) for value in details.get("rules", []) if value]
                if not self._valid_rule_set(action, rules):
                    return False, "receipt contains an invalid managed firewall rule set"
                if action == "block_remote_ip":
                    remote_ip = str(ipaddress.ip_address(str(details.get("remote_ip") or "")))
                    if remote_ip != str(record.get("target") or ""):
                        return False, "remote address binding does not match"
                if action == "isolate_program":
                    executable = os.path.normcase(os.path.abspath(str(details.get("exe") or "")))
                    if executable != os.path.normcase(
                        os.path.abspath(str(record.get("target") or ""))
                    ):
                        return False, "program binding does not match"
                scoped = action == "isolate_host" and details.get("lockdown_scope_version") == 1
                presence = self._lockdown_rule_present if scoped else self._firewall_rule_exists
                runner = self._run_lockdown_firewall if scoped else self._run_firewall
                for rule in rules:
                    state = presence(rule)
                    if state is None:
                        return False, f"managed firewall rule state unavailable: {rule}"
                    if state is True and not runner(
                        ["delete", "rule", f"name={rule}"]
                    ):
                        return False, f"managed firewall rule remains: {rule}"
                if any(presence(rule) is not False for rule in rules):
                    return False, "managed firewall rule absence was not proven"
                if action == "isolate_host":
                    self._host_isolated = False
                elif action == "block_remote_ip":
                    self._blocked_ips.discard(str(details.get("remote_ip") or ""))
                else:
                    self._blocked_programs.discard(
                        os.path.normcase(os.path.abspath(str(details.get("exe") or "")))
                    )
                return True, ""

            if action == "activate_honeypots":
                if (
                    details.get("module") != "Smart Deception"
                    or record.get("target") != "Smart Deception"
                ):
                    return False, "deception module binding does not match"
                manager = self._manager
                module = (
                    getattr(manager, "modules", {}).get("Smart Deception")
                    if manager else None
                )
                if module is None:
                    return False, "Smart Deception module is unavailable"
                if module.status == "running":
                    module.stop()
                if module.status == "running":
                    return False, "Smart Deception stop postcondition failed"
                self._honeypot_started_by_combat = False
                return True, ""
        except Exception as exc:
            return False, f"{type(exc).__name__}: {exc}"
        return False, "unsupported undo action"

    def undo_last(self) -> dict[str, Any]:
        for record in self.list_actions(limit=None):
            if record.get("reversible") is True and not record.get("undone"):
                return self.undo_action(str(record.get("action_id")))
        return {"ok": False, "error": "no reversible combat action is pending"}

    def undo_all(self) -> dict[str, Any]:
        """Undo every still-applied reversible action, newest first."""
        results = []
        for record in self.list_actions(limit=None):
            if record.get("reversible") is not True or record.get("undone"):
                continue
            results.append(self.undo_action(str(record.get("action_id"))))
        failures = [result for result in results if not result.get("ok")]
        return {
            "ok": not failures,
            "attempted": len(results),
            "undone": len(results) - len(failures),
            "failures": failures,
        }

    def undo_action(self, action_id: str) -> dict[str, Any]:
        try:
            self._require_host_mutation_authority(check_policy=False)
            with self._receipt_lock:
                with self._journal_writer_lease():
                    with self._pinned_journal_session(create=True):
                        self._reserve_journal_capacity(
                            _JOURNAL_UNDO_RESERVE_RECORDS
                        )
                        return self._undo_action_under_custody(action_id)
        except Exception as exc:
            return {
                "ok": False,
                "action_id": str(action_id),
                "error": str(exc),
            }

    def _undo_action_under_custody(self, action_id: str) -> dict[str, Any]:
        try:
            record, undone = self._trusted_action(action_id)
        except JournalIntegrityError as exc:
            return {"ok": False, "error": str(exc)}
        recovery = False
        if record is None:
            try:
                record = self._pending_recovery_records().get(action_id)
            except JournalIntegrityError as exc:
                return {"ok": False, "error": str(exc)}
            if record is None:
                return {"ok": False, "error": "verified action not found"}
            recovery = True
        if undone:
            return {"ok": True, "already_undone": True, "action_id": action_id}
        if record.get("reversible") is not True:
            return {"ok": False, "error": "action is not reversible"}
        action = str(record.get("action") or "")
        undo_id = f"undo-{uuid.uuid4().hex[:16]}"
        try:
            self._append_undo_phase(
                "undo_intent", record, undo_id, recovery=recovery
            )
        except Exception as exc:
            return {"ok": False, "action_id": action_id, "error": str(exc)}
        ok, error = self._undo_record(record)
        try:
            self._append_undo_phase(
                "undo_commit" if ok else "undo_failure",
                record,
                undo_id,
                error=error,
                recovery=recovery,
            )
        except Exception as exc:
            # An orphan undo intent is deliberately left for restart recovery.
            reason = f"undo journal commit failed: {type(exc).__name__}"
            self._trip_mutation_circuit(record, reason)
            return {
                "ok": False,
                "action_id": action_id,
                "action": action,
                "error": reason,
            }
        if ok:
            if recovery:
                action_value = self._combat_action_from_record(record)
                if action_value is None:
                    return {
                        "ok": False,
                        "action_id": action_id,
                        "action": action,
                        "error": "recovery record schema is invalid",
                    }
                self._journal_failure(
                    action_value,
                    "recovery-required orphan manually rolled back",
                )
                self._recovery_required.pop(action_id, None)
                if not self._pending_recovery_records():
                    self._mutation_blocked = False
                    self._journal_error = ""
                    self.set_health(100, "standing authority armed")
            self.emit(
                f"Adversary Combat undo completed: {action} ({action_id}).",
                Severity.INFO,
                action="undo",
                undo_of=action_id,
                action_succeeded=True,
            )
        return {"ok": ok, "action_id": action_id, "action": action, "error": error}


def register() -> AdversaryCombat:
    return AdversaryCombat()

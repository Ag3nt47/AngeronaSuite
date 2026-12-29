"""Bounded lifecycle helpers for Angerona's loopback Ollama service.

Only validated model identifiers are placed into fixed Ollama API payloads.
Callers cannot provide API paths, URLs, executable Modelfiles, or shell text.
"""
from __future__ import annotations

import math
import ntpath
import os
import re
import stat
import subprocess
import sys
import threading
import time
from collections import OrderedDict
from collections.abc import Callable
from contextlib import ExitStack
from contextvars import ContextVar
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path, PureWindowsPath
from types import SimpleNamespace
from typing import Any
from urllib.parse import urlsplit

from angerona.core.chill_mode import chill_ai_blocked
from angerona.core.url_policy import (
    OLLAMA_SERVICE_POLICY,
    local_json_request,
    local_service_url,
    normalize_local_service_base,
)


_MODEL_NAME = re.compile(r"[a-z0-9][a-z0-9._-]{0,63}")
_MODEL_TAG = re.compile(r"[a-z0-9][a-z0-9._-]{0,63}")
_SHA256 = re.compile(r"sha256:[0-9a-f]{64}")
# Use Windows semantics even for offline checks on other operating systems.
# Python 3.10–3.12 provide the check on PureWindowsPath instead.
_WINDOWS_NAME_IS_RESERVED = getattr(ntpath, "isreserved", lambda part: PureWindowsPath(part).is_reserved())
# Ollama's official Inno Setup AppId, not a registry-wide executable search.
_OLLAMA_UNINSTALL_KEY = (
    "Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\"
    "{44E83376-CE68-45EB-8FC1-393500EB558C}_is1"
)
_REPARSE_ATTRIBUTE = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)


class OllamaAttestationError(RuntimeError):
    """Raised when Angerona cannot bind Ollama to an expected local process."""


class OllamaProviderUnavailable(OllamaAttestationError):
    """A fixed, locally generated provider-admission hold; no response text."""

    def __init__(self, code: str = "image") -> None:
        self.code = code if code in {"image", "package", "signing", "pending"} else "image"
        super().__init__(self.code)


def provider_hold_detail(code: object) -> str:
    """Describe a local admission hold without reflecting untrusted error text."""
    details = {
        "image": "Local AI is held: no recognized trusted Ollama installation is available. The dashboard can remain open.",
        "package": "Local AI is held: protected installation and DLL-tree custody could not be verified. Per-user writable installations are unsupported; settings and models were preserved.",
        "signing": "Local AI is held: machine-trusted code-signing evidence could not be verified. No independent publisher pin is claimed; settings and models were preserved.",
        "pending": "Local AI package verification is pending on a worker. The dashboard can remain open.",
    }
    fallback = (
        "Local AI provider verification is held. The dashboard can remain open; "
        "settings and models were preserved."
    )
    return details.get(code, fallback) if type(code) is str else fallback


@dataclass(frozen=True, slots=True)
class OllamaServiceAttestation:
    pid: int
    executable: str
    create_time: float
    port: int


def _windows_install_location(value: object) -> PureWindowsPath | None:
    """Accept a bounded local-drive directory, without shell/path expansion."""
    if not isinstance(value, str) or not 3 <= len(value) <= 1024:
        return None
    if re.fullmatch(r"[A-Za-z]:\\[^<>:\"|?*\x00-\x1f/]*", value) is None:
        return None
    # Inspect the original components: pathlib removes '.' and duplicate slashes.
    components = value[3:].removesuffix("\\").split("\\")
    if any(
        not component or component in {".", ".."}
        or component != component.strip() or component.endswith(".")
        or _WINDOWS_NAME_IS_RESERVED(component)
        for component in components
    ):
        return None
    path = PureWindowsPath(value)
    if not path.is_absolute():
        return None
    return path


def _windows_fixed_drive(anchor: str) -> bool:
    """Reject mapped network drives as well as UNC/device path spellings."""
    try:
        import ctypes

        get_drive_type = ctypes.windll.kernel32.GetDriveTypeW
        get_drive_type.argtypes = [ctypes.c_wchar_p]
        get_drive_type.restype = ctypes.c_uint
        return int(get_drive_type(anchor)) == 3  # DRIVE_FIXED
    except (AttributeError, OSError, ValueError):
        return False


def _registered_ollama_paths() -> tuple[Path, ...]:
    """Discover custom installs; registry metadata never confers image trust."""
    try:
        import winreg
    except ImportError:
        return ()
    candidates: list[Path] = []
    for hive in (winreg.HKEY_CURRENT_USER, winreg.HKEY_LOCAL_MACHINE):
        for view in (winreg.KEY_WOW64_64KEY, winreg.KEY_WOW64_32KEY):
            try:
                with winreg.OpenKey(
                    hive, _OLLAMA_UNINSTALL_KEY, 0, winreg.KEY_READ | view
                ) as key:
                    values = {
                        name: winreg.QueryValueEx(key, name)
                        for name in ("DisplayName", "Publisher", "InstallLocation")
                    }
                if any(
                    kind != winreg.REG_SZ or not isinstance(value, str)
                    for value, kind in values.values()
                ):
                    continue
                display_name = values["DisplayName"][0]
                if (
                    len(display_name) > 128
                    or re.fullmatch(r"Ollama(?: version [0-9][0-9A-Za-z.+-]{0,63})?", display_name)
                    is None
                    or values["Publisher"][0] != "Ollama"
                ):
                    continue
                location = _windows_install_location(values["InstallLocation"][0])
                if location is not None and _windows_fixed_drive(location.anchor):
                    candidates.append(Path(str(location / "ollama.exe")))
            except (OSError, ValueError, TypeError):
                continue
    return tuple(dict.fromkeys(candidates))


def _expected_ollama_paths() -> tuple[Path, ...]:
    """Return known/registered installs without PATH or environment overrides."""
    candidates: list[Path]
    if sys.platform == "win32":
        from angerona.core.privilege import _windows_known_folder

        candidates = []
        try:
            local_app_data = _windows_known_folder(0x1C)  # CSIDL_LOCAL_APPDATA
            candidates.extend((
                local_app_data / "Programs" / "Ollama" / "ollama.exe",
                local_app_data / "Ollama" / "ollama.exe",
            ))
        except OSError:
            pass
        for csidl in (0x26, 0x2A):  # Program Files / Program Files (x86)
            try:
                candidates.append(_windows_known_folder(csidl) / "Ollama" / "ollama.exe")
            except OSError:
                pass
        candidates.extend(_registered_ollama_paths())
    elif sys.platform == "darwin":
        candidates = [
            Path("/Applications/Ollama.app/Contents/Resources/ollama"),
            Path("/Applications/Ollama.app/Contents/MacOS/Ollama"),
            Path("/usr/local/bin/ollama"),
            Path("/opt/homebrew/bin/ollama"),
        ]
    else:
        candidates = [
            Path("/usr/bin/ollama"),
            Path("/usr/local/bin/ollama"),
            Path("/opt/ollama/bin/ollama"),
            Path("/snap/bin/ollama"),
        ]
    return tuple(candidates)


# This is a machine-context platform-chain check, not an independently pinned
# Ollama certificate. Per-user roots and an attractive display name are insufficient.
_OLLAMA_MACHINE_SIGNER_SCRIPT = r"""$ErrorActionPreference='Stop';
$PSModuleAutoLoadingPreference='None';
$env:PSModulePath=[IO.Path]::Combine($PSHOME,'Modules');
$security=[IO.Path]::Combine($PSHOME,'Modules','Microsoft.PowerShell.Security','Microsoft.PowerShell.Security.psd1');
Microsoft.PowerShell.Core\Import-Module -Name $security -ErrorAction Stop;
$s=Microsoft.PowerShell.Security\Get-AuthenticodeSignature -LiteralPath $env:ANGERONA_NATIVE_PATH;
if($s.Status -ne 'Valid' -or $null -eq $s.SignerCertificate){exit 1};
$p=$s.SignerCertificate.GetNameInfo([System.Security.Cryptography.X509Certificates.X509NameType]::SimpleName,$false);
if(-not [string]::Equals($p,'Ollama Inc.',[System.StringComparison]::OrdinalIgnoreCase)){exit 1};
$chain=[System.Security.Cryptography.X509Certificates.X509Chain]::new($true);
$roots=[System.Security.Cryptography.X509Certificates.X509Store]::new('Root','LocalMachine');
$sha=[System.Security.Cryptography.SHA256]::Create();
try {
 $chain.ChainPolicy.VerificationFlags=[System.Security.Cryptography.X509Certificates.X509VerificationFlags]::NoFlag;
 $chain.ChainPolicy.RevocationMode=[System.Security.Cryptography.X509Certificates.X509RevocationMode]::Offline;
 $chain.ChainPolicy.UrlRetrievalTimeout=[TimeSpan]::FromSeconds(2);
 [void]$chain.ChainPolicy.ApplicationPolicy.Add([Security.Cryptography.Oid]::new('1.3.6.1.5.5.7.3.3'));
 if(-not $chain.Build($s.SignerCertificate) -or $chain.ChainElements.Count -lt 2 -or $chain.ChainElements.Count -gt 16){exit 1};
 $root=$chain.ChainElements[$chain.ChainElements.Count-1].Certificate;
 $rootHash=[BitConverter]::ToString($sha.ComputeHash($root.RawData));
 $roots.Open([Security.Cryptography.X509Certificates.OpenFlags]::ReadOnly -bor [Security.Cryptography.X509Certificates.OpenFlags]::OpenExistingOnly);
 if($roots.Certificates.Count -gt 2048){exit 1};
 foreach($candidate in $roots.Certificates){if([BitConverter]::ToString($sha.ComputeHash($candidate.RawData)) -ceq $rootHash){exit 0}};
 exit 1;
} finally {$sha.Dispose();$roots.Dispose();$chain.Dispose()}"""


@lru_cache(maxsize=16)
def _windows_image_signature_valid(
    path_text: str, device: int, inode: int, size: int, modified_ns: int, changed_ns: int,
    proof_epoch: float = 0.0,
) -> bool:
    # The captured epoch prevents an in-flight old proof from repopulating a
    # cleared cache under a newer machine-trust observation window.
    del device, inode, size, modified_ns, changed_ns, proof_epoch
    from angerona.core.privilege import (
        sanitized_child_environment,
        trusted_powershell_path,
        trusted_windows_directories,
    )

    try:
        powershell = trusted_powershell_path()
        _windows, system = trusted_windows_directories()
        if not powershell.is_file():
            return False
        environment = sanitized_child_environment(source={})
        environment["ANGERONA_NATIVE_PATH"] = path_text
        environment["PSModulePath"] = str(powershell.parent / "Modules")
        result = subprocess.run(
            [
                str(powershell), "-NoProfile", "-NonInteractive", "-Command",
                _OLLAMA_MACHINE_SIGNER_SCRIPT,
            ],
            cwd=str(system), env=environment, stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            timeout=15, check=False,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        return result.returncode == 0
    except (OSError, subprocess.SubprocessError, ValueError):
        return False


def _image_identity(info: os.stat_result) -> tuple[int, int, int, int, int]:
    return (
        int(info.st_dev), int(info.st_ino), int(info.st_size),
        int(info.st_mtime_ns), int(info.st_ctime_ns),
    )


def _windows_image_location(path: Path) -> bool:
    from angerona.core.ollama_package_custody import image_location_allowed

    return image_location_allowed(path)


def _unredirected_image(path: Path) -> bool:
    """Observe parents from the drive out, before accessing any child below them."""
    try:
        for component in (*reversed(path.parents), path):
            info = component.lstat()
            if stat.S_ISLNK(info.st_mode) or (
                int(getattr(info, "st_file_attributes", 0)) & _REPARSE_ATTRIBUTE
            ):
                return False
        return True
    except (OSError, ValueError):
        return False


_IMAGE_ADMISSION_LOCAL = threading.local()
_IMAGE_ADMISSION_LOCK = threading.RLock()
_IMAGE_ADMISSION_CACHE: OrderedDict[tuple, float] = OrderedDict()
_IMAGE_ADMISSION_TTL = 30.0
_SIGNATURE_CACHE_CHECKED_AT = 0.0


def _image_admission_issue() -> str:
    return getattr(_IMAGE_ADMISSION_LOCAL, "reason", "Local Ollama provider trust is unavailable.")


def _on_gui_thread() -> bool:
    # Never import Qt or start a GUI merely to check this boundary.
    qt = getattr(sys, "modules", {}).get("PySide6.QtCore")
    if qt is None:
        return False
    try:
        app = qt.QCoreApplication.instance()
        return app is not None and qt.QThread.currentThread() == app.thread()
    except Exception:
        return True


def _remember_image_admission(key: tuple, expires: float) -> bool:
    with _IMAGE_ADMISSION_LOCK:
        # Use the calling worker's captured proof windows. Another worker may
        # have advanced the global signer epoch while this one was paused.
        if not math.isfinite(expires) or time.monotonic() >= expires:
            return False
        _IMAGE_ADMISSION_CACHE[key] = expires
        _IMAGE_ADMISSION_CACHE.move_to_end(key)
        while len(_IMAGE_ADMISSION_CACHE) > 16:
            _IMAGE_ADMISSION_CACHE.popitem(last=False)
        return True


def _trusted_ollama_image(path: Path) -> bool:
    """Bind a recognized image to protected package and platform trust snapshots.

    Windows package checks run on workers. A GUI may reuse a matching image
    snapshot for at most 30 seconds; no continuous loaded-DLL attestation,
    independent publisher pin, or protection from an administrator is claimed.
    """
    global _SIGNATURE_CACHE_CHECKED_AT
    key = None
    _IMAGE_ADMISSION_LOCAL.reason = "Local Ollama executable is not a recognized trusted provider."
    _IMAGE_ADMISSION_LOCAL.code = "image"
    try:
        if sys.platform == "win32" and (not _windows_image_location(path) or not _unredirected_image(path)):
            return False
        image = path.resolve(strict=True)
        info = image.stat()
        if (not stat.S_ISREG(info.st_mode) or path.is_symlink()
                or getattr(info, "st_nlink", 1) != 1):
            return False
        expected = {
            candidate.resolve(strict=True)
            for candidate in _expected_ollama_paths()
            if (sys.platform != "win32" or (_windows_image_location(candidate) and _unredirected_image(candidate)))
            and candidate.is_file() and not candidate.is_symlink()
        }
        if image not in expected:
            return False
        if sys.platform == "win32":
            identity = _image_identity(info)
            key = (str(image), identity)
            if _on_gui_thread():
                with _IMAGE_ADMISSION_LOCK:
                    expires = _IMAGE_ADMISSION_CACHE.get(key, 0.0)
                if time.monotonic() < expires:
                    return True
                _IMAGE_ADMISSION_LOCAL.code = "pending"
                _IMAGE_ADMISSION_LOCAL.reason = (
                    "Ollama package verification is pending on a worker; local AI remains held."
                )
                return False
            from angerona.core.ollama_package_custody import assess_package

            package_started = time.monotonic()
            package = assess_package(image)
            if not package.accepted:
                _IMAGE_ADMISSION_LOCAL.code = "package"
                _IMAGE_ADMISSION_LOCAL.reason = (
                    "Ollama installation protection is unverified ("
                    + package.reason + "). A protected per-machine installation is required; "
                    "saved settings and models were not changed."
                )
                with _IMAGE_ADMISSION_LOCK:
                    _IMAGE_ADMISSION_CACHE.pop(key, None)
                return False
            # Re-evaluate locally available certificate-root/revocation evidence rather
            # than trusting an unchanged file's signing result indefinitely.
            now = time.monotonic()
            with _IMAGE_ADMISSION_LOCK:
                if now - _SIGNATURE_CACHE_CHECKED_AT >= _IMAGE_ADMISSION_TTL:
                    clear = getattr(_windows_image_signature_valid, "cache_clear", None)
                    if callable(clear):
                        clear()
                    _SIGNATURE_CACHE_CHECKED_AT = now
                proof_epoch = _SIGNATURE_CACHE_CHECKED_AT
            expires = min(package_started, proof_epoch) + _IMAGE_ADMISSION_TTL
            accepted = (
                _windows_image_signature_valid(str(image), *identity, proof_epoch)
                and _unredirected_image(path)
                and path.resolve(strict=True) == image
                and _image_identity(image.stat()) == identity
            )
            if accepted:
                if _remember_image_admission(key, expires):
                    return True
                # A newer worker may already have published a valid snapshot.
                # This expired worker holds its own result without erasing it.
                _IMAGE_ADMISSION_LOCAL.code = "pending"
                _IMAGE_ADMISSION_LOCAL.reason = "Ollama package verification snapshot expired; worker verification is required."
                return False
            if not accepted:
                _IMAGE_ADMISSION_LOCAL.code = "signing"
                _IMAGE_ADMISSION_LOCAL.reason = (
                    "Ollama machine-context code-signing verification is unavailable; local AI remains held."
                )
                with _IMAGE_ADMISSION_LOCK:
                    _IMAGE_ADMISSION_CACHE.pop(key, None)
            return bool(accepted)
        # POSIX custody remains root-owned image and no group/other write.
        return info.st_uid == 0 and not (stat.S_IMODE(info.st_mode) & 0o022)
    except (OSError, PermissionError, ValueError, RuntimeError):
        if key is not None:
            with _IMAGE_ADMISSION_LOCK:
                _IMAGE_ADMISSION_CACHE.pop(key, None)
        return False


def _owned_ollama_listeners():
    """Read kernel-reported sockets of known same-user POSIX installations.

    macOS forbids a non-root system-wide socket table. This fallback never
    treats a responding HTTP server, process name, or launched PID as proof:
    the candidate itself must own a LISTEN socket and later pass attestation.
    Unrelated sandboxed applications need not grant process inspection access.
    """
    import psutil

    expected = {
        path.resolve(strict=True)
        for path in _expected_ollama_paths()
        if path.is_file() and _unredirected_image(path)
    }
    if not expected:
        return []
    deadline = time.monotonic() + 2.0
    listeners = []
    for index, process in enumerate(psutil.process_iter(["pid", "name"])):
        if index >= 4096 or time.monotonic() >= deadline:
            raise OllamaAttestationError("Local AI process discovery exceeded its bound.")
        if str(process.info.get("name", "")).casefold() not in {"ollama", "ollama.exe"}:
            continue
        try:
            if int(process.uids().effective) != os.getuid():
                continue
            image = Path(process.exe()).resolve(strict=True)
            if image not in expected:
                continue
            created = float(process.create_time())
            connections = process.net_connections(kind="tcp")
            if (not process.is_running() or float(process.create_time()) != created
                    or Path(process.exe()).resolve(strict=True) != image):
                raise OllamaAttestationError("Local AI process identity changed.")
            for connection in connections:
                if str(getattr(connection, "status", "")).upper() != "LISTEN":
                    continue
                if len(listeners) >= 4096:
                    raise OllamaAttestationError("Local AI listener discovery exceeded its bound.")
                listeners.append(SimpleNamespace(
                    status=connection.status, laddr=connection.laddr, pid=process.pid,
                ))
        except (psutil.NoSuchProcess, psutil.ZombieProcess):
            continue
        except (psutil.AccessDenied, OSError) as exc:
            raise OllamaAttestationError("Local AI process ownership is unavailable.") from exc
    return listeners


def _ollama_tcp_listeners():
    import psutil

    try:
        return psutil.net_connections(kind="tcp")
    except psutil.AccessDenied:
        if sys.platform not in {"darwin", "linux"}:
            raise
        return _owned_ollama_listeners()


def _ollama_listener_pids(port: int, address: str = "127.0.0.1") -> set[int]:
    """Identify the owner of the exact pinned HTTP endpoint, never just its port."""
    try:
        import ipaddress

        wanted = ipaddress.ip_address(address)
        if not wanted.is_loopback:
            return set()
        listeners: set[int] = set()
        for connection in _ollama_tcp_listeners():
            if str(getattr(connection, "status", "")).upper() != "LISTEN":
                continue
            local = getattr(connection, "laddr", None)
            if not local or int(getattr(local, "port", local[1])) != port:
                continue
            bound = ipaddress.ip_address(str(getattr(local, "ip", local[0])).split("%", 1)[0])
            # An IPv6 wildcard may also accept IPv4 connections; the socket
            # table does not expose IPV6_V6ONLY. Never discard that ambiguity
            # and then attest an unrelated loopback owner on the same port.
            if bound.is_unspecified and (bound.version == 6 or wanted.version == 4):
                raise OllamaAttestationError("local Ollama endpoint has a wildcard listener")
            if bound != wanted:
                continue
            pid = getattr(connection, "pid", None)
            if type(pid) is not int or pid <= 0:
                raise OllamaAttestationError("local Ollama endpoint owner is unavailable")
            listeners.add(pid)
        return listeners
    except (ImportError, OSError, PermissionError):
        return set()


def attest_ollama_service(
    host: str = "http://localhost:11434",
) -> OllamaServiceAttestation:
    """Bind the configured loopback listener to the expected Ollama image.

    Failure is an availability result, never a reason to send inference to an
    unauthenticated process that merely won the loopback port race.
    """
    pinned = urlsplit(local_service_url(host))
    port = int(pinned.port or (443 if pinned.scheme == "https" else 80))
    pids = _ollama_listener_pids(port, str(pinned.hostname))
    if len(pids) != 1:
        raise OllamaAttestationError(
            "local Ollama listener ownership is unavailable or ambiguous"
        )
    pid = next(iter(pids))
    try:
        import psutil

        process = psutil.Process(pid)
        first_time = float(process.create_time())
        reported_image = Path(process.exe())
        # Admission must precede resolve/stat: an untrusted reported UNC or
        # junction image must not cause network filesystem access during review.
        if not _trusted_ollama_image(reported_image):
            raise OllamaProviderUnavailable(getattr(_IMAGE_ADMISSION_LOCAL, "code", "image"))
        first_image = reported_image.resolve(strict=True)
        current_image = Path(process.exe())
        if (
            not process.is_running()
            or float(process.create_time()) != first_time
            or current_image != reported_image
            or not _unredirected_image(current_image)
            or current_image.resolve(strict=True) != first_image
        ):
            raise OllamaAttestationError("local Ollama process identity changed")
    except OllamaAttestationError:
        raise
    except (ImportError, OSError, PermissionError, ValueError) as exc:
        raise OllamaAttestationError(
            "local Ollama process identity is unavailable"
        ) from exc
    return OllamaServiceAttestation(pid, str(first_image), first_time, port)


@dataclass(frozen=True, slots=True)
class OllamaStartupStatus:
    """Completed startup stages, not an estimate of remaining wall-clock time.

    Daemon readiness does not authorize a model or report model readiness.
    The separate model-integrity/readiness checks retain that authority.
    """

    state: str = "idle"
    stage: str = "Not requested"
    percent: int = 0
    detail: str = "Local AI service has not been checked."
    daemon_ready: bool = False
    model_ready: bool = False


class _StartupAttempt:
    def __init__(self) -> None:
        self.status = OllamaStartupStatus("starting", "Starting", 0)
        self.done = threading.Event()


_startup_lock = threading.RLock()
_startup_attempts: OrderedDict[str, _StartupAttempt] = OrderedDict()
_startup_launch_lock = threading.Lock()
_STARTUP_LIMIT = 16
_owned_services: dict[tuple[str, int], Any] = {}
_owned_stop_lock = threading.RLock()
_chill_release = ContextVar("angerona_chill_model_release", default=False)
_ai_shutdown = threading.Event()
_operator_stop_event = None
_owned_epoch = 0
_retirement_registry = None
_retirement_epoch = -1
_retirement_publication = {"schema": 1, "state": "not-requested", "complete": False,
    "pending_owned": 0, "launch_quiescent": False, "records": ()}

CHILL_AI_MESSAGE = (
    "Local AI is off while Chill is enabled. Switch Chill off manually to enable Ollama."
)


class OllamaChillBlockedError(RuntimeError):
    """The operator's Chill selection forbids local AI work."""


def ollama_blocked() -> bool:
    """Incident escalation cannot override the operator's local AI lock."""
    return _ai_shutdown.is_set() or chill_ai_blocked() or chill_active()


def begin_ollama_shutdown() -> None:
    """Terminal admission fence for this Angerona process generation."""
    _ai_shutdown.set()


def begin_operator_ollama_shutdown() -> None:
    """Fence AI after accepted suite STOP; bind authority to this exact generation."""
    global _operator_stop_event
    _operator_stop_event = _ai_shutdown
    begin_ollama_shutdown()


def _require_ollama_allowed() -> None:
    if ollama_blocked():
        raise OllamaChillBlockedError(CHILL_AI_MESSAGE)


def chill_cleanup_request_allowed(path: str, method: str, body: bytes | None) -> bool:
    """Permit only resident-model release traffic from the release helper."""
    if not _chill_release.get():
        return False
    if path == "/api/ps":
        return method == "GET" and body is None
    if path != "/api/generate" or method != "POST" or not isinstance(body, bytes):
        return False
    if len(body) > 4096:
        return False
    import json
    try:
        payload = json.loads(body)
        return (
            isinstance(payload, dict)
            and set(payload) == {"model", "prompt", "stream", "keep_alive"}
            and isinstance(payload["model"], str)
            and validate_model_ref(payload["model"]) == payload["model"]
            and payload["prompt"] == ""
            and payload["stream"] is False
            and type(payload["keep_alive"]) is int and payload["keep_alive"] == 0
        )
    except (ValueError, TypeError, UnicodeError):
        return False


def _blocked_startup_status(progress=None) -> OllamaStartupStatus:
    status = (OllamaStartupStatus("blocked", "Stopping", 0, "Angerona is stopping; local AI is disabled.")
              if _ai_shutdown.is_set()
              else OllamaStartupStatus("blocked", "Chill Mode", 0, CHILL_AI_MESSAGE))
    if progress is not None:
        try:
            progress(status)
        except Exception:
            pass
    return status


class OllamaRetirementIncomplete(RuntimeError):
    """Exact owned service/Job custody remains pending or unsupported."""
    def __init__(self, outcome):
        super().__init__('Owned Ollama retirement is incomplete; retained custody was preserved')
        self.outcome = outcome


def _owned_state(child):
    state = getattr(child, '_angerona_ollama_retirement', None)
    if type(state) is not dict:
        state = {'identities': (), 'service_exited': False, 'job_empty': False,
                 'handles_closed': False, 'close_started': False, 'close_held': False,
                 'wait_close_held': False, 'error_type': '', 'close_custody': ()}
        setattr(child, '_angerona_ollama_retirement', state)
    return state


def _owned_row(child, state):
    pid = getattr(child, 'pid', None)
    try:
        native_type = _native_owned_type(child)
        signal_proof = native_type.tree_retirement_snapshot(child) if native_type is not None else None
    except Exception as error:
        signal_proof = {'scope': 'Current-member diagnostic unavailable', 'error_type': type(error).__name__}
    return {'pid': pid if type(pid) is int and 0 < pid <= 0xffffffff else None,
        'identities': tuple(dict(row) for row in state['identities']),
        'service_exited': state['service_exited'] is True, 'job_empty': state['job_empty'] is True,
        'handles_closed': state['handles_closed'] is True,
        'close_held': state['close_held'] is True or state['wait_close_held'] is True,
        'state': 'retired' if state['service_exited'] and state['job_empty'] and state['handles_closed'] else 'incomplete',
        'error_type': state['error_type'], 'current_job_signal_proof': signal_proof,
        'identity_scope': 'Historical native owned-Job observations, not a renewed response lease'}


def _owned_incomplete_row(key, child, state):
    with _startup_lock:
        attempt = _startup_attempts.get(key[0])
        if attempt is not None:
            attempt.status = OllamaStartupStatus('held', 'Retirement incomplete', 0,
                'Exact owned AI lifetime or descendant retirement is unproven; custody remains retained.')
    return _owned_row(child, state)


def _native_owned_type(child):
    from angerona.core.windows_child_job import OwnedWindowsChild
    return OwnedWindowsChild if type(child) is OwnedWindowsChild else None


def _capture_owned_identity(child, state, timeout):
    native_type = _native_owned_type(child)
    if native_type is None or state['identities'] or timeout <= 0:
        return
    try:
        rows = native_type.observe_owned_process_identities(child, role='local-ai', timeout=min(1.0, timeout))
        state['identities'] = tuple({'pid': row.pid, 'birth_ticks': row.birth_ticks, 'image': row.image} for row in rows)
    except Exception:
        pass  # Unknown identity is explicit; exact retained handles still define stop custody.


def _stop_owned_service(key: tuple[str, int], child, *, timeout=2.0):
    deadline = time.monotonic() + max(0.0, min(float(timeout), 3.0))
    if not _owned_stop_lock.acquire(timeout=max(0.0, deadline - time.monotonic())):
        return None
    try:
        with _startup_lock:
            if _owned_services.get(key) is not child:
                return None
        row = _stop_owned_service_locked(key, child, deadline=deadline)
        _publish_retirement([row], launch_quiescent=not _startup_launch_lock.locked())
        return row
    finally:
        _owned_stop_lock.release()


def _stop_owned_service_locked(key, child, *, deadline=None):
    global _owned_epoch
    deadline = time.monotonic() + 2.0 if deadline is None else deadline
    state = _owned_state(child)
    if state['close_held'] or state['wait_close_held'] or state['close_started']:
        return _owned_incomplete_row(key, child, state)
    native_type = _native_owned_type(child)
    _capture_owned_identity(child, state, max(0.0, deadline - time.monotonic()))
    phase = 'terminate'
    try:
        if native_type is None:
            if child.poll() is None:
                child.terminate()
                wait = getattr(child, 'wait', None)
                if callable(wait):
                    wait(timeout=max(0.0, deadline - time.monotonic()))
            state['service_exited'] = child.poll() is not None
            state['error_type'] = 'UnsupportedOwnedDescendantCoverage'
            return _owned_incomplete_row(key, child, state)
        # Pin the CURRENT native Job members before asynchronous termination.
        # Capture failure never suppresses this exact owned Job's stop attempt.
        capture_error = None
        try:
            native_type.prepare_tree_retirement(child, timeout=max(0.0, deadline - time.monotonic()))
        except BaseException as error:
            capture_error = error
        if _operator_stop_event is _ai_shutdown and _ai_shutdown.is_set():
            native_type.terminate_for_operator_stop(child)
        else:
            native_type.terminate(child)
        if capture_error is not None:
            raise capture_error
        phase = 'wait-server'
        native_type.wait(child, timeout=max(0.0, deadline - time.monotonic()))
        if type(native_type.poll(child)) is not int:
            raise subprocess.TimeoutExpired('owned Ollama root', max(0.0, deadline - time.monotonic()))
        state['service_exited'] = True
        phase = 'wait-job'
        native_type.wait_tree(child, timeout=max(0.0, deadline - time.monotonic()))
        state['job_empty'] = True
        phase = 'close'
        state['close_started'] = True
        state['close_custody'] = (child._process, child._job, child._job._handle)
        native_type.close(child)
        state['handles_closed'] = True
        state['close_custody'] = ()
        state['error_type'] = ''
    except BaseException as error:
        if phase == 'close':
            state['close_held'] = True
        elif phase == 'wait-server' and not isinstance(error, subprocess.TimeoutExpired):
            state['wait_close_held'] = True
        state['error_type'] = type(error).__name__
        if not isinstance(error, Exception):
            raise
        return _owned_incomplete_row(key, child, state)
    with _startup_lock:
        if _owned_services.get(key) is child:
            _owned_services.pop(key)
            _owned_epoch += 1
            attempt = _startup_attempts.get(key[0])
            if attempt is not None and attempt.status.daemon_ready:
                attempt.status = OllamaStartupStatus('idle', 'Service stopped', 0,
                    'The retained Ollama root and complete owned Job were observed retired and closed.')
    return _owned_row(child, state)


def _publish_retirement(records, *, launch_quiescent):
    global _retirement_publication, _retirement_registry, _retirement_epoch
    with _startup_lock:
        if not records and _retirement_registry is _owned_services and _retirement_epoch == _owned_epoch:
            records = _retirement_publication['records']
        pending = len(_owned_services)
        launch_quiescent = launch_quiescent is True and all(attempt.done.is_set() for attempt in _startup_attempts.values())
        complete = pending == 0 and launch_quiescent
        _retirement_publication = {'schema': 1, 'state': 'retired' if complete else 'incomplete',
            'complete': complete, 'pending_owned': pending, 'launch_quiescent': launch_quiescent is True,
            'records': tuple(dict(row) for row in records[:16]),
            'core_pid': os.getpid(), 'observed_monotonic': time.monotonic(), 'shutdown_requested': _ai_shutdown.is_set()}
        _retirement_registry, _retirement_epoch = _owned_services, _owned_epoch
    return ollama_retirement_snapshot()


def ollama_retirement_snapshot():
    """Bounded memory only; no socket, filesystem or native discovery."""
    value = _retirement_publication
    return {**value, 'records': tuple({**row,
        'identities': tuple(dict(identity) for identity in row['identities']),
        **({'current_job_signal_proof': dict(row['current_job_signal_proof'])}
           if type(row.get('current_job_signal_proof')) is dict else {})}
        for row in value['records'])}


def owned_ollama_retirement_proven():
    """Memory-only exact registry/admission predicate, not an OS discovery."""
    if not _startup_lock.acquire(blocking=False):
        return False
    try:
        return (_ai_shutdown.is_set() and not _owned_services
                and not _startup_launch_lock.locked()
                and all(attempt.done.is_set() for attempt in _startup_attempts.values()))
    finally:
        _startup_lock.release()


def stop_owned_ollama_services(*, timeout=2.0):
    deadline = time.monotonic() + max(0.0, min(float(timeout), 3.0))
    with _startup_lock:
        owned = tuple(_owned_services.items())
    rows = []
    for key, child in owned[:16]:
        try:
            row = _stop_owned_service(key, child, timeout=max(0.0, deadline - time.monotonic()))
        except Exception as error:
            row = {'pid': None, 'identities': (), 'service_exited': False, 'job_empty': False,
                'handles_closed': False, 'close_held': True, 'state': 'incomplete',
                'error_type': type(error).__name__[:128], 'identity_scope': 'Owned metadata is unavailable; retained registry preserved'}
        if row is not None:
            rows.append(row)
    return _publish_retirement(rows, launch_quiescent=not _startup_launch_lock.locked())


def capture_owned_ollama_process_scope(*, timeout=1.0):
    from angerona.telemetry.process_snapshot_worker import InventoryWorkerError
    if type(timeout) not in (int, float) or not math.isfinite(timeout) or not 0 < timeout <= 1.0:
        raise InventoryWorkerError('Invalid owned AI scope deadline')
    if not _startup_lock.acquire(timeout=timeout):
        raise InventoryWorkerError('Owned AI registry is busy')
    try:
        attempts = tuple((key, attempt, attempt.done.is_set()) for key, attempt in _startup_attempts.items())
        if _ai_shutdown.is_set() or _startup_launch_lock.locked() or any(not row[2] for row in attempts):
            raise InventoryWorkerError('Owned AI launch/STOP admission is unsettled')
        rows = tuple(_owned_services.items())
        if len(rows) > 16 or any(_native_owned_type(child) is None for _key, child in rows):
            raise InventoryWorkerError('Owned AI descendant coverage is unsupported')
        if any(_owned_state(child)['close_started'] or _owned_state(child)['wait_close_held'] for _key, child in rows):
            raise InventoryWorkerError('Owned AI query/lifetime close remains held')
        states = []
        for _key, child in rows:
            try:
                process, job = child._process, child._job
                handle = job._handle
                if (process is None or handle is None or not 0 < int(process) < 0xffffffffffffffff
                        or not 0 < int(handle) < 0xffffffffffffffff
                        or child._owned_observation_stopped is not False or child._owned_observation_close_holds):
                    raise ValueError
                states.append((process, job, handle, int(process), int(handle), child.pid,
                               child._owned_observation_epoch))
            except Exception:
                raise InventoryWorkerError('Owned AI native lifetime custody is unavailable') from None
        return (id(_owned_services), _owned_epoch, rows, attempts, tuple(states))
    finally:
        _startup_lock.release()


def observe_owned_ollama_process_identities(*, captured=None, timeout=1.0):
    from angerona.telemetry.process_snapshot_worker import InventoryWorkerError, on_gui_thread
    if on_gui_thread() or type(timeout) not in (int, float) or not math.isfinite(timeout) or not 0 < timeout <= 1.0:
        raise InventoryWorkerError('Owned AI observations require a finite background owner')
    started = time.monotonic()
    if type(started) not in (int, float) or not math.isfinite(started) or started < 0:
        raise InventoryWorkerError('Owned AI observation clock unavailable')
    deadline = started + timeout
    def remaining():
        now = time.monotonic()
        if type(now) not in (int, float) or not math.isfinite(now) or not started <= now < deadline:
            raise InventoryWorkerError('Owned AI observation deadline')
        left = deadline - now
        if not math.isfinite(left) or left <= 0:
            raise InventoryWorkerError('Owned AI observation deadline')
        # Floating-point addition/subtraction may round a valid budget upward.
        # Preserve the original caller allowance before strict nested admission.
        return min(timeout, left)
    if not _owned_stop_lock.acquire(timeout=remaining()):
        raise InventoryWorkerError('Owned AI stop custody is busy')
    try:
        scope = capture_owned_ollama_process_scope(timeout=remaining())
        if captured is not None and scope != captured:
            raise InventoryWorkerError('Owned AI registry changed before observation')
        rows = []
        for _key, child in scope[2]:
            rows.extend(_native_owned_type(child).observe_owned_process_identities(child, role='local-ai', timeout=remaining()))
            if len(rows) > 16:
                raise InventoryWorkerError('Owned AI closure exceeds its bounded member cap')
        if capture_owned_ollama_process_scope(timeout=remaining()) != scope:
            raise InventoryWorkerError('Owned AI registry/admission changed during observation')
        remaining()
        return tuple(rows)
    finally:
        _owned_stop_lock.release()


def _startup_key(host: str) -> str:
    """Canonicalize known loopback spellings without DNS or filesystem I/O."""
    if (not isinstance(host, str) or len(host) > 256 or host != host.strip()
            or any(ord(character) < 32 for character in host)):
        raise ValueError("Invalid local AI service address.")
    host = normalize_local_service_base(host)
    parsed = urlsplit(host)
    if (parsed.scheme != "http" or parsed.username is not None
            or parsed.password is not None or parsed.path not in {"", "/"}
            or parsed.query or parsed.fragment):
        raise ValueError("Automatic startup requires a plain loopback HTTP address.")
    address = parsed.hostname
    if address not in {"localhost", "127.0.0.1", "::1"}:
        raise ValueError("Automatic startup requires localhost, 127.0.0.1, or ::1.")
    port = 80 if parsed.port is None else parsed.port
    if not 1 <= port <= 65535:
        raise ValueError("Invalid local AI service port.")
    literal = "[::1]" if address == "::1" else "127.0.0.1"
    return f"http://{literal}:{port}"


def startup_snapshot(host: str = "http://localhost:11434") -> OllamaStartupStatus:
    """Return cached progress only; safe for GUI refreshes and diagnostic views."""
    if ollama_blocked():
        return _blocked_startup_status()
    try:
        key = _startup_key(host)
    except ValueError:
        return OllamaStartupStatus("failed", "Invalid address", 0,
                                   "Automatic startup requires a local HTTP endpoint.")
    with _startup_lock:
        attempt = _startup_attempts.get(key)
        return attempt.status if attempt is not None else OllamaStartupStatus()


def _claim_startup(key: str) -> tuple[_StartupAttempt, bool]:
    with _startup_lock:
        attempt = _startup_attempts.get(key)
        if attempt is not None and not attempt.done.is_set():
            return attempt, False
        if key not in _startup_attempts and len(_startup_attempts) >= _STARTUP_LIMIT:
            for old_key, old_attempt in list(_startup_attempts.items()):
                if old_attempt.done.is_set():
                    del _startup_attempts[old_key]
                    break
            else:
                raise ValueError("Too many local AI startup requests are in progress.")
        attempt = _StartupAttempt()
        _startup_attempts[key] = attempt
        _startup_attempts.move_to_end(key)
        return attempt, True


def _notify_startup(attempt, state, stage, percent, detail, progress=None):
    status = OllamaStartupStatus(state, stage, percent, detail, state == "ready")
    with _startup_lock:
        attempt.status = status
    if progress is not None:
        try:
            progress(status)
        except Exception:
            # A UI callback cannot abort a service operation or erase its result.
            pass
    return status


def _startup_port_present(host: str) -> bool:
    """Detect occupied ports, including wildcard listeners we cannot attest."""
    parsed = urlsplit(host)
    for connection in _ollama_tcp_listeners():
        address = getattr(connection, "laddr", None)
        if (str(getattr(connection, "status", "")).upper() == "LISTEN"
                and address and int(getattr(address, "port", address[1])) == parsed.port):
            return True
    # Windows may delay refusing a connection to an unused port beyond a short
    # socket timeout. A completed OS listener table is the availability probe;
    # the subsequent mandatory ownership attestation handles bind races.
    return False


def _account_model_home() -> str:
    """POSIX default comes from this process account, never inherited HOME."""
    from angerona.core.ollama_model_paths import ModelDirectoryError

    try:
        import pwd

        value = pwd.getpwuid(os.getuid()).pw_dir
    except (ImportError, OSError, KeyError, AttributeError) as exc:
        raise ModelDirectoryError("The operating-system account home is unavailable.") from exc
    if not isinstance(value, str) or not value:
        raise ModelDirectoryError("The operating-system account home is unavailable.")
    return value


def _startup_environment(host: str) -> dict[str, str]:
    from angerona.core.privilege import sanitized_child_environment, trusted_windows_directories
    from angerona.core.ollama_model_paths import default_model_directory, validate_model_directory

    # Do not forward API credentials, proxy controls, load paths, or arbitrary
    # OLLAMA_* policy overrides. Retain the operator's explicit model storage.
    environment = sanitized_child_environment()
    for name in tuple(environment):
        if name.upper().startswith("ANGERONA_"):
            del environment[name]
    environment.update({
        "OLLAMA_HOST": host,
        "OLLAMA_NO_CLOUD": "1",
        "OLLAMA_KEEP_ALIVE": "0" if chill_active() else "5m",
        "OLLAMA_MAX_LOADED_MODELS": "1",
        "OLLAMA_NUM_PARALLEL": "1",
    })
    # An operator may disable a problematic GPU discovery backend. Keep this
    # a strict boolean, never a library/path override or an egress policy knob.
    # Current Ollama versions enable Vulkan by default; disabling it can retain
    # working CUDA discovery on hardware where Vulkan initialization stalls.
    vulkan = os.environ.get("OLLAMA_VULKAN", "").strip().casefold()
    if vulkan in {"0", "false", "1", "true"}:
        environment["OLLAMA_VULKAN"] = "1" if vulkan in {"1", "true"} else "0"
    model_directory = os.environ.get("OLLAMA_MODELS", "")
    # An explicit rejected path stays unchanged in the caller/settings. Never
    # silently fall back to another drive, UNC share or implicit junction.
    if not model_directory and sys.platform != "win32":
        environment["HOME"] = _account_model_home()
    environment["OLLAMA_MODELS"] = (
        validate_model_directory(model_directory) if model_directory
        else default_model_directory(environment)
    )
    if sys.platform == "win32":
        _windows, system = trusted_windows_directories()
        # The generic child environment also supports Python sidecars. Ollama
        # must not search that potentially user-writable interpreter directory.
        environment["PATH"] = str(system)
    else:
        environment["PATH"] = "/usr/bin:/bin:/usr/sbin:/sbin"
    return environment


def _spawn_ollama_service(host: str, deadline: float, *, verified=None):
    """Launch a sealed known image with fixed arguments and no elevation."""
    _require_ollama_allowed()
    from angerona.core.executable_trust import _open_sealed
    from angerona.core.privilege import is_admin
    from angerona.core.source_sandbox import _hold_plain_directories

    elevated = is_admin()
    _IMAGE_ADMISSION_LOCAL.code = "image"
    if sys.platform != "win32" and (elevated or os.geteuid() == 0):
        raise ValueError("Start Ollama from a normal user session; automatic AI startup cannot run elevated.")
    for candidate in _expected_ollama_paths():
        if time.monotonic() >= deadline:
            raise TimeoutError
        if sys.platform == "win32" and not _windows_image_location(candidate):
            continue
        if not _unredirected_image(candidate) or not candidate.is_file():
            continue
        with ExitStack() as stack:
            stack.enter_context(_hold_plain_directories(candidate.parent))
            held = stack.enter_context(_open_sealed(candidate))
            identity = _image_identity(os.fstat(held.fileno()))
            named_identity = _image_identity(candidate.stat())
            # On CPython 3.12/Windows stat() exposes birth time as st_ctime,
            # while fstat() can expose change time. Compare each API with its
            # own baseline; shared device/inode/size/mtime bind the two views.
            if identity[:4] != named_identity[:4]:
                raise OllamaAttestationError("Local AI executable identity changed.")
            if not _trusted_ollama_image(candidate):
                continue
            if sys.platform != "win32" and any(
                parent.stat().st_uid != 0 or stat.S_IMODE(parent.stat().st_mode) & 0o022
                for parent in candidate.parents
            ):
                continue
            if (_image_identity(candidate.stat()) != named_identity
                    or _image_identity(os.fstat(held.fileno())) != identity):
                raise OllamaAttestationError("Local AI executable identity changed.")
            if time.monotonic() >= deadline:
                raise TimeoutError
            if verified is not None:
                verified()
            _require_ollama_allowed()
            if time.monotonic() >= deadline:
                raise TimeoutError
            if elevated:
                from angerona.core.ollama_windows_token import launch_medium_ollama

                return launch_medium_ollama(candidate, host, deadline=deadline,
                                            check_cancelled=verified)
            if sys.platform == "win32":
                from angerona.core.ollama_owned_process import launch_owned_ollama

                return launch_owned_ollama(
                    candidate, _startup_environment(host), deadline=deadline,
                    check_cancelled=verified,
                )
            return subprocess.Popen(
                [str(candidate), "serve"], cwd=str(candidate.parent),
                env=_startup_environment(host), stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                close_fds=True, start_new_session=True,
            )
    raise OllamaProviderUnavailable(getattr(_IMAGE_ADMISSION_LOCAL, "code", "image"))


def _run_startup(key, attempt, *, stop_event=None, progress=None, timeout=30.0):
    deadline = time.monotonic() + timeout
    stop = stop_event if stop_event is not None else threading.Event()
    acquired = False
    child = None

    def update(stage, percent, detail):
        return _notify_startup(attempt, "starting", stage, percent, detail, progress)

    def verified():
        update("Installation verified", 45, "Known Ollama executable passed its platform trust checks.")
        _require_ollama_allowed()
        if stop.is_set():
            raise InterruptedError

    try:
        while not acquired:
            _require_ollama_allowed()
            if stop.is_set():
                raise InterruptedError
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError
            acquired = _startup_launch_lock.acquire(timeout=min(0.1, remaining))
        update("Address verified", 10, "Configured service is restricted to loopback.")
        _require_ollama_allowed()
        occupied = _startup_port_present(key)
        update("Listener checked", 25, "Checking service ownership and availability.")
        if not occupied:
            if stop.is_set():
                raise InterruptedError
            # A failed stop must not turn repeated readiness checks into more
            # native daemons. Custody is retained until the prior child exits.
            with _startup_lock:
                previous = [(owned_key, owned) for owned_key, owned in _owned_services.items()
                            if owned_key[0] == key]
            for owned_key, owned in previous:
                try:
                    exited = owned.poll() is not None
                except Exception:
                    exited = False
                if not exited:
                    raise ValueError("A previous owned Ollama service has not exited; retry after it stops.")
                _stop_owned_service(owned_key, owned)
                with _startup_lock:
                    if _owned_services.get(owned_key) is owned:
                        raise ValueError('A previous owned Ollama service has not exited; retry after it stops.')
            child = _spawn_ollama_service(
                key, deadline, verified=verified,
            )
            with _startup_lock:
                _owned_services[(key, id(child))] = child
                global _owned_epoch
                _owned_epoch += 1
            _capture_owned_identity(child, _owned_state(child), max(0.0, deadline - time.monotonic()))
            _require_ollama_allowed()
            update("Service launched", 60, "Trusted local Ollama service was started; waiting for its listener.")
        while True:
            _require_ollama_allowed()
            if stop.is_set():
                raise InterruptedError
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError
            if occupied or _startup_port_present(key):
                attest_ollama_service(key)
                _require_ollama_allowed()
                if stop.is_set():
                    raise InterruptedError
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError
                update("Listener verified", 80, "Local Ollama process identity is verified; checking inventory.")
                try:
                    list_models(key, timeout=min(2.0, remaining))
                except OllamaAttestationError:
                    raise
                except (OSError, TimeoutError):
                    # An authenticated daemon may still be starting its API.
                    pass
                else:
                    _require_ollama_allowed()
                    if stop.is_set():
                        raise InterruptedError
                    if time.monotonic() >= deadline:
                        raise TimeoutError
                    return _notify_startup(
                        attempt, "ready", "Service ready", 100,
                        "Ollama service is ready. Model approval and readiness are checked separately.",
                        progress,
                    )
            if child is not None and child.poll() is not None:
                raise ValueError("Ollama exited before its local API became ready.")
            stop.wait(min(0.2, max(0.0, deadline - time.monotonic())))
    except OllamaChillBlockedError:
        return _notify_startup(attempt, "blocked", "Chill Mode", 0,
                               CHILL_AI_MESSAGE, progress)
    except InterruptedError:
        return _notify_startup(attempt, "cancelled", "Cancelled", attempt.status.percent,
                               "Local AI startup check was cancelled.", progress)
    except TimeoutError:
        return _notify_startup(attempt, "failed", "Timed out", attempt.status.percent,
                               "Ollama did not become ready within the startup deadline.", progress)
    except OllamaProviderUnavailable as exc:
        return _notify_startup(attempt, "failed", "Provider verification held", attempt.status.percent,
                               provider_hold_detail(exc.code), progress)
    except OllamaAttestationError:
        return _notify_startup(attempt, "failed", "Ownership check failed", attempt.status.percent,
                               "The local AI listener could not be verified; automatic startup stopped.", progress)
    except ValueError as exc:
        from angerona.core.ollama_model_paths import ModelDirectoryError

        if isinstance(exc, ModelDirectoryError) or isinstance(exc.__cause__, ModelDirectoryError):
            return _notify_startup(attempt, "failed", "Model storage held", attempt.status.percent,
                                   "The configured model directory is not a verified local plain path. "
                                   "The setting was preserved; review OLLAMA_MODELS. The dashboard can remain open.", progress)
        # Only our fixed validation messages are safe to display. Model/API
        # errors must not copy attacker-controlled response text into the UI.
        detail = str(exc) if str(exc) in {
            "Start Ollama from a normal user session; automatic AI startup cannot run elevated.",
            "Start Ollama from a normal user session; its linked medium user token is unavailable.",
            "No trusted Ollama installation was found. Install Ollama using its official installer.",
            "Ollama exited before its local API became ready.",
            "A previous owned Ollama service has not exited; retry after it stops.",
        } else "Local AI startup validation failed."
        return _notify_startup(attempt, "failed", "Startup unavailable", attempt.status.percent, detail, progress)
    except Exception:
        return _notify_startup(attempt, "failed", "Startup unavailable", attempt.status.percent,
                               "Local AI startup could not complete. Check the Ollama installation and service.", progress)
    finally:
        if child is not None and (ollama_blocked() or not attempt.status.daemon_ready):
            _stop_owned_service((key, id(child)), child)
        if acquired:
            _startup_launch_lock.release()
        attempt.done.set()


def configured_startup_timeout(default: float = 90.0) -> float:
    """Startup budget for the explicit AI lifecycle path.

    A cold Ollama daemon on a busy or eco-mode host can verify its listener
    and still need well over 30 seconds before its API answers. The optional
    ``ANGERONA_OLLAMA_STARTUP_SECONDS`` value is bounded to 30-120 seconds, the
    ceiling ``_startup_timeout`` already enforces; invalid text keeps the
    default. A longer wait grants no model or inference authority.
    """
    raw = os.environ.get("ANGERONA_OLLAMA_STARTUP_SECONDS", "").strip()
    try:
        seconds = float(raw) if raw else float(default)
    except ValueError:
        seconds = float(default)
    if not math.isfinite(seconds):
        seconds = float(default)
    return min(120.0, max(30.0, seconds))


def _startup_timeout(value: float) -> float:
    seconds = float(value)
    if not math.isfinite(seconds) or seconds <= 0:
        raise ValueError("Invalid startup timeout.")
    return min(120.0, max(0.1, seconds))


def ensure_ollama_service(
    host: str = "http://localhost:11434", *, stop_event=None,
    progress: Callable[[OllamaStartupStatus], None] | None = None, timeout: float = 30.0,
) -> OllamaStartupStatus:
    """Check/start the daemon once, coalescing concurrent callers.

    Run on a worker, never the GUI thread. This does not install Ollama, pull
    models, load models, change startup registration, or take response actions.
    """
    if ollama_blocked():
        return _blocked_startup_status(progress)
    try:
        timeout = _startup_timeout(timeout)
        key = _startup_key(host)
        attempt, owner = _claim_startup(key)
    except (ValueError, TypeError):
        return OllamaStartupStatus("failed", "Invalid request", 0,
                                   "Automatic local AI startup request is invalid or busy.")
    if owner:
        return _run_startup(key, attempt, stop_event=stop_event, progress=progress, timeout=timeout)
    deadline = time.monotonic() + timeout
    while not attempt.done.wait(0.1):
        if ollama_blocked():
            return _blocked_startup_status(progress)
        if stop_event is not None and stop_event.is_set():
            return OllamaStartupStatus("cancelled", "Cancelled", attempt.status.percent,
                                       "Local AI startup wait was cancelled.")
        if time.monotonic() >= deadline:
            return attempt.status
    if progress is not None:
        try:
            progress(attempt.status)
        except Exception:
            pass
    return attempt.status


def request_ollama_start(
    host: str = "http://localhost:11434", *, stop_event=None, timeout: float = 30.0,
) -> OllamaStartupStatus:
    """Schedule one bounded startup worker, with no continuing idle polling."""
    if ollama_blocked():
        return _blocked_startup_status()
    try:
        timeout = _startup_timeout(timeout)
        key = _startup_key(host)
        attempt, owner = _claim_startup(key)
    except (ValueError, TypeError):
        return OllamaStartupStatus("failed", "Invalid request", 0,
                                   "Automatic local AI startup request is invalid or busy.")
    if owner:
        worker = threading.Thread(
            target=_run_startup, args=(key, attempt),
            kwargs={"stop_event": stop_event, "timeout": timeout},
            name="OllamaStartup", daemon=True,
        )
        try:
            worker.start()
        except RuntimeError:
            _notify_startup(attempt, "failed", "Startup unavailable", 0,
                            "The local AI startup worker could not start.")
            attempt.done.set()
    return attempt.status


def validate_model_ref(value: str, *, digest_required: bool = False) -> str:
    """Return one normalized Ollama model reference or fail closed.

    Governed packs intentionally use a smaller grammar than Ollama itself: a
    single local name plus either a tag or an immutable SHA-256 manifest
    digest. Registry namespaces and URL-like syntax are not accepted.
    """
    if not isinstance(value, str) or value != value.strip():
        raise ValueError("model reference must be a trimmed string")
    if not value or len(value) > 136 or any(ord(ch) < 33 for ch in value):
        raise ValueError("model reference is empty, oversized, or malformed")
    if "@" in value:
        if value.count("@") != 1:
            raise ValueError("model digest reference is malformed")
        name, digest = value.split("@", 1)
        if not _MODEL_NAME.fullmatch(name) or not _SHA256.fullmatch(digest):
            raise ValueError("model digest reference is invalid")
        return value
    if digest_required:
        raise ValueError("model reference must include an immutable SHA-256 digest")
    if value.count(":") > 1:
        raise ValueError("model tag reference is malformed")
    name, separator, tag = value.partition(":")
    if not _MODEL_NAME.fullmatch(name):
        raise ValueError("model name is invalid")
    if separator and not _MODEL_TAG.fullmatch(tag):
        raise ValueError("model tag is invalid")
    return value


def _exchange(
    host: str,
    path: str,
    *,
    payload: dict[str, Any] | None = None,
    method: str | None = None,
    timeout: float = 30.0,
) -> dict[str, Any]:
    return local_json_request(
        host,
        path,
        payload=payload,
        method=method,
        timeout=timeout,
        response_maximum=16 * 1024 * 1024,
        policy=OLLAMA_SERVICE_POLICY,
    )


def list_models(host: str = "http://localhost:11434", timeout: float = 5.0) -> list[dict]:
    """Return a bounded copy of locally installed Ollama model descriptors."""
    models = _exchange(host, "/api/tags", timeout=timeout).get("models", [])
    if not isinstance(models, list) or len(models) > 10_000:
        raise ValueError("Ollama returned an invalid model list")
    if any(not isinstance(item, dict) for item in models):
        raise ValueError("Ollama returned an invalid model descriptor")
    return [dict(item) for item in models]


def show_model(
    model: str,
    host: str = "http://localhost:11434",
    timeout: float = 10.0,
) -> dict[str, Any]:
    return _exchange(
        host,
        "/api/show",
        payload={"model": validate_model_ref(model)},
        timeout=timeout,
    )


def pull_model(
    model: str,
    host: str = "http://localhost:11434",
    timeout: float = 3600.0,
) -> dict[str, Any]:
    """Pull only an immutable digest-qualified model reference."""
    return _exchange(
        host,
        "/api/pull",
        payload={"model": validate_model_ref(model, digest_required=True), "stream": False},
        timeout=timeout,
    )


def create_model(
    destination: str,
    source: str,
    host: str = "http://localhost:11434",
    timeout: float = 3600.0,
) -> dict[str, Any]:
    """Create a local alias from a validated source without a Modelfile."""
    return _exchange(
        host,
        "/api/create",
        payload={
            "model": validate_model_ref(destination),
            "from": validate_model_ref(source),
            "stream": False,
        },
        timeout=timeout,
    )


def copy_model(
    source: str,
    destination: str,
    host: str = "http://localhost:11434",
    timeout: float = 30.0,
) -> dict[str, Any]:
    return _exchange(
        host,
        "/api/copy",
        payload={
            "source": validate_model_ref(source),
            "destination": validate_model_ref(destination),
        },
        timeout=timeout,
    )


def delete_model(
    model: str,
    host: str = "http://localhost:11434",
    timeout: float = 30.0,
) -> dict[str, Any]:
    return _exchange(
        host,
        "/api/delete",
        payload={"model": validate_model_ref(model)},
        method="DELETE",
        timeout=timeout,
    )


def chill_active() -> bool:
    """Return whether Angerona is in its quiet, low-resource profile."""
    return os.environ.get("ANGERONA_CHILL_ACTIVE", "").strip().casefold() in {
        "1", "true", "yes", "on",
    }


def effective_keep_alive(configured: str | int | float = "30m") -> str | int | float:
    """Defensive zero lease; transport also rejects inference throughout Chill."""
    return 0 if ollama_blocked() else configured


def _json_request(url: str, payload: dict | None, timeout: float) -> dict:
    """Compatibility adapter for older tests and shutdown callers."""
    marker = "/api/"
    index = url.find(marker)
    if index <= 0:
        raise ValueError("Ollama URL must contain a fixed API path")
    path = url[index:]
    if path not in {"/api/ps", "/api/generate"}:
        raise ValueError("Ollama compatibility request path is not permitted")
    return _exchange(url[:index], path, payload=payload, timeout=timeout)


def unload_angerona_models(
    host: str = "http://localhost:11434",
    configured_model: str = "llama3",
    timeout: float = 1.5,
) -> list[str]:
    """Release resident models and stop only Angerona-owned services in Chill.

    Only models reported by ``/api/ps`` are touched, so shutdown never loads a
    missing model merely to unload it. Unowned/shared daemons are not killed.
    """
    token = _chill_release.set(True)
    try:
        return _unload_resident_models(host, configured_model, timeout)
    finally:
        _chill_release.reset(token)
        # Ask a reachable daemon to release its runner before stopping its
        # owned service handle. Cleanup still stops the service if HTTP fails.
        if ollama_blocked():
            stop_owned_ollama_services()


def _unload_resident_models(host: str, configured_model: str, timeout: float) -> list[str]:
    timeout = max(0.05, min(float(timeout), 5.0))
    deadline = time.monotonic() + timeout
    base = host.rstrip("/")
    wanted = (configured_model or "llama3").split(":", 1)[0].casefold()
    try:
        running = _json_request(f"{base}/api/ps", None, timeout).get("models", [])
    except Exception:
        return []

    if not isinstance(running, list):
        return []
    unloaded: list[str] = []
    for item in running[:32]:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        if not isinstance(item, dict):
            continue
        name = str(item.get("name") or item.get("model") or "").strip()
        family = name.split(":", 1)[0].casefold()
        if not name or (family != wanted and not family.startswith("llama3")):
            continue
        try:
            _json_request(
                f"{base}/api/generate",
                {
                    "model": validate_model_ref(name),
                    "prompt": "",
                    "stream": False,
                    "keep_alive": 0,
                },
                remaining,
            )
            unloaded.append(name)
        except Exception:
            continue
    return unloaded


def shutdown_ollama(host="http://localhost:11434", configured_model="llama3", timeout=3.0):
    """Preserve unloaded-model list API only after exact owned closure is proven."""
    begin_ollama_shutdown()
    deadline = time.monotonic() + max(0.05, min(float(timeout), 5.0))
    acquired = _startup_launch_lock.acquire(timeout=max(0.0, deadline - time.monotonic()))
    unloaded = []
    unload_error = None
    try:
        remaining = deadline - time.monotonic()
        if acquired and remaining > 0:
            unloaded = unload_angerona_models(host, configured_model, timeout=remaining)
    except Exception as error:
        unload_error = error
    finally:
        try:
            outcome = stop_owned_ollama_services(timeout=max(0.0, deadline - time.monotonic()))
        finally:
            if acquired:
                _startup_launch_lock.release()
        outcome = _publish_retirement(outcome['records'], launch_quiescent=acquired and owned_ollama_retirement_proven())
    if not outcome['complete']:
        raise OllamaRetirementIncomplete(outcome) from unload_error
    if unload_error is not None:
        raise unload_error
    return unloaded

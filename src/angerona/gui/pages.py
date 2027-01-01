"""Composable panels for the single-screen dashboard.

Everything lives on one screen (mirroring the original Angerona dashboard):
  • DashboardCards  — summary stat cards + threat pill
  • ModulesPanel    — module list with enable toggles + live status (click to inspect)
  • ModuleInspector — per-module detail + live feed + controls
  • AlertsPanel     — live event/alert feed
  • StatusStrip     — bottom matrix of every module's status (like the original)
  • SettingsDialog  — settings, opened from the header button
"""
from __future__ import annotations

import copy
import hashlib
import hmac
import html
import json
import os
import platform
import queue
import re
import stat
import subprocess
import sys
import threading
import time
import uuid
import weakref
from collections import Counter
from dataclasses import dataclass
from itertools import islice
from pathlib import Path
from urllib.parse import quote

from PySide6.QtCore import QEvent, QPoint, QRegularExpression, QSignalBlocker, Qt, QTimer, Signal, Slot
from shiboken6 import isValid
from PySide6.QtGui import (QAction, QColor, QFont, QFontMetrics, QGuiApplication, QKeySequence,
                           QPainter, QPalette,
                           QRegularExpressionValidator, QShortcut, QTextCursor,
                           QTextFormat)
from PySide6.QtWidgets import (
    QApplication, QCheckBox, QComboBox, QDialog, QFileDialog, QGridLayout, QFrame, QGroupBox,
    QHBoxLayout, QHeaderView, QLabel, QLayout, QLineEdit, QListWidget, QListWidgetItem,
    QMenu, QMessageBox, QPlainTextEdit, QPushButton, QScrollArea, QSpinBox, QToolButton,
    QSizePolicy, QSplitter, QStyle, QStyleOption, QStyleOptionViewItem, QTableWidget, QTableWidgetItem, QTabWidget, QVBoxLayout, QWidget,
    QTextEdit,
)

HELP_TEXT_SHORT = (
    "Cloud providers are optional. Keys entered in the API Keys tab are protected "
    "by your operating-system account and used only after an explicit cloud action."
)
HELP_TEXT_FULL = """ANGERONA — API KEY SETUP

Angerona runs fully local by default (Ollama). Cloud keys are OPTIONAL and are
used only for an explicit online consult/research action or the separately
enabled 'Cloud CTI Escalation' second-opinion on CRITICAL events. Keys are
stored in Angerona's current-user protected credential store and are NEVER
committed or sent anywhere except the provider you choose.

WHERE TO GET KEYS
  • Gemini (free tier):   https://aistudio.google.com/app/apikey
  • Groq (free tier):     https://console.groq.com/keys
  • OpenAI:               https://platform.openai.com/api-keys
  • Anthropic (Claude):   https://console.anthropic.com/settings/keys
  • OpenRouter:           https://openrouter.ai/keys

HOW TO ADD THEM
  1. Open the provider link above and create an API key.
  2. Copy the key.
  3. In the 'API Keys' tab, paste it into the matching field.
     - Gemini supports a comma-separated POOL of keys for rotation, e.g.
       key1,key2,key3
  4. Click 'Save keys' or the main Settings 'Save'. They're protected by the
     operating-system credential store and loaded live.
  5. The Cloud CTI Escalation module picks them up within ~30 seconds — no
     restart needed. Its health/Overview tab will show it active.

SECURITY NOTES
  • Windows uses user-bound DPAPI; macOS uses Keychain; Linux uses Secret Service.
    Keys leave only for the provider you explicitly choose.
  • Remove a key anytime by clearing its field and saving.
  • Without any key, Angerona stays 100% local — nothing is sent externally.
"""

from angerona import __version__
from angerona.core.capability_assurance import assess_capability, cached_declaration_anchor
from angerona.core.platforms import availability_for
from angerona.core.eventbus import Severity
from angerona.core.module_usage import chill_module_hold, enabled_module_items, module_counts
from angerona.core.subscriber_diagnostics import ROW_LIMIT, recent_latency_lines
from angerona.core.threat import (
    active_threat_events, event_disposition, recent_threat_candidates,
    threat_label_from_active,
)
from angerona.gui.animations import begin_loading, finish_loading
from angerona.gui.alert_preview import AlertPreview
from angerona.gui.async_snapshot import AsyncSnapshot
from angerona.gui.header_tree import attach_button_menu
from angerona.gui.dashboard_details import (
    ConsoleDetailDialog,
    FuturisticDetailDialog,
    FuturisticHeader,
    ModuleResourceDialog,
)
from angerona.gui.theme import SEVERITY_COLOR, available_themes


_AUTHENTICODE_SCRIPT = (
    "(Get-AuthenticodeSignature -LiteralPath "
    "$env:ANGERONA_AUTHENTICODE_PATH).Status"
)


def _authenticode_status(path: str) -> str:
    """Return Authenticode status without embedding *path* in PowerShell code."""
    from angerona.core.privilege import (
        sanitized_child_environment, trusted_powershell_path, trusted_windows_directories,
    )
    native = trusted_windows_directories()[1]
    env = sanitized_child_environment()
    env["ANGERONA_AUTHENTICODE_PATH"] = os.fspath(path)
    return subprocess.check_output(
        [str(trusted_powershell_path()), "-NoProfile", "-NonInteractive", "-Command",
         _AUTHENTICODE_SCRIPT],
        timeout=4, stderr=subprocess.DEVNULL, text=True, env=env, cwd=str(native),
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
    ).strip()

THREAT = {
    Severity.INFO: ("Calm", "#22c55e"),
    Severity.LOW: ("Low", "#3b82f6"),
    Severity.MEDIUM: ("Elevated", "#f97316"),   # orange — was amber
    Severity.HIGH: ("High", "#ef4444"),          # red    — was orange
    Severity.CRITICAL: ("Critical", "#b91c1c"), # deep red
}

STATUS_COLOR = {"running": "#22c55e", "stopped": "#6b7280", "error": "#ef4444"}
HEALTH_COLOR = {"ok": "#22c55e", "degraded": "#f59e0b", "critical": "#ef4444",
                "failed": "#b91c1c", "off": "#6b7280"}


# Per-module avatar icons (by category).
CATEGORY_AVATAR = {
    "Integrity": "\U0001F9EC",   # 🧬
    "Processes": "⚙",        # ⚙
    "Network": "\U0001F310",     # 🌐
    "Signatures": "\U0001F9EA",  # 🧪
    "AI": "\U0001F916",          # 🤖
    "Deception": "\U0001FA9F",   # 🪟 (trap-like)
    "Forensics": "\U0001F52C",   # 🔬
    "Response": "\U0001F6E1",    # 🛡
    "General": "\U0001F4E1",     # 📡
}


def _avatar(category: str) -> str:
    return CATEGORY_AVATAR.get(category, CATEGORY_AVATAR["General"])


def _capability_contract(module) -> dict:
    """Return one module's serialisable v12 contract without UI assumptions."""
    contract = getattr(module, "_angerona_contract", None)
    if contract is None:
        return {}
    try:
        return contract.as_dict()
    except Exception:
        return {}


_CAPABILITY_SUMMARY_FIELDS = (
    "capability_id",
    "description",
    "implementation_version",
    "maturity",
    "metadata_gaps",
    "metadata_level",
    "mode",
    "response_authority",
    "supported_platforms",
)


def _capability_summary(module) -> dict:
    """Read the immutable fields used by live tables without recursive copies.

    ``CapabilityContract.as_dict()`` deliberately builds an independent,
    serialisable deep copy for exports and the JSON inspector.  Repeating that
    recursive conversion for every module on every 1.5-second status tick is
    unnecessary: live tables only read this small immutable projection.
    """
    contract = getattr(module, "_angerona_contract", None)
    if contract is None:
        return {}
    try:
        return {
            field: getattr(contract, field)
            for field in _CAPABILITY_SUMMARY_FIELDS
        }
    except Exception:
        return {}


_PERCENT_SORT_ROLE = Qt.UserRole + 31


class _PercentTableItem(QTableWidgetItem):
    """Display a percentage while sorting by its numeric value."""

    def __init__(self, score: int | None) -> None:
        self.score = -1 if score is None else max(0, min(100, int(score)))
        super().__init__("—" if score is None else f"{self.score}%")
        self.setData(_PERCENT_SORT_ROLE, self.score)

    def __lt__(self, other) -> bool:
        if isinstance(other, _PercentTableItem):
            return self.score < other.score
        return super().__lt__(other)


def _assurance_color(score: int) -> str:
    if score >= 100:
        return "#22c55e"
    if score >= 90:
        return "#38bdf8"
    if score >= 70:
        return "#f59e0b"
    if score >= 50:
        return "#f97316"
    return "#ef4444"


def _manager_enabled(manager, module) -> bool:
    try:
        return bool(manager.is_enabled(module.name))
    except Exception:
        return bool(getattr(module, "enabled_by_default", False))


def _fast_assurance_operational(
    module, health_summary: tuple[str, int, str],
) -> dict[str, object]:
    """Build a non-blocking live assurance input from already-read health."""
    status, health, health_state = health_summary
    thread = getattr(module, "_thread", None)
    try:
        thread_alive = bool(thread is not None and thread.is_alive())
    except Exception:
        thread_alive = False
    return {
        "status": status,
        "health": health,
        "health_state": health_state,
        "thread_alive": thread_alive,
        "first_cycle_complete": bool(getattr(module, "first_cycle_complete", False)),
        "event_overflow_count": int(getattr(module, "_bus_overflow_count", 0)),
        "crash_count": int(getattr(module, "_crash_count", 0)),
    }


# Live tables reassess every module each refresh while nothing has changed. The
# key holds every value assess_capability() reads for the table's scalar-only
# operational input, so a change in any of them produces a new assessment.
_ASSURANCE_MEMO: dict = {}
_ASSURANCE_MEMO_LIMIT = 1024
_SCALAR_OPERATIONAL_FIELDS = frozenset((
    "status", "health", "health_state", "thread_alive", "first_cycle_complete",
    "event_overflow_count", "crash_count",
))


def _module_assurance(manager, module, operational=None, *, enabled=None):
    contract = getattr(module, "_angerona_contract", None)
    target = getattr(manager, "platform", None)
    enabled = _manager_enabled(manager, module) if enabled is None else bool(enabled)
    anchor = cached_declaration_anchor(module)

    def assess():
        return assess_capability(
            module,
            contract=contract,
            operational=operational,
            platform=target,
            enabled=enabled,
            source_anchor=anchor,
        )

    # Inspector snapshots carry health notes and evidence; always reassess them.
    if type(operational) is not dict or operational.keys() != _SCALAR_OPERATIONAL_FIELDS:
        return assess()
    try:
        key = (
            tuple(str(gap) for gap in getattr(contract, "metadata_gaps", ()) or ()),
            str(getattr(contract, "self_test", "readiness-only")),
            availability_for(module, target),
            target,
            enabled,
            anchor,
            tuple(sorted(operational.items())),
        )
        cached = _ASSURANCE_MEMO.get(key)
    except (TypeError, ValueError):
        return assess()
    if cached is None:
        if len(_ASSURANCE_MEMO) >= _ASSURANCE_MEMO_LIMIT:
            _ASSURANCE_MEMO.clear()
        cached = _ASSURANCE_MEMO[key] = assess()
    return cached


def _assurance_tooltip(assurance) -> str:
    lines = [
        f"Assurance {assurance.score}% — weakest verified dimension; not attack coverage."
    ]
    for item in assurance.reasons[:12]:
        location = (
            f" [{item.source_path}:{item.source_line}]"
            if item.source_path and item.source_line
            else " [source unavailable]"
        )
        lines.append(f"• {item.reason}{location}")
    if len(assurance.reasons) > 12:
        lines.append(f"• …and {len(assurance.reasons) - 12} more; click for all evidence.")
    if not assurance.reasons:
        lines.append("Click to inspect the five scored dimensions and their meaning.")
    return "\n".join(lines)


def _source_editing_allowed() -> bool:
    """Live source editing is a development-only, unprivileged capability."""
    return bool(
        not getattr(sys, "frozen", False)
        and os.environ.get("ANGERONA_DEVELOPMENT_MODE", "").strip() == "1"
        and os.environ.get("ANGERONA_ENFORCE_KEY_ACL", "").strip() != "1"
    )


_HEALTH_SOURCE_MAX_BYTES = 512 * 1024
_HEALTH_SOURCE_MAX_LINES = 20_000
_HEALTH_SOURCE_CONTEXT = 24
_ANGERONA_REPOSITORY_URL = "https://github.com/Ag3nt47/AngeronaSuite"


def _source_checkout_root() -> Path | None:
    """Return the exact current checkout root, not a packaged-path guess."""
    if getattr(sys, "frozen", False):
        return None
    try:
        this_file = Path(__file__).resolve(strict=True)
        root = this_file.parents[3]
        expected = root / "src" / "angerona" / "gui" / "pages.py"
        if not (root / ".git").exists():
            return None
        if expected.resolve(strict=True) != this_file:
            return None
        return root
    except (IndexError, OSError, RuntimeError):
        return None


def _trusted_repository_source(relative_path: object) -> Path | None:
    """Resolve one evidence path without accepting absolute/external paths."""
    root = _source_checkout_root()
    if root is None or not isinstance(relative_path, str):
        return None
    normalized = relative_path.replace("\\", "/")
    if not normalized.startswith("src/angerona/"):
        return None
    relative = Path(normalized)
    if relative.is_absolute() or ".." in relative.parts:
        return None
    try:
        candidate = root.joinpath(relative).resolve(strict=True)
        candidate.relative_to(root)
        if not candidate.is_file() or candidate.suffix.casefold() != ".py":
            return None
        # Reject descendant links/junctions.  The checkout root itself may be
        # a managed worktree junction, but evidence must not traverse another
        # redirect after entering that root.
        current = root
        for part in relative.parts:
            current = current / part
            if current.is_symlink():
                return None
            is_junction = getattr(current, "is_junction", None)
            if callable(is_junction) and is_junction():
                return None
        return candidate
    except (OSError, RuntimeError, ValueError):
        return None


def _repository_relative_source(path: object) -> str:
    """Return a safe repository-relative source name or an empty string."""
    root = _source_checkout_root()
    if root is None:
        return ""
    try:
        candidate = Path(os.fspath(path)).resolve(strict=True)
        relative = candidate.relative_to(root).as_posix()
    except (OSError, RuntimeError, TypeError, ValueError):
        return ""
    return relative if _trusted_repository_source(relative) == candidate else ""


def _read_trusted_source(
    relative_path: object,
    expected_sha256: object = None,
) -> tuple[str | None, str | None]:
    """Read a bounded regular source file, returning text or a safe reason."""
    candidate = _trusted_repository_source(relative_path)
    if candidate is None:
        return None, "Source is unavailable or outside the trusted Angerona checkout."
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    fd: int | None = None
    try:
        fd = os.open(candidate, flags)
        metadata = os.fstat(fd)
        if not stat.S_ISREG(metadata.st_mode):
            return None, "The source evidence target is not a regular file."
        if metadata.st_size > _HEALTH_SOURCE_MAX_BYTES:
            return None, (
                f"Source exceeds the {_HEALTH_SOURCE_MAX_BYTES // 1024} KiB "
                "read-only evidence limit."
            )
        chunks: list[bytes] = []
        remaining = _HEALTH_SOURCE_MAX_BYTES + 1
        while remaining > 0:
            chunk = os.read(fd, min(64 * 1024, remaining))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        raw = b"".join(chunks)
        if len(raw) > _HEALTH_SOURCE_MAX_BYTES:
            return None, "Source changed or exceeded the bounded read limit."
        if expected_sha256 is not None:
            expected_digest = str(expected_sha256).casefold()
            if not re.fullmatch(r"[0-9a-f]{64}", expected_digest):
                return None, "Verified source digest is unavailable for this health evidence."
            if hashlib.sha256(raw).hexdigest() != expected_digest:
                return None, "Source changed after this health evidence was recorded."
        # Revalidate the pathname after the descriptor-bound read.  This keeps
        # a concurrent replacement from being presented as current evidence.
        if _trusted_repository_source(relative_path) != candidate:
            return None, "Source identity changed while evidence was being read."
        return raw.decode("utf-8", errors="replace"), None
    except (OSError, RuntimeError):
        return None, "Source could not be read safely from the trusted checkout."
    finally:
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass


def _health_source_context(
    relative_path: object, source_line: object, source_sha256: object = None,
) -> tuple[str | None, int | None, str | None]:
    """Return numbered bounded context and its zero-based highlighted block."""
    try:
        line_number = int(source_line)
    except (TypeError, ValueError):
        return None, None, "No exact source line was recorded for this health state."
    if line_number < 1 or line_number > _HEALTH_SOURCE_MAX_LINES:
        return None, None, "The recorded source line is outside the bounded display range."
    if not re.fullmatch(r"[0-9a-f]{64}", str(source_sha256 or "").casefold()):
        return None, None, "Verified source digest is unavailable for this health evidence."
    source, error = _read_trusted_source(relative_path, source_sha256)
    if source is None:
        return None, None, error
    lines = source.splitlines()
    if len(lines) > _HEALTH_SOURCE_MAX_LINES:
        return None, None, "Source contains too many lines for the read-only evidence view."
    if line_number > len(lines):
        return None, None, "The recorded line no longer exists in the checked-out source."
    start = max(1, line_number - _HEALTH_SOURCE_CONTEXT)
    end = min(len(lines), line_number + _HEALTH_SOURCE_CONTEXT)
    rendered = "\n".join(
        f"{number:6d} | {lines[number - 1]}"
        for number in range(start, end + 1)
    )
    return rendered, line_number - start, None


# Short codes for status-strip chips.  Modules that expose a .CODE class attr
# (all Phase-2c/2d/3 modules) use it directly; legacy modules use this table.
_FALLBACK_CODES: dict[str, str] = {
    "File Integrity Monitor": "FIM",
    "Process Monitor":        "PROC",
    "Network Monitor":        "NET",
    "Packet Sniffer":         "PCAP",
    "YARA Scanner":           "YARA",
    "AI Triage (Ollama)":     "AITR",
    "Cloud CTI Escalation":   "CTI",
    "Active Deception":       "DEC",
    "Forensics Capture":      "FOR",
    "SOAR Automation":        "SOAR",
    "Posture Hardening":      "HARD",
    "Watchdog Monitor":       "WDOG",
}


def _short_code(mod) -> str:
    """Return a 2-5 char code for a status-strip chip."""
    code = getattr(mod, "CODE", None)
    if code:
        return str(code)
    return _FALLBACK_CODES.get(
        mod.name,
        "".join(w[0] for w in mod.name.split() if w not in {"Monitor", "Module"})[:5].upper()
        or mod.name[:4].upper(),
    )


def _sev_item(sev: Severity) -> QTableWidgetItem:
    item = QTableWidgetItem(sev.label)
    item.setForeground(QColor(SEVERITY_COLOR.get(sev, "#e5e7eb")))
    return item


# Non-modal dialog registry: keep references so garbage-collection doesn't close
# windows the user left open, while letting them click back to the main window.
_OPEN_DIALOGS: list = []


def _emit_if_accepting(owner, signal_name: str, *args) -> bool:
    """Best-effort delivery from a Python worker to a live Qt owner.

    Shiboken raises ``RuntimeError`` when a daemon worker reaches a bound signal
    after the widget's C++ object has been deleted.  That exception used to
    escape ``threading.Thread`` workers (and, on an error path, trigger a second
    failing emit).  Treat a closed/deleted view exactly like a cancelled result.
    Slots also check the flag because an already-queued signal can arrive after
    ``closeEvent`` but before deferred deletion.
    """
    try:
        if not bool(getattr(owner, "_accept_async_results", False)):
            return False
        getattr(owner, signal_name).emit(*args)
        return True
    except RuntimeError:
        return False


def _show_nonmodal(dlg):
    """Show a dialog NON-modally (user can click out and return later)."""
    try:
        dlg.setModal(False)
        from angerona.gui.window_controls import configure_work_window
        configure_work_window(dlg)
        # These windows are produced by factories and are never reused after
        # close. Deleting them prevents hidden timers, tables, and parent-owned
        # widget trees from accumulating over a long dashboard session.
        if not bool(getattr(dlg, "_angerona_preserve_on_close", False)):
            dlg.setAttribute(Qt.WA_DeleteOnClose, True)
    except Exception:
        pass
    _OPEN_DIALOGS.append(dlg)
    def _drop(*_):
        try:
            _OPEN_DIALOGS.remove(dlg)
        except ValueError:
            pass
    try:
        dlg.finished.connect(_drop)
    except Exception:
        pass
    try:
        # Deferred close hides QDialogs while their workers retire. Native
        # deletion can then occur without finished(); drop that wrapper too.
        dlg.destroyed.connect(_drop)
    except Exception:
        pass
    dlg.show()
    dlg.raise_()
    try:
        dlg.activateWindow()
    except Exception:
        pass
    return dlg


def _show_nonmodal_from(source: QWidget, factory, color: str = "#38bdf8"):
    """Create and show a detail window through MainWindow's real-window reveal."""
    owner: QWidget | None = source.window()
    opener = None
    while owner is not None:
        opener = getattr(owner, "_reveal_window_from", None)
        if callable(opener):
            break
        owner = owner.parentWidget()

    def _show():
        dialog = factory()
        return _show_nonmodal(dialog)

    if callable(opener):
        return opener(source, _show, color)
    return _show()


def _copy_event_to_clipboard(event) -> None:
    """Copy a bus Event's full record to the clipboard as readable text."""
    try:
        ts = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(getattr(event, "ts", time.time())))
        sev = getattr(event, "severity", None)
        sev = sev.label if hasattr(sev, "label") else str(sev)
        rec = {
            "time": ts, "module": getattr(event, "module", ""), "severity": sev,
            "message": getattr(event, "message", ""), "details": getattr(event, "details", {}),
        }
        QGuiApplication.clipboard().setText(json.dumps(rec, indent=2, default=str))
    except Exception:
        pass


def _soar_queue_path():
    from angerona.core.data_paths import data_dir
    d = data_dir() / "shared_logs"
    d.mkdir(parents=True, exist_ok=True)
    return d / "soar_queue.json"


def _soar_queue_state_path():
    return _soar_queue_path().with_name("soar_queue_state.json")


_SOAR_QUEUE_CACHE_LOCK = threading.RLock()
_SOAR_QUEUE_CACHE_KEY: tuple | None = None
_SOAR_QUEUE_CACHE_VALUE: tuple[dict, ...] = ()
_SOAR_STATE_LIMIT = 5_000
_SOAR_STATE_MAX_BYTES = 4 * 1024 * 1024

_SOAR_PENDING = "PENDING REVIEW"
_SOAR_APPROVED = "APPROVED — execution required"
_SOAR_DISMISSED = "DISMISSED — no host action taken"
_SOAR_SUBMITTED = "SUBMITTED — Adversary Combat receipt pending"
_SOAR_EXECUTED = "EXECUTED — verified Adversary Combat receipt"
# Breach-case response rows come from the breach review controller, which owns
# their state. HELD means authority or evidence was refused and nothing changed.
_SOAR_HELD = "HELD — "
_SOAR_LIFTED = "LIFTED — verified managed-rule removal"
_SOAR_RECEIPT_TIMEOUT_SECONDS = 120.0
_SOAR_AUTHORITY_CAPTION = (
    "Authority checks before any action: typed evidence and exact target identity · "
    "saved policy and response capability · operator approval · installed Protect authority. "
    "Source Observe sessions show these actions as HELD."
)
_CASE_ROW_PROMPTS = {
    "kill_process": "End each exact process generation listed below (irreversible; one verified terminate per generation).",
    "isolate_host": "Lock down host networking with Angerona-managed block rules on every interface (reversible with Lift Lockdown).",
    "quarantine_file": "Move each listed file into quarantine only if its SHA-256 still equals the observed hash (reversible with Undo).",
}


def _case_response_rows(controller) -> list[dict]:
    """Detached breach-case response rows; display data, never authority."""
    reader = getattr(controller, "response_rows", None)
    if not callable(reader):
        return []
    try:
        rows = reader()
    except Exception:
        return []
    out = []
    for row in rows if isinstance(rows, (tuple, list)) else ():
        if (isinstance(row, dict) and row.get("case_response") is True
                and re.fullmatch(r"[0-9a-f]{32}", str(row.get("request_id", "")))
                and isinstance(row.get("action"), dict) and isinstance(row.get("status"), str)):
            out.append(copy.deepcopy(row))
    return out[:128]


def _event_record_identity(event, bus=None) -> str:
    """Return a stable presentation identity without trusting timestamps.

    A locally verified EventBus HMAC is the strongest available identity.  A
    deterministic record fingerprint is used for persisted/legacy events that
    cannot be verified by this panel; the prefix keeps the weaker provenance
    explicit instead of presenting an unsigned digest as authentication.
    """
    signature = str(getattr(event, "hmac_sig", "") or "").casefold()
    if (
        re.fullmatch(r"[0-9a-f]{64}", signature)
        and bus is not None
        and getattr(bus, "integrity_enabled", False)
    ):
        try:
            if bus.verify(event):
                return f"verified:{signature}"
        except Exception:
            pass
    canonical = json.dumps(
        {
            "details": getattr(event, "details", {}) or {},
            "message": str(getattr(event, "message", "")),
            "module": str(getattr(event, "module", "")),
            "severity": int(getattr(event, "severity", Severity.INFO)),
            "ts": float(getattr(event, "ts", 0.0)),
        },
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        default=str,
    ).encode("utf-8")
    return "record:" + hashlib.sha256(canonical).hexdigest()


def _event_row_identities(events, bus=None) -> list[str]:
    """Disambiguate exact duplicate records with a stable ordered ordinal."""
    counts: dict[str, int] = {}
    identities: list[str] = []
    for event in events:
        base = _event_record_identity(event, bus)
        ordinal = counts.get(base, 0)
        counts[base] = ordinal + 1
        identities.append(f"{base}:{ordinal}")
    return identities


@dataclass(frozen=True)
class _PreparedAlertRow:
    """Worker-owned display evidence; never a response authorization token."""

    event: object
    identity: str
    path_text: str
    path_tooltip: str


def _prepare_alert_rows(events, bus, limit: int) -> tuple[_PreparedAlertRow, ...]:
    """Authenticate and format bounded alert rows without touching Qt."""
    return tuple(
        _PreparedAlertRow(event, _event_record_identity(event, bus), *_event_path_display(event))
        for event in islice(events, limit)
    )


def _is_integrity_alert(event) -> bool:
    """Fail closed for alerts whose purpose is reporting trust failure."""
    module = str(getattr(event, "module", "")).casefold()
    message = str(getattr(event, "message", "")).casefold()
    details = getattr(event, "details", {}) or {}
    if "integrity" in module or "tamper" in module:
        return True
    if isinstance(details, dict) and any(
        details.get(key) is True
        for key in (
            "integrity_failure", "tamper_detected", "hmac_invalid",
            "signature_invalid", "ledger_corrupt",
        )
    ):
        return True
    return any(
        marker in message
        for marker in (
            "integrity verification failed", "hmac verification failed",
            "signature verification failed", "tamper detected",
            "ledger corruption",
        )
    )


def _alert_suppression_scope(event) -> tuple[str, str, str]:
    """Scope Allow to one detector rule/pattern, never an entire module."""
    details = getattr(event, "details", {}) or {}
    rule_id = ""
    if isinstance(details, dict):
        for key in ("rule_id", "signature_id", "technique_id", "detection_id"):
            value = str(details.get(key, "") or "").strip()
            if value:
                rule_id = value[:160]
                break
    module = str(getattr(event, "module", ""))[:200]
    if rule_id:
        return module, f"rule:{rule_id}", f"{module} · rule {rule_id}"
    digest = hashlib.sha256(
        str(getattr(event, "message", "")).encode("utf-8", errors="replace")
    ).hexdigest()
    return module, f"message:{digest}", f"{module} · this exact message pattern"


def _soar_archive_root() -> Path:
    return _soar_queue_path().parent / "soar_history_archive"


def _archive_soar_history() -> Path | None:
    """Move queue history into a recoverable, all-or-nothing archive folder."""
    sources = tuple(
        path for path in (_soar_queue_path(), _soar_queue_state_path())
        if path.exists()
    )
    if not sources:
        return None
    root = _soar_archive_root()
    root.mkdir(parents=True, exist_ok=True)
    archive = root / (
        time.strftime("%Y%m%d-%H%M%S", time.gmtime()) + "-" + uuid.uuid4().hex
    )
    archive.mkdir(mode=0o700)
    moved: list[tuple[Path, Path]] = []
    try:
        manifest: dict[str, object] = {
            "archived_at": time.time(),
            "files": {},
            "format": "angerona-soar-recoverable-archive-v1",
        }
        for source in sources:
            raw = source.read_bytes()
            destination = archive / source.name
            os.replace(source, destination)
            moved.append((source, destination))
            manifest["files"][source.name] = {  # type: ignore[index]
                "bytes": len(raw),
                "sha256": hashlib.sha256(raw).hexdigest(),
            }
        receipt = archive / "archive_receipt.json"
        with receipt.open("x", encoding="utf-8", newline="\n") as handle:
            json.dump(manifest, handle, sort_keys=True, indent=2)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        return archive
    except Exception as exc:
        rollback_errors: list[str] = []
        for source, destination in reversed(moved):
            try:
                os.replace(destination, source)
            except Exception as rollback_exc:
                rollback_errors.append(str(rollback_exc))
        message = f"SOAR archive failed: {exc}"
        if rollback_errors:
            message += "; rollback also failed: " + "; ".join(rollback_errors)
        raise RuntimeError(message) from exc


def _restore_soar_archive(archive: Path) -> None:
    """Restore one archive only when it cannot overwrite newer queue data."""
    archive = Path(archive)
    if archive.parent != _soar_archive_root() or not archive.is_dir():
        raise ValueError("SOAR archive path is outside the recoverable archive root")
    destinations = (_soar_queue_path(), _soar_queue_state_path())
    if any(path.exists() for path in destinations):
        raise RuntimeError("new SOAR history exists; refusing to overwrite it")
    available = tuple(
        (archive / path.name, path)
        for path in destinations
        if (archive / path.name).exists()
    )
    if not available:
        raise RuntimeError("the archive has no recoverable SOAR history")
    moved: list[tuple[Path, Path]] = []
    try:
        for source, destination in available:
            os.replace(source, destination)
            moved.append((source, destination))
    except Exception as exc:
        rollback_errors: list[str] = []
        for source, destination in reversed(moved):
            try:
                os.replace(destination, source)
            except Exception as rollback_exc:
                rollback_errors.append(str(rollback_exc))
        message = f"SOAR restore failed: {exc}"
        if rollback_errors:
            message += "; rollback also failed: " + "; ".join(rollback_errors)
        raise RuntimeError(message) from exc


def _invalidate_soar_queue_cache() -> None:
    global _SOAR_QUEUE_CACHE_KEY, _SOAR_QUEUE_CACHE_VALUE
    _SOAR_QUEUE_CACHE_KEY = None
    _SOAR_QUEUE_CACHE_VALUE = ()


def _soar_record_id(record: dict) -> str:
    """Return a stable identity for new and legacy queue records."""
    value = str(record.get("request_id", "")).strip().casefold()
    if re.fullmatch(r"[0-9a-f]{32}", value):
        return value
    legacy = {
        "ts": record.get("ts", 0),
        "origin_module": record.get("origin_module", ""),
        "severity": record.get("severity", ""),
        "message": record.get("message", ""),
    }
    return hashlib.sha256(
        json.dumps(legacy, sort_keys=True, default=str).encode("utf-8")
    ).hexdigest()[:32]


def _soar_authorization_digest(record: dict) -> str:
    """Bind a live-session approval to every response-authorizing field."""
    authority = {
        "request_id": _soar_record_id(record),
        "ts": record.get("ts"),
        "origin_module": record.get("origin_module"),
        "origin_ts": record.get("origin_ts"),
        "origin_hmac": record.get("origin_hmac"),
        "origin_severity": record.get("origin_severity"),
        "origin_message_sha256": record.get("origin_message_sha256"),
        "severity": record.get("severity"),
        "message": record.get("message"),
        "details": record.get("details"),
        "action": record.get("action"),
    }
    canonical = json.dumps(
        authority,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        default=str,
    ).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def _event_process_snapshot(event) -> dict:
    """Bind a proposed process action to the process instance seen now.

    A PID alone is unsafe because Windows can reuse it between review and
    execution.  ``create_time`` makes later execution fail closed if that
    process has exited and the PID now belongs to something else.
    """
    details = getattr(event, "details", {}) or {}
    pid = details.get("pid") if isinstance(details, dict) else None
    if isinstance(pid, bool) or not isinstance(pid, int) or pid <= 0:
        return {"kind": "review_only", "reason": "alert has no process target"}
    snapshot = {
        "kind": "suspend_process",
        "pid": pid,
        "name": str(details.get("name") or details.get("process_name") or ""),
        "exe": str(
            details.get("exe")
            or details.get("image")
            or details.get("process_path")
            or ""
        ),
    }
    try:
        import psutil

        process = psutil.Process(pid)
        with process.oneshot():
            snapshot["create_time"] = float(process.create_time())
            snapshot["name"] = str(process.name() or snapshot["name"])
            try:
                snapshot["exe"] = str(process.exe() or snapshot["exe"])
            except Exception:
                pass
    except Exception as exc:
        # Keep the item reviewable, but do not later execute without a process
        # instance identity captured at the operator's Block click.
        snapshot["kind"] = "review_only"
        snapshot["reason"] = f"process target unavailable: {exc}"
    return snapshot


def _new_soar_queue_record(event) -> dict:
    """Build a detached, process-identity-bound containment request."""
    details = getattr(event, "details", {}) or {}
    # Round-trip to detach the queue record from the Event's legacy mutable
    # details mapping. The record is evidence only; execution later binds back
    # to the original live EventBus object and verifies its HMAC.
    try:
        details = json.loads(json.dumps(details, default=str))
    except Exception:
        details = {"unavailable": "event details could not be serialized"}
    message = str(getattr(event, "message", ""))
    return {
        "request_id": uuid.uuid4().hex,
        "ts": time.time(),
        "origin_module": getattr(event, "module", ""),
        "origin_ts": float(getattr(event, "ts", 0.0)),
        "origin_hmac": str(getattr(event, "hmac_sig", "") or ""),
        "origin_severity": int(getattr(event, "severity", Severity.INFO)),
        "origin_message_sha256": hashlib.sha256(
            message.encode("utf-8", errors="replace")
        ).hexdigest(),
        "severity": getattr(getattr(event, "severity", None), "label", ""),
        "message": message[:400],
        "details": details,
        "action": _event_process_snapshot(event),
        "status": _SOAR_PENDING,
    }


def _append_soar_queue_record(record: dict) -> bool:
    try:
        with _SOAR_QUEUE_CACHE_LOCK:
            with open(_soar_queue_path(), "a", encoding="utf-8") as f:
                f.write(json.dumps(record, default=str) + "\n")
                f.flush()
                os.fsync(f.fileno())
            _invalidate_soar_queue_cache()
        return True
    except Exception:
        return False


def _persist_soar_queue(event) -> bool:
    """Append a Block→SOAR request to persisted review history."""
    try:
        return _append_soar_queue_record(_new_soar_queue_record(event))
    except Exception:
        return False


def _tail_json_records(path: Path, limit: int) -> list[dict]:
    """Read only the newest bounded JSONL suffix, even when history is huge."""
    wanted = max(0, min(int(limit), _SOAR_STATE_LIMIT))
    if wanted == 0:
        return []
    block = 64 * 1024
    chunks: list[bytes] = []
    newline_count = 0
    with path.open("rb") as handle:
        handle.seek(0, os.SEEK_END)
        position = handle.tell()
        while position > 0 and newline_count <= wanted:
            take = min(block, position)
            position -= take
            handle.seek(position)
            data = handle.read(take)
            chunks.append(data)
            newline_count += data.count(b"\n")
    raw_lines = b"".join(reversed(chunks)).splitlines()[-wanted:]
    records: list[dict] = []
    for raw in raw_lines:
        if not raw.strip() or len(raw) > 1024 * 1024:
            continue
        try:
            value = json.loads(raw.decode("utf-8"))
        except (UnicodeError, ValueError, TypeError):
            continue
        if isinstance(value, dict):
            records.append(value)
    return records


def _read_soar_queue_state(*, strict: bool = False) -> dict[str, dict]:
    path = _soar_queue_state_path()
    try:
        if path.stat().st_size > _SOAR_STATE_MAX_BYTES:
            if strict:
                raise ValueError("SOAR queue state exceeds its size bound")
            return {}
        value = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return {}
    except (OSError, UnicodeError, ValueError, TypeError):
        if strict:
            raise
        return {}
    if not isinstance(value, dict) or len(value) > _SOAR_STATE_LIMIT:
        if strict:
            raise ValueError("SOAR queue state has an invalid shape")
        return {}
    allowed = {
        "status", "reviewed_at", "approved_at", "dismissed_at",
        "submitted_at", "executed_at", "execution_result", "execution_error",
        "receipt_hmac", "receipt_action_ids", "receipt_postcondition_verified",
    }
    out: dict[str, dict] = {}
    for request_id, updates in value.items():
        key = str(request_id).strip().casefold()
        if not re.fullmatch(r"[0-9a-f]{32}", key) or not isinstance(updates, dict):
            continue
        clean = {name: item for name, item in updates.items() if name in allowed}
        if clean:
            out[key] = clean
    return out


def _write_soar_queue_state(state: dict[str, dict]) -> None:
    path = _soar_queue_state_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps(
        state, sort_keys=True, separators=(",", ":"), ensure_ascii=True, default=str
    )
    if len(payload.encode("utf-8")) > _SOAR_STATE_MAX_BYTES:
        raise ValueError("SOAR state exceeds its bounded storage budget")
    temp = path.with_name(f"{path.name}.{os.getpid()}.{uuid.uuid4().hex}.tmp")
    try:
        with temp.open("x", encoding="utf-8", newline="\n") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp, path)
    finally:
        try:
            temp.unlink()
        except FileNotFoundError:
            pass


def _update_soar_queue_record(request_id: str, **updates) -> bool:
    """Atomically update one persisted review record.

    Persisted approval is presentation/audit state only. ``SoarPanel`` also
    requires a same-session in-memory approval before execution, so editing the
    JSONL file cannot manufacture response authority.
    """
    allowed = {
        "status", "reviewed_at", "approved_at", "dismissed_at",
        "submitted_at", "executed_at", "execution_result", "execution_error",
        "receipt_hmac", "receipt_action_ids", "receipt_postcondition_verified",
    }
    if not updates or not set(updates) <= allowed:
        return False
    request_id = str(request_id).strip().casefold()
    try:
        path = _soar_queue_path()
        with _SOAR_QUEUE_CACHE_LOCK:
            records = _tail_json_records(path, _SOAR_STATE_LIMIT) if path.exists() else []
            active_ids = [_soar_record_id(record) for record in records]
            if request_id not in active_ids:
                return False
            state = _read_soar_queue_state()
            state = {key: state[key] for key in active_ids if key in state}
            current = dict(state.get(request_id, {}))
            current.update(updates)
            state[request_id] = current
            _write_soar_queue_state(state)
            _invalidate_soar_queue_cache()
        return True
    except Exception:
        return False


def _read_soar_queue(limit: int = 500, *, strict: bool = False) -> list:
    """Read the bounded queue, reusing the parse while the file is unchanged.

    The dashboard calls this every two seconds. A queue normally changes only
    when an operator presses Block or Clear, so reparsing the same 500 JSON
    records on every refresh is pure UI overhead. The cache key includes path,
    nanosecond mtime, byte size, and limit; callers still receive a fresh list.
    """
    global _SOAR_QUEUE_CACHE_KEY, _SOAR_QUEUE_CACHE_VALUE
    out = []
    try:
        p = _soar_queue_path()
        try:
            st = p.stat()
        except FileNotFoundError:
            return out
        state_path = _soar_queue_state_path()
        try:
            state_stat = state_path.stat()
            state_key = (state_stat.st_mtime_ns, state_stat.st_size)
        except FileNotFoundError:
            state_key = (0, 0)
        except OSError:
            if strict:
                raise
            state_key = (0, 0)
        key = (str(p), st.st_mtime_ns, st.st_size, state_key, int(limit), strict)
        with _SOAR_QUEUE_CACHE_LOCK:
            if key == _SOAR_QUEUE_CACHE_KEY:
                return list(_SOAR_QUEUE_CACHE_VALUE)
        state = _read_soar_queue_state(strict=strict)
        for record in _tail_json_records(p, limit):
            updates = state.get(_soar_record_id(record))
            if updates:
                record.update(updates)
            out.append(record)
        with _SOAR_QUEUE_CACHE_LOCK:
            _SOAR_QUEUE_CACHE_KEY = key
            _SOAR_QUEUE_CACHE_VALUE = tuple(out)
    except Exception:
        if strict:
            raise
        pass
    return list(out)


def _soar_origin_event(record: dict, bus):
    """Resolve a queue artifact back to its authoritative live bus event."""
    if bus is None:
        raise PermissionError("the live EventBus is unavailable")
    origin_hmac = str(record.get("origin_hmac", "") or "")
    if getattr(bus, "integrity_enabled", False) and not re.fullmatch(
        r"[0-9a-f]{64}", origin_hmac.casefold()
    ):
        raise PermissionError(
            "authenticated EventBus evidence requires a bound origin HMAC"
        )
    origin_module = str(record.get("origin_module", ""))
    origin_digest = str(record.get("origin_message_sha256", ""))
    try:
        origin_ts = float(record.get("origin_ts", -1.0))
        origin_severity = int(record.get("origin_severity", -1))
    except (TypeError, ValueError) as exc:
        raise PermissionError("the queue record has invalid origin evidence") from exc
    for event in bus.recent(500):
        signature = str(getattr(event, "hmac_sig", "") or "")
        message = str(getattr(event, "message", ""))
        metadata_matches = (
            getattr(event, "module", "") == origin_module
            and float(getattr(event, "ts", -2.0)) == origin_ts
            and int(getattr(event, "severity", -2)) == origin_severity
            and hashlib.sha256(
                message.encode("utf-8", errors="replace")
            ).hexdigest() == origin_digest
        )
        if origin_hmac:
            matches = signature == origin_hmac and metadata_matches
        else:
            matches = metadata_matches
        if not matches:
            continue
        if getattr(bus, "integrity_enabled", False) and not bus.verify(event):
            raise PermissionError("origin event integrity verification failed")
        return event
    raise PermissionError(
        "the signed origin event is no longer in the live evidence ring; "
        "review remains available, but execution is refused"
    )


def _soar_process_preflight(record: dict, bus, manager):
    """Return the still-identical process or fail closed before containment."""
    from angerona.core.eventbus import is_remote_observe_only
    from angerona.core.process_allowlist import is_event_allowed
    from angerona.core.threat import event_disposition

    request_id = _soar_record_id(record)
    if _verified_combat_receipt(bus, request_id) is not None:
        raise PermissionError("this containment request already has a Combat receipt")

    event = _soar_origin_event(record, bus)
    if is_remote_observe_only(event):
        raise PermissionError(
            "remote observe-only evidence cannot authorize a local response"
        )
    if event_disposition(event) not in {"active", "practice"}:
        raise PermissionError(
            "this is exposure/health evidence, not an active or practice threat"
        )
    if is_event_allowed(event):
        raise PermissionError("the target is trusted by the process allowlist")

    action = record.get("action", {})
    if not isinstance(action, dict) or action.get("kind") != "suspend_process":
        reason = action.get("reason", "no supported process action") \
            if isinstance(action, dict) else "no supported process action"
        raise PermissionError(f"review-only item: {reason}")
    pid = action.get("pid")
    captured_at = action.get("create_time")
    if (
        isinstance(pid, bool)
        or not isinstance(pid, int)
        or pid <= 0
        or isinstance(captured_at, bool)
        or not isinstance(captured_at, (int, float))
    ):
        raise PermissionError("the process target has no safe instance identity")
    event_details = getattr(event, "details", {}) or {}
    if not isinstance(event_details, dict) or event_details.get("pid") != pid:
        raise PermissionError(
            "the queued target does not match the signed origin event"
        )
    if pid in {os.getpid(), os.getppid()}:
        raise PermissionError("Angerona refuses to suspend itself or its parent")

    soar = getattr(manager, "modules", {}).get("SOAR Automation") \
        if manager is not None else None
    if soar is None or getattr(soar, "status", "") != "running":
        raise PermissionError("SOAR Automation is not running")
    protected = getattr(soar, "_is_protected_process", None)
    if not callable(protected) or protected(pid):
        raise PermissionError("the target is a protected system process")

    import psutil

    process = psutil.Process(pid)
    with process.oneshot():
        if abs(float(process.create_time()) - float(captured_at)) > 0.01:
            raise PermissionError("PID reuse detected; the original process has exited")
        expected_name = str(action.get("name", "")).strip().casefold()
        current_name = str(process.name() or "").strip().casefold()
        if expected_name and current_name != expected_name:
            raise PermissionError("process identity changed after review was staged")
        expected_exe = str(action.get("exe", "")).strip()
        if expected_exe:
            try:
                current_exe = str(process.exe() or "").strip()
            except Exception as exc:
                raise PermissionError(
                    "the process executable can no longer be verified"
                ) from exc
            if os.path.normcase(os.path.abspath(current_exe)) != os.path.normcase(
                os.path.abspath(expected_exe)
            ):
                raise PermissionError("process executable changed after staging")
    return process, event


def _verified_combat_receipts(bus, request_ids: set[str]) -> dict:
    """Authenticate one bounded snapshot, preserving the first valid receipt."""
    receipts = {}
    if not request_ids:
        return receipts
    if bus is None or not getattr(bus, "integrity_enabled", False):
        return receipts
    for event in reversed(bus.recent(500)):
        if getattr(event, "module", "") != "Adversary Combat":
            continue
        details = getattr(event, "details", {}) or {}
        if not isinstance(details, dict):
            continue
        request_id = details.get("queue_request_id")
        if (not isinstance(request_id, str) or request_id not in request_ids
                or request_id in receipts or not bus.verify(event)):
            continue
        succeeded = details.get("action_succeeded") is True
        action_ids = details.get("action_ids")
        actions = details.get("actions")
        if succeeded:
            if (
                details.get("postcondition_verified") is not True
                or not isinstance(action_ids, list)
                or not action_ids
                or not all(isinstance(value, str) and value for value in action_ids)
                or not isinstance(actions, list)
                or "suspend_process" not in actions
            ):
                continue
        elif not (
            details.get("action_succeeded") is False
            and isinstance(action_ids, list)
            and not action_ids
            and isinstance(actions, list)
            and not actions
        ):
            continue
        receipts[request_id] = event
    return receipts


def _verified_combat_receipt(bus, request_id: str):
    """Return a locally authenticated, structurally complete Combat receipt."""
    return _verified_combat_receipts(bus, {request_id}).get(request_id)


def _reconcile_soar_submission_receipts(
    records: list[dict], bus, *, timeout_seconds: float = _SOAR_RECEIPT_TIMEOUT_SECONDS
) -> bool:
    """Close submitted queue items only from signed Combat results or timeout."""
    changed = False
    now = time.time()
    submitted = [record for record in records
                 if str(record.get("status", "")).upper().startswith("SUBMITTED")]
    receipts = _verified_combat_receipts(bus, {_soar_record_id(record) for record in submitted})
    for record in submitted:
        request_id = _soar_record_id(record)
        receipt = receipts.get(request_id)
        if receipt is not None:
            details = getattr(receipt, "details", {}) or {}
            succeeded = details.get("action_succeeded") is True
            changed = _update_soar_queue_record(
                request_id,
                status=(
                    _SOAR_EXECUTED
                    if succeeded
                    else "FAILED — verified Combat receipt reported no action"
                ),
                executed_at=float(getattr(receipt, "ts", now)),
                execution_result=(
                    str(getattr(receipt, "message", ""))[:1000]
                    if succeeded
                    else ""
                ),
                execution_error=(
                    ""
                    if succeeded
                    else str(getattr(receipt, "message", ""))[:1000]
                ),
                receipt_hmac=str(getattr(receipt, "hmac_sig", "") or ""),
                receipt_action_ids=list(details.get("action_ids", [])),
                receipt_postcondition_verified=(
                    details.get("postcondition_verified") is True
                ),
            ) or changed
            continue
        try:
            submitted_at = float(record.get("submitted_at", 0.0))
        except (TypeError, ValueError, OverflowError):
            submitted_at = 0.0
        if submitted_at > 0 and now - submitted_at >= max(1.0, timeout_seconds):
            changed = _update_soar_queue_record(
                request_id,
                status="FAILED — Combat receipt timeout; verify Action history",
                executed_at=now,
                execution_error=(
                    "No verified Combat completion receipt arrived before the "
                    "queue timeout. The request remains closed to resubmission."
                ),
            ) or changed
    return changed


def _execute_approved_soar_record(record: dict, bus, manager) -> str:
    """Submit one verified process suspension to Combat's durable journal."""
    from angerona.core.eventbus import Event as BusEvent
    from angerona.core.response_contract import authorize_response

    process, origin = _soar_process_preflight(record, bus, manager)
    pid = int(process.pid)
    name = str(process.name() or "process")
    combat = (
        getattr(manager, "modules", {}).get("Adversary Combat")
        if manager is not None
        else None
    )
    policy = combat.policy() if combat is not None else None
    if (
        combat is None
        or getattr(combat, "status", "") != "running"
        or policy is None
        or not policy.enabled
        or not callable(getattr(combat, "response_ready", None))
        or not combat.response_ready()
    ):
        raise PermissionError("Adversary Combat is not armed")
    action = record.get("action", {})
    response = authorize_response(
        ("suspend_process",),
        pid=pid,
        process_create_time=action.get("create_time"),
    )
    if not response:
        raise PermissionError("the exact Combat response contract is invalid")
    bus.publish(BusEvent(
        module="SOAR Operator Request",
        severity=Severity.HIGH,
        message=(
            f"Operator-approved exact process suspension request for {name} (pid {pid})."
        ),
        details={
            "pid": pid,
            "process_create_time": float(action["create_time"]),
            "exe": str(action.get("exe") or ""),
            "operator_approved": True,
            "queue_request_id": _soar_record_id(record),
            "trigger_module": getattr(origin, "module", ""),
            "trigger_ts": getattr(origin, "ts", 0.0),
            "active_attack": True,
            "detector_policy": "operator-approved-exact-soar-request",
            **response,
        },
    ))
    return (
        f"Submitted exact suspension for {name} (pid {pid}) to Adversary Combat. "
        "Review Action history for the verified receipt and Undo control."
    )


def _section(text: str) -> QLabel:
    lbl = QLabel(text)
    lbl.setObjectName("SectionTitle")
    return lbl


class _ClickableSection(QLabel):
    """Section title that clearly advertises an expanded detail destination."""

    clicked = Signal()

    def __init__(self, text: str, tooltip: str) -> None:
        super().__init__(f"{text}   ›")
        self.setObjectName("SectionTitle")
        self.setCursor(Qt.PointingHandCursor)
        self.setToolTip(tooltip)
        self.setWordWrap(True)
        self.setMinimumWidth(0)
        self.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Preferred)
        self.setFocusPolicy(Qt.StrongFocus)
        self.setAccessibleName(text)

    def mousePressEvent(self, event) -> None:  # noqa: N802 - Qt signature
        if event.button() == Qt.LeftButton:
            self.clicked.emit()
        super().mousePressEvent(event)

    def keyPressEvent(self, event) -> None:  # noqa: N802 - Qt signature
        if event.key() in (Qt.Key_Return, Qt.Key_Enter, Qt.Key_Space):
            self.clicked.emit()
            event.accept()
            return
        super().keyPressEvent(event)


# ── Stat cards ───────────────────────────────────────────────────────────────
# Modules whose events are internal chatter, excluded from alert/threat counts.
NOISE_MODULES = ("Self-Test", "Status", "Console")


def _sev_color(sev) -> str:
    """Colour for a Severity, reusing the dashboard THREAT palette."""
    return THREAT.get(sev, ("", "#e5e7eb"))[1]


def _mitre_of(ev) -> str:
    """Best-effort extract of a MITRE/technique id from an event's details, so a
    threat can be matched to a stage-able remediation. Empty string if none."""
    d = getattr(ev, "details", None) or {}
    for key in ("mitre_id", "mitre", "technique_id", "technique", "tid", "ttp"):
        val = d.get(key)
        if val:
            return str(val)
    return ""


class _FittingCardValue(QLabel):
    """Fit summary values to their card without a global stylesheet rewrite."""

    def __init__(self, text: str) -> None:
        super().__init__(text)
        self.setSizePolicy(QSizePolicy.Ignored, QSizePolicy.Preferred)
        self.setMinimumWidth(0)

    def _display_font(self) -> QFont:
        font = QFont(self.font())
        metrics = QFontMetrics(font)
        width = metrics.horizontalAdvance(self.text())
        available = max(1, self.contentsRect().width())
        if width > available:
            pixels = font.pixelSize() if font.pixelSize() > 0 else metrics.height()
            font.setPixelSize(max(14, int(pixels * available / width)))
        return font

    def paintEvent(self, event) -> None:  # noqa: N802
        painter = QPainter(self)
        option = QStyleOption()
        option.initFrom(self)
        self.style().drawPrimitive(QStyle.PE_Widget, option, painter, self)
        font = self._display_font()
        painter.setFont(font)
        painter.setPen(self.palette().color(QPalette.WindowText))
        painter.drawText(self.contentsRect(), Qt.AlignLeft | Qt.AlignVCenter,
                         QFontMetrics(font).elidedText(self.text(), Qt.ElideRight,
                                                     self.contentsRect().width()))


class _PanelMinimizeButton(QToolButton):
    """A view-only disclosure control, separate from a heading's detail action."""

    def __init__(self, label: str, parent=None) -> None:
        super().__init__(parent)
        self._panel_label = label
        self.setObjectName("DashboardMinimize")
        self.setCheckable(True)
        self.setAutoRaise(True)
        self.setStyleSheet("QToolButton {padding:0; border:none; background:transparent;}")
        self.toggled.connect(self._update_presentation)
        self.setChecked(True)
        self._update_presentation(True)

    def _update_presentation(self, expanded: bool) -> None:
        self.setArrowType(Qt.DownArrow if expanded else Qt.RightArrow)
        label = ("Minimize " if expanded else "Restore ") + self._panel_label
        self.setToolTip(label)
        self.setAccessibleName(label)
        self._fit_control()

    def _fit_control(self) -> None:
        side = max(18, self.fontMetrics().height() + 4)
        self.setFixedSize(side, side)

    def changeEvent(self, event) -> None:  # noqa: N802
        super().changeEvent(event)
        if event.type() == QEvent.FontChange:
            self._fit_control()

    def keyPressEvent(self, event) -> None:  # noqa: N802
        if event.key() in (Qt.Key_Return, Qt.Key_Enter):
            self.click()
            event.accept()
            return
        super().keyPressEvent(event)


class _MinimizableDashboardFrame(QFrame):
    collapsed_changed = Signal(bool)

    def _init_minimizer(self, label: str) -> None:
        self._expanded_maximum_height = self.maximumHeight()
        self._minimize_button = _PanelMinimizeButton(label, self)
        self._minimize_button.toggled.connect(self._set_expanded)

    def is_collapsed(self) -> bool:
        return not self._minimize_button.isChecked()

    def set_collapsed(self, collapsed: bool) -> None:
        self._minimize_button.setChecked(not collapsed)

    def _set_expanded(self, expanded: bool) -> None:
        self._collapse_caption_changed()
        self._body.setVisible(expanded)
        if expanded:
            self.setMaximumHeight(self._expanded_maximum_height)
        else:
            self._expanded_maximum_height = self.maximumHeight()
            self._fit_collapsed_height()
        self.updateGeometry()
        self.collapsed_changed.emit(not expanded)

    def _collapse_caption_changed(self) -> None:
        pass

    def _fit_collapsed_height(self) -> None:
        layout = self.layout()
        if layout is not None:
            layout.invalidate()
            height = layout.minimumSize().height()
            if self.maximumHeight() != height:
                self.setMaximumHeight(height)

    def event(self, event) -> bool:
        handled = super().event(event)
        if (event.type() == QEvent.LayoutRequest and hasattr(self, "_minimize_button")
                and self.is_collapsed()):
            self._fit_collapsed_height()
        return handled


class StatCard(_MinimizableDashboardFrame):
    """A dashboard summary tile. Now clickable — emits `clicked` on left press."""

    clicked = Signal()

    def __init__(self, label: str) -> None:
        super().__init__()
        self.setObjectName("Card")
        self.setProperty("alert", False)
        self.setCursor(Qt.PointingHandCursor)
        self.setFocusPolicy(Qt.StrongFocus)
        self.setAccessibleName(label)
        self.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Maximum)
        lay = QVBoxLayout(self)
        lay.setContentsMargins(12, 6, 12, 6)
        lay.setSpacing(2)
        self.value = _FittingCardValue("—")
        self._body = self.value
        self.value.setObjectName("CardValue")
        self._rendered: tuple[str, str] | None = None
        lay.addWidget(self.value)
        row = QHBoxLayout()
        row.setContentsMargins(0, 0, 0, 0)
        self._label = label
        cap = self._caption = QLabel(label)
        cap.setObjectName("CardLabel")
        cap.setTextFormat(Qt.PlainText)
        cap.setWordWrap(True)
        cap.setMinimumWidth(0)
        row.addWidget(cap, 1)
        chevron = QLabel("›")          # ›  affordance: this tile opens a view
        chevron.setStyleSheet("color:#6b7280; font-size:14px; font-weight:bold;")
        row.addWidget(chevron)
        self._init_minimizer(label)
        row.addWidget(self._minimize_button)
        lay.addLayout(row)

    def _collapse_caption_changed(self) -> None:
        self._caption.setText(
            f"{self._label}: {self.value.text()}" if self.is_collapsed() else self._label
        )
        self._caption.setToolTip(f"{self._label}: {self.value.text()}")

    def set(self, text: str, color: str = "#ffffff") -> None:
        rendered = (str(text), str(color))
        if rendered == self._rendered:
            return
        previous = self._rendered
        self._rendered = rendered
        self.value.setText(text)
        self.value.setToolTip(str(text))
        self._collapse_caption_changed()
        if previous is None or previous[1] != rendered[1]:
            self.value.setStyleSheet(f"color: {color};")
        alert = rendered[1].lower() in {"#ef4444", "#b91c1c"}
        if bool(self.property("alert")) != alert:
            self.setProperty("alert", alert)
            self.style().unpolish(self)
            self.style().polish(self)
            self.update()

    def mousePressEvent(self, e) -> None:       # noqa: N802 (Qt signature)
        if e.button() == Qt.LeftButton:
            self.clicked.emit()
        super().mousePressEvent(e)

    def keyPressEvent(self, event) -> None:  # noqa: N802
        if event.key() in (Qt.Key_Return, Qt.Key_Enter, Qt.Key_Space):
            self.clicked.emit()
            event.accept()
            return
        super().keyPressEvent(event)


class DashboardCards(QWidget):
    def __init__(self, bus, storage, manager) -> None:
        super().__init__()
        self.bus, self.storage, self.manager = bus, storage, manager
        self._accept_async_results = True
        lay = QHBoxLayout(self)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(10)
        self.c_modules = StatCard("Modules running")
        self.c_alerts = StatCard("Events (24h)")
        self.c_alerts.setToolTip(
            "Includes routine INFO telemetry, detections and coverage reports. "
            "Active threats appear in the adjacent tiles.")
        self.c_crit = StatCard("Active critical (10m)")
        self.c_threat = StatCard("Active HIGH/CRITICAL (10m)")
        self._normal_threat_snapshot = None
        self._breach_projection = None
        self._breach_open_report = None
        self._normal_threat_status = "updating"
        self._normal_threat_failed = False
        for c in (self.c_modules, self.c_alerts, self.c_crit, self.c_threat):
            lay.addWidget(c, 1)
        # Each tile opens its own focused detail window.
        self.c_modules.clicked.connect(self._open_modules)
        self.c_alerts.clicked.connect(self._open_alerts)
        self.c_crit.clicked.connect(self._open_critical)
        self.c_threat.clicked.connect(self._open_threat)
        # Use the recorder's committed in-memory revision so this timer never
        # waits behind a SQLite writer/checkpoint on the GUI thread.
        self._last_storage_revision: int = -1
        self._cached_count: int = 0
        self._count_requested_at: float | None = None
        self._count_reader = AsyncSnapshot(
            self, self._prepare_count_snapshot,
            lambda snapshot: self._apply_count(*snapshot), name="DashboardCountReader",
        )
        self._threat_reader = AsyncSnapshot(
            self, self._prepare_threat_snapshot, self._apply_threat_snapshot,
            name="DashboardThreatReader",
            status=self._set_threat_reader_status,
        )

    def refresh(self) -> None:
        counts = module_counts(self.manager)
        paused = sum(1 for _name, module in enabled_module_items(self.manager)
                     if chill_module_hold(module, getattr(self.manager, "config", None)))
        caption = (
            f"Chill:\n{paused} held" if paused else "Modules running"
        )
        if self.c_modules._label != caption:
            self.c_modules._label = caption
            self.c_modules._collapse_caption_changed()
        self.c_modules.set(f"{counts['running']}/{counts['enabled']}")
        self.c_modules.setToolTip(
            f"{counts['enabled']} enabled for this machine; {counts['off']} off. "
            f"{counts['discovered']} discovered in the catalog. Enabled sensors "
            "that are paused or degraded remain in the expected count. "
            "The count is live / selected. "
            f"{paused} have a Chill pause requested; in-flight checks may finish. "
            "Checked means selected, not running. Live monitoring and response remain on."
        )
        revision = self.storage.revision()
        # Events can age out of the rolling day without a ledger write.
        # Recheck a nonempty count once a minute on the existing reader.
        now = time.time()
        requested = self._count_requested_at
        expired = (requested is None or now < requested
                   or (self._cached_count > 0 and now - requested >= 60))
        if (revision != self._last_storage_revision or expired) and not self._count_reader.busy:
            # Throttle even a failed expiry check. New revisions still use
            # the existing retry path until successfully read.
            self._count_requested_at = now
            self._count_reader.request()
        self.c_alerts.set(str(self._cached_count))

        self._threat_reader.request()

    def _prepare_count_snapshot(self):
        storage, revision = self.storage, self.storage.revision()
        return lambda: (revision, storage.try_count_since(time.time() - 86400))

    def _prepare_threat_snapshot(self):
        bus = self.bus

        def read():
            active = active_threat_events(recent_threat_candidates(bus))
            crit = sum(1 for event in active if event.severity == Severity.CRITICAL)
            return crit, threat_label_from_active(active)

        return read

    def _apply_threat_snapshot(self, snapshot) -> None:
        if not self._accept_async_results:
            return
        # Only a successfully delivered snapshot can clear failed-read state.
        # Status callbacks and clearing a retained case cannot make old data fresh.
        _crit, (_label, _color) = snapshot
        self._normal_threat_snapshot = snapshot
        self._normal_threat_failed = False
        self._normal_threat_status = "current"
        self._render_threat_snapshot()

    def _set_threat_reader_status(self, state) -> None:
        if not self._accept_async_results:
            return
        self._normal_threat_status = state
        if state == "unavailable":
            self._normal_threat_failed = True
        self._render_threat_snapshot()

    def _render_threat_snapshot(self) -> None:
        """Present one retained assessment without treating unknown as clear."""
        snapshot = self._normal_threat_snapshot
        failed = self._normal_threat_failed
        if snapshot is None:
            crit_text, crit_color = "—", "#fbbf24"
            label = "Unavailable" if failed else "Updating…"
            color = "#fbbf24"
        else:
            crit, (label, color) = snapshot
            if failed and label in {"High", "Critical"}:
                label = f"{label} · stale"
                crit_text = f"{crit} · stale"
                crit_color = "#ef4444" if crit else "#fbbf24"
            elif failed:
                label, color = "Unavailable", "#fbbf24"
                crit_text, crit_color = "—", "#fbbf24"
            else:
                # The core's historical Secure label is an active-event result,
                # not a host-health or complete-coverage claim.
                label = "None detected" if label == "Secure" else label
                crit_text, crit_color = str(crit), "#ef4444" if crit else "#ffffff"
        self.c_crit.set(crit_text, crit_color)
        critical_tip = "Active critical detections in the last 10 minutes."
        if failed:
            critical_tip += " Current assessment unavailable; any stale number is the last completed count."
        elif self._normal_threat_status == "updating":
            critical_tip += " Updating; the previous completed count is retained."
        if self._breach_projection is not None:
            self.c_crit.setToolTip(critical_tip + " A retained confirmed case can outlive this count; review its case status.")
            return
        self.c_crit.setToolTip(critical_tip)
        self.c_threat.set(label, color)
        scope = ("Unresolved active HIGH/CRITICAL detections in the last 10 minutes. "
                 "Exposures and collection gaps are shown separately. ")
        if failed:
            status = ("Retrying unavailable threat assessment; waiting for a completed result."
                      if self._normal_threat_status == "updating" else
                      "Threat assessment unavailable; any stale warning is the last completed result.")
        elif self._normal_threat_status == "updating" or snapshot is None:
            status = "Updating threat assessment; showing the previous completed result when available."
        else:
            status = "Threat assessment current."
        self.c_threat.setToolTip(scope + status)

    def set_breach_override(self, snapshot, *, open_report=None) -> None:
        """Latch a typed case advisory without changing engine threat counts."""
        from angerona.core.breach_state import BreachDisplaySnapshot
        if type(snapshot) is not BreachDisplaySnapshot:
            return
        self._breach_projection = snapshot if snapshot.active else None
        self._breach_open_report = open_report if snapshot.active and callable(open_report) else None
        self._render_threat_snapshot()
        if snapshot.active:
            self.c_threat.set("Compromised", "#ef4444")
            self.c_threat.setToolTip(
                f"Confirmed case {snapshot.case_id}; containment: {snapshot.containment_state}. "
                "Open the live after-action report. The separate critical count covers active "
                "events in the last 10 minutes; a retained case can outlive that window.")
        else:
            self._threat_reader.request()

    def _apply_count(self, revision, count) -> None:
        if not self._accept_async_results:
            return
        if count is None:
            return
        self._cached_count = int(count)
        self._last_storage_revision = int(revision)
        self.c_alerts.set(str(self._cached_count))

    def closeEvent(self, event) -> None:  # noqa: N802 - Qt signature
        self._accept_async_results = False
        self._count_reader.close()
        self._threat_reader.close()
        super().closeEvent(event)

    # ── Drill-down windows ───────────────────────────────────────────────────
    def _open_modules(self) -> None:
        _show_nonmodal_from(
            self.c_modules,
            lambda: ModulesStatusWindow(self.manager, self.bus, self.window()),
            "#22c55e",
        )

    def _open_alerts(self) -> None:
        _show_nonmodal_from(
            self.c_alerts,
            lambda: EventsWindow(
                "Events — last 24 hours",
                self.bus,
                self.storage,
                min_sev=Severity.INFO,
                parent=self.window(),
            ),
            "#38bdf8",
        )

    def _open_critical(self) -> None:
        _show_nonmodal_from(
            self.c_crit,
            lambda: EventsWindow(
                "Active critical threats — last 10 minutes",
                self.bus,
                self.storage,
                min_sev=Severity.CRITICAL,
                window_s=600,
                active_only=True,
                parent=self.window(),
            ),
            "#ef4444",
        )

    def _open_threat(self) -> None:
        if self._breach_projection is not None and self._breach_open_report is not None:
            self._breach_open_report()
            return
        # Resolve Center: list CRITICAL/HIGH alerts with Allow/Block/Research/Apply/
        # Ignore so the operator can clear false positives and get back to Secure.
        from angerona.gui.resolve_center import ResolveCenter
        _show_nonmodal_from(
            self.c_threat,
            lambda: ResolveCenter(
                self.bus, self.storage, self.manager, self.window()
            ),
            "#fb923c",
        )


# ── Shared helper: fill a table with events ───────────────────────────────────
_EVENT_PATH_KEYS = (
    "artifact_paths",
    "artifact_path",
    "file_path",
    "filepath",
    "path",
    "file",
    "target_path",
    "source_path",
    "destination_path",
    "quarantine_path",
    "old_path",
    "new_path",
    "process_path",
    "exe",
    "image",
    "location",
    "registry_path",
)


def _event_artifact_paths(event, limit: int = 8) -> list[str]:
    """Return bounded, de-duplicated paths supplied by an alert's sensor.

    This stays read-only: looking up an executable from the current PID could
    show a later process after PID reuse instead of the alert's real evidence.
    """
    details = getattr(event, "details", None)
    if not isinstance(details, dict):
        return []
    bounded_limit = max(1, min(32, int(limit)))
    paths: list[str] = []
    seen: set[str] = set()
    for key in _EVENT_PATH_KEYS:
        raw = details.get(key)
        if raw in (None, ""):
            continue
        values = raw if isinstance(raw, (list, tuple, set)) else (raw,)
        for value in values:
            if not isinstance(value, (str, os.PathLike)):
                continue
            text = os.fspath(value).strip()
            if not text:
                continue
            text = text[:4096]
            identity = os.path.normcase(text)
            if identity in seen:
                continue
            seen.add(identity)
            paths.append(text)
            if len(paths) >= bounded_limit:
                return paths
    return paths


def _event_path_display(event) -> tuple[str, str]:
    paths = _event_artifact_paths(event)
    if not paths:
        return "Not provided", "This sensor did not provide a file or artifact path."
    visible = "  ·  ".join(paths[:3])
    if len(paths) > 3:
        visible += f"  (+{len(paths) - 3} more)"
    return visible, "\n".join(paths)


def _fill_event_table(table: QTableWidget, events: list) -> None:
    header = table.horizontalHeader()
    sort_column = header.sortIndicatorSection()
    sort_order = header.sortIndicatorOrder()
    sorting = table.isSortingEnabled()
    table.setSortingEnabled(False)
    table.setRowCount(0)
    for ev in events:
        r = table.rowCount()
        table.insertRow(r)
        event_ts = float(getattr(ev, "ts", time.time()))
        when = time.strftime("%m-%d %H:%M:%S", time.localtime(event_ts))
        sev = getattr(ev, "severity", Severity.INFO)
        sev_item = _SeverityItem(sev)
        time_item = _TimestampItem(event_ts)
        time_item.setText(when)
        table.setItem(r, 0, time_item)
        table.setItem(r, 1, sev_item)
        table.setItem(r, 2, QTableWidgetItem(getattr(ev, "module", "")))
        table.setItem(r, 3, QTableWidgetItem(getattr(ev, "message", "")))
        if table.columnCount() >= 5:
            path_text, path_tooltip = _event_path_display(ev)
            path_item = QTableWidgetItem(path_text)
            path_item.setToolTip(path_tooltip)
            table.setItem(r, 4, path_item)
        table.item(r, 0).setData(Qt.UserRole, ev)
    table.setSortingEnabled(sorting)
    if sorting:
        table.sortItems(sort_column, sort_order)


# ── Alerts / Critical drill-down window ───────────────────────────────────────
class EventsWindow(QDialog):
    """A standalone window listing events at/above a severity over the last 24h.
    Used for the Events tile (min_sev=INFO) and Critical tile (CRITICAL)."""
    MAX_ROWS = 500

    def __init__(self, title, bus, storage, min_sev=Severity.LOW,
                 window_s=86400, active_only=False, parent=None) -> None:
        super().__init__(parent)
        self.setAttribute(Qt.WA_DeleteOnClose, True)
        self.bus, self.storage = bus, storage
        self.min_sev, self.window_s = min_sev, window_s
        self.active_only = bool(active_only)
        self.setWindowTitle(title)
        self.setMinimumSize(760, 520)
        if parent:
            self.setStyleSheet(parent.styleSheet())
        root = QVBoxLayout(self)
        root.addWidget(
            FuturisticHeader(
                title,
                "Newest-first event evidence with full alert actions and bounded "
                "24-hour retrieval.",
                "#ef4444" if min_sev >= Severity.CRITICAL else "#38bdf8",
                self,
            )
        )
        self.count_lbl = QLabel("Loading event history…")
        self.count_lbl.setStyleSheet("color:#9aa4b2;")
        root.addWidget(self.count_lbl)

        self.table = QTableWidget(0, 5)
        self.table.setHorizontalHeaderLabels(
            ["Time", "Severity", "Module", "Message", "File / artifact path"]
        )
        self.table.horizontalHeader().setSectionResizeMode(3, QHeaderView.Stretch)
        self.table.horizontalHeader().setSectionResizeMode(4, QHeaderView.Stretch)
        self.table.verticalHeader().setVisible(False)
        self.table.setEditTriggers(QTableWidget.NoEditTriggers)
        self.table.setSelectionBehavior(QTableWidget.SelectRows)
        self.table.setAlternatingRowColors(True)
        self.table.setSortingEnabled(True)
        self.table.sortItems(0, Qt.DescendingOrder)
        # Click a row → open the full Alert detail window (Allow/Block/Analyze/
        # Research), so the Alerts & Critical dashboard boxes expose the same
        # actions as the main Live Alerts feed.
        self.table.cellClicked.connect(self._open_detail)
        root.addWidget(self.table)

        hint = QLabel("Click a row for full detail + actions (Allow · Block · Analyze · Research)")
        hint.setStyleSheet("color:#6b7280; font-size:11px;")
        root.addWidget(hint)

        row = QHBoxLayout()
        refresh = QPushButton("Refresh")
        refresh.clicked.connect(self._refresh)
        close = QPushButton("Close")
        close.clicked.connect(self.close)
        row.addStretch(1)
        row.addWidget(refresh)
        row.addWidget(close)
        root.addLayout(row)
        self._events_reader = AsyncSnapshot(
            self, self._prepare_events_snapshot, self._apply_events_snapshot,
            name="EventHistoryReader",
            status=self._history_status,
        )
        self._refresh()

    def _open_detail(self, row: int, _col: int) -> None:
        item = self.table.item(row, 0)
        if item is None:
            return
        ev = item.data(Qt.UserRole)
        if ev is not None:
            _show_nonmodal_from(
                self.table,
                lambda: AlertDetailDialog(ev, self.window()),
                _sev_color(getattr(ev, "severity", Severity.INFO)),
            )

    def _prepare_events_snapshot(self):
        storage = self.storage
        window_s, min_sev = self.window_s, self.min_sev
        limit, active_only = self.MAX_ROWS, self.active_only

        def read():
            now = time.time()
            evs = storage.try_recent_in_window(now - window_s, now, min_sev, limit)
            if evs is None:
                raise RuntimeError("Event history is busy")
            out = [e for e in evs
                   if now - window_s <= getattr(e, "ts", 0) <= now
                   and getattr(e, "severity", Severity.INFO) >= min_sev
                   and getattr(e, "module", "") not in NOISE_MODULES]
            out.sort(key=lambda e: getattr(e, "ts", 0), reverse=True)
            if active_only:
                out = active_threat_events(out, window=window_s)
            out.sort(key=lambda e: getattr(e, "ts", 0), reverse=True)
            return out[:limit]

        return read

    def _events(self) -> list:
        """Explicit synchronous read for non-UI callers and diagnostics."""
        return self._prepare_events_snapshot()()

    def _refresh(self) -> None:
        self._events_reader.request()

    def _history_status(self, state: str) -> None:
        if state == "updating":
            self.count_lbl.setText("Updating event history; showing the previous result…")
        elif state == "unavailable":
            self.count_lbl.setText("Event history unavailable; showing the previous result. Refresh to retry.")

    def closeEvent(self, event) -> None:  # noqa: N802 - Qt signature
        self._events_reader.close()
        super().closeEvent(event)

    def _apply_events_snapshot(self, evs) -> None:
        _fill_event_table(self.table, evs)
        qualifier = "most recent " if len(evs) >= self.MAX_ROWS else ""
        duration = (
            f"{self.window_s / 60:g} minutes" if self.window_s < 3600
            else f"{self.window_s / 3600:g}h"
        )
        self.count_lbl.setText(f"Showing {qualifier}{len(evs)} event(s) in the last "
                               f"{duration}")


# ── Modules status drill-down window ──────────────────────────────────────────
def _module_bulk_start_active(manager) -> bool:
    job = getattr(manager, "_modules_turn_all_on_job", None)
    return bool(job is not None and job.thread.is_alive())


def _module_policy_view(manager, module, usage=None, *, enabled=None) -> tuple[str, str]:
    """Keep effective policy separate from a worker's last reported state."""
    if usage is None and enabled is None:
        usage_reader = getattr(manager, "module_usage", None)
        if callable(usage_reader):
            if manager.modules.get(module.name) is not module:
                return "held", "The registered module changed. Open its current details."
            usage = usage_reader(module.name)
    if enabled is None:
        enabled = usage.enabled if usage is not None else manager.is_enabled(module.name)
    if not enabled:
        return "off", usage.reason if usage is not None else "Off in module settings."
    hold_reader = getattr(manager, "module_runtime_hold_reason", None)
    hold = hold_reader(module) if callable(hold_reader) else ""
    if hold:
        return "held", hold
    return "enabled", usage.reason if usage is not None else "Enabled for this machine."


def _module_restart_hold(manager, module, generation, policy_view=None) -> str:
    if _module_bulk_start_active(manager):
        return "Bulk module startup is active. Restart is held until the current startup finishes."
    if not callable(getattr(manager, "restart_module_generation", None)):
        return "This manager has no generation-bound restart control."
    if manager.modules.get(module.name) is not module:
        return "The registered module changed. Open its current details."
    policy, reason = policy_view or _module_policy_view(manager, module)
    if policy != "enabled":
        return reason
    if type(generation) is not int or generation < 1:
        return "No worker generation is available to restart."
    return ""


def _module_selection_hold(manager, module) -> str:
    usage_reader = getattr(manager, "module_usage", None)
    if not callable(usage_reader):
        return ""
    if manager.modules.get(module.name) is not module:
        return "The registered module changed. Open its current details."
    usage = usage_reader(module.name)
    return "" if getattr(usage, "eligible", True) else usage.reason


def _request_module_restart(manager, module, generation, done) -> str:
    """Submit one detached restart request for the observed worker."""
    reason = _module_restart_hold(manager, module, generation)
    if reason:
        return f"Restart held. {reason}"
    active = getattr(manager, "_modules_restart_thread", None)
    if active is not None and active.is_alive():
        return "A module restart is already being requested."

    def request():
        from angerona.core.selftest import module_selftest_lock

        lock = module_selftest_lock(module)
        if not lock.acquire(blocking=False):
            result = "Restart held. A module diagnostic is still running."
        else:
            try:
                reason = _module_restart_hold(manager, module, generation)
                if reason:
                    result = f"Restart held. {reason}"
                elif manager.restart_module_generation(module.name, module, generation):
                    result = "Restart accepted. Check the replacement worker's status and run its self-test."
                else:
                    result = "Restart held. Worker generation or module policy changed."
            except Exception as exc:
                result = f"Restart request failed. {type(exc).__name__}: {str(exc)[:500]}"
            finally:
                lock.release()
        try:
            done.emit(f"{module.name} — {result}")
        except RuntimeError:
            pass  # The dialog can close while the manager completes the request.

    worker = threading.Thread(target=request, name="AngeronaModuleRestart", daemon=True)
    manager._modules_restart_thread = worker
    try:
        worker.start()
    except RuntimeError as exc:
        return f"Could not submit restart. {str(exc)[:500]}"
    return f"Requesting restart for {module.name}…"


class _ModuleEnableAllJob:
    """Detached, cancelable startup; Qt only polls the bounded progress tuple."""

    def __init__(self, manager, modules) -> None:
        self.manager = manager
        critical = getattr(manager, "_NO_STAGGER", ())
        self.modules = tuple(sorted(modules, key=lambda item: (item[0] not in critical, item[0])))
        self.generation = getattr(manager, "_control_generation", None)
        self.selected = {name: manager.module_usage(name).selected for name, _ in self.modules}
        self.cancel = threading.Event()
        self.progress = (0, len(self.modules), "Preparing…", {}, (), False)
        self.thread = threading.Thread(target=self._run, name="ModulesTurnAllOn", daemon=True)

    def _hold_reason(self, name, module, *, after_save=False) -> str:
        manager = self.manager
        if self.cancel.is_set():
            return "Canceled; remaining modules were left unchanged."
        if (getattr(manager, "_shutdown", False)
                or getattr(manager, "_control_generation", None) != self.generation):
            return "Module lifecycle changed or the manager is shutting down."
        if manager.modules.get(name) is not module:
            return "The registered module changed after this request."
        if getattr(manager, "ugcap_paused", False):
            return "UGCAP verification is required before module startup."
        usage = manager.module_usage(name)
        if not usage.eligible:
            return str(usage.reason)
        expected_selection = True if after_save else self.selected[name]
        if usage.selected != expected_selection:
            return "Module selection changed after this request."
        return chill_module_hold(module, manager.config)

    def _run(self) -> None:
        from collections import deque

        counts: dict[str, int] = {}
        records = deque(maxlen=512)
        completed = 0

        def publish(message, *, done=False):
            self.progress = (completed, len(self.modules), message[:300],
                             dict(counts), tuple(records), done)

        try:
            for name, module in self.modules:
                if self.cancel.is_set():
                    break
                publish(f"Checking {name}…")
                outcome, detail = "failed", "Startup did not complete."
                try:
                    # Recheck the exact registered object and every policy at
                    # admission, under the same RLock used by set_enabled().
                    with self.manager._module_control_lock:
                        reason = self._hold_reason(name, module)
                        if reason:
                            outcome, detail = "held", reason
                        elif (self.manager.is_enabled(name)
                              and getattr(module, "status", "") == "running"):
                            outcome, detail = "already on", "Already running."
                        else:
                            admission_reason = ""
                            lifecycle_serial = getattr(module, "_lifecycle_serial", None)

                            def admit(current):
                                nonlocal admission_reason
                                if getattr(module, "_lifecycle_serial", None) != lifecycle_serial:
                                    admission_reason = "Module lifecycle changed while selection was being saved."
                                else:
                                    admission_reason = self._hold_reason(name, module, after_save=True)
                                return current is module and not admission_reason

                            self.manager.set_enabled(name, True, start_admission=admit)
                            reason = admission_reason or self._hold_reason(name, module, after_save=True)
                            if reason:
                                outcome, detail = "held", reason
                            else:
                                status = getattr(module, "status", "unknown")
                                outcome = ("running" if status == "running" else "pending"
                                           if status in {"starting", "restarting"} else "failed")
                                detail = f"Startup requested; current status: {status}."
                    if outcome in {"running", "pending"} and name not in getattr(self.manager, "_NO_STAGGER", ()):
                        waiter = getattr(module, "wait_for_first_cycle", None)
                        if callable(waiter):
                            from angerona.core.eco_wakeup import EcoWakeupWorker

                            timeout = float(getattr(module, "eco_cycle_timeout",
                                            EcoWakeupWorker._CYCLE_TIMEOUTS.get(name, 30.0)))
                            timeout = timeout if 0.1 <= timeout <= 180 else 30.0
                            deadline = time.monotonic() + timeout
                            publish(f"Waiting for {name}'s first cycle…")
                            ready = False
                            while not self.cancel.is_set() and time.monotonic() < deadline:
                                if (getattr(self.manager, "_shutdown", False)
                                        or getattr(self.manager, "_control_generation", None) != self.generation):
                                    break
                                status = getattr(module, "status", "")
                                if status not in {"running", "starting", "restarting"}:
                                    break
                                if status != "running":
                                    self.cancel.wait(0.1)
                                elif waiter(timeout=min(0.1, max(0, deadline - time.monotonic()))):
                                    ready = True
                                    outcome = "running"
                                    break
                            if not ready:
                                outcome = ("pending" if getattr(module, "status", "")
                                           in {"running", "starting", "restarting"} else "failed")
                                detail = "First cycle is not confirmed; inspect current health and evidence."
                        # Adjacent setup work remains staggered off Qt.
                        self.cancel.wait(0.1)
                except Exception as exc:
                    outcome, detail = "failed", f"{type(exc).__name__}: {exc}"
                completed += 1
                counts[outcome] = counts.get(outcome, 0) + 1
                records.append((str(name)[:160], outcome, " ".join(str(detail).split())[:500]))
                publish(f"Reviewed {name}.")
        finally:
            publish("Canceled; remaining modules were left unchanged." if self.cancel.is_set()
                    else "Finished reviewing all modules.", done=True)


_ATTENTION_STATES = {
    "held": "Check the policy or setup requirement before requesting a start.",
    "not running": "Inspect recent events and dependencies before considering a restart.",
    "overdue": "The worker missed its check-in. Wait for a fresh cycle before relying on coverage.",
    "recovering": "A restart is in progress. Wait for a fresh cycle before requesting another restart.",
    "degraded": "Review the health evidence and check which observations are missing.",
    "evidence loss": "Check the event history for gaps. A new cycle cannot restore lost evidence.",
    "health unknown": "Refresh the status and inspect recent events if the health report stays unavailable.",
}


def _live_module_health(module) -> tuple[str, int, str]:
    """One failed summary must not leave every other module's row stale."""
    try:
        status, health, state = module.health_summary()
        if (isinstance(status, str) and isinstance(state, str)
                and type(health) is int and 0 <= health <= 100):
            return status, health, state
    except Exception:
        pass
    return "unavailable", 0, "unknown"


def _worker_report(status, health, state) -> str:
    if state == "unknown":
        return "Worker health summary unavailable. Refresh to retry."
    return f"Worker: {status} · health {health}%"


def _module_display_status(policy: str, operational: dict) -> str:
    if policy != "enabled":
        return policy
    if operational["status"] == "running" and not operational["thread_alive"]:
        return "offline"
    return operational["status"]


def _module_review_state(module, policy: str, operational: dict, now: float) -> str:
    """One primary reason per module, independent of table filters and contract scores."""
    if policy != "enabled":
        return policy
    status = operational["status"]
    if operational["health_state"] == "unknown" or type(operational["health"]) is not int:
        return "health unknown"
    if status == "restarting" or operational.get("restart_pending"):
        return "recovering"
    if status == "starting":
        return "starting"
    if status != "running" or not operational["thread_alive"]:
        return "not running"
    # Match BaseModule's existing cadence-aware watchdog deadline. Long sleeps
    # and pauses can extend it. Never poll the collector to find out its age.
    missed = operational.get("watchdog_deadline_missed")
    if missed is None:
        deadline = getattr(module, "_watchdog_deadline_at", 0.0)
        missed = (getattr(module, "watchdog_liveness_enabled", False)
                  and type(deadline) in (float, int) and 0 < deadline < now)
    if missed:
        return "overdue"
    if operational["health_state"] != "ok" or operational["health"] < 100:
        return "degraded"
    if operational["event_overflow_count"]:
        return "evidence loss"
    if not operational["first_cycle_complete"]:
        return "starting"
    return "running"


def _module_review_details(module, review: str, operational: dict, policy_reason: str) -> str:
    """Explain a row using existing scalar readings only, without probing a worker."""
    lines = [f"Needs attention — {review}. {_ATTENTION_STATES[review]}"]
    if review == "held":
        lines.append(policy_reason)
    elif review == "not running":
        if operational["status"] == "running":
            lines.append("The worker reported running, but no live thread was observed.")
        else:
            lines.append(f"Last worker status — {operational['status']}.")
    if review not in {"held", "health unknown"}:
        if operational["health"] < 100:
            # BaseModule stores a bounded plain string. Never invoke a custom
            # descriptor or format arbitrary objects on the display thread.
            note = getattr(module, "__dict__", {}).get("health_note")
            if type(note) is str and note:
                text = " ".join(note[:240].split())
                lines.append(f"Last health note — {text}" + ("…" if len(note) > 240 else ""))
        if operational["event_overflow_count"]:
            lines.append(f"Recorded event overflows — {operational['event_overflow_count']}.")
    return "\n".join(lines)


class ModulesStatusWindow(QDialog):
    """Searchable Capability Center for every discovered module contract."""

    _restart_done = Signal(str)

    def __init__(self, manager, bus, parent=None) -> None:
        super().__init__(parent)
        self.manager, self.bus = manager, bus
        self.setWindowTitle("Capability Center — modules")
        self.setMinimumSize(1040, 620)
        if parent:
            self.setStyleSheet(parent.styleSheet())
        root = QVBoxLayout(self)
        root.addWidget(
            FuturisticHeader(
                "Capability Center · Live Contracts",
                "Select a module to inspect it. Choose Health or Assurance to review evidence. "
                "Right-click a row for module actions.",
                "#22c55e",
                self,
            )
        )
        self.attention_summary = QLabel()
        self.attention_summary.setTextFormat(Qt.PlainText)
        self.attention_summary.setWordWrap(True)
        self.attention_summary.setAccessibleDescription(
            "All discovered modules, including hidden rows. Each module counts once. "
            "Choose Needs attention in the status filter to review affected modules."
        )
        self.attention_summary.setToolTip(self.attention_summary.accessibleDescription())
        root.addWidget(self.attention_summary)
        self.summary = QLabel("")
        self.summary.setTextFormat(Qt.PlainText)
        self.summary.setWordWrap(True)
        self.summary.setStyleSheet("color:#9aa4b2;")
        root.addWidget(self.summary)

        filters = QHBoxLayout()
        self.search = QLineEdit()
        self.search.setPlaceholderText("Search name, category, capability ID…")
        self.search.setAccessibleName("Search modules")
        self.search.setClearButtonEnabled(True)
        self.search.textChanged.connect(self._refresh)
        self.search.returnPressed.connect(self._focus_results)
        filters.addWidget(self.search, 2)
        self.mode_filter = QComboBox()
        self.mode_filter.addItems(
            ["All modes", "unknown", "observe", "detect", "protect", "respond"]
        )
        self.mode_filter.currentIndexChanged.connect(self._refresh)
        filters.addWidget(self.mode_filter)
        self.maturity_filter = QComboBox()
        self.maturity_filter.addItems(
            ["All maturity", "stable", "preview", "experimental", "compatibility"]
        )
        self.maturity_filter.currentIndexChanged.connect(self._refresh)
        filters.addWidget(self.maturity_filter)
        self.status_filter = QComboBox()
        self.status_filter.setAccessibleName("Module status")
        self.status_filter.addItems(
            ["All status", "running", "offline", "stopped", "unavailable", "error", "restarting", "off", "held",
             "Needs attention", *(state for state in _ATTENTION_STATES if state != "held")]
        )
        self.status_filter.currentIndexChanged.connect(self._refresh)
        filters.addWidget(self.status_filter)
        self.assurance_filter = QComboBox()
        self.assurance_filter.addItems(
            ["All assurance", "Below 100%", "100%", "Below 70%"]
        )
        self.assurance_filter.currentIndexChanged.connect(self._refresh)
        filters.addWidget(self.assurance_filter)
        root.addLayout(filters)

        self.table = QTableWidget(0, 9)
        self.table.setHorizontalHeaderLabels(
            [
                "Module", "Status", "Health", "Assurance", "Mode", "Platforms",
                "Maturity", "Authority", "Impl.",
            ]
        )
        self.table.horizontalHeader().setSectionResizeMode(0, QHeaderView.Stretch)
        # Reserve space for the warning icon alongside the longest status.
        status_width = (max(self.table.fontMetrics().horizontalAdvance(text)
                            for text in ("unavailable", "evidence loss"))
                        + self.style().pixelMetric(QStyle.PM_SmallIconSize) + 28)
        self.table.setColumnWidth(1, max(124, status_width))
        self.table.setColumnWidth(2, 88)
        self.table.setColumnWidth(8, 88)
        self.table.verticalHeader().setVisible(False)
        self.table.setEditTriggers(QTableWidget.NoEditTriggers)
        self.table.setSelectionBehavior(QTableWidget.SelectRows)
        self.table.setAlternatingRowColors(True)
        self.table.setSortingEnabled(True)
        self.table.cellClicked.connect(self._open_module)
        for key in (Qt.Key_Return, Qt.Key_Enter):
            shortcut = QShortcut(QKeySequence(key), self.table)
            shortcut.setContext(Qt.WidgetShortcut)
            shortcut.activated.connect(self._open_current_cell)
        self.table.setContextMenuPolicy(Qt.CustomContextMenu)
        self.table.customContextMenuRequested.connect(self._context_menu)
        root.addWidget(self.table)
        self.review_details = QPlainTextEdit()
        self.review_details.setReadOnly(True)
        self.review_details.setAccessibleName("Selected module issue and suggested next step")
        self.review_details.setMaximumHeight(self.review_details.fontMetrics().lineSpacing() * 4 + 24)
        self.review_details.hide()
        root.addWidget(self.review_details)
        self.table.currentCellChanged.connect(self._show_review_details)

        self.bulk_status = QLabel(
            "Start eligible modules with current settings. Chill, integrity holds and separate consent stay in force."
        )
        self.bulk_status.setWordWrap(True)
        self.bulk_status.setTextFormat(Qt.PlainText)
        root.addWidget(self.bulk_status)
        self.bulk_details = QPlainTextEdit()
        self.bulk_details.setReadOnly(True)
        self.bulk_details.setMaximumHeight(120)
        self.bulk_details.hide()
        root.addWidget(self.bulk_details)
        row = QHBoxLayout()
        self.turn_all_on_btn = QPushButton("Turn all on")
        # Qt otherwise treats the first button as a dialog default. Enter in
        # the search box must never enable modules, including hidden ones.
        self.turn_all_on_btn.setAutoDefault(False)
        self.turn_all_on_btn.setObjectName("modulesTurnAllOn")
        self.turn_all_on_btn.setToolTip(
            "Review every module, including filtered rows, and start those allowed by current policy. "
            "Items requiring setup or separate consent remain held."
        )
        self.turn_all_on_btn.setEnabled(
            callable(getattr(manager, "module_usage", None))
            and callable(getattr(manager, "set_enabled", None))
            and getattr(manager, "_module_control_lock", None) is not None
        )
        self.turn_all_on_btn.clicked.connect(self._turn_all_on)
        row.addWidget(self.turn_all_on_btn)
        self.review_btn = QPushButton("Review all needing attention")
        self.review_btn.setAutoDefault(False)
        self.review_btn.setToolTip("Clear other filters and show every module that needs attention.")
        self.review_btn.clicked.connect(lambda: self._reset_filters("Needs attention"))
        self.reset_btn = QPushButton("Clear filters")
        self.reset_btn.setAutoDefault(False)
        self.reset_btn.clicked.connect(lambda: self._reset_filters("All status"))
        refresh = QPushButton("Refresh")
        refresh.setAutoDefault(False)
        refresh.clicked.connect(self._refresh)
        close = QPushButton("Close")
        close.setAutoDefault(False)
        close.clicked.connect(self.close)
        row.addStretch(1)
        row.addWidget(self.review_btn)
        row.addWidget(self.reset_btn)
        row.addWidget(refresh)
        row.addWidget(close)
        root.addLayout(row)

        self._timer = QTimer(self)
        self._timer.timeout.connect(self._refresh)
        self._timer.start(1500)
        self._bulk_job = None
        self._last_bulk_progress = None
        self._bulk_timer = QTimer(self)
        self._bulk_timer.setInterval(100)
        self._bulk_timer.timeout.connect(self._poll_turn_all_on)
        self._restart_done.connect(self._restart_finished)
        self._last_snapshot = None
        self._refresh()

    def _reset_filters(self, status: str) -> None:
        # Apply the combined filter in one pass over the live modules.
        with QSignalBlocker(self.search):
            self.search.clear()
        for combo in (self.mode_filter, self.maturity_filter, self.assurance_filter, self.status_filter):
            with QSignalBlocker(combo):
                if combo is self.status_filter:
                    combo.setCurrentText(status)
                else:
                    combo.setCurrentIndex(0)
        self._refresh()
        self._focus_results()

    def _focus_results(self) -> None:
        if self.table.rowCount():
            self.table.setCurrentCell(0, 0)
            self.table.setFocus()

    def _show_review_details(self, *_args) -> None:
        # Sorting and removal can change the current row during reconciliation.
        # Only use a finished presentation and its exact registered module.
        if self._last_snapshot is None:
            return
        row = self.table.currentRow()
        module = self._displayed_module(row)
        detail = ""
        if module is not None:
            name = self.table.item(row, 0).data(Qt.UserRole)
            _, _, _, _, reason, review, _ = self._last_snapshot[name]
            if review in _ATTENTION_STATES:
                detail = f"{name} · {reason}"
        if detail != self.review_details.toPlainText():
            self.review_details.setPlainText(detail)
            self.review_details.setVisible(bool(detail))

    def _open_current_cell(self) -> None:
        if self.table.currentRow() >= 0:
            self._open_module(self.table.currentRow(), self.table.currentColumn())

    def _turn_all_on(self) -> None:
        job = getattr(self.manager, "_modules_turn_all_on_job", None)
        if job is None or not job.thread.is_alive():
            try:
                job = _ModuleEnableAllJob(self.manager, tuple(self.manager.modules.items()))
                self.manager._modules_turn_all_on_job = job
                job.thread.start()
            except Exception as exc:
                self.bulk_status.setText(f"Could not start module review: {type(exc).__name__}: {exc}")
                return
        self._bulk_job = job
        self._last_bulk_progress = None
        # The detached job holds no QWidget. Destruction/cancel never joins a
        # config-save or native startup call on the GUI thread.
        self.destroyed.connect(lambda *_args: job.cancel.set())
        self.turn_all_on_btn.setEnabled(False)
        self._bulk_timer.start()
        self._poll_turn_all_on()

    def _poll_turn_all_on(self) -> None:
        job = self._bulk_job
        if job is None:
            return
        progress = job.progress
        if progress is self._last_bulk_progress:
            return
        self._last_bulk_progress = progress
        completed, total, message, counts, records, done = progress
        status = "Canceled" if job.cancel.is_set() else "Complete" if done else "Working"
        totals = " · ".join(f"{counts.get(kind, 0)} {kind}" for kind in
                            ("running", "already on", "held", "pending", "failed"))
        self.bulk_status.setText(f"{status}: {completed}/{total} · {totals}\n{message}")
        self.bulk_details.setPlainText("\n".join(f"{name}: {outcome} — {detail}"
                                               for name, outcome, detail in records))
        self.bulk_details.setVisible(bool(records))
        if completed > len(records):
            self.bulk_details.appendPlainText(f"Earlier {completed - len(records)} results omitted from this bounded view.")
        if done:
            self._bulk_timer.stop()
            self.turn_all_on_btn.setEnabled(True)
            self._refresh()

    def closeEvent(self, event) -> None:  # noqa: N802 - Qt signature
        self._timer.stop()
        self._bulk_timer.stop()
        if self._bulk_job is not None:
            self._bulk_job.cancel.set()
        super().closeEvent(event)

    def showEvent(self, event) -> None:  # noqa: N802 - Qt signature
        super().showEvent(event)
        self._timer.start(1500)
        if self._bulk_job is not None and self._bulk_job.thread.is_alive():
            self._bulk_timer.start()

    def _refresh(self) -> None:
        mods = sorted(self.manager.modules.items())
        try:
            subscriber_metrics = self.bus.subscriber_metrics()
        except Exception:
            subscriber_metrics = ()
        subscriber_failures = sum(item.failures for item in subscriber_metrics)
        subscriber_slo_violations = sum(
            item.budget_violations for item in subscriber_metrics
        )
        query = self.search.text().strip().casefold()
        mode_filter = self.mode_filter.currentText()
        maturity_filter = self.maturity_filter.currentText()
        status_filter = self.status_filter.currentText()
        assurance_filter = self.assurance_filter.currentText()
        visible = {}
        review_counts = Counter()
        now = time.monotonic()
        running = overflowed = native = sub_full_assurance = 0
        for name, mod in mods:
            health_summary = _live_module_health(mod)
            policy, reason = _module_policy_view(self.manager, mod)
            operational = _fast_assurance_operational(mod, health_summary)
            display_status = _module_display_status(policy, operational)
            review = _module_review_state(mod, policy, operational, now)
            review_counts[review] += 1
            if status_filter == "Needs attention":
                if review not in _ATTENTION_STATES:
                    continue
            elif status_filter in _ATTENTION_STATES:
                if review != status_filter:
                    continue
            elif status_filter != "All status" and display_status != status_filter:
                continue
            contract = _capability_summary(mod)
            haystack = " ".join(
                (
                    name,
                    str(getattr(mod, "category", "")),
                    str(contract.get("capability_id", "")),
                    str(contract.get("description", "")),
                )
            ).casefold()
            if query and query not in haystack:
                continue
            if mode_filter != "All modes" and contract.get("mode") != mode_filter:
                continue
            if maturity_filter != "All maturity" and contract.get("maturity") != maturity_filter:
                continue
            assurance = _module_assurance(
                self.manager, mod, operational, enabled=policy != "off",
            )
            if assurance_filter == "Below 100%" and assurance.score >= 100:
                continue
            if assurance_filter == "100%" and assurance.score != 100:
                continue
            if assurance_filter == "Below 70%" and assurance.score >= 70:
                continue
            running += int(display_status == "running")
            overflowed += operational["event_overflow_count"] > 0
            native += contract.get("metadata_level") == "native"
            sub_full_assurance += assurance.score < 100
            if review in _ATTENTION_STATES:
                reason = _module_review_details(mod, review, operational, reason)
            fields = (
                str(contract.get("mode", "legacy")),
                ", ".join(contract.get("supported_platforms", ())),
                str(contract.get("maturity", "compatibility")),
                str(contract.get("response_authority", "none")),
                str(contract.get("implementation_version", "?")),
            )
            visible[name] = (mod, health_summary, assurance, display_status, reason, review, fields)

        # Hidden rows can change even when the displayed table is identical.
        total = sum(review_counts[key] for key in _ATTENTION_STATES)
        breakdown = "".join(f" · {review_counts[key]} {key}" for key in _ATTENTION_STATES
                            if review_counts[key])
        attention = (f"All modules · Needs attention {total}/{len(mods)}{breakdown} · "
                     f"{review_counts['starting']} starting · {review_counts['off']} off by policy")
        if self.attention_summary.text() != attention:
            self.attention_summary.setText(attention)
            self.attention_summary.setAccessibleName(attention)
        summary = (
            f"Showing {len(visible)}/{len(mods)} · {running} running · "
            f"{native} native contracts · {sub_full_assurance} below 100% assurance · "
            f"{overflowed} with evidence-loss history · "
            f"subscriber failures/SLO {subscriber_failures}/{subscriber_slo_violations}"
        )
        timings = recent_latency_lines(subscriber_metrics)
        tooltip = ""
        if timings:
            summary += f"\nHighest sampled subscriber {timings[0]}"
            tooltip = (
                f"<b>Recent subscriber latency</b><br>Up to 8 by p95 among the first "
                f"{ROW_LIMIT} registrations. Completed calls include failures.<br><br>"
                + "<br>".join(html.escape(line) for line in timings)
            )
        if self.summary.toolTip() != tooltip:
            self.summary.setToolTip(tooltip)
        if self.summary.text() != summary:
            self.summary.setText(summary)
        self._render_modules(visible)

    def _render_modules(self, visible) -> None:
        """Reconcile by module key. Only changed rows need new evidence and Qt items."""
        if visible == self._last_snapshot:
            return
        table = self.table
        sorting, updates = table.isSortingEnabled(), table.updatesEnabled()
        previous = self._last_snapshot or {}
        self._last_snapshot = None  # A partial render must be retried, even after a rollback.
        table.setUpdatesEnabled(False)
        table.setSortingEnabled(False)
        try:
            for row in reversed(range(table.rowCount())):
                item = table.item(row, 0)
                if item is None or item.data(Qt.UserRole) not in visible:
                    table.removeRow(row)
            existing = {table.item(row, 0).data(Qt.UserRole): row for row in range(table.rowCount())}
            if len(visible) != table.rowCount():
                table.setRowCount(len(visible))
            next_row = len(existing)
            warning = self.style().standardIcon(QStyle.SP_MessageBoxWarning)
            for name, values in visible.items():
                if name in existing:
                    if previous.get(name) == values:
                        continue
                    row = existing[name]
                else:
                    row = next_row
                    next_row += 1
                    name_item = QTableWidgetItem(name)
                    name_item.setData(Qt.UserRole, name)
                    name_item.setToolTip(_table_text_tooltip(name))
                    table.setItem(row, 0, name_item)
                _, (status, health, state), assurance, display_status, reason, review, fields = values
                # A live thread may still be overdue or have evidence gaps.
                # Preserve the underlying worker status for filtering and counts.
                label = review if review in {"overdue", "evidence loss"} else display_status
                st_item = QTableWidgetItem(label)
                if review in _ATTENTION_STATES:
                    st_item.setIcon(warning)
                color = STATUS_COLOR.get(display_status, "#e5e7eb")
                if display_status in ("offline", "unavailable"):
                    color = HEALTH_COLOR["failed"]
                elif display_status == "off":
                    color = HEALTH_COLOR["off"]
                elif display_status == "held" or (display_status == "running" and review in _ATTENTION_STATES):
                    color = HEALTH_COLOR["degraded"]
                st_item.setForeground(QColor(color))
                report = _worker_report(status, health, state)
                st_item.setToolTip(_table_text_tooltip(f"{reason}\n{report}"))
                st_item.setData(Qt.AccessibleDescriptionRole, f"{reason}\n{report}")
                table.setItem(row, 1, st_item)
                current = display_status == "running" and review != "overdue"
                h_item = _PercentTableItem(health if current else None)
                health_color = HEALTH_COLOR.get(state, color) if current and state != "ok" else color
                h_item.setForeground(QColor(health_color))
                h_item.setToolTip(st_item.toolTip())
                table.setItem(row, 2, h_item)
                assurance_item = _PercentTableItem(assurance.score)
                assurance_item.setForeground(QColor(_assurance_color(assurance.score)))
                assurance_item.setToolTip(_assurance_tooltip(assurance))
                assurance_item.setData(Qt.UserRole, assurance.as_dict())
                table.setItem(row, 3, assurance_item)
                for column, value in enumerate(fields, 4):
                    item = table.item(row, column)
                    if item is None or item.text() != value:
                        item = QTableWidgetItem(value)
                        item.setToolTip(_table_text_tooltip(value))
                        table.setItem(row, column, item)
            self._last_snapshot = visible
        finally:
            table.setSortingEnabled(sorting)
            table.setUpdatesEnabled(updates)
        self._show_review_details()

    def _displayed_module(self, row):
        item = self.table.item(row, 0) if row >= 0 else None
        name = item.data(Qt.UserRole) if item is not None else None
        displayed = (self._last_snapshot or {}).get(name)
        if displayed and self.manager.modules.get(name) is displayed[0]:
            return displayed[0]
        return None

    def _context_menu(self, position) -> None:
        item = self.table.itemAt(position)
        if item is None:
            return
        self.table.selectRow(item.row())
        module = self._displayed_module(item.row())
        if module is None:
            return
        menu = QMenu(self)
        inspect_action = menu.addAction("Inspect capability")
        assurance_action = menu.addAction("Explain assurance score")
        test_action = menu.addAction("Run safe self-test")
        restart_action = menu.addAction("Restart module")
        enabled = self.manager.is_enabled(module.name)
        generation = getattr(module, "lifecycle_generation", None)
        selection_hold = _module_selection_hold(self.manager, module)
        toggle_action = menu.addAction("Selection unavailable" if selection_hold else
                                       "Disable" if enabled else "Enable")
        bulk_active = _module_bulk_start_active(self.manager)
        toggle_action.setEnabled(not bulk_active and not selection_hold)
        toggle_action.setToolTip(selection_hold)
        restart_hold = _module_restart_hold(self.manager, module, generation)
        restart_action.setEnabled(not restart_hold)
        restart_action.setToolTip(restart_hold)
        menu.addSeparator()
        copy_action = menu.addAction("Copy capability ID")
        # QMenu runs a nested event loop. A refresh can filter out the row,
        # replace any of its Qt items, or rediscover a module under this name.
        try:
            selected = menu.exec(self.table.viewport().mapToGlobal(position))
        finally:
            if isinstance(menu, QWidget) and isValid(menu):
                menu.deleteLater()
        if selected is None or not isValid(self):
            return
        if self.manager.modules.get(module.name) is not module:
            self.bulk_status.setText("Module registration changed. Select the current module and try again.")
            self._refresh()
            return
        if selected in {toggle_action, restart_action} and _module_bulk_start_active(self.manager):
            self.bulk_status.setText("Bulk module startup is active. Close its window to cancel remaining starts, or wait for it to finish.")
        elif selected == inspect_action:
            self._open_module_details(module, 0)
        elif selected == assurance_action:
            self._open_module_details(module, 3)
        elif selected == test_action:
            def _test_inspector():
                inspector = ModuleInspector(
                    self.manager, self.bus, module, self.window()
                )
                QTimer.singleShot(0, inspector._selftest)
                return inspector

            _show_nonmodal_from(self.table, _test_inspector, "#22c55e")
        elif selected == restart_action:
            self.bulk_status.setText(_request_module_restart(
                self.manager, module, generation, self._restart_done,
            ))
        elif selected == toggle_action:
            selection_hold = _module_selection_hold(self.manager, module)
            if selection_hold:
                self.bulk_status.setText(selection_hold)
            elif self.manager.is_enabled(module.name) == enabled:
                self.manager.set_enabled(module.name, not enabled)
            self._refresh()
        elif selected == copy_action:
            contract = _capability_contract(module)
            QGuiApplication.clipboard().setText(str(contract.get("capability_id", module.name)))

    @Slot(str)
    def _restart_finished(self, message: str) -> None:
        self.bulk_status.setText(message)
        self._refresh()

    def _open_module(self, row: int, column: int) -> None:
        self._open_module_details(self._displayed_module(row), column)

    def _open_module_details(self, module, column: int) -> None:
        if module is None:
            return
        if column in {2, 3}:
            try:
                operational = module.operational_snapshot()
            except Exception:
                operational = {
                    "status": "snapshot-error",
                    "health": 0,
                    "health_note": "Module operational snapshot is unavailable.",
                    "health_evidence": None,
                }
            if column == 2:
                try:
                    health = max(0, min(100, int(operational.get("health", 0))))
                except (TypeError, ValueError):
                    health = 0
                if health < 100:
                    evidence = operational.get("health_evidence")
                    if not isinstance(evidence, dict):
                        evidence = {
                            "reason": str(
                                operational.get("health_note")
                                or f"Module reports {health}% health without a diagnostic reason."
                            )[:1000],
                            "source_state": "unavailable",
                            "source_path": None,
                            "source_line": None,
                            "source_sha256": None,
                            "source_provenance": "unavailable",
                        }
                    _show_nonmodal_from(
                        self.table,
                        lambda: ModuleHealthEvidenceDialog(
                            module.name, evidence, self.window()
                        ),
                        "#ef4444",
                    )
                    return
            else:
                assurance = _module_assurance(self.manager, module, operational)
                _show_nonmodal_from(
                    self.table,
                    lambda: ModuleAssuranceDialog(
                        module.name, assurance, self.window()
                    ),
                    _assurance_color(assurance.score),
                )
                return
        _show_nonmodal_from(
            self.table,
            lambda: ModuleInspector(
                self.manager, self.bus, module, self.window()
            ),
            "#22c55e",
        )


# ── Threat drill-down window (with fix / harden actions) ──────────────────────
class ThreatWindow(QDialog):
    """Lists the HIGH/CRITICAL events currently driving the threat level, with
    per-threat detail and two remediation actions wired to Posture Hardening:
      • Attempt fix  — stage a review-gated remediation for the selected threat.
      • Harden system — stage remediations for all open weaknesses.
    Nothing that changes the OS runs without an explicit confirmation."""

    _action_done = Signal(str)

    def __init__(self, bus, storage, manager, parent=None) -> None:
        super().__init__(parent)
        self.bus, self.storage, self.manager = bus, storage, manager
        self._accept_async_results = True
        self._action_worker: threading.Thread | None = None
        self.setWindowTitle("Threat level — triggering threats")
        self.setMinimumSize(820, 640)
        if parent:
            self.setStyleSheet(parent.styleSheet())
        root = QVBoxLayout(self)

        root.addWidget(FuturisticHeader(
            "Threat evidence review",
            "Only the HIGH / CRITICAL events driving posture are shown; select one to inspect or stage a fix",
            "#94a3b8",
            self,
        ))

        self.table = QTableWidget(0, 4)
        self.table.setHorizontalHeaderLabels(["Time", "Severity", "Module", "Message"])
        self.table.horizontalHeader().setSectionResizeMode(3, QHeaderView.Stretch)
        self.table.verticalHeader().setVisible(False)
        self.table.setEditTriggers(QTableWidget.NoEditTriggers)
        self.table.setSelectionBehavior(QTableWidget.SelectRows)
        self.table.setAlternatingRowColors(True)
        self.table.cellClicked.connect(self._on_select)
        root.addWidget(self.table)

        self.detail = QPlainTextEdit()
        self.detail.setReadOnly(True)
        self.detail.setMaximumHeight(180)
        self.detail.setPlaceholderText("Select a threat to inspect its details.")
        root.addWidget(self.detail)

        controls = QHBoxLayout()
        self.fix_btn = QPushButton("Generate advisory + vetted plan")
        self.fix_btn.clicked.connect(self._attempt_fix)
        self.apply_btn = QPushButton("Apply vetted typed fixes…")
        self.apply_btn.clicked.connect(self._apply_fix)
        self.apply_btn.setEnabled(False)
        self.harden_btn = QPushButton("Harden system")
        self.harden_btn.clicked.connect(self._harden)
        self.blast_btn = QPushButton("Blast radius")
        self.blast_btn.clicked.connect(self._open_blast)
        self.collision_btn = QPushButton("Shark vs Shield")
        self.collision_btn.clicked.connect(self._open_collision)
        refresh = QPushButton("Refresh")
        refresh.clicked.connect(self._refresh)
        controls.addWidget(self.fix_btn)
        controls.addWidget(self.apply_btn)
        controls.addWidget(self.harden_btn)
        controls.addWidget(self.blast_btn)
        controls.addWidget(self.collision_btn)
        controls.addStretch(1)
        controls.addWidget(refresh)
        root.addLayout(controls)

        self.status_lbl = QLabel("")
        self.status_lbl.setWordWrap(True)
        root.addWidget(self.status_lbl)

        self._action_done.connect(self._on_action_done)
        self._selected_mitre = ""
        self._busy = False
        self._threat_snapshot = []
        self._threat_reader = AsyncSnapshot(
            self, self._prepare_threat_snapshot, self._apply_threat_snapshot,
            name="ThreatWindowReader", status=self._threat_read_status,
        )
        self._refresh()

    # ── data ─────────────────────────────────────────────────────────────────
    def _threats(self) -> list:
        return list(self._threat_snapshot)

    def _prepare_threat_snapshot(self):
        bus = self.bus

        def read():
            events = active_threat_events(recent_threat_candidates(bus, 300))
            events.sort(key=lambda event: getattr(event, "ts", 0), reverse=True)
            return events, threat_label_from_active(events)

        return read

    def _threat_read_status(self, state) -> None:
        if self._busy:
            return
        if state == "updating":
            self.status_lbl.setText("Reviewing current threat evidence…")
        elif state == "unavailable":
            self.status_lbl.setText("Threat evidence is unavailable; previous results are retained.")

    def _apply_threat_snapshot(self, snapshot) -> None:
        if not self._accept_async_results:
            return
        events, (label, _color) = snapshot
        self._threat_snapshot = events
        self._selected_mitre = ""
        self.apply_btn.setEnabled(False)
        _fill_event_table(self.table, events)
        visible_label = "None detected" if label == "Secure" else label
        self.status_lbl.setText(
            f"Active HIGH/CRITICAL (10m): {visible_label} · {len(events)} findings in this snapshot.")
        if not events:
            self.detail.setPlainText("No active HIGH/CRITICAL findings in the completed snapshot.")

    def _refresh(self) -> None:
        self._threat_reader.request(invalidate=True)

    def _posture(self):
        """Find the Posture Hardening module by capability (name-independent)."""
        for m in self.manager.modules.values():
            if hasattr(m, "generate_remediation") and hasattr(m, "weaknesses"):
                return m
        return None

    def _selected_event(self):
        row = self.table.currentRow()
        if row < 0:
            return None
        cell = self.table.item(row, 0)
        return cell.data(Qt.UserRole) if cell else None

    # ── interactions ─────────────────────────────────────────────────────────
    def _on_select(self, *_):
        ev = self._selected_event()
        if not ev:
            return
        self._selected_mitre = _mitre_of(ev)
        lines = [
            f"Module:    {getattr(ev, 'module', '')}",
            f"Severity:  {getattr(ev, 'severity', Severity.INFO).label}",
            f"Time:      {time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(getattr(ev, 'ts', 0)))}",
            f"Technique: {self._selected_mitre or '(none detected)'}",
            "",
            getattr(ev, "message", ""),
        ]
        details = getattr(ev, "details", None)
        if details:
            try:
                lines += ["", "Details:", json.dumps(details, indent=2, default=str)]
            except Exception:
                lines += ["", f"Details: {details}"]
        self.detail.setPlainText("\n".join(lines))
        self.apply_btn.setEnabled(False)

    def _guard(self) -> bool:
        if self._busy:
            self.status_lbl.setText("Working… please wait for the current action to finish.")
            return False
        posture = self._posture()
        if posture is None:
            self.status_lbl.setText("[!] Posture Hardening module is not available.")
            return False
        return True

    def _run_async(self, fn) -> None:
        self._busy = True
        self.fix_btn.setEnabled(False)
        self.harden_btn.setEnabled(False)
        self.status_lbl.setText("Working…")

        def work():
            try:
                msg = fn()
            except Exception as exc:               # never let a worker crash the app
                msg = f"[!] Action failed: {exc}"
            _emit_if_accepting(self, "_action_done", msg)

        self._action_worker = threading.Thread(
            target=work, name="ThreatActionWorker", daemon=True
        )
        self._action_worker.start()

    def _on_action_done(self, msg: str) -> None:
        if not self._accept_async_results:
            return
        self._busy = False
        self.fix_btn.setEnabled(True)
        self.harden_btn.setEnabled(True)
        self.status_lbl.setText(msg)

    def closeEvent(self, event) -> None:  # noqa: N802 - Qt signature
        self._accept_async_results = False
        self._threat_reader.close()
        super().closeEvent(event)

    def _attempt_fix(self) -> None:
        if not self._guard():
            return
        ev = self._selected_event()
        if not ev:
            self.status_lbl.setText("Select a threat first.")
            return
        mitre = _mitre_of(ev)
        posture = self._posture()
        if not mitre:
            self.status_lbl.setText(
                "This threat has no MITRE technique id, so it can't be auto-staged. "
                "Open the Posture Hardening module to review weaknesses manually.")
            return

        def do():
            res = posture.generate_remediation(mitre)
            if isinstance(res, dict) and res.get("ok", True) and not res.get("error"):
                self._selected_mitre = mitre
                plan = posture.apply_vetted_remediation(apply=False)
                return (
                    f"[+] Saved an inert local-AI advisory for {mitre}. "
                    f"A vetted typed plan contains {len(plan.get('plan', []))} item(s); "
                    "use 'Apply vetted typed fixes' for host changes."
                )
            return f"[!] Could not stage a fix for {mitre}: {res}"

        self._run_async(do)
        # The Apply button invokes only the reviewed typed remediation library.
        self.apply_btn.setEnabled(True)

    def _apply_fix(self) -> None:
        if not self._guard():
            return
        mitre = self._selected_mitre
        if not mitre:
            self.status_lbl.setText("Generate an advisory and vetted plan first.")
            return
        from PySide6.QtWidgets import QMessageBox
        if QMessageBox.question(
                self, "Apply vetted typed remediations?",
                f"Apply the reviewed typed remediation library for current open "
                f"weaknesses (selected technique: {mitre})? No local-AI text or "
                "arbitrary PowerShell will execute.\n\nProceed?",
                QMessageBox.Yes | QMessageBox.No, QMessageBox.No) != QMessageBox.Yes:
            return
        posture = self._posture()

        def do():
            from angerona.core.status_report import optional_audit_result_text
            res = posture.apply_vetted_remediation(apply=True)
            return (
                "[+] Vetted typed remediation run completed: "
                f"applied={res.get('applied', 0)}, skipped={res.get('skipped', 0)}, "
                f"failed={res.get('failed', 0)}.\n"
                + optional_audit_result_text(res.get("optional_audit"))
            )

        self._run_async(do)

    def _harden(self) -> None:
        if not self._guard():
            return
        posture = self._posture()

        def do():
            try:
                weaknesses = posture.weaknesses(status="VULNERABLE")
            except Exception:
                weaknesses = posture.weaknesses()
            if not weaknesses:
                return "[+] No open weaknesses on record — nothing to harden."
            staged = 0
            for w in weaknesses:
                try:
                    posture.generate_remediation(w["mitre_id"])
                    staged += 1
                except Exception:
                    pass
            return (f"[+] Generated inert advisories for {staged}/{len(weaknesses)} "
                    "open weakness(es). Host changes require the vetted typed plan.")

        self._run_async(do)

    # ── blast radius + collision view ────────────────────────────────────────
    def _prov(self):
        """Find the Provenance Graph module by capability (name-independent)."""
        for m in self.manager.modules.values():
            if hasattr(m, "ancestry") and hasattr(m, "subtree"):
                return m
        return None

    def _open_blast(self) -> None:
        ev = self._selected_event()
        pid = None
        if ev is not None:
            d = getattr(ev, "details", None) or {}
            for k in ("pid", "process_id", "target_pid"):
                if d.get(k):
                    try:
                        pid = int(d[k])
                        break
                    except (TypeError, ValueError):
                        pass
        if pid is None:
            self.status_lbl.setText("Select a threat that carries a PID to map its blast radius.")
            return
        prov = self._prov()
        if prov is None:
            self.status_lbl.setText("[!] Provenance Graph module is not available.")
            return
        _show_nonmodal(BlastRadiusDialog(prov, pid, self))

    def _open_collision(self) -> None:
        _show_nonmodal(CollisionView(self))


# ── Blast-radius provenance tree ─────────────────────────────────────────────
_MAX_VISIBLE_FAMILY_NODES = 500


def _bounded_provenance_nodes(value, limit: int) -> tuple[list[dict], bool]:
    """Snapshot an arbitrary provenance result without flooding Qt with rows."""
    if value is None:
        return [], False
    if isinstance(value, dict):
        values = iter((value,))
    else:
        try:
            values = iter(value)
        except TypeError:
            values = iter((value,))

    nodes: list[dict] = []
    truncated = False
    for raw in values:
        if len(nodes) >= limit:
            truncated = True
            break
        if isinstance(raw, dict):
            # Detach from the live graph so a concurrent retention pass cannot
            # mutate a row while Qt is rendering it.
            node = dict(raw)
            meta = node.get("meta")
            if isinstance(meta, dict):
                node["meta"] = dict(meta)
        else:
            node = {"id": str(raw), "kind": "unknown", "label": str(raw), "meta": {}}
        nodes.append(node)
    return nodes, truncated


def build_blast_tree(prov, target_pid: int) -> dict:
    """Core data logic for a PID blast radius (blueprint contract):
    {'origin': <ancestry, root-cause chain>, 'blast_radius': <subtree spawned>}.
    Both are lists of provenance node dicts ({id, kind, label, ts, meta}).
    The GUI snapshot is bounded because constructing thousands of native tree
    items synchronously can exhaust or crash the Windows Qt paint path.
    """
    pid = int(target_pid)
    if pid <= 0:
        raise ValueError("PID must be greater than zero")
    origin, origin_truncated = _bounded_provenance_nodes(
        prov.ancestry(pid), _MAX_VISIBLE_FAMILY_NODES
    )
    blast, blast_truncated = _bounded_provenance_nodes(
        prov.subtree(pid), _MAX_VISIBLE_FAMILY_NODES
    )
    return {
        "origin": origin,
        "blast_radius": blast,
        "origin_truncated": origin_truncated,
        "blast_radius_truncated": blast_truncated,
    }


class BlastRadiusDialog(QDialog):
    """Renders build_blast_tree(pid) as a hierarchical tree: the upstream origin
    chain that led to the process, and the downstream blast radius it spawned
    (child processes, files written, network connections opened)."""

    def __init__(self, prov, pid: int, parent=None) -> None:
        super().__init__(parent)
        self.prov, self.pid = prov, pid
        self.setWindowTitle(f"Blast radius — PID {pid}")
        self.setMinimumSize(680, 560)
        if parent:
            self.setStyleSheet(parent.styleSheet())
        from PySide6.QtWidgets import QTreeWidget, QTreeWidgetItem
        self._QTreeWidgetItem = QTreeWidgetItem
        root = QVBoxLayout(self)
        head = QLabel(f"Blast radius — PID {pid}")
        head.setObjectName("PageTitle")
        root.addWidget(head)
        self.summary = QLabel("")
        self.summary.setStyleSheet("color:#9aa4b2;")
        root.addWidget(self.summary)

        self.tree = QTreeWidget()
        self.tree.setHeaderLabels(["Node", "Kind", "Detail"])
        self.tree.setColumnWidth(0, 300)
        self.tree.setUniformRowHeights(True)
        root.addWidget(self.tree)

        row = QHBoxLayout()
        refresh = QPushButton("Refresh")
        refresh.clicked.connect(self._refresh)
        close = QPushButton("Close")
        close.clicked.connect(self.close)
        row.addStretch(1)
        row.addWidget(refresh)
        row.addWidget(close)
        root.addLayout(row)
        self._refresh()

    def _node_item(self, node: dict):
        label = node.get("label", node.get("id", "?"))
        kind = node.get("kind", "")
        meta = node.get("meta") or {}
        if isinstance(meta, dict):
            detail = ", ".join(f"{k}={v}" for k, v in meta.items())
        else:
            detail = str(meta)
        if not detail:
            detail = node.get("id", "")
        detail = str(detail)[:4096]
        it = self._QTreeWidgetItem([str(label), str(kind), str(detail)])
        colour = {"file": "#f59e0b", "net": "#38bdf8"}.get(str(kind).lower(), "#e5e7eb")
        it.setForeground(0, QColor(colour))
        return it

    def _refresh(self) -> None:
        self.tree.clear()
        Item = self._QTreeWidgetItem
        try:
            tree = build_blast_tree(self.prov, self.pid)
            origin, blast = tree["origin"], tree["blast_radius"]
        except Exception as exc:
            message = f"Process family tree unavailable: {str(exc)[:500]}"
            self.tree.addTopLevelItem(
                Item([message, "Error", "No application crash occurred."])
            )
            self.summary.setText(message)
            return
        origin_root = Item([f"Origin — how PID {self.pid} came to exist", "", f"{len(origin)} node(s)"])
        for n in origin:
            origin_root.addChild(self._node_item(n))
        blast_root = Item([f"Blast radius — what PID {self.pid} spawned/touched", "",
                           f"{len(blast)} node(s)"])
        for n in blast:
            blast_root.addChild(self._node_item(n))
        self.tree.addTopLevelItem(origin_root)
        self.tree.addTopLevelItem(blast_root)
        origin_root.setExpanded(True)
        blast_root.setExpanded(True)
        clipped = []
        if tree.get("origin_truncated"):
            clipped.append(f"origin limited to {_MAX_VISIBLE_FAMILY_NODES}")
        if tree.get("blast_radius_truncated"):
            clipped.append(f"descendants limited to {_MAX_VISIBLE_FAMILY_NODES}")
        suffix = f" Display bounded: {', '.join(clipped)}." if clipped else ""
        if not origin and not blast:
            self.summary.setText(
                f"No recorded parents, children, files, or connections for PID {self.pid}."
                + suffix
            )
        else:
            self.summary.setText(
                f"{len(origin)} ancestor node(s) upstream, "
                f"{len(blast)} node(s) in the downstream blast radius." + suffix
            )


# ── Shark-vs-Shield collision view ───────────────────────────────────────────
# Map the module that caught a footprint to its hardening ring.
_RING_OF_MODULE = {
    "file integrity monitor": "Ring 1 · Driver/File Shield",
    "process monitor": "Ring 1 · Driver/File Shield",
    "upstream threat intel sync": "Ring 1 · Driver-Intel",
    "api patch / anti-blinding detector": "Ring 2 · In-Memory Integrity",
    "indirect syscall bridge": "Ring 2 · In-Memory Integrity",
    "telemetry canary drill": "Ring 3 · Runtime Vitality",
    "etw core listener": "Ring 3 · Runtime Vitality",
    "anti-suspension heartbeat": "Ring 3 · Runtime Vitality",
    "posture hardening": "Ring 4 · Posture Evolution",
    "active response soar": "Ring 4 · Posture Evolution",
    "soar automation": "Ring 4 · Posture Evolution",
    "yara scanner": "Ring 1 · Driver/File Shield",
}


def _ring_for(module_name: str) -> str:
    return _RING_OF_MODULE.get(str(module_name or "").lower().strip(), "—")


class CollisionView(QDialog):
    """Shark-vs-Shield collision view: reads the latest red-team After-Action
    Report and shows, per simulated technique, whether a defensive ring caught
    it and which one — the 'which ring of the circle caught the footprint' view."""

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self.setWindowTitle("Shark vs Shield — collision view")
        self.setMinimumSize(880, 560)
        if parent:
            self.setStyleSheet(parent.styleSheet())
        root = QVBoxLayout(self)
        head = QLabel("Shark vs Shield — collision view")
        head.setObjectName("PageTitle")
        root.addWidget(head)
        self.summary = QLabel("")
        self.summary.setStyleSheet("color:#9aa4b2;")
        self.summary.setWordWrap(True)
        root.addWidget(self.summary)

        self.table = QTableWidget(0, 5)
        self.table.setHorizontalHeaderLabels(
            ["Technique / stage", "Caught?", "Ring", "Detected by", "Latency"])
        self.table.horizontalHeader().setSectionResizeMode(0, QHeaderView.Stretch)
        self.table.verticalHeader().setVisible(False)
        self.table.setEditTriggers(QTableWidget.NoEditTriggers)
        self.table.setAlternatingRowColors(True)
        self.table.cellDoubleClicked.connect(self._on_verdict)   # row → detail + actions
        self._row_verdicts: dict = {}
        root.addWidget(self.table)
        _hint = QLabel("Double-click a technique for full detail + a MITRE ATT&CK link.")
        _hint.setStyleSheet("color:#64748b; font-size:11px;")
        root.addWidget(_hint)

        row = QHBoxLayout()
        refresh = QPushButton("Refresh")
        refresh.clicked.connect(self._refresh)
        close = QPushButton("Close")
        close.clicked.connect(self.close)
        row.addStretch(1)
        row.addWidget(refresh)
        row.addWidget(close)
        root.addLayout(row)
        self._refresh()

    @staticmethod
    def _aar_paths() -> list:
        try:
            from angerona.core.data_paths import data_dir
            repo = data_dir()
        except Exception:
            repo = Path(".")
        # Current reports live at the canonical runtime root. Retain the old
        # diagnostics locations as read-only fallbacks for pre-migration runs.
        return [repo / "redteam_aar.json",
                repo / "shark_aar.json",
                repo / "diagnostics" / "redteam_aar.json",
                repo / "diagnostics" / "shark_aar.json"]

    def _load_verdicts(self) -> tuple:
        for p in self._aar_paths():
            try:
                if p.exists():
                    data = json.loads(p.read_text(encoding="utf-8"))
                    return data.get("verdicts", []), str(p)
            except Exception:
                continue
        return [], ""

    def _refresh(self) -> None:
        verdicts, src = self._load_verdicts()
        self.table.setRowCount(0)
        self._row_verdicts = {}
        caught = 0
        for v in verdicts:
            r = self.table.rowCount()
            self.table.insertRow(r)
            self._row_verdicts[r] = v
            is_caught = bool(v.get("caught"))
            caught += is_caught
            by = v.get("detected_by") or ""
            lat = v.get("detect_latency_s")
            tech = f"{v.get('stage', '')} — {v.get('technique', '')}".strip(" —")
            self.table.setItem(r, 0, QTableWidgetItem(tech))
            c_item = QTableWidgetItem("BLOCKED" if is_caught else "MISSED")
            c_item.setForeground(QColor("#22c55e" if is_caught else "#ef4444"))
            self.table.setItem(r, 1, c_item)
            self.table.setItem(r, 2, QTableWidgetItem(_ring_for(by) if is_caught else "—"))
            self.table.setItem(r, 3, QTableWidgetItem(by))
            self.table.setItem(r, 4, QTableWidgetItem(
                f"{lat:.1f}s" if isinstance(lat, (int, float)) else "—"))
        n = len(verdicts)
        if not n:
            self.summary.setText("No red-team After-Action Report found yet. Run a Shark "
                                 "drill, then reopen this view to see the ring-by-ring collision.")
        else:
            self.summary.setText(f"{caught}/{n} simulated technique(s) intercepted by the shield. "
                                 f"Source: {src}")

    def _on_verdict(self, row: int, _col: int) -> None:
        v = getattr(self, "_row_verdicts", {}).get(row)
        if v:
            self._verdict_detail(v)

    def _verdict_detail(self, v: dict) -> None:
        import re
        import webbrowser
        import json as _json
        from PySide6.QtWidgets import (QDialog, QVBoxLayout, QHBoxLayout, QLabel,
                                       QTextEdit, QPushButton, QApplication)
        tech = f"{v.get('stage', '')} — {v.get('technique', '')}".strip(" —")
        caught = bool(v.get("caught"))
        m = re.search(r"\bT\d{4}(?:\.\d{3})?\b", _json.dumps(v))
        tid = m.group(0) if m else ""

        dlg = QDialog(self); dlg.setWindowTitle(f"Collision detail — {tech or 'technique'}")
        dlg.resize(640, 480)
        try:
            dlg.setStyleSheet(self.styleSheet())
        except Exception:
            pass
        lay = QVBoxLayout(dlg)
        colour = "#22c55e" if caught else "#ef4444"
        status = "BLOCKED by the shield" if caught else "MISSED — not intercepted"
        lay.addWidget(QLabel(f"<b>{tech or 'Technique'}</b><br>Result: "
                             f"<b style='color:{colour}'>{status}</b>"))
        det = QTextEdit(); det.setReadOnly(True)
        det.setPlainText("\n".join(f"{k}: {val}" for k, val in v.items()))
        lay.addWidget(det)

        rowb = QHBoxLayout()
        if tid:
            base = tid.split(".")[0]
            url = (f"https://attack.mitre.org/techniques/{base}/{tid.split('.')[1]}/"
                   if "." in tid else f"https://attack.mitre.org/techniques/{tid}/")
            b_mitre = QPushButton(f"MITRE ATT&CK ({tid})")
            b_mitre.clicked.connect(lambda: webbrowser.open(url))
            rowb.addWidget(b_mitre)
        b_copy = QPushButton("Copy details")
        b_copy.clicked.connect(lambda: QApplication.clipboard().setText(det.toPlainText()))
        rowb.addWidget(b_copy)
        b_close = QPushButton("Close"); b_close.clicked.connect(dlg.close)
        rowb.addWidget(b_close)
        lay.addLayout(rowb)
        _show_nonmodal(dlg)


# ── Red Team Simulation config (unified Shark + APT, difficulty/target/custom) ─
class CustomTechniqueStore:
    """Tiny JSON-backed library of user-defined benign techniques (name + payload).
    Persisted so saved techniques survive restarts and can be re-used, edited, or
    deleted. Payload is only ever written as an inert marker at run time."""

    def __init__(self, path) -> None:
        self.path = Path(path)
        self._items = self._load()

    def _load(self) -> list:
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
            return [d for d in data if isinstance(d, dict) and d.get("name")]
        except Exception:
            return []

    def save(self) -> None:
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            self.path.write_text(json.dumps(self._items, indent=2), encoding="utf-8")
        except Exception:
            pass

    def names(self) -> list:
        return [i["name"] for i in self._items]

    def get(self, name: str):
        return next((i for i in self._items if i["name"] == name), None)

    def upsert(self, name: str, payload: str) -> None:
        it = self.get(name)
        if it:
            it["payload"] = payload
        else:
            self._items.append({"name": name, "payload": payload})
        self.save()

    def delete(self, name: str) -> None:
        self._items = [i for i in self._items if i["name"] != name]
        self.save()


class RedTeamSimulationDialog(QDialog):
    """Configure one Red Team Simulation: which scenarios (Shark / APT Red-Team),
    difficulty (recursion depth), target directory, and an OPTIONAL custom benign
    technique. The custom text is written verbatim to an INERT marker file — it is
    never executed, interpreted, or run. This is detection testing, not a payload
    runner."""

    _COMPLEXITY = {"Low (1 phase)": 1, "Medium (2 phases)": 2, "High (3 phases)": 3}

    def __init__(self, parent=None, default_target: str = "", store_path=None) -> None:
        super().__init__(parent)
        self.setWindowTitle("Run Red Team Simulation")
        self.setMinimumSize(680, 760)
        if parent:
            self.setStyleSheet(parent.styleSheet())
        self._cfg = None
        if store_path is None:
            from angerona.core.data_paths import data_dir
            store_path = data_dir() / "custom_techniques.json"
        self.store = CustomTechniqueStore(store_path)
        root = QVBoxLayout(self)
        head = QLabel("Run Red Team Simulation")
        head.setObjectName("PageTitle")
        root.addWidget(head)
        intro = QLabel("Unannounced, non-destructive adversary simulation against THIS instance. "
                       "Every technique is a benign, reversible marker — no real exploit, secret, "
                       "driver, or persistence is ever executed or touched.")
        intro.setWordWrap(True)
        intro.setStyleSheet("color:#9aa4b2;")
        root.addWidget(intro)

        root.addWidget(_section("Scenarios"))
        self.cb_shark = QCheckBox("Shark — lure drops, discovery, BYOVD driver-drop, exfil markers")
        self.cb_shark.setChecked(True)
        self.cb_apt = QCheckBox("APT Red-Team — credential-access, WMI persistence, defense-evasion markers")
        self.cb_apt.setChecked(True)
        root.addWidget(self.cb_shark)
        root.addWidget(self.cb_apt)

        root.addWidget(_section("Difficulty / depth"))
        drow = QHBoxLayout()
        drow.addWidget(QLabel("Complexity:"))
        self.complexity = QComboBox()
        self.complexity.addItems(list(self._COMPLEXITY.keys()))
        self.complexity.setCurrentText("Medium (2 phases)")
        drow.addWidget(self.complexity)
        drow.addStretch(1)
        root.addLayout(drow)
        hint = QLabel("Higher complexity runs more recursive phases (recon → escalate → persist), "
                      "each pass chaining deeper — a longer test that makes richer defense logs.")
        hint.setWordWrap(True)
        hint.setStyleSheet("color:#6b7280; font-size:11px;")
        root.addWidget(hint)

        root.addWidget(_section("Target"))
        trow = QHBoxLayout()
        trow.addWidget(QLabel("Marker directory:"))
        self.target = QLineEdit(default_target)
        trow.addWidget(self.target)
        root.addLayout(trow)
        thint = QLabel("Where benign marker files are written. A File-Integrity-Monitor-watched "
                       "path makes the test most visible; leave as-is for the default.")
        thint.setWordWrap(True)
        thint.setStyleSheet("color:#6b7280; font-size:11px;")
        root.addWidget(thint)

        root.addWidget(_section("Custom techniques — your saved library (scroll · click to edit)"))
        from PySide6.QtWidgets import QListWidget
        clib = QHBoxLayout()
        self.custom_list = QListWidget()
        self.custom_list.setMaximumHeight(120)
        self.custom_list.itemClicked.connect(self._on_custom_select)
        clib.addWidget(self.custom_list, 1)
        libbtns = QVBoxLayout()
        b_new = QPushButton("New")
        b_new.clicked.connect(self._new_custom)
        b_save = QPushButton("Save / Update")
        b_save.clicked.connect(self._save_custom)
        b_del = QPushButton("Delete")
        b_del.clicked.connect(self._delete_custom)
        for b in (b_new, b_save, b_del):
            libbtns.addWidget(b)
        libbtns.addStretch(1)
        clib.addLayout(libbtns)
        root.addLayout(clib)

        self.custom_name = QLineEdit()
        self.custom_name.setPlaceholderText("Technique name, e.g. 'my-detection-test'")
        root.addWidget(self.custom_name)
        self.custom_payload = QPlainTextEdit()
        self.custom_payload.setPlaceholderText(
            "Paste the content / pattern / snippet you want the defense tested against. "
            "It is written verbatim to an INERT marker file and NEVER executed.")
        self.custom_payload.setMaximumHeight(110)
        root.addWidget(self.custom_payload)
        cwarn = QLabel("⚠ Safety: your text is only written to a file as detection bait — Angerona "
                       "never executes, interprets, or runs it. This tests detection; it is not a "
                       "payload runner. 'Save / Update' keeps it in your library above.")
        cwarn.setWordWrap(True)
        cwarn.setStyleSheet("color:#f59e0b; font-size:11px;")
        root.addWidget(cwarn)
        self._refresh_custom_list()

        brow = QHBoxLayout()
        brow.addStretch(1)
        cancel = QPushButton("Cancel")
        cancel.clicked.connect(self.reject)
        run = QPushButton("▶  Run simulation")
        run.clicked.connect(self._on_run)
        brow.addWidget(cancel)
        brow.addWidget(run)
        root.addLayout(brow)

    # ── custom-technique library CRUD ────────────────────────────────────────
    def _refresh_custom_list(self) -> None:
        self.custom_list.clear()
        for nm in self.store.names():
            self.custom_list.addItem(nm)

    def _on_custom_select(self, item) -> None:
        rec = self.store.get(item.text())
        if rec:
            self.custom_name.setText(rec.get("name", ""))
            self.custom_payload.setPlainText(rec.get("payload", ""))

    def _new_custom(self) -> None:
        self.custom_list.clearSelection()
        self.custom_name.clear()
        self.custom_payload.clear()
        self.custom_name.setFocus()

    def _save_custom(self) -> None:
        name = self.custom_name.text().strip()
        payload = self.custom_payload.toPlainText().strip()
        if not (name and payload):
            return
        self.store.upsert(name, payload)
        self._refresh_custom_list()

    def _delete_custom(self) -> None:
        items = self.custom_list.selectedItems()
        name = items[0].text() if items else self.custom_name.text().strip()
        if name:
            self.store.delete(name)
            self._new_custom()
            self._refresh_custom_list()

    def _on_run(self) -> None:
        name = self.custom_name.text().strip()
        payload = self.custom_payload.toPlainText().strip()
        custom = {"name": name, "payload": payload} if (name and payload) else None
        self._cfg = {
            "complexity": self._COMPLEXITY.get(self.complexity.currentText(), 2),
            "run_shark": self.cb_shark.isChecked(),
            "run_redteam": self.cb_apt.isChecked(),
            "target_dir": self.target.text().strip() or None,
            "custom": custom,
        }
        self.accept()

    def result_config(self) -> dict:
        return self._cfg or {"complexity": 1, "run_shark": False, "run_redteam": False,
                             "target_dir": None, "custom": None}


# ── Modules panel ────────────────────────────────────────────────────────────
def _table_text_tooltip(text: object) -> str:
    """Show complete cell text without interpreting imported markup."""
    return "<qt>" + html.escape(str(text)).replace("\n", "<br>") + "</qt>"


def _summary_column_width(table: QTableWidget, column: int, sample: str, minimum: int,
                          *, measure_content: bool = True) -> int:
    """Include styled cell/header chrome rather than only bare text advances."""
    header = table.horizontalHeader()
    heading = table.horizontalHeaderItem(column)
    label = heading.text().upper() if heading is not None else ""
    width = max(
        minimum,
        table.fontMetrics().horizontalAdvance(sample) + 32,
        header.fontMetrics().horizontalAdvance(label) + 32,
        header.sectionSizeHint(column),
    )
    # Inspect a bounded visible-data sample. This includes check indicators and
    # item padding with the actual delegate/font, without scanning the ledger.
    for row in range(min(8, table.rowCount()) if measure_content else 0):
        index = table.model().index(row, column)
        option = QStyleOptionViewItem()
        option.initFrom(table)
        option.widget = table
        option.font = table.font()
        option.fontMetrics = table.fontMetrics()
        delegate = table.itemDelegateForIndex(index)
        width = max(width, delegate.sizeHint(option, index).width() + 4)
    return width


class _ResponsiveModulesTable(QTableWidget):
    """Keep the summary readable while optional contract columns stay available."""

    _SUMMARY_COLUMNS = (
        (0, "Off", 44), (2, "running 100%", 80), (3, "100%", 72),
        (4, "Category", 110), (5, "protect", 76), (6, "1.14.0", 76),
    )
    _APPEARANCE_EVENTS = (
        QEvent.FontChange, QEvent.StyleChange, QEvent.PaletteChange,
        QEvent.Type.ScreenChangeInternal, QEvent.Type.DevicePixelRatioChange,
    )

    def __init__(self, rows: int, columns: int) -> None:
        super().__init__(rows, columns)
        self._summary_appearance = None
        self._summary_widths = {}
        self._summary_row_height = 0
        self._summary_fit_timer = QTimer(self)
        self._summary_fit_timer.setSingleShot(True)
        self._summary_fit_timer.timeout.connect(self.fit_summary_columns)
        header = self.horizontalHeader()
        header.installEventFilter(self)
        header.sortIndicatorChanged.connect(self._queue_summary_fit)
        self.model().headerDataChanged.connect(self._queue_summary_fit)
        self.model().layoutChanged.connect(self._queue_summary_fit)

    def resizeEvent(self, event) -> None:  # noqa: N802
        super().resizeEvent(event)
        self.fit_summary_columns()

    def viewportEvent(self, event) -> bool:  # noqa: N802
        handled = super().viewportEvent(event)
        if event.type() == QEvent.Resize:
            self.fit_summary_columns()
        return handled

    def event(self, event) -> bool:
        if event.type() in self._APPEARANCE_EVENTS:
            self._summary_appearance = None
            self._queue_summary_fit()
        return super().event(event)

    def eventFilter(self, watched, event) -> bool:  # noqa: N802
        if event.type() in self._APPEARANCE_EVENTS:
            self._summary_appearance = None
            self._queue_summary_fit()
        return super().eventFilter(watched, event)

    def _queue_summary_fit(self, *_args) -> None:
        timer = getattr(self, "_summary_fit_timer", None)
        if timer is not None and not timer.isActive() and not self.signalsBlocked():
            timer.start(0)

    @staticmethod
    def _summary_item_key(item):
        if item is None:
            return None
        return (
            item.text(), item.data(Qt.CheckStateRole), item.data(Qt.FontRole),
            item.data(Qt.SizeHintRole), item.icon().cacheKey(),
        )

    def fit_summary_columns(self) -> None:
        if (not hasattr(self, "_summary_widths") or self.columnCount() != 7
                or getattr(self, "_fitting_columns", False)):
            return
        self._fitting_columns = True
        try:
            self._fit_summary_columns()
        finally:
            self._fitting_columns = False

    def _fit_summary_columns(self) -> None:
        header = self.horizontalHeader()
        appearance = (
            self.font(), header.font(), self.logicalDpiX(), self.logicalDpiY(),
            self.devicePixelRatioF(),
        )
        if appearance != self._summary_appearance:
            self._summary_appearance = appearance
            self._summary_widths.clear()
            self._summary_row_height = max(26, self.fontMetrics().height() + 10)

        sample_rows = range(min(8, self.rowCount()))
        sort_column = header.sortIndicatorSection() if header.isSortIndicatorShown() else -1
        fixed = 0
        for column, sample, minimum in self._SUMMARY_COLUMNS:
            if self.isColumnHidden(column):
                continue
            key = (
                self._summary_item_key(self.horizontalHeaderItem(column)),
                column == sort_column,
                tuple(self._summary_item_key(self.item(row, column)) for row in sample_rows),
            )
            cached = self._summary_widths.get(column)
            if cached is None or key != cached[0]:
                width = _summary_column_width(self, column, sample, minimum)
                cached = self._summary_widths[column] = (key, width)
            width = min(header.maximumSectionSize(), max(header.minimumSectionSize(), cached[1]))
            if self.columnWidth(column) != width:
                self.setColumnWidth(column, width)
            fixed += width
        if not self.isColumnHidden(1):
            minimum_name = 160 if not self.isColumnHidden(4) else 100
            width = min(header.maximumSectionSize(), max(
                header.minimumSectionSize(), minimum_name, self.viewport().width() - fixed,
            ))
            if self.columnWidth(1) != width:
                self.setColumnWidth(1, width)
        vertical = self.verticalHeader()
        row_height = min(vertical.maximumSectionSize(), max(
            vertical.minimumSectionSize(), self._summary_row_height,
        ))
        if vertical.defaultSectionSize() != row_height:
            vertical.setDefaultSectionSize(row_height)


class _ModuleNameTableItem(QTableWidgetItem):
    """Keep decorative category avatars out of module-name ordering."""

    def __lt__(self, other) -> bool:
        return str(self.data(Qt.UserRole)).casefold() < str(other.data(Qt.UserRole)).casefold()


class ModulesPanel(_MinimizableDashboardFrame):
    def __init__(self, manager, bus) -> None:
        super().__init__()
        self.setObjectName("Panel")
        self.manager = manager
        self.bus = bus
        lay = QVBoxLayout(self)
        lay.setContentsMargins(10, 8, 10, 8)
        lay.setSpacing(6)
        self._title = _ClickableSection(
            "Modules",
            "Open the expanded live status matrix for every defensive module.",
        )
        self._title.clicked.connect(self._open_overview)
        title_row = QHBoxLayout()
        title_row.addWidget(self._title, 1)
        self._review_button = QPushButton("Review 0")
        self._review_button.setCheckable(True)
        self._review_button.setStyleSheet("padding-left: 4px; padding-right: 4px;")
        self._review_button.toggled.connect(self._filter_attention)
        title_row.addWidget(self._review_button)
        self._columns_button = QPushButton("Columns")
        self._columns_button.setStyleSheet("padding-left: 4px; padding-right: 4px;")
        self._columns_button.setCheckable(True)
        self._columns_button.setToolTip(
            "Show category, capability mode and implementation version. "
            "Select a module or press Enter for its complete contract and evidence."
        )
        self._columns_button.toggled.connect(self._toggle_contract_columns)
        title_row.addWidget(self._columns_button)
        self._init_minimizer("Modules")
        title_row.addWidget(self._minimize_button)
        lay.addLayout(title_row)
        self._body = QWidget()
        body = QVBoxLayout(self._body)
        body.setContentsMargins(0, 0, 0, 0)
        body.setSpacing(6)
        lay.addWidget(self._body, 1)

        self._filters_row = QWidget()
        sort_row = QHBoxLayout(self._filters_row)
        sort_row.setContentsMargins(0, 0, 0, 0)
        sort_row.addWidget(QLabel("Sort by:"))
        self._sort_combo = QComboBox()
        self._sort_combo.addItems(["Name", "On/Off", "Status", "Assurance", "Category"])
        self._sort_combo.currentIndexChanged.connect(self._sort_changed)
        sort_row.addWidget(self._sort_combo)
        self._module_search = QLineEdit()
        self._module_search.setPlaceholderText("Search capabilities…")
        self._module_search.setClearButtonEnabled(True)
        self._module_search.textChanged.connect(lambda *_: self._build())
        self._mode_combo = QComboBox()
        self._mode_combo.addItems(
            ["All modes", "unknown", "observe", "detect", "protect", "respond"]
        )
        self._mode_combo.currentIndexChanged.connect(self._filter_changed)
        sort_row.addWidget(self._mode_combo)
        body.addWidget(self._filters_row)
        self._filters_row.hide()
        search_row = QHBoxLayout()
        search_row.addWidget(self._module_search, 1)
        self._filters_button = QPushButton("Filters")
        self._filters_button.setCheckable(True)
        self._filters_button.toggled.connect(self._filters_row.setVisible)
        search_row.addWidget(self._filters_button)
        body.addLayout(search_row)

        self.table = _ResponsiveModulesTable(0, 7)
        self.table.setHorizontalHeaderLabels(
            ["On", "Module", "Status", "Assurance", "Category", "Mode", "Impl."]
        )
        self.table.horizontalHeader().setSectionResizeMode(QHeaderView.Interactive)
        self.table.horizontalHeader().setMinimumSectionSize(36)
        self.table.setHorizontalScrollMode(QTableWidget.ScrollPerPixel)
        self.table.verticalHeader().setVisible(False)
        self.table.setEditTriggers(QTableWidget.NoEditTriggers)
        self.table.setSelectionBehavior(QTableWidget.SelectRows)
        self.table.setTextElideMode(Qt.ElideRight)
        self.table.setWordWrap(False)
        self.table.setAccessibleDescription(
            "Module summary. Select a name or press Enter for full details; "
            "the On checkbox enables or disables a module. Columns reveals the remaining contract fields."
        )
        self.table.setSortingEnabled(True)
        self.table.sortItems(1, Qt.AscendingOrder)
        self.table.cellClicked.connect(self._on_click)
        self.table.itemChanged.connect(self._on_toggle)
        self.table.horizontalHeader().sortIndicatorChanged.connect(self._update_filter_summary)
        for column in (4, 5, 6):
            self.table.setColumnHidden(column, True)
        self.table.fit_summary_columns()
        for key in (Qt.Key_Return, Qt.Key_Enter):
            shortcut = QShortcut(QKeySequence(key), self.table)
            shortcut.setContext(Qt.WidgetShortcut)
            shortcut.activated.connect(self._open_selected_module)
        body.addWidget(self.table)
        self._rendered_rows = None
        self._projected_rows = {}
        self._refresh_items = []
        self._refresh_rows = {}
        self._refresh_index = 0
        self._refresh_timer = QTimer(self)
        self._refresh_timer.setInterval(1)
        self._refresh_timer.timeout.connect(self._advance_refresh)
        self._build()
        self._update_filter_summary()

    def _toggle_contract_columns(self, expanded: bool) -> None:
        if not hasattr(self, "table"):
            return
        for column in (4, 5, 6):
            self.table.setColumnHidden(column, not expanded)
        self.table.fit_summary_columns()

    def _filter_changed(self, *_args) -> None:
        self._build()
        self._update_filter_summary()

    def _update_filter_summary(self, *_args) -> None:
        if not hasattr(self, "table"):
            return
        mode = self._mode_combo.currentText()
        header = self.table.horizontalHeader()
        column = header.sortIndicatorSection()
        sort = self.table.horizontalHeaderItem(column).text() if column >= 0 else "Module"
        active = mode != "All modes"
        ascending = header.sortIndicatorOrder() == Qt.AscendingOrder
        sorted_summary = column != 1 or not ascending
        summary_label = f"Filters: {mode}" if active else "Filters · sorted" if sorted_summary else "Filters"
        self._filters_button.setText(summary_label)
        direction = "ascending" if ascending else "descending"
        summary = f"Mode: {mode}. Sort: {sort}, {direction}. Expand to change these controls."
        self._filters_button.setToolTip(summary)
        self._filters_button.setAccessibleName("Module filters. " + summary)

    def _open_selected_module(self) -> None:
        row = self.table.currentRow()
        if row >= 0:
            self._on_click(row, 1)

    def _sort_changed(self, *_args) -> None:
        column, order = {
            "Name": (1, Qt.AscendingOrder),
            "On/Off": (0, Qt.DescendingOrder),
            "Status": (2, Qt.AscendingOrder),
            "Assurance": (3, Qt.AscendingOrder),
            "Category": (4, Qt.AscendingOrder),
        }[self._sort_combo.currentText()]
        self.table.sortItems(column, order)

    def _sorted_items(self):
        items = list(self.manager.modules.items())
        query = self._module_search.text().strip().casefold() if hasattr(self, "_module_search") else ""
        mode_filter = self._mode_combo.currentText() if hasattr(self, "_mode_combo") else "All modes"
        if query:
            items = [
                item for item in items
                if query in " ".join(
                    (
                        item[0],
                        str(getattr(item[1], "category", "")),
                        str(_capability_summary(item[1]).get("capability_id", "")),
                    )
                ).casefold()
            ]
        if mode_filter != "All modes":
            items = [
                item for item in items
                if _capability_summary(item[1]).get("mode") == mode_filter
            ]
        # The native header owns presentation ordering. Do not recompute an
        # assurance assessment for sorting and then repeat it to render a row.
        return sorted(items, key=lambda kv: kv[0].lower())

    def _build(self) -> None:
        """Reconcile light table items without recreating every row's widgets.

        Module discovery publishes entries incrementally. The old refresh
        cleared the entire table and installed a checkbox QWidget/layout per
        row at each size change, putting repeated Qt layout work on MainThread.
        Native check states need no child widgets; unchanged rows keep their
        items, selection, and scroll position throughout discovery.
        """
        self._cancel_refresh()
        rows = {
            name: self._project_module_row(name, mod)
            for name, mod in self._sorted_items()
        }
        self._show_projection(rows)

    def _filter_attention(self, _checked: bool) -> None:
        # Reuse the last complete search/mode result. A policy write invalidates
        # that view, in which case reproject in the normal bounded batches.
        if self._rendered_rows is None or any(
            id(self.manager.modules.get(name)) != identity
            for name, (identity, _, _) in self._projected_rows.items()
        ):
            self.refresh_incremental()
        else:
            self._show_projection(self._projected_rows)

    def _show_projection(self, rows) -> None:
        self._projected_rows = rows
        only_issues = self._review_button.isChecked()
        count = sum(review in _ATTENTION_STATES for _, review, _ in rows.values())
        caption = "Show all" if only_issues else f"Review {count}"
        action = "Show all matching modules." if only_issues else "Show only modules needing attention."
        tip = f"{count} of {len(rows)} modules matching the search and mode need attention. {action}"
        if self._review_button.text() != caption:
            self._review_button.setText(caption)
        if self._review_button.toolTip() != tip:
            self._review_button.setToolTip(tip)
            self._review_button.setAccessibleName(tip)
        self._review_button.setEnabled(only_issues or count > 0)
        self._render_rows({name: values for name, (_, review, values) in rows.items()
                           if not only_issues or review in _ATTENTION_STATES})

    def _project_module_row(self, name, mod):
        usage_reader = getattr(self.manager, "module_usage", None)
        health_summary = _live_module_health(mod)
        status, health, health_state = health_summary
        # Production is_enabled() itself calls module_usage(). Reuse one
        # policy snapshot for the checkbox, tooltip, and assurance score.
        # A full table refresh otherwise repeats the same availability
        # and optional-policy assessment three times per visible module.
        usage = usage_reader(name) if callable(usage_reader) else None
        enabled = (
            bool(usage.enabled) if usage is not None
            else bool(self.manager.is_enabled(name))
        )
        policy, reason = _module_policy_view(self.manager, mod, usage, enabled=enabled)
        operational = _fast_assurance_operational(mod, health_summary)
        assurance = _module_assurance(self.manager, mod, operational, enabled=enabled)
        contract = _capability_summary(mod)
        display_status = _module_display_status(policy, operational)
        review = _module_review_state(mod, policy, operational, time.monotonic())
        display_color = HEALTH_COLOR.get(health_state, "#e5e7eb")
        status_note = reason
        if review in _ATTENTION_STATES:
            if review in {"overdue", "recovering", "evidence loss"}:
                display_status = review
            elif review == "degraded":
                display_status = f"{status} {health}%"
            if review in {"health unknown", "not running"}:
                display_color = HEALTH_COLOR["failed"]
            elif review == "held" or health_state == "ok":
                display_color = HEALTH_COLOR["degraded"]
            status_note = _module_review_details(mod, review, operational, reason)
            status_note += f"\n{_worker_report(status, health, health_state)}"
        elif policy == "off":
            display_color = HEALTH_COLOR["off"]
            status_note += f"\n{_worker_report(status, health, health_state)}"
        elif review == "starting":
            display_status = "starting"
            display_color = STATUS_COLOR.get("starting", "#9ca3af")
            status_note += "\nWaiting for the first completed cycle."
        else:
            display_status = f"{status} {health}%"
        return id(mod), review, (
            enabled,
            f"{_avatar(mod.category)}  {mod.name}",
            display_status,
            display_color,
            assurance.score, _assurance_tooltip(assurance), mod.category,
            str(contract.get("mode", "legacy")),
            str(contract.get("implementation_version", mod.version)),
            reason,
            status_note,
            getattr(usage, "eligible", True),
        )

    def _render_rows(self, rows) -> None:
        if rows == self._rendered_rows:
            return

        table = self.table
        sorting, updates = table.isSortingEnabled(), table.updatesEnabled()
        blocked = table.blockSignals(True)
        table.setUpdatesEnabled(False)
        table.setSortingEnabled(False)
        try:
            # Remove only departed/filtered modules and any incomplete row
            # left by a prior failed render. Existing named items remain owned
            # by Qt; removing from the end avoids moving a row yet to inspect.
            for row in range(table.rowCount() - 1, -1, -1):
                item = table.item(row, 1)
                if item is None or item.data(Qt.UserRole) not in rows:
                    table.removeRow(row)
            existing = {
                table.item(row, 1).data(Qt.UserRole): row
                for row in range(table.rowCount())
            }
            missing = [name for name in rows if name not in existing]
            offset = table.rowCount()
            if missing:
                # One allocation, rather than insertRow + layout for each
                # discovered module. There are no persistent editor widgets.
                table.setRowCount(offset + len(missing))
                existing.update({name: offset + index for index, name in enumerate(missing)})
            for name, values in rows.items():
                if self._rendered_rows is not None and self._rendered_rows.get(name) == values:
                    continue
                row = existing[name]
                (enabled, title, status, color, score, tooltip, category, mode, version,
                 usage_note, status_note, eligible) = values
                texts = ("On" if enabled else "Off", title, status, f"{score}%", category, mode, version)
                for column, text in enumerate(texts):
                    item = table.item(row, column)
                    if item is None:
                        if column == 3:
                            item = _PercentTableItem(score)
                        elif column == 1:
                            item = _ModuleNameTableItem(text)
                        else:
                            item = QTableWidgetItem(text)
                        item.setData(Qt.UserRole, name)
                        table.setItem(row, column, item)
                    elif item.text() != text:
                        item.setText(text)
                on_item = table.item(row, 0)
                flags = on_item.flags() & ~(Qt.ItemIsEditable | Qt.ItemIsUserCheckable)
                if eligible:
                    flags |= Qt.ItemIsUserCheckable
                if on_item.flags() != flags:
                    on_item.setFlags(flags)
                check = Qt.Checked if enabled else Qt.Unchecked
                if on_item.checkState() != check:
                    on_item.setCheckState(check)
                if on_item.toolTip() != usage_note:
                    on_item.setToolTip(usage_note)
                for column in (1, 2, 4, 5, 6):
                    value = texts[column]
                    if column == 1:
                        value += f"\nCategory: {category}\nMode: {mode}\nImplementation: {version}"
                    elif column == 2:
                        value += f"\n{status_note}"
                    full_text = _table_text_tooltip(value)
                    if table.item(row, column).toolTip() != full_text:
                        table.item(row, column).setToolTip(full_text)
                status_item = table.item(row, 2)
                if status_item.data(Qt.AccessibleDescriptionRole) != status_note:
                    status_item.setData(Qt.AccessibleDescriptionRole, status_note)
                status_color = QColor(color)
                if status_item.foreground().color() != status_color:
                    status_item.setForeground(status_color)
                assurance_item = table.item(row, 3)
                assurance_item.score = score
                if assurance_item.data(_PERCENT_SORT_ROLE) != score:
                    assurance_item.setData(_PERCENT_SORT_ROLE, score)
                assurance_color = QColor(_assurance_color(score))
                if assurance_item.foreground().color() != assurance_color:
                    assurance_item.setForeground(assurance_color)
                if assurance_item.toolTip() != tooltip:
                    assurance_item.setToolTip(tooltip)
            self._rendered_rows = rows
        except Exception:
            # A half-applied render must not be mistaken for an unchanged
            # snapshot on the next refresh. No partial UI grants authority.
            self._rendered_rows = None
            raise
        finally:
            table.setSortingEnabled(sorting)
            table.setUpdatesEnabled(updates)
            table.blockSignals(blocked)
        table.fit_summary_columns()

    def _cancel_refresh(self) -> None:
        self._refresh_timer.stop()
        self._refresh_items = []
        self._refresh_rows = {}
        self._refresh_index = 0

    def refresh(self) -> None:
        # Explicit requests (filters, inspectors, tests) reconcile immediately.
        self._cancel_refresh()
        self._build()

    def refresh_incremental(self) -> None:
        """Coalesce periodic projection and yield Qt between bounded row batches."""
        if self._refresh_timer.isActive():
            return
        self._refresh_items = self._sorted_items()
        self._refresh_inventory = tuple(
            (name, id(mod)) for name, mod in self.manager.modules.items()
        )
        self._refresh_rows = {}
        self._refresh_index = 0
        self._refresh_timer.start()

    def _advance_refresh(self) -> None:
        deadline = time.monotonic() + 0.004
        try:
            for _ in range(8):
                if self._refresh_index >= len(self._refresh_items):
                    inventory = tuple(
                        (name, id(mod)) for name, mod in self.manager.modules.items()
                    )
                    if inventory != self._refresh_inventory:
                        self._cancel_refresh()
                        self.refresh_incremental()
                        return
                    rows = self._refresh_rows
                    self._cancel_refresh()
                    self._show_projection(rows)
                    return
                name, mod = self._refresh_items[self._refresh_index]
                # Discovery/removal during a batch cannot publish departed rows.
                if self.manager.modules.get(name) is not mod:
                    self._cancel_refresh()
                    self.refresh_incremental()
                    return
                self._refresh_rows[name] = self._project_module_row(name, mod)
                self._refresh_index += 1
                if time.monotonic() >= deadline:
                    return
        except Exception:
            self._cancel_refresh()
            self._rendered_rows = None

    def closeEvent(self, event) -> None:
        self._cancel_refresh()
        super().closeEvent(event)

    def _on_toggle(self, item: QTableWidgetItem) -> None:
        self._cancel_refresh()
        if item.column() != 0:
            return
        name = item.data(Qt.UserRole)
        if name not in self.manager.modules:
            return
        requested = item.checkState() == Qt.Checked
        try:
            if _module_bulk_start_active(self.manager):
                self.table.setToolTip("Bulk module startup is active; wait for it to finish or close its window to cancel remaining starts.")
            elif hold := _module_selection_hold(self.manager, self.manager.modules[name]):
                self.table.setToolTip(hold)
            elif requested != bool(self.manager.is_enabled(name)):
                self.manager.set_enabled(name, requested)
        except Exception as exc:
            self.table.setToolTip(f"Module toggle failed ({type(exc).__name__}); state refreshed.")
        finally:
            # Platform/policy rejection need not raise. Always restore the
            # manager's state, without a programmatic toggle re-entering it.
            blocked = self.table.blockSignals(True)
            try:
                enabled = bool(self.manager.is_enabled(name))
                item.setCheckState(Qt.Checked if enabled else Qt.Unchecked)
                item.setText("On" if enabled else "Off")
            finally:
                self.table.blockSignals(blocked)
                self._rendered_rows = None

    def _on_click(self, row: int, col: int) -> None:
        if col == 0:                         # checkbox column — don't open inspector
            return
        name_item = self.table.item(row, 1)
        if not name_item:
            return
        mod = self.manager.modules.get(name_item.data(Qt.UserRole))
        if mod:
            if col == 3:
                try:
                    operational = mod.operational_snapshot()
                except Exception:
                    operational = {"status": "snapshot-error", "health": 0}
                assurance = _module_assurance(self.manager, mod, operational)
                _show_nonmodal_from(
                    self.table,
                    lambda: ModuleAssuranceDialog(
                        mod.name, assurance, self.window()
                    ),
                    _assurance_color(assurance.score),
                )
                return
            _show_nonmodal_from(
                self.table,
                lambda: ModuleInspector(
                    self.manager, self.bus, mod, self.window()
                ),
                "#22c55e",
            )

    def _open_overview(self) -> None:
        _show_nonmodal_from(
            self._title,
            lambda: ModulesStatusWindow(
                self.manager, self.bus, self.window()
            ),
            "#22c55e",
        )


# ── Module inspector ─────────────────────────────────────────────────────────
class ModuleHealthEvidenceDialog(QDialog):
    """Read-only explanation and exact source context for degraded health."""

    def __init__(
        self,
        module_name: str,
        evidence: object,
        parent=None,
        *,
        evidence_label: str = "Health",
    ) -> None:
        super().__init__(parent)
        label = str(evidence_label or "Evidence")[:80]
        self.setWindowTitle(f"{str(module_name)[:160]} — {label} evidence")
        self.setMinimumSize(760, 540)
        if parent:
            self.setStyleSheet(parent.styleSheet())
        layout = QVBoxLayout(self)

        record = dict(evidence) if isinstance(evidence, dict) else {}
        reason = str(record.get("reason") or "Degraded health reason is unavailable")[:1000]
        reason_label = QLabel(reason)
        reason_label.setObjectName("moduleHealthEvidenceReason")
        reason_label.setTextFormat(Qt.PlainText)
        reason_label.setWordWrap(True)
        reason_label.setStyleSheet(
            "color:#fecaca; background:#3f1016; border:1px solid #ef4444; "
            "border-radius:6px; padding:10px;"
        )
        layout.addWidget(reason_label)

        state = str(record.get("source_state") or "unavailable")[:80]
        provenance = str(record.get("source_provenance") or "unverified-callsite")[:80]
        relative = record.get("source_path")
        line = record.get("source_line")
        source_sha256 = record.get("source_sha256")
        trusted = _trusted_repository_source(relative)
        trusted_provenance = provenance in {
            "verified-loaded-implementation",
            "verified-loaded-declaration",
        }
        if (
            state == "available"
            and trusted_provenance
            and trusted is not None
        ):
            relative_text = str(relative)
            try:
                line_number = max(1, int(line))
            except (TypeError, ValueError):
                line_number = 1
            location = QLabel(
                f"Verified implementation source: {relative_text}:{line_number}"
            )
            location.setObjectName("moduleHealthEvidenceLocation")
            location.setTextFormat(Qt.PlainText)
            location.setWordWrap(True)
            location.setStyleSheet("color:#93c5fd; font-family:Consolas;")
            layout.addWidget(location)

            source_url = (
                f"{_ANGERONA_REPOSITORY_URL}/blob/main/"
                f"{quote(relative_text, safe='/')}#L{line_number}"
            )
            link = QLabel(
                f'<a href="{source_url}">Open this exact file and line on GitHub</a>'
            )
            link.setObjectName("moduleHealthEvidenceRepositoryLink")
            link.setOpenExternalLinks(True)
            link.setTextInteractionFlags(Qt.TextBrowserInteraction)
            layout.addWidget(link)
        elif state == "untrusted-external":
            unavailable = QLabel(
                "Source path withheld: this in-process callsite was not proven "
                "to be a declared function of the loaded Angerona module."
            )
            unavailable.setObjectName("moduleHealthEvidenceUnavailable")
            unavailable.setWordWrap(True)
            unavailable.setStyleSheet("color:#f59e0b;")
            layout.addWidget(unavailable)
        else:
            unavailable = QLabel(
                "Source unavailable in this packaged or source-less runtime. "
                "No local path has been invented."
            )
            unavailable.setObjectName("moduleHealthEvidenceUnavailable")
            unavailable.setWordWrap(True)
            unavailable.setStyleSheet("color:#f59e0b;")
            layout.addWidget(unavailable)

        self.source_view = QPlainTextEdit()
        self.source_view.setObjectName("moduleHealthEvidenceSource")
        self.source_view.setReadOnly(True)
        self.source_view.setFont(QFont("Consolas", 9))
        self.highlighted_source_line: int | None = None
        self.highlighted_block_index: int | None = None
        if state == "available" and trusted_provenance:
            context, block_index, error = _health_source_context(
                relative, line, source_sha256
            )
        elif state == "untrusted-external":
            context, block_index, error = (
                None,
                None,
                "Source context withheld because this callsite was not proven as "
                "loaded Angerona implementation code.",
            )
        else:
            context, block_index, error = (
                None,
                None,
                "Source context is unavailable in this packaged or source-less runtime.",
            )
        if (
            state == "available"
            and trusted_provenance
            and context is not None
            and block_index is not None
        ):
            self.source_view.setPlainText(context)
            block = self.source_view.document().findBlockByNumber(block_index)
            cursor = QTextCursor(block)
            selection = QTextEdit.ExtraSelection()
            selection.cursor = cursor
            selection.format.setBackground(QColor("#991b1b"))
            selection.format.setForeground(QColor("#fff7ed"))
            selection.format.setProperty(QTextFormat.FullWidthSelection, True)
            self.source_view.setExtraSelections([selection])
            self.source_view.setTextCursor(cursor)
            self.source_view.centerCursor()
            self.highlighted_source_line = int(line)
            self.highlighted_block_index = block_index
        else:
            self.source_view.setPlainText(error or "Source context is unavailable.")
        layout.addWidget(self.source_view, 1)

        close = QPushButton("Close")
        close.clicked.connect(self.close)
        layout.addWidget(close)


class ModuleAssuranceDialog(QDialog):
    """Explain a capability's weakest-dimension assurance and every deduction."""

    def __init__(self, module_name: str, assurance: object, parent=None) -> None:
        super().__init__(parent)
        self.setWindowTitle(f"{str(module_name)[:160]} — Capability assurance")
        self.setMinimumSize(940, 650)
        if parent:
            self.setStyleSheet(parent.styleSheet())
        layout = QVBoxLayout(self)
        if hasattr(assurance, "as_dict"):
            record = assurance.as_dict()
        elif isinstance(assurance, dict):
            record = dict(assurance)
        else:
            record = {}
        score = max(0, min(100, int(record.get("score", 0) or 0)))
        self.assurance_record = record
        self.reasons = [
            dict(item) for item in record.get("reasons", ()) if isinstance(item, dict)
        ]

        summary = QLabel(
            f"Assurance: {score}% · {record.get('interpretation', '')}"
        )
        summary.setObjectName("moduleAssuranceSummary")
        summary.setTextFormat(Qt.PlainText)
        summary.setWordWrap(True)
        summary.setStyleSheet(
            f"color:{_assurance_color(score)}; background:#111827; "
            "border:1px solid #334155; border-radius:6px; padding:10px;"
        )
        layout.addWidget(summary)

        explanation = QLabel(
            "The overall value is the lowest dimension, never an average. A high value "
            "does not prove exploit immunity; it means the listed implementation, host, "
            "runtime, continuity, and verification evidence currently has no shown deduction."
        )
        explanation.setWordWrap(True)
        explanation.setStyleSheet("color:#cbd5e1;")
        layout.addWidget(explanation)

        layout.addWidget(_section("Scored dimensions — click any row for its meaning"))
        self.dimension_table = QTableWidget(0, 4)
        self.dimension_table.setHorizontalHeaderLabels(
            ["Dimension", "Score", "State", "What was measured"]
        )
        self.dimension_table.horizontalHeader().setSectionResizeMode(3, QHeaderView.Stretch)
        self.dimension_table.verticalHeader().setVisible(False)
        self.dimension_table.setEditTriggers(QTableWidget.NoEditTriggers)
        self.dimension_table.setSelectionBehavior(QTableWidget.SelectRows)
        self.dimension_table.setSortingEnabled(True)
        for dimension in record.get("dimensions", ()):
            if not isinstance(dimension, dict):
                continue
            row = self.dimension_table.rowCount()
            self.dimension_table.insertRow(row)
            label = QTableWidgetItem(str(dimension.get("label", "Unknown")))
            label.setData(Qt.UserRole, dict(dimension))
            self.dimension_table.setItem(row, 0, label)
            dim_score = max(0, min(100, int(dimension.get("score", 0) or 0)))
            score_item = _PercentTableItem(dim_score)
            score_item.setForeground(QColor(_assurance_color(dim_score)))
            self.dimension_table.setItem(row, 1, score_item)
            self.dimension_table.setItem(
                row, 2, QTableWidgetItem(str(dimension.get("state", "unknown")))
            )
            self.dimension_table.setItem(
                row, 3, QTableWidgetItem(str(dimension.get("explanation", "")))
            )
        self.dimension_table.cellClicked.connect(self._show_dimension)
        self.dimension_table.setFixedHeight(190)
        layout.addWidget(self.dimension_table)

        self.dimension_detail = QLabel(
            "Select a dimension to display its exact definition and current state."
        )
        self.dimension_detail.setObjectName("moduleAssuranceDimensionDetail")
        self.dimension_detail.setTextFormat(Qt.PlainText)
        self.dimension_detail.setWordWrap(True)
        self.dimension_detail.setStyleSheet(
            "color:#bfdbfe; background:#0f172a; border:1px solid #1e3a8a; padding:8px;"
        )
        layout.addWidget(self.dimension_detail)

        layout.addWidget(
            _section("Every deduction — click a row for exact path, line, and red source context")
        )
        self.reason_table = QTableWidget(0, 4)
        self.reason_table.setHorizontalHeaderLabels(
            ["Dimension", "Score", "Why less than 100%", "Source"]
        )
        self.reason_table.horizontalHeader().setSectionResizeMode(2, QHeaderView.Stretch)
        self.reason_table.horizontalHeader().setSectionResizeMode(3, QHeaderView.Stretch)
        self.reason_table.verticalHeader().setVisible(False)
        self.reason_table.setEditTriggers(QTableWidget.NoEditTriggers)
        self.reason_table.setSelectionBehavior(QTableWidget.SelectRows)
        self.reason_table.setSortingEnabled(True)
        for reason in self.reasons:
            row = self.reason_table.rowCount()
            self.reason_table.insertRow(row)
            dimension_item = QTableWidgetItem(str(reason.get("dimension", "unknown")))
            dimension_item.setData(Qt.UserRole, reason)
            self.reason_table.setItem(row, 0, dimension_item)
            reason_score = max(
                0, min(100, int(reason.get("dimension_score", score) or 0))
            )
            score_item = _PercentTableItem(reason_score)
            score_item.setForeground(QColor(_assurance_color(reason_score)))
            self.reason_table.setItem(row, 1, score_item)
            why = QTableWidgetItem(str(reason.get("reason", "Reason unavailable")))
            why.setToolTip(str(reason.get("remediation", "")))
            self.reason_table.setItem(row, 2, why)
            path = reason.get("source_path")
            line = reason.get("source_line")
            source = f"{path}:{line}" if path and line else "source unavailable"
            self.reason_table.setItem(row, 3, QTableWidgetItem(source))
        if not self.reasons:
            self.reason_table.insertRow(0)
            none = QTableWidgetItem("No deductions")
            none.setData(Qt.UserRole, None)
            self.reason_table.setItem(0, 0, none)
            self.reason_table.setItem(0, 2, QTableWidgetItem(
                "All five presently observed assurance dimensions score 100%."
            ))
        self.reason_table.cellClicked.connect(self._open_reason)
        layout.addWidget(self.reason_table, 1)

        close = QPushButton("Close")
        close.clicked.connect(self.close)
        layout.addWidget(close)

    def _show_dimension(self, row: int, _column: int) -> None:
        item = self.dimension_table.item(row, 0)
        dimension = item.data(Qt.UserRole) if item is not None else None
        if not isinstance(dimension, dict):
            return
        self.dimension_detail.setText(
            f"{dimension.get('label', 'Dimension')} · "
            f"{dimension.get('score', 0)}% · {dimension.get('state', 'unknown')}\n"
            f"{dimension.get('explanation', '')}"
        )

    def _open_reason(self, row: int, _column: int) -> None:
        item = self.reason_table.item(row, 0)
        reason = item.data(Qt.UserRole) if item is not None else None
        if not isinstance(reason, dict):
            self.dimension_detail.setText(
                "No assurance deduction exists to open for this capability."
            )
            return
        _show_nonmodal_from(
            self.reason_table,
            lambda: ModuleHealthEvidenceDialog(
                self.windowTitle().split(" — ", 1)[0],
                reason,
                self.window(),
                evidence_label="Assurance",
            ),
            "#ef4444",
        )


class ModuleInspector(QDialog):
    _test_done = Signal(object, str)
    _restart_done = Signal(str)

    def __init__(self, manager, bus, module, parent=None) -> None:
        super().__init__(parent)
        self.manager, self.bus, self.module = manager, bus, module
        self._accept_async_results = True
        self._test_worker: threading.Thread | None = None
        self._test_generation = None
        self._test_result_pending = None
        self._restart_generation = None
        from angerona.gui.action_progress import ActionActivities
        self._test_activities = ActionActivities(self)
        self._test_activity = None
        self._cached_bus_revision: int | None = None
        self._cached_bus_events: list = []
        self._feed_fingerprint: tuple | None = None
        self._history_fingerprint: tuple | None = None
        self._health_evidence_fingerprint: tuple | None = None
        self._assurance_fingerprint: tuple | None = None
        self._current_assurance = None
        self.setWindowTitle(f"Module — {module.name}")
        self.setMinimumSize(660, 560)
        if parent:
            self.setStyleSheet(parent.styleSheet())
        root = QVBoxLayout(self)

        root.addWidget(FuturisticHeader(
            f"{module.name} · Module Inspector",
            f"{module.category} · v{module.version} · live controls, events, health, and dependencies",
            "#38bdf8",
            self,
        ))

        tabs = QTabWidget()
        tabs.addTab(self._overview_tab(),  "Overview")
        tabs.addTab(self._assurance_tab(), "Assurance")
        tabs.addTab(self._contract_tab(),  "Contract v12")
        tabs.addTab(self._perf_tab(),      "⚡ Performance")
        tabs.addTab(self._history_tab(),   "📋 History")
        tabs.addTab(self._deps_tab(),      "🔗 Dependencies")
        if self._is_ai():
            tabs.addTab(self._api_keys_tab(), "API Keys")
            tabs.addTab(self._help_tab(), "Help")
        from angerona.gui.context_info import (
            attach_context_info,
            module_info_topic,
        )
        self._context_info = attach_context_info(
            tabs,
            "module",
            resolver=lambda label: module_info_topic(self.module, label),
        )
        root.addWidget(tabs)
        self._test_done.connect(self._apply_test_result)
        self._restart_done.connect(self._restart_finished)

        self._timer = QTimer(self)
        self._timer.timeout.connect(self._refresh)
        self._timer.start(2000)   # 2 s is sufficient; 1 s was unnecessary CPU churn
        self._refresh()

    def _is_ai(self) -> bool:
        m = self.module
        return m.category == "AI" or "AI" in m.name or "Cloud" in m.name

    # ── Tabs ─────────────────────────────────────────────────────────────────
    def _overview_tab(self) -> QWidget:
        w = QWidget(); lay = QVBoxLayout(w)
        desc = QLabel(str(self.module.description)[:4096]); desc.setWordWrap(True)
        desc.setTextFormat(Qt.PlainText)
        desc.setStyleSheet("color:#cbd5e1;"); lay.addWidget(desc)
        self.status_lbl = QLabel(""); self.status_lbl.setTextFormat(Qt.PlainText)
        self.status_lbl.setWordWrap(True)
        lay.addWidget(self.status_lbl)
        self.policy_lbl = QLabel(""); self.policy_lbl.setTextFormat(Qt.PlainText)
        self.policy_lbl.setWordWrap(True)
        lay.addWidget(self.policy_lbl)
        self.health_evidence_btn = QPushButton("")
        self.health_evidence_btn.setObjectName("ModuleHealthEvidenceButton")
        self.health_evidence_btn.setToolTip(
            "Open the exact reason, trusted local source path, and highlighted callsite."
        )
        self.health_evidence_btn.clicked.connect(self._open_health_evidence)
        self.health_evidence_btn.hide()
        lay.addWidget(self.health_evidence_btn)
        self.assurance_btn = QPushButton("Inspect capability assurance…")
        self.assurance_btn.setObjectName("ModuleAssuranceButton")
        self.assurance_btn.setToolTip(
            "Explain every scored dimension and open exact red-highlighted source evidence."
        )
        self.assurance_btn.clicked.connect(self._open_assurance)
        lay.addWidget(self.assurance_btn)
        self.error_lbl = QLabel(""); self.error_lbl.setWordWrap(True)
        self.error_lbl.setTextFormat(Qt.PlainText)
        self.error_lbl.setStyleSheet("color:#ef4444;"); lay.addWidget(self.error_lbl)
        controls = QHBoxLayout()
        self.toggle_btn = QPushButton(); self.toggle_btn.clicked.connect(self._toggle)
        self.restart_btn = QPushButton("Restart module"); self.restart_btn.clicked.connect(self._restart)
        self.toggle_btn.setAutoDefault(False)
        self.restart_btn.setAutoDefault(False)
        self.selftest_btn = QPushButton("Run self-test")
        self.selftest_btn.clicked.connect(self._selftest)
        controls.addWidget(self.toggle_btn); controls.addWidget(self.restart_btn)
        controls.addWidget(self.selftest_btn)
        if _source_editing_allowed():
            edit_btn = QPushButton("Open source sandbox")
            edit_btn.setToolTip("Development mode only: stage and test source changes in isolation.")
            edit_btn.clicked.connect(self._open_in_sandbox)
            controls.addWidget(edit_btn)
        controls.addStretch(1)
        lay.addLayout(controls)
        if not _source_editing_allowed():
            protected = QLabel(
                "Protected runtime: live source editing is disabled. Install only reviewed, "
                "signed, staged capability packages."
            )
            protected.setWordWrap(True)
            protected.setStyleSheet("color:#f59e0b; font-size:11px;")
            lay.addWidget(protected)
        self.test_lbl = QLabel(""); self.test_lbl.setWordWrap(True)
        self.test_lbl.setTextFormat(Qt.PlainText); lay.addWidget(self.test_lbl)
        from angerona.gui.action_progress import ActionProgressView
        lay.addWidget(ActionProgressView(self._test_activities, self,
            config=getattr(self.manager, "config", None)))
        lay.addWidget(_section("This module's recent events  —  click a row for full detail + actions"))
        self.feed = QTableWidget(0, 3)
        self.feed.setHorizontalHeaderLabels(["Time", "Severity", "Message"])
        self.feed.horizontalHeader().setSectionResizeMode(2, QHeaderView.Stretch)
        self.feed.verticalHeader().setVisible(False)
        self.feed.setEditTriggers(QTableWidget.NoEditTriggers)
        self.feed.setSelectionBehavior(QTableWidget.SelectRows)
        self.feed.setSortingEnabled(True)
        self.feed.cellClicked.connect(self._on_feed_click)
        lay.addWidget(self.feed)
        return w

    def _assurance_tab(self) -> QWidget:
        """Weakest-dimension score with every line item drillable."""
        w = QWidget(); lay = QVBoxLayout(w)
        lay.addWidget(_section("Capability Assurance Ledger v1"))
        self._assurance_summary = QLabel("")
        self._assurance_summary.setTextFormat(Qt.PlainText)
        self._assurance_summary.setWordWrap(True)
        lay.addWidget(self._assurance_summary)
        caveat = QLabel(
            "This is implementation/runtime assurance, not attack coverage or a guarantee. "
            "The lowest dimension is the score so strong metadata cannot hide a stopped "
            "sensor, evidence loss, or shallow verification."
        )
        caveat.setWordWrap(True)
        caveat.setStyleSheet("color:#94a3b8;")
        lay.addWidget(caveat)
        self._assurance_dimensions = QTableWidget(0, 4)
        self._assurance_dimensions.setHorizontalHeaderLabels(
            ["Dimension", "Score", "State", "Explanation"]
        )
        self._assurance_dimensions.horizontalHeader().setSectionResizeMode(
            3, QHeaderView.Stretch
        )
        self._assurance_dimensions.verticalHeader().setVisible(False)
        self._assurance_dimensions.setEditTriggers(QTableWidget.NoEditTriggers)
        self._assurance_dimensions.setSelectionBehavior(QTableWidget.SelectRows)
        self._assurance_dimensions.setSortingEnabled(True)
        self._assurance_dimensions.cellClicked.connect(
            lambda _row, _column: self._open_assurance()
        )
        lay.addWidget(self._assurance_dimensions, 1)
        self._assurance_open_btn = QPushButton(
            "Open every deduction, file path, GitHub line, and red source highlight"
        )
        self._assurance_open_btn.clicked.connect(self._open_assurance)
        lay.addWidget(self._assurance_open_btn)
        return w

    def _contract_tab(self) -> QWidget:
        """Machine-readable declaration plus live loss/freshness state."""
        w = QWidget(); lay = QVBoxLayout(w)
        lay.addWidget(_section("Capability Contract v12"))
        self._contract_summary = QLabel("")
        self._contract_summary.setWordWrap(True)
        self._contract_summary.setTextFormat(Qt.PlainText)
        lay.addWidget(self._contract_summary)
        self._contract_body = QPlainTextEdit()
        self._contract_body.setReadOnly(True)
        self._contract_body.setFont(QFont("Consolas", 9))
        contract = _capability_contract(self.module)
        self._contract_body.setPlainText(json.dumps(contract, indent=2, sort_keys=True))
        lay.addWidget(self._contract_body, 1)
        copy_btn = QPushButton("Copy contract JSON")
        copy_btn.clicked.connect(
            lambda: QGuiApplication.clipboard().setText(self._contract_body.toPlainText())
        )
        lay.addWidget(copy_btn)
        return w

    # ── Extra tabs ────────────────────────────────────────────────────────────

    def _perf_tab(self) -> QWidget:
        """Real-time performance metrics: throttle, event rates, health trend."""
        w = QWidget(); lay = QVBoxLayout(w)
        lay.addWidget(_section("Module performance (auto-refreshes every 2 s)"))

        grid = QGridLayout(); grid.setColumnStretch(1, 1)
        self._p_throttle = QLabel("—")
        self._p_rate5    = QLabel("—")
        self._p_rate60   = QLabel("—")
        self._p_health   = QLabel("—")
        self._p_thread   = QLabel("—")
        for i, (lbl, val) in enumerate([
            ("Throttle multiplier:", self._p_throttle),
            ("Events (last 5 min):", self._p_rate5),
            ("Events (last 60 min):", self._p_rate60),
            ("Health %:", self._p_health),
            ("Thread status:", self._p_thread),
        ]):
            grid.addWidget(QLabel(lbl), i, 0)
            grid.addWidget(val, i, 1)
        lay.addLayout(grid)

        lay.addWidget(_section("Health trend (last 20 readings)"))
        self._p_trend = QPlainTextEdit()
        self._p_trend.setReadOnly(True)
        self._p_trend.setFixedHeight(80)
        self._p_trend.setFont(QFont("Consolas", 9))
        lay.addWidget(self._p_trend)
        self._health_trend: list[int] = []

        lay.addStretch()
        return w

    def _history_tab(self) -> QWidget:
        """Full scrollable event log for this module (all severities)."""
        w = QWidget(); lay = QVBoxLayout(w)
        lay.addWidget(_section("All events from this module (most recent first)"))

        filt_row = QHBoxLayout()
        filt_row.addWidget(QLabel("Filter:"))
        self._hist_filter = QLineEdit()
        self._hist_filter.setPlaceholderText("keyword (Enter to apply)")
        self._hist_filter.returnPressed.connect(self._refresh_history)
        filt_row.addWidget(self._hist_filter, 1)
        lay.addLayout(filt_row)

        self._hist_table = QTableWidget(0, 3)
        self._hist_table.setHorizontalHeaderLabels(["Time", "Severity", "Message"])
        self._hist_table.horizontalHeader().setSectionResizeMode(2, QHeaderView.Stretch)
        self._hist_table.verticalHeader().setVisible(False)
        self._hist_table.setEditTriggers(QTableWidget.NoEditTriggers)
        self._hist_table.setSelectionBehavior(QTableWidget.SelectRows)
        self._hist_table.setSortingEnabled(True)
        self._hist_table.cellClicked.connect(
            lambda r, _: _show_nonmodal_from(
                self._hist_table,
                lambda: AlertDetailDialog(
                    self._hist_table.item(r, 0).data(Qt.UserRole), self.window()
                ),
                "#38bdf8",
            )
            if self._hist_table.item(r, 0)
            and self._hist_table.item(r, 0).data(Qt.UserRole)
            else None
        )
        lay.addWidget(self._hist_table)
        return w

    def _refresh_history(self, snapshot: list | None = None) -> None:
        kw = self._hist_filter.text().lower()
        source = self.bus.recent(1000) if snapshot is None else snapshot
        events = [e for e in source if e.module == self.module.name]
        if kw:
            events = [e for e in events if kw in e.message.lower()]
        fingerprint = (kw,) + tuple(
            (
                id(event),
                float(getattr(event, "ts", 0.0)),
                int(getattr(event, "severity", Severity.INFO)),
                str(getattr(event, "message", "")),
            )
            for event in events
        )
        if fingerprint == self._history_fingerprint:
            return
        self._history_fingerprint = fingerprint
        header = self._hist_table.horizontalHeader()
        sort_column = header.sortIndicatorSection()
        sort_order = header.sortIndicatorOrder()
        self._hist_table.setSortingEnabled(False)
        self._hist_table.setRowCount(0)
        for e in events:
            r = self._hist_table.rowCount(); self._hist_table.insertRow(r)
            ts_item = QTableWidgetItem(e.time_str)
            ts_item.setData(Qt.UserRole, e)
            self._hist_table.setItem(r, 0, ts_item)
            self._hist_table.setItem(r, 1, _sev_item(e.severity))
            self._hist_table.setItem(r, 2, QTableWidgetItem(e.message))
        self._hist_table.setSortingEnabled(True)
        self._hist_table.sortItems(sort_column, sort_order)

    def _deps_tab(self) -> QWidget:
        """Source file path, Python imports, and config fields used."""
        w = QWidget(); lay = QVBoxLayout(w)
        lay.addWidget(_section("Module source"))

        src_path = self._find_module_src()
        source_label = _repository_relative_source(src_path)
        path_lbl = QLabel(source_label or "(trusted source file not found)")
        path_lbl.setStyleSheet("color:#93c5fd; font-family:Consolas;")
        path_lbl.setWordWrap(True)
        lay.addWidget(path_lbl)

        if src_path and _source_editing_allowed():
            open_btn = QPushButton("Open source sandbox")
            open_btn.clicked.connect(self._open_in_sandbox)
            lay.addWidget(open_btn)

        lay.addWidget(_section("Imports & dependencies"))
        deps_box = QPlainTextEdit()
        deps_box.setReadOnly(True)
        deps_box.setFont(QFont("Consolas", 9))
        deps_box.setPlainText(self._parse_imports(src_path))
        lay.addWidget(deps_box, 1)

        lay.addWidget(_section("Module metadata"))
        meta_box = QPlainTextEdit()
        meta_box.setReadOnly(True)
        meta_box.setFont(QFont("Consolas", 9))
        m = self.module
        meta_lines = [
            f"name          = {m.name}",
            f"category      = {m.category}",
            f"version       = {m.version}",
            f"enabled_by_default = {getattr(m, 'enabled_by_default', '?')}",
            f"MITRE_tags    = {getattr(m, 'mitre_tags', '(none)')}",
            f"description   = {m.description}",
        ]
        meta_box.setPlainText("\n".join(meta_lines))
        meta_box.setFixedHeight(110)
        lay.addWidget(meta_box)
        return w

    def _find_module_src(self) -> str:
        """Locate only a trusted, bounded-checkout source for this module."""
        try:
            import inspect
            candidate = inspect.getfile(type(self.module))
            relative = _repository_relative_source(candidate)
            trusted = _trusted_repository_source(relative)
            return str(trusted) if trusted is not None else ""
        except Exception:
            return ""

    def _parse_imports(self, src_path: str) -> str:
        if not src_path:
            return "(source unavailable)"
        try:
            import ast as _ast
            relative = _repository_relative_source(src_path)
            src, error = _read_trusted_source(relative)
            if src is None:
                return f"(source unavailable: {error})"
            tree = _ast.parse(src)
            lines = []
            for node in _ast.walk(tree):
                if isinstance(node, _ast.Import):
                    for alias in node.names:
                        lines.append(f"import {alias.name}")
                elif isinstance(node, _ast.ImportFrom):
                    names = ", ".join(a.name for a in node.names)
                    lines.append(f"from {node.module or ''} import {names}")
            # De-dup, sort, highlight angerona-internal deps
            seen, out = set(), []
            for ln in sorted(set(lines)):
                if ln not in seen:
                    seen.add(ln)
                    prefix = "  [internal] " if "angerona" in ln else "  "
                    out.append(prefix + ln)
            return "\n".join(out) or "(no imports found)"
        except Exception as exc:
            return f"(parse error: {exc})"

    def _on_feed_click(self, row: int, _col: int) -> None:
        item = self.feed.item(row, 0)
        if item is None:
            return
        event = item.data(Qt.UserRole)
        if event is not None:
            # Module alerts now open the SAME detail window (with Allow/Block/
            # Analyze/Research) as the main Live Alerts feed.
            _show_nonmodal_from(
                self.feed,
                lambda: AlertDetailDialog(event, self.window()),
                _sev_color(event.severity),
            )

    def _api_keys_tab(self) -> QWidget:
        w = QWidget(); lay = QVBoxLayout(w)
        info = QLabel(
            "Provider credentials are managed only in Settings ▸ API Keys. "
            "This read-only view never reveals or duplicates a secret."
        )
        info.setWordWrap(True); lay.addWidget(info)
        from angerona.core.provider_credentials import (
            PROVIDER_CREDENTIALS,
            credential_values,
        )

        for provider in PROVIDER_CREDENTIALS:
            configured = bool(credential_values(provider.provider_id))
            status = QLabel(
                f"{'✓' if configured else '○'}  {provider.label}: "
                f"{'configured' if configured else 'not configured'}"
            )
            status.setStyleSheet(
                "color:#22c55e;" if configured else "color:#94a3b8;"
            )
            lay.addWidget(status)
        open_settings = QPushButton("Open Settings ▸ API Keys")
        open_settings.setObjectName("Primary")
        open_settings.clicked.connect(self._open_api_key_settings)
        lay.addWidget(open_settings)
        lay.addStretch(1)
        return w

    def _open_api_key_settings(self) -> None:
        owner = self.parentWidget()
        while owner is not None:
            show_settings = getattr(owner, "_show_settings", None)
            if callable(show_settings):
                self.close()
                show_settings("API Keys")
                return
            owner = owner.parentWidget()
        QMessageBox.information(
            self,
            "Open API Keys",
            "Open the main Angerona window, then choose Settings ▸ API Keys.",
        )

    def _help_tab(self) -> QWidget:
        w = QWidget(); lay = QVBoxLayout(w)
        intro = QLabel(HELP_TEXT_SHORT); intro.setWordWrap(True)
        intro.setStyleSheet("color:#cbd5e1;"); lay.addWidget(intro)
        btn = QPushButton("Open full instructions"); btn.setObjectName("Primary")
        btn.clicked.connect(self._open_help); lay.addWidget(btn)
        lay.addStretch(1)
        return w

    def _open_help(self) -> None:
        dlg = QDialog(self); dlg.setWindowTitle("Angerona — API Key Setup Help")
        dlg.setMinimumSize(580, 540); dlg.setStyleSheet(self.styleSheet())
        l = QVBoxLayout(dlg)
        body = QPlainTextEdit(); body.setReadOnly(True); body.setPlainText(HELP_TEXT_FULL)
        body.setFont(QFont("Consolas", 10)); l.addWidget(body)
        close = QPushButton("Close"); close.setObjectName("Primary")
        close.clicked.connect(dlg.close); l.addWidget(close)
        _show_nonmodal(dlg)

    def _enabled(self) -> bool:
        return self.manager.is_enabled(self.module.name)

    def _toggle(self) -> None:
        if _module_bulk_start_active(self.manager):
            self.test_lbl.setText("Bulk module startup is active. Wait for it to finish or close its window to cancel remaining starts.")
            return
        hold = _module_selection_hold(self.manager, self.module)
        if hold:
            self.test_lbl.setText(hold)
            return
        self.manager.set_enabled(self.module.name, not self._enabled())
        self._refresh()

    def _restart(self) -> None:
        self.test_lbl.setText(_request_module_restart(
            self.manager, self.module, self._restart_generation, self._restart_done,
        ))

    @Slot(str)
    def _restart_finished(self, message: str) -> None:
        if not self._accept_async_results:
            return
        self.test_lbl.setText(message)
        self._refresh()

    def _open_in_sandbox(self) -> None:
        if not _source_editing_allowed():
            QMessageBox.warning(
                self,
                "Protected runtime",
                "Source editing is available only in explicit unprivileged development mode.",
            )
            return
        try:
            from angerona.gui.sandbox_editor import launch_sandbox_editor
            # Auto-open THIS module's .py so the operator lands straight on its code.
            self._sandbox = launch_sandbox_editor(
                self.manager, self.bus, parent=self.window(),
                preselect=getattr(self.module, "name", None))
        except Exception as exc:
            QMessageBox.warning(self, "Sandbox", f"Could not open the sandbox: {exc}")

    def _current_health_evidence(
        self, operational: dict[str, object] | None = None,
    ) -> dict[str, object] | None:
        """Return evidence derived only from one operational snapshot."""
        if operational is None:
            try:
                operational = self.module.operational_snapshot()
            except Exception:
                operational = {
                    "health": 0,
                    "health_note": "Module operational snapshot is unavailable.",
                    "health_evidence": None,
                }
        try:
            health = max(0, min(100, int(operational.get("health", 0))))
        except (TypeError, ValueError):
            health = 0
        if health >= 100:
            return None
        evidence = operational.get("health_evidence")
        if isinstance(evidence, dict):
            return dict(evidence)
        reason = str(operational.get("health_note") or "").strip()[:1000]
        if not reason:
            reason = f"Module reported {health}% health without a diagnostic reason."
        return {
            "reason": reason,
            "source_state": "unavailable",
            "source_path": None,
            "source_line": None,
            "source_sha256": None,
            "source_provenance": "unavailable",
        }

    def _open_health_evidence(self) -> None:
        evidence = self._current_health_evidence()
        if evidence is None:
            return
        _show_nonmodal_from(
            self.health_evidence_btn,
            lambda: ModuleHealthEvidenceDialog(
                self.module.name, evidence, self.window()
            ),
            "#ef4444",
        )

    def _open_assurance(self) -> None:
        assurance = self._current_assurance
        if assurance is None:
            try:
                operational = self.module.operational_snapshot()
            except Exception:
                operational = {
                    "status": "snapshot-error",
                    "health": 0,
                    "health_note": "Module operational snapshot is unavailable.",
                }
            assurance = _module_assurance(self.manager, self.module, operational)
        _show_nonmodal_from(
            self.assurance_btn,
            lambda: ModuleAssuranceDialog(
                self.module.name, assurance, self.window()
            ),
            _assurance_color(assurance.score),
        )

    def _refresh_assurance(self, operational: dict[str, object]) -> None:
        assurance = _module_assurance(self.manager, self.module, operational)
        fingerprint = (
            assurance.score,
            tuple(
                (item.dimension, item.score, item.state, item.explanation)
                for item in assurance.dimensions
            ),
            tuple(
                (
                    item.code,
                    item.dimension_score,
                    item.reason,
                    item.source_path,
                    item.source_line,
                    item.source_sha256,
                )
                for item in assurance.reasons
            ),
        )
        self._current_assurance = assurance
        if fingerprint == self._assurance_fingerprint:
            return
        self._assurance_fingerprint = fingerprint
        color = _assurance_color(assurance.score)
        reason_count = len(assurance.reasons)
        self.assurance_btn.setText(
            f"Assurance {assurance.score}% — inspect {reason_count} "
            f"deduction{'s' if reason_count != 1 else ''}, paths, and lines"
        )
        self.assurance_btn.setStyleSheet(f"color:{color};")
        self.assurance_btn.setToolTip(_assurance_tooltip(assurance))
        self._assurance_summary.setText(
            f"{assurance.score}% · {reason_count} current deduction"
            f"{'s' if reason_count != 1 else ''}\n{assurance.interpretation}"
        )
        self._assurance_summary.setStyleSheet(f"color:{color};")
        header = self._assurance_dimensions.horizontalHeader()
        sort_column = header.sortIndicatorSection()
        sort_order = header.sortIndicatorOrder()
        self._assurance_dimensions.setSortingEnabled(False)
        self._assurance_dimensions.setRowCount(0)
        for dimension in assurance.dimensions:
            row = self._assurance_dimensions.rowCount()
            self._assurance_dimensions.insertRow(row)
            label = QTableWidgetItem(dimension.label)
            label.setToolTip("Click to open all evidence for this assurance score.")
            self._assurance_dimensions.setItem(row, 0, label)
            score_item = _PercentTableItem(dimension.score)
            score_item.setForeground(QColor(_assurance_color(dimension.score)))
            self._assurance_dimensions.setItem(row, 1, score_item)
            self._assurance_dimensions.setItem(
                row, 2, QTableWidgetItem(dimension.state)
            )
            explanation = QTableWidgetItem(dimension.explanation)
            explanation.setToolTip(dimension.explanation)
            self._assurance_dimensions.setItem(row, 3, explanation)
        self._assurance_dimensions.setSortingEnabled(True)
        self._assurance_dimensions.sortItems(sort_column, sort_order)

    def _selftest(self) -> None:
        from angerona.core.selftest import module_selftest_lock
        if not self._accept_async_results:
            return
        if self._test_worker is not None and self._test_worker.is_alive():
            self.test_lbl.setText("A self-test is already running for this capability.")
            return
        if module_selftest_lock(self.module).locked():
            self.test_lbl.setText("A self-test is still running for this capability. No duplicate was started.")
            return
        self.test_lbl.setText("Testing…")
        self.selftest_btn.setEnabled(False)
        generation = object()
        self._test_generation = generation
        self._test_result_pending = None
        self._test_worker = threading.Thread(
            target=self._run_test,
            args=(generation,),
            name=f"ModuleSelfTest-{self.module.name}",
            daemon=True,
        )
        try:
            self._test_activity = self._test_activities.begin("module-selftest", "Testing " + self.module.name)
            self._test_worker.start()
        except Exception as exc:
            if self._test_activity is not None:
                self._test_activities.finish(self._test_activity)
                self._test_activity = None
            self._test_worker = None
            self.selftest_btn.setEnabled(True)
            self.test_lbl.setText(f"Self-test could not start: {type(exc).__name__}")

    def _run_test(self, generation) -> None:
        try:
            from angerona.core.selftest import run_module_selftest
            config = getattr(self.manager, "config", None)
            timeout = getattr(config, "selftest_timeout_seconds", 30)
            ok, detail = run_module_selftest(self.module, timeout=timeout)
            label = "SKIP" if str(detail).startswith("SKIP:") else "PASS" if ok else "FAIL"
            _emit_if_accepting(
                self,
                "_test_done",
                generation,
                f"{label} — {str(detail)[:4000]}",
            )
        except Exception as exc:
            _emit_if_accepting(
                self,
                "_test_done",
                generation,
                f"FAIL — {str(exc)[:4000]}",
            )

    def _apply_test_result(self, generation, message: str) -> None:
        if self._accept_async_results and generation is self._test_generation:
            self._test_result_pending = str(message)
            self._settle_test_activity()

    def _settle_test_activity(self) -> None:
        if self._test_worker is None or self._test_worker.is_alive() or self._test_activity is None:
            return
        if self._accept_async_results:
            self.test_lbl.setText(self._test_result_pending or "Self-test worker returned without a result; status unavailable.")
            self.selftest_btn.setEnabled(True)
        self._test_activities.finish(self._test_activity)
        self._test_activity = None

    def closeEvent(self, event) -> None:  # noqa: N802 - Qt signature
        self._accept_async_results = False
        self._timer.stop()
        self._test_activities.close()
        super().closeEvent(event)

    def _refresh(self) -> None:
        self._settle_test_activity()
        try:
            operational = self.module.operational_snapshot()
        except Exception:
            operational = {
                "status": "snapshot-error",
                "health": 0,
                "health_state": "failed",
                "health_note": "Module operational snapshot is unavailable.",
                "health_evidence": None,
            }
        health_state = str(operational.get("health_state", "failed"))
        try:
            health_value = max(0, min(100, int(operational.get("health", 0))))
        except (TypeError, ValueError):
            health_value = 0
        health_note = str(operational.get("health_note") or "")[:1000]
        status = str(operational.get("status", "snapshot-error"))[:80]
        policy, reason = _module_policy_view(self.manager, self.module)
        self._restart_generation = operational.get("lifecycle_generation")
        hold = _module_restart_hold(self.manager, self.module, self._restart_generation, (policy, reason))
        self.restart_btn.setEnabled(not hold)
        self.restart_btn.setToolTip(hold)
        color = (HEALTH_COLOR.get(health_state, "#e5e7eb") if policy == "enabled" else
                 HEALTH_COLOR["degraded" if status == "running" or policy == "held" else "off"])
        note = f" · {health_note}" if health_note else ""
        if policy == "enabled" and status == "running" and operational.get("thread_alive") is False:
            color = HEALTH_COLOR["failed"]
            worker = f"Worker — offline · no live thread observed · last reported health {health_value}%{note}"
        else:
            worker = f"Worker — {status} · health {health_value}%{note}"
        if _SCALAR_OPERATIONAL_FIELDS.issubset(operational) and "watchdog_deadline_missed" in operational:
            review = _module_review_state(self.module, policy, operational, time.monotonic())
            if review in _ATTENTION_STATES:
                if review == "recovering" and operational.get("restart_pending"):
                    advice = "A replacement is queued. Wait for the previous worker to exit."
                else:
                    advice = _ATTENTION_STATES[review]
                if color == HEALTH_COLOR["ok"]:
                    color = HEALTH_COLOR["degraded"]
                worker += f"\nNeeds attention — {review}. {advice}"
        self.status_lbl.setText(worker)
        self.status_lbl.setStyleSheet(f"color:{color};")
        self.policy_lbl.setText(f"Effective policy — {policy.title()}. {reason}")
        self.policy_lbl.setStyleSheet(
            f"color:{HEALTH_COLOR['degraded' if policy == 'held' else 'off']};"
            if policy != "enabled" else ""
        )
        evidence = self._current_health_evidence(operational)
        evidence_fingerprint = (
            health_value,
            str(evidence.get("reason") or "") if evidence is not None else "",
            evidence.get("source_state") if evidence is not None else None,
            evidence.get("source_path") if evidence is not None else None,
            evidence.get("source_line") if evidence is not None else None,
            evidence.get("source_sha256") if evidence is not None else None,
            evidence.get("source_provenance") if evidence is not None else None,
        ) if evidence is not None else None
        if evidence_fingerprint != self._health_evidence_fingerprint:
            self._health_evidence_fingerprint = evidence_fingerprint
            if evidence is None:
                self.health_evidence_btn.hide()
            else:
                reason = str(evidence.get("reason") or "Degraded health")[:240]
                source_path = evidence.get("source_path")
                source_line = evidence.get("source_line")
                location = (
                    f" · {source_path}:{source_line}"
                    if source_path and source_line
                    else " · source unavailable"
                )
                self.health_evidence_btn.setText(
                    f"Why health is {health_value}%: {reason}{location}"
                )
                self.health_evidence_btn.show()
        self._refresh_assurance(operational)
        self.error_lbl.setText(
            f"Last error: {str(self.module.last_error)[:2000]}"
            if self.module.last_error else ""
        )
        selection_hold = _module_selection_hold(self.manager, self.module)
        self.toggle_btn.setText("Selection unavailable" if selection_hold else
                               "Disable" if self._enabled() else "Enable")
        self.toggle_btn.setEnabled(not selection_hold)
        self.toggle_btn.setToolTip(selection_hold)
        try:
            contract = _capability_summary(self.module)
            gaps = contract.get("metadata_gaps", [])
            cycle_age = operational.get("last_cycle_age_seconds")
            cycle_text = "not yet sampled" if cycle_age is None else f"{float(cycle_age):.1f}s"
            self._contract_summary.setText(
                f"{contract.get('capability_id', self.module.name)} · "
                f"{contract.get('mode', '?')} · {contract.get('maturity', '?')} · "
                f"authority {contract.get('response_authority', 'none')} · "
                f"loss count {operational.get('event_overflow_count', 0)} · "
                f"cycle age {cycle_text}\n"
                f"Metadata: {contract.get('metadata_level', 'unavailable')}"
                + (f" · migration gaps: {', '.join(gaps)}" if gaps else " · complete")
            )
        except Exception:
            pass

        # One coherent ring snapshot serves both the event feed and performance
        # counters. The revision is sampled before copying: a concurrent event
        # can cause one harmless extra refresh, but cannot be cached under a
        # newer revision and then missed indefinitely.
        revision_reader = getattr(self.bus, "revision", None)
        try:
            observed_revision = (
                int(revision_reader()) if callable(revision_reader) else None
            )
        except Exception:
            observed_revision = None
        if (
            observed_revision is None
            or observed_revision != self._cached_bus_revision
        ):
            all_ev = self.bus.recent(1000)
            self._cached_bus_events = list(all_ev)
            self._cached_bus_revision = observed_revision
        else:
            all_ev = self._cached_bus_events

        events = [
            event
            for event in all_ev[:300]
            if getattr(event, "module", "") == self.module.name
        ][:80]
        feed_fingerprint = tuple(
            (
                id(event),
                float(getattr(event, "ts", 0.0)),
                int(getattr(event, "severity", Severity.INFO)),
                str(getattr(event, "message", "")),
            )
            for event in events
        )
        if feed_fingerprint != self._feed_fingerprint:
            self._feed_fingerprint = feed_fingerprint
            header = self.feed.horizontalHeader()
            sort_column = header.sortIndicatorSection()
            sort_order = header.sortIndicatorOrder()
            self.feed.setUpdatesEnabled(False)
            self.feed.setSortingEnabled(False)
            self.feed.setRowCount(0)
            for event in events:
                row = self.feed.rowCount()
                self.feed.insertRow(row)
                ts_item = QTableWidgetItem(event.time_str)
                ts_item.setData(Qt.UserRole, event)  # click opens exact event detail
                self.feed.setItem(row, 0, ts_item)
                self.feed.setItem(row, 1, _sev_item(event.severity))
                self.feed.setItem(row, 2, QTableWidgetItem(event.message))
            self.feed.setSortingEnabled(True)
            self.feed.sortItems(sort_column, sort_order)
            self.feed.setUpdatesEnabled(True)

        # ── Performance tab refresh ──────────────────────────────────────
        try:
            now = time.time()
            mod_ev = [e for e in all_ev if e.module == self.module.name]
            rate5  = sum(1 for e in mod_ev if now - e.ts < 300)
            rate60 = sum(1 for e in mod_ev if now - e.ts < 3600)
            throttle = getattr(self.module, "_throttle", 1.0)
            health   = self.module.health
            is_live  = getattr(self.module, "_thread", None)
            thread_s = "alive" if (is_live and is_live.is_alive()) else "stopped"
            self._p_throttle.setText(f"{throttle:.1f}×"
                                     f"{'  (eco-throttled)' if throttle > 1 else ''}")
            self._p_rate5.setText(str(rate5))
            self._p_rate60.setText(str(rate60))
            hcolor = "#22c55e" if health >= 70 else "#f59e0b" if health >= 40 else "#ef4444"
            self._p_health.setStyleSheet(f"color:{hcolor};")
            self._p_health.setText(f"{health}%")
            self._p_thread.setText(thread_s)
            self._health_trend.append(health)
            if len(self._health_trend) > 20:
                self._health_trend = self._health_trend[-20:]
            bar = "".join(
                "█" if h >= 80 else "▇" if h >= 60 else "▄" if h >= 40 else "▂"
                for h in self._health_trend
            )
            self._p_trend.setPlainText(
                f"[{bar}]\n"
                f"min={min(self._health_trend)}%  max={max(self._health_trend)}%  "
                f"avg={sum(self._health_trend)//len(self._health_trend)}%"
            )
        except Exception:
            pass

        # ── History tab refresh (light — only if tab visible) ────────────
        try:
            self._refresh_history(all_ev)
        except Exception:
            pass


# ── Alerts panel ─────────────────────────────────────────────────────────────

class _TimestampItem(QTableWidgetItem):
    """Sorts by raw float timestamp so midnight-spanning rows stay correct."""
    def __init__(self, ts: float) -> None:
        super().__init__(time.strftime("%H:%M:%S", time.localtime(ts)))
        self._ts = ts

    def __lt__(self, other: "QTableWidgetItem") -> bool:
        if isinstance(other, _TimestampItem):
            return self._ts < other._ts
        return super().__lt__(other)


class _SeverityItem(QTableWidgetItem):
    """Sorts by Severity int order (INFO < LOW < MEDIUM < HIGH < CRITICAL)."""
    def __init__(self, sev: Severity) -> None:
        super().__init__(sev.label)
        self.setForeground(QColor(SEVERITY_COLOR.get(sev, "#e5e7eb")))
        self._order = int(sev)

    def __lt__(self, other: "QTableWidgetItem") -> bool:
        if isinstance(other, _SeverityItem):
            return self._order < other._order
        return super().__lt__(other)


def _restore_alert_scroll(table: QTableWidget, sort_col: int, sort_ord,
                          previous_value: int, has_new_events: bool) -> None:
    """Keep the live feed's viewport deterministic after row insertion/sort.

    QTableWidget adjusts its scrollbar while rows are prepended and can leave the
    viewport at the oldest row after sorting is re-enabled.  In the default
    newest-first view, a new event must remain visible at row zero.  For an
    operator-selected custom sort, retain their prior scroll position instead.
    """
    bar = table.verticalScrollBar()
    if has_new_events and sort_col == 0 and sort_ord == Qt.DescendingOrder:
        bar.setValue(bar.minimum())
        return
    bar.setValue(max(bar.minimum(), min(previous_value, bar.maximum())))


def _event_evidence_context(event) -> dict[str, str]:
    """Return operator-readable evidence while preserving the signed raw record."""
    details = event.details if isinstance(getattr(event, "details", None), dict) else {}

    event_type = str(details.get("type") or details.get("event_type") or "alert")
    event_label = event_type.replace("_", " ").strip().title() or "Alert"
    name = str(details.get("name") or details.get("process_name") or "").strip()
    pid = details.get("pid")
    if name and isinstance(pid, int):
        subject = f"{name} (PID {pid})"
    elif name:
        subject = name
    else:
        subject = str(getattr(event, "message", "") or "No subject supplied")

    paths = _event_artifact_paths(event)
    location = "  ·  ".join(paths)
    location_status = str(details.get("location_status") or "unavailable")
    # A runtime-code finding can identify its source origin without supplying a
    # malicious file. Display that provenance without making the source file a
    # quarantine/allow target in _event_artifact_paths.
    source_file = details.get("source_file")
    if not location and isinstance(source_file, str) and source_file.strip():
        origin = source_file.strip()[:4096]
        source_line = details.get("source_line")
        if type(source_line) is int and 0 < source_line <= 0x7FFFFFFF:
            origin += f":{source_line}"
        location = f"Code origin: {origin} (source metadata; not a file-tamper finding)"
    if not location:
        location = f"Unavailable ({location_status.replace('_', ' ')})"

    parent_name = str(details.get("parent_name") or "").strip()
    parent_pid = details.get("ppid")
    if parent_name and isinstance(parent_pid, int):
        parent = f"{parent_name} (PID {parent_pid})"
    elif isinstance(parent_pid, int):
        parent = f"PID {parent_pid} (name unavailable)"
    else:
        parent = "Not supplied by this sensor"

    command_line = str(details.get("cmdline") or "").strip()
    if not command_line:
        command_status = str(
            details.get("command_line_status") or "unavailable"
        ).replace("_", " ")
        command_line = f"Unavailable ({command_status})"

    source = str(details.get("source") or "event bus").strip()
    sensor = str(details.get("sensor") or "").strip()
    if sensor and sensor.lower() not in source.lower():
        source = f"{source} · {sensor}"
    return {
        "event": event_label,
        "subject": subject,
        "location": location,
        "parent": parent,
        "command_line": command_line,
        "source": source,
    }


def _alert_action_panel(owner, bus=None):
    """Find this view's action owner without requiring the feed to be visible.

    Dialog.window() stops at a child dialog, so walk its full parent chain.
    Detached bus-backed views may find the same session by bus identity; never
    route an event to an unrelated application's first top-level window.
    """
    from PySide6.QtWidgets import QApplication
    from shiboken6 import isValid

    def belongs_to_session(panel):
        return (isinstance(panel, AlertsPanel) and isValid(panel)
                and panel._accept_async_results
                and (bus is None or panel.bus is bus))

    seen = set()
    while isinstance(owner, QWidget) and id(owner) not in seen:
        seen.add(id(owner))
        try:
            if bus is None:
                bus = getattr(owner, "bus", None)
            panel = owner if isinstance(owner, AlertsPanel) else getattr(owner, "alerts_panel", None)
            if belongs_to_session(panel):
                return panel
            owner = owner.parentWidget()
        except RuntimeError:
            return None
    if bus is not None:
        for window in QApplication.topLevelWidgets():
            panel = getattr(window, "alerts_panel", None)
            if belongs_to_session(panel):
                return panel
    return None


class AlertDetailDialog(QDialog):
    """Full granular detail for one alert, incl. a SHA-256 fingerprint.

    Actions resolve through the owning session from every evidence surface.
    `panel` optionally supplies that owner explicitly for inline row actions.
    """
    def __init__(self, event, parent=None, panel=None) -> None:
        super().__init__(parent)
        self.setAttribute(Qt.WA_DeleteOnClose, True)
        self._event = event
        self._panel = panel if panel is not None else _alert_action_panel(parent)
        panel = self._panel
        self.setWindowTitle("Alert detail")
        self.setMinimumSize(580, 480)
        if parent:
            self.setStyleSheet(parent.styleSheet())
        lay = QVBoxLayout(self)

        identity = _event_record_identity(
            event, getattr(panel, "bus", None) if panel is not None else None
        )
        self._action_identity = identity
        authenticity_verified = identity.startswith("verified:")
        evidence_subtitle = (
            "Verified EventBus HMAC authenticity, record fingerprint, and "
            "explicit operator actions"
            if authenticity_verified
            else "Deterministic record fingerprint (authenticity not verified) "
            "and explicit operator actions"
        )
        lay.addWidget(FuturisticHeader(
            f"{event.severity.label} · {event.module}",
            evidence_subtitle,
            _sev_color(event.severity),
            self,
        ))
        authenticity = QLabel(
            "Authenticity: verified by the live EventBus HMAC authority"
            if authenticity_verified
            else "Authenticity: not verified; SHA-256 below identifies this record only"
        )
        authenticity.setObjectName("alertEvidenceAuthenticity")
        authenticity.setStyleSheet(
            "color:#22c55e; font-weight:700;"
            if authenticity_verified else "color:#f59e0b; font-weight:700;"
        )
        lay.addWidget(authenticity)
        disposition = event_disposition(event)
        assessment = QLabel({
            "active": "Assessment: Active threat evidence",
            "observation": "Assessment: Observation — this signal alone does not establish an active attack.",
            "health": "Assessment: Sensor / suite health — review monitoring coverage.",
            "exposure": "Assessment: Hardening exposure — review the affected protection setting.",
            "practice": "Assessment: Practice / validation evidence",
        }.get(disposition, "Assessment: Informational evidence"))
        assessment.setObjectName("alertEvidenceAssessment")
        assessment.setWordWrap(True)
        assessment.setToolTip("The original signed event and its recorded severity are retained below.")
        lay.addWidget(assessment)
        ts = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(event.ts))
        lay.addWidget(QLabel(f"Time: {ts}"))
        # Long alert text slowly scrolls inside a fixed-height box so the whole
        # message stays readable without stretching the dialog (doc request:
        # "any long string of text in a box, have it slowly rotate down").
        try:
            from angerona.core.analysis_worker import MarqueeLabel
            msg = MarqueeLabel("")
            msg.setText(event.message)   # triggers the overflow/scroll check
        except Exception:
            msg = QLabel(event.message); msg.setWordWrap(True)
        msg.setStyleSheet("color:#cbd5e1;"); lay.addWidget(msg)

        # Keep the full event record visible, while surfacing the
        # affected artifact and process lineage as first-class operator evidence.
        evidence = _event_evidence_context(event)
        evidence_panel = QFrame()
        evidence_panel.setObjectName("Panel")
        evidence_grid = QGridLayout(evidence_panel)
        evidence_grid.setContentsMargins(10, 8, 10, 8)
        evidence_grid.setHorizontalSpacing(10)
        evidence_grid.setVerticalSpacing(5)
        evidence_fields = (
            ("Event", "event", "alertEvidenceEvent"),
            ("Subject", "subject", "alertEvidenceSubject"),
            ("File path(s)", "location", "alertEvidenceLocation"),
            ("Parent", "parent", "alertEvidenceParent"),
            ("Command line", "command_line", "alertEvidenceCommandLine"),
            ("Source", "source", "alertEvidenceSource"),
        )
        for row, (label, key, object_name) in enumerate(evidence_fields):
            caption = QLabel(label)
            caption.setStyleSheet("color:#7dd3fc; font-weight:700;")
            value = QLineEdit(evidence[key])
            value.setObjectName(object_name)
            value.setReadOnly(True)
            value.setCursorPosition(0)
            value.setToolTip(evidence[key])
            evidence_grid.addWidget(caption, row, 0)
            evidence_grid.addWidget(value, row, 1)
        evidence_grid.setColumnStretch(1, 1)

        try:
            details_json = json.dumps(event.details, sort_keys=True, default=str)
        except (TypeError, ValueError):
            details_json = json.dumps(event.details, default=str)
        canon = (f"{event.ts}|{event.module}|{int(event.severity)}|{event.message}|"
                 f"{details_json}")
        digest = hashlib.sha256(canon.encode("utf-8")).hexdigest()
        lay.addWidget(_section("Deterministic record fingerprint (SHA-256)"))
        hbox = QLineEdit(digest)
        hbox.setObjectName("alertRecordFingerprint")
        hbox.setReadOnly(True)
        lay.addWidget(hbox)

        # Evidence and the full record share all remaining height through a
        # draggable splitter. The evidence side scrolls at small window sizes,
        # preventing the lower record box from being squeezed to a sliver.
        details_splitter = QSplitter(Qt.Vertical)
        details_splitter.setObjectName("alertDetailSplitter")
        details_splitter.setChildrenCollapsible(False)
        details_splitter.setOpaqueResize(False)
        details_splitter.setHandleWidth(7)

        evidence_box = QWidget()
        evidence_layout = QVBoxLayout(evidence_box)
        evidence_layout.setContentsMargins(0, 0, 0, 0)
        evidence_layout.addWidget(_section("Observed evidence"))
        evidence_scroll = QScrollArea()
        evidence_scroll.setWidgetResizable(True)
        evidence_scroll.setMinimumHeight(96)
        evidence_scroll.setWidget(evidence_panel)
        evidence_layout.addWidget(evidence_scroll, 1)
        details_splitter.addWidget(evidence_box)

        record_box = QWidget()
        record_layout = QVBoxLayout(record_box)
        record_layout.setContentsMargins(0, 0, 0, 0)
        record_layout.addWidget(_section("Full event record"))
        body = QPlainTextEdit(); body.setReadOnly(True)
        body.setMinimumHeight(96)
        record = {
            "time": ts,
            "module": event.module,
            "severity": event.severity.label,
            "message": event.message,
            "details": event.details,
            "authenticity": (
                "verified_eventbus_hmac"
                if authenticity_verified else "not_verified"
            ),
            "record_sha256": digest,
        }
        body.setPlainText(json.dumps(record, indent=2, default=str))
        record_layout.addWidget(body, 1)
        details_splitter.addWidget(record_box)
        details_splitter.setStretchFactor(0, 1)
        details_splitter.setStretchFactor(1, 1)
        details_splitter.setSizes([240, 260])
        lay.addWidget(details_splitter, 1)
        self._details_splitter = details_splitter
        self._evidence_scroll = evidence_scroll
        self._record_body = body

        # ── Action bar: Allow · Block · Analyze · Research ────────────────────
        lay.addWidget(_section("Actions"))
        self._action_status = QLabel("")
        self._action_status.setWordWrap(True)
        self._action_status.setStyleSheet("color:#94a3b8; font-size:12px;")
        acts = QHBoxLayout()
        b_allow = QPushButton("Allow");   b_allow.clicked.connect(self._act_allow)
        b_allow.setEnabled(panel is not None)
        if panel is None:
            b_allow.setToolTip("Open this record in an active Angerona session to suppress matching alerts.")
        b_undo_allow = QPushButton("Undo Allow")
        b_undo_allow.clicked.connect(self._act_undo_allow)
        b_undo_allow.setToolTip("Revoke the temporary suppression matching this alert.")
        b_block = QPushButton("Block");   b_block.clicked.connect(self._act_block)
        b_block.setEnabled(disposition in {"active", "practice"})
        if not b_block.isEnabled():
            b_block.setToolTip("This evidence does not establish an active threat for containment.")
        b_analyze = QPushButton("Analyze"); b_analyze.clicked.connect(self._act_analyze)
        b_research = QPushButton("🔎 Research"); b_research.clicked.connect(self._act_research)
        b_copy = QPushButton("📋 Copy"); b_copy.clicked.connect(self._act_copy)
        b_copy.setStyleSheet("background:#334155;color:#e2e8f0;")
        b_allow.setStyleSheet("background:#14532d;color:#86efac;")
        b_block.setStyleSheet("background:#7f1d1d;color:#fca5a5;")
        b_analyze.setStyleSheet("background:#1e3a5f;color:#7dd3fc;")
        b_research.setStyleSheet("background:#4c1d95;color:#e9d5ff;")
        self._b_allow = b_allow
        self._b_undo_allow = b_undo_allow
        self._b_analyze = b_analyze
        for b in (b_allow, b_undo_allow, b_block, b_analyze, b_research, b_copy):
            acts.addWidget(b)
        acts.addStretch()
        close = QPushButton("Close"); close.setObjectName("Primary")
        close.clicked.connect(self.close)
        acts.addWidget(close)
        lay.addLayout(acts)
        lay.addWidget(self._action_status)
        if panel is not None:
            panel.analysis_status.connect(self._on_analysis_status)
            panel.suppression_changed.connect(self._sync_suppression_actions)
        self._sync_suppression_actions()

    def _sync_suppression_actions(self) -> None:
        self._b_undo_allow.setEnabled(
            self._panel is not None and self._panel._is_suppressed(self._event)
        )

    def _on_analysis_status(self, identity: str, message: str) -> None:
        if identity == self._action_identity:
            self._action_status.setText(message)

    # ── Action handlers (shared with the session's inline row actions) ────────
    def _act_allow(self) -> None:
        if self._panel is not None:
            self._panel._allow_event(self._event)
            self._action_status.setText(self._panel._status.text())

    def _act_undo_allow(self) -> None:
        if self._panel is not None:
            self._panel._undo_event_suppression(self._event)
            self._action_status.setText(self._panel._status.text())

    def _act_block(self) -> None:
        if self._panel is not None:
            # Report the panel's ACTUAL result — it shows its own confirm dialog
            # and may cancel or fail; claiming "queued" unconditionally is what
            # made blocks look successful while nothing reached the SOAR tab.
            self._panel._block_event(self._event)
            self._action_status.setText(self._panel._status.text())
            return
        # Detached record without a session: persist the review-gated request
        # first (the SOAR tab reads the file), then best-effort bus notify.
        e = self._event
        persisted = _persist_soar_queue(e)
        try:
            from angerona.core.eventbus import Event as BusEvent, Severity as BusSev
            bus = getattr(self, "bus", None) or getattr(getattr(self, "_panel", None), "bus", None)
            if bus is not None:
                bus.publish(BusEvent(module="OPERATOR", severity=BusSev.INFO,
                            ts=time.time(),
                            message=(f"[SOAR-QUEUE] Operator requested containment of source "
                                     f"'{e.module}' — alert: {e.message[:120]}"),
                            details={"origin_module": e.module, "origin_ts": e.ts,
                                     "soar_action": "containment_review",
                                     "disposition": "response_audit"}))
        except Exception:
            pass
        self._action_status.setText(
            f"✓ Containment staged for '{e.module}'; approval is still required."
            if persisted
            else "⚠ Could not write to the SOAR queue — check disk/permissions.")

    def _act_analyze(self) -> None:
        if self._panel is not None:
            self._panel._analyze_event(self._event, self._b_analyze)
            return
        # Detached record without a session: run the local worker here.
        try:
            from angerona.core.analysis_worker import AnalysisWorker
        except Exception as exc:
            self._action_status.setText(f"Analyze unavailable: {exc}")
            return
        e = self._event
        d = e.details or {}
        alert = {"pid": d.get("pid"), "process_name": d.get("name") or e.module,
                 "ancestry": d.get("ancestry") or [], "connections": d.get("connections") or [],
                 "memory_strings": d.get("memory_strings") or [], "details": e.message,
                 "type": e.module}
        self._b_analyze.setEnabled(False); self._b_analyze.setText("Analyzing…")
        loading_token = begin_loading("Retrieving alert analysis…")
        self._analyze_worker = AnalysisWorker(alert, parent=self)
        self._analyze_worker.progress.connect(self._action_status.setText)
        self._analyze_worker.result_ready.connect(self._on_standalone_analyze)
        self._analyze_worker.error.connect(
            lambda m: (self._action_status.setText(f"⚠ {m}"),
                       self._b_analyze.setEnabled(True), self._b_analyze.setText("Analyze")))
        self._analyze_worker.finished.connect(
            lambda token=loading_token: finish_loading(token)
        )
        self._analyze_worker.start()

    def _on_standalone_analyze(self, res: dict) -> None:
        self._b_analyze.setEnabled(True); self._b_analyze.setText("Analyze")
        verdict = res.get("final_verdict", "UNKNOWN")
        conf = res.get("final_confidence", 0)
        detail = (res.get("cloud") or res.get("local") or {})
        reason = detail.get("reasoning") or detail.get("justification") or ""
        self._action_status.setText(f"🔍 [{verdict} · {conf}%] {reason}")

    def closeEvent(self, event) -> None:  # noqa: N802
        """Keep a standalone triage worker alive until its blocking call returns."""
        from angerona.gui.thread_lifecycle import defer_close_until_threads

        worker = getattr(self, "_analyze_worker", None)
        if defer_close_until_threads(self, event, (worker,)):
            return
        super().closeEvent(event)

    def _act_copy(self) -> None:
        _copy_event_to_clipboard(self._event)
        self._action_status.setText("📋 Alert copied to clipboard.")

    def _act_research(self) -> None:
        """Consult an online AI (Claude first) for context + remediation on this alert."""
        try:
            from angerona.gui.ai_consult_dialog import AIConsultDialog
        except Exception as exc:
            self._action_status.setText(f"Research unavailable: {exc}")
            return
        e = self._event
        prompt = (
            "Research this endpoint security alert and give the operator: (1) what it "
            "most likely means, (2) how to confirm whether it is malicious, (3) concrete "
            "remediation/containment steps for Windows.\n\n"
            f"Module: {e.module}\nSeverity: {e.severity.label}\nMessage: {e.message}\n"
            f"Details: {json.dumps(e.details, default=str)[:1500]}")
        AIConsultDialog("Research — " + e.module, prompt,
                        default_filename="alert_research.md", parent=self.window()).show()


class _ResponsiveAlertsTable(QTableWidget):
    """Fit bounded evidence samples once per event turn, without repeated writes."""

    _SUMMARY_COLUMNS = (
        (0, "23:59:59", 72, True), (1, "Module", 110, False),
        (2, "Critical", 78, True), (5, "Allow", 62, True),
        (6, "Block", 62, True), (7, "Analyze", 76, True),
    )
    _APPEARANCE_EVENTS = (
        QEvent.FontChange, QEvent.StyleChange, QEvent.PaletteChange,
        QEvent.Type.ScreenChangeInternal, QEvent.Type.DevicePixelRatioChange,
    )

    def __init__(self, rows: int, columns: int) -> None:
        super().__init__(rows, columns)
        self._evidence_appearance = None
        self._evidence_widths = {}
        self._evidence_delegates = weakref.WeakSet()
        self._evidence_row_height = 0
        self._evidence_fit_timer = QTimer(self)
        self._evidence_fit_timer.setSingleShot(True)
        self._evidence_fit_timer.timeout.connect(self.fit_evidence_columns)
        header = self.horizontalHeader()
        header.installEventFilter(self)
        header.sortIndicatorChanged.connect(self._queue_evidence_fit)
        model = self.model()
        for signal in (model.dataChanged, model.headerDataChanged,
                       model.layoutChanged, model.modelReset,
                       model.rowsInserted, model.rowsRemoved):
            signal.connect(self._queue_evidence_fit)

    def resizeEvent(self, event) -> None:  # noqa: N802
        super().resizeEvent(event)
        self._queue_evidence_fit()

    def viewportEvent(self, event) -> bool:  # noqa: N802
        handled = super().viewportEvent(event)
        if event.type() == QEvent.Resize:
            self._queue_evidence_fit()
        return handled

    def event(self, event) -> bool:
        if event.type() in self._APPEARANCE_EVENTS:
            self._evidence_appearance = None
            self._queue_evidence_fit()
        return super().event(event)

    def eventFilter(self, watched, event) -> bool:  # noqa: N802
        if event.type() in self._APPEARANCE_EVENTS:
            self._evidence_appearance = None
            self._queue_evidence_fit()
        return super().eventFilter(watched, event)

    def _queue_evidence_fit(self, *_args) -> None:
        timer = getattr(self, "_evidence_fit_timer", None)
        if timer is not None and not timer.isActive():
            timer.start(0)

    def _invalidate_evidence_fit(self, *_args) -> None:
        self._evidence_appearance = None
        self._queue_evidence_fit()

    def _watch_evidence_delegate(self, delegate) -> None:
        if delegate not in self._evidence_delegates:
            delegate.sizeHintChanged.connect(self._invalidate_evidence_fit)
            self._evidence_delegates.add(delegate)

    @staticmethod
    def _evidence_item_key(item):
        if item is None:
            return None
        # These are the standard styled delegate's measurement inputs. Copy Qt
        # value roles; use the immutable icon cache key rather than its wrapper.
        return (
            item.text(), item.data(Qt.CheckStateRole), item.data(Qt.FontRole),
            item.data(Qt.SizeHintRole), item.icon().cacheKey(),
            item.data(Qt.TextAlignmentRole), item.flags(),
            item.data(Qt.ForegroundRole), item.data(Qt.BackgroundRole),
        )

    def fit_evidence_columns(self) -> None:
        """Honor explicit callers synchronously, consuming any queued request."""
        timer = getattr(self, "_evidence_fit_timer", None)
        if timer is None or self.columnCount() != 8:
            return
        if getattr(self, "_fitting_columns", False):
            self._queue_evidence_fit()
            return
        timer.stop()
        self._fitting_columns = True
        try:
            self._fit_evidence_columns()
        finally:
            self._fitting_columns = False

    def _fit_evidence_columns(self) -> None:
        header = self.horizontalHeader()
        appearance = (
            self.font(), header.font(), self.logicalDpiX(), self.logicalDpiY(),
            self.devicePixelRatioF(), self.iconSize(), self.layoutDirection(),
            header.layoutDirection(), self.palette().cacheKey(),
            header.palette().cacheKey(), self.styleSheet(), header.styleSheet(),
        )
        if appearance != self._evidence_appearance:
            self._evidence_appearance = appearance
            self._evidence_widths.clear()
            self._evidence_row_height = max(26, self.fontMetrics().height() + 10)

        sample_rows = range(min(8, self.rowCount()))
        sort_column = header.sortIndicatorSection() if header.isSortIndicatorShown() else -1
        widths = {}
        for column, sample, minimum, measure_content in self._SUMMARY_COLUMNS:
            if self.isColumnHidden(column):
                continue
            if measure_content:
                for row in sample_rows:
                    self._watch_evidence_delegate(
                        self.itemDelegateForIndex(self.model().index(row, column)),
                    )
            key = (
                self._evidence_item_key(self.horizontalHeaderItem(column)),
                header.sectionSizeHint(column), column == sort_column,
                header.sortIndicatorOrder(),
                tuple((self._evidence_item_key(self.item(row, column)),
                       self.itemDelegateForIndex(self.model().index(row, column)))
                      for row in sample_rows) if measure_content else (),
            )
            cached = self._evidence_widths.get(column)
            if cached is None or key != cached[0]:
                width = _summary_column_width(
                    self, column, sample, minimum, measure_content=measure_content,
                )
                cached = self._evidence_widths[column] = (key, width)
            width = cached[1]
            if column == 1:
                width = max(width, min(180, round(self.viewport().width() * 0.18)))
            widths[column] = min(header.maximumSectionSize(), max(header.minimumSectionSize(), width))

        fixed = sum(widths.values())
        if self.isColumnHidden(4):
            widths[3] = max(140, self.viewport().width() - fixed)
        else:
            available = max(360, self.viewport().width() - fixed)
            widths[3] = max(200, round(available * 0.6))
            widths[4] = max(160, available - widths[3])
        for column, width in widths.items():
            width = min(header.maximumSectionSize(), max(header.minimumSectionSize(), width))
            if self.columnWidth(column) != width:
                self.setColumnWidth(column, width)
        vertical = self.verticalHeader()
        row_height = min(vertical.maximumSectionSize(), max(
            vertical.minimumSectionSize(), self._evidence_row_height,
        ))
        if vertical.defaultSectionSize() != row_height:
            vertical.setDefaultSectionSize(row_height)


class _CompactStatusLabel(QLabel):
    """A feedback row takes space only while there is something to report."""

    def setText(self, text: str) -> None:  # noqa: N802
        super().setText(text)
        self.setVisible(bool(text.strip()))

    def clear(self) -> None:
        self.setText("")


class _CompactUndoButton(QPushButton):
    def setEnabled(self, enabled: bool) -> None:  # noqa: N802
        super().setEnabled(enabled)
        self.setVisible(enabled)


class AlertsPanel(_MinimizableDashboardFrame):
    scan_requested = Signal()
    analysis_status = Signal(str, str)
    suppression_changed = Signal()

    def __init__(self, storage, allow_cloud=False, bus=None) -> None:
        super().__init__()
        self.setObjectName("Panel")
        self.storage = storage
        self.bus = bus
        self._accept_async_results = True
        self._allow_cloud = allow_cloud is True
        self._events: list = []
        self._rendered_event_ids: tuple[str, ...] = ()
        self._newest_ts: float = 0.0
        self._last_storage_revision: int = -1
        self._last_gap_rebuild: float = 0.0
        self._prepared_alert_rows: tuple[_PreparedAlertRow, ...] | None = None
        self._alert_render_job = None
        self._alert_render_generation = 0
        self._alert_render_timer = QTimer(self)
        self._alert_render_timer.setInterval(1)
        self._alert_render_timer.timeout.connect(self._advance_alert_render)
        self.destroyed.connect(self._cancel_alert_render)
        self._events_reader = AsyncSnapshot(
            self, self._prepare_alert_snapshot,
            lambda snapshot: self._apply_loaded_events(*snapshot), name="DashboardAlertReader",
        )
        # Explicit, short-lived detector-pattern suppressions.  Module-wide and
        # integrity-alert suppression are deliberately unsupported.
        self._suppressions: dict[tuple[str, str], float] = {}
        self._last_suppression: tuple[str, str] | None = None
        # Live "Analyze" deep-triage workers, kept alive across row rebuilds.
        self._analyze_workers: list = []
        self._analyze_inflight: set[str] = set()
        self._analyze_queue: list[tuple[object, object, str]] = []
        self._max_analyze_workers = 2
        self._max_analyze_queue = 6
        self._preview_event = None
        lay = QVBoxLayout(self)
        lay.setContentsMargins(10, 8, 10, 8)
        lay.setSpacing(6)
        self._title = _ClickableSection(
            "Live Alerts",
            "Open a full-size newest-first alert evidence window. "
            "Click a header to sort · click a row for detail. "
            "· Allow = confirm a 15-minute exact-rule suppression  "
            "· Block = confirm + directly suspend a verified process target  "
            "· Analyze = local AI triage (sanitized cloud fallback only if enabled)",
        )
        self._title.clicked.connect(self._open_overview)
        title_row = QHBoxLayout()
        title_row.addWidget(self._title, 1)
        self._details_button = QPushButton("Details")
        self._details_button.setCheckable(True)
        self._details_button.setToolTip(
            "Preview the selected alert beside the table. Double-click an alert for full details. "
            "In narrow panels this opens the selected alert in its full detail window."
        )
        self._details_button.toggled.connect(self._toggle_preview)
        title_row.addWidget(self._details_button)
        self._columns_button = QPushButton("Columns")
        columns_menu = QMenu(self._columns_button)
        self._artifact_column_action = QAction("Artifact path", columns_menu)
        self._artifact_column_action.setCheckable(True)
        self._artifact_column_action.setToolTip("Show artifact locations in the table; full paths are also in alert details.")
        self._artifact_column_action.toggled.connect(self._update_optional_columns)
        columns_menu.addAction(self._artifact_column_action)
        self._inline_actions_action = QAction("Inline Allow / Block / Analyze", columns_menu)
        self._inline_actions_action.setCheckable(True)
        self._inline_actions_action.setToolTip("Show per-row response shortcuts. The usual confirmations still apply.")
        self._inline_actions_action.toggled.connect(self._update_optional_columns)
        columns_menu.addAction(self._inline_actions_action)
        self._columns_button.setToolTip(
            "The summary keeps space for the alert message. Show paths or response shortcuts here, "
            "or select an alert and press Enter for complete evidence and guarded actions."
        )
        # Rest on the button for a quick look; click to keep the choices open.
        attach_button_menu(self._columns_button, "Columns", columns_menu.actions())
        title_row.addWidget(self._columns_button)
        scan_button = QPushButton("🛡  Scan Center")
        scan_button.setToolTip(
            "Scan this computer with bounded Angerona checks, Microsoft Defender, "
            "and passive listening-port/network posture review."
        )
        scan_button.clicked.connect(
            lambda _checked=False: self.scan_requested.emit()
        )
        title_row.addWidget(scan_button)
        self._init_minimizer("Live Alerts")
        title_row.addWidget(self._minimize_button)
        lay.addLayout(title_row)
        self._body = QWidget()
        body = QVBoxLayout(self._body)
        body.setContentsMargins(0, 0, 0, 0)
        body.setSpacing(6)
        lay.addWidget(self._body, 1)
        self.table = _ResponsiveAlertsTable(0, 8)
        self.table.setHorizontalHeaderLabels(
            [
                "Time", "Module", "Severity", "Message", "File / artifact path",
                "Allow", "Block", "Analyze",
            ]
        )
        hdr = self.table.horizontalHeader()
        hdr.setMinimumSectionSize(36)
        hdr.setSectionResizeMode(1, QHeaderView.Interactive)
        hdr.setSectionResizeMode(3, QHeaderView.Interactive)
        hdr.setSectionResizeMode(4, QHeaderView.Interactive)
        hdr.setSectionResizeMode(5, QHeaderView.Fixed)
        hdr.setSectionResizeMode(6, QHeaderView.Fixed)
        hdr.setSectionResizeMode(7, QHeaderView.Fixed)
        self.table.setHorizontalScrollMode(QTableWidget.ScrollPerPixel)
        self.table.verticalHeader().setVisible(False)
        self.table.setEditTriggers(QTableWidget.NoEditTriggers)
        self.table.setSelectionBehavior(QTableWidget.SelectRows)
        self.table.setTextElideMode(Qt.ElideRight)
        self.table.setWordWrap(False)
        self.table.setAccessibleDescription(
            "Live alert summaries. Select a row or press Enter for full evidence and guarded actions. "
            "Columns optionally shows artifact paths and inline response shortcuts."
        )
        self.table.cellClicked.connect(self._on_click)
        self.table.cellDoubleClicked.connect(self._on_double_click)
        self.table.itemSelectionChanged.connect(self._update_preview)
        # Ctrl+C copies the selected alert row to the clipboard instantly.
        _sc = QShortcut(QKeySequence.Copy, self.table)
        _sc.activated.connect(self._copy_selected)
        for key in (Qt.Key_Return, Qt.Key_Enter):
            shortcut = QShortcut(QKeySequence(key), self.table)
            shortcut.setContext(Qt.WidgetShortcut)
            shortcut.activated.connect(self._open_selected_details)
        # Enable click-to-sort on all column headers; default = newest first.
        self.table.setSortingEnabled(True)
        self.table.sortByColumn(0, Qt.DescendingOrder)
        self._evidence_splitter = QSplitter(Qt.Horizontal)
        self._evidence_splitter.setChildrenCollapsible(False)
        self._evidence_splitter.addWidget(self.table)
        self._preview = AlertPreview()
        self._preview.open_requested.connect(self._open_selected_details)
        self._evidence_splitter.addWidget(self._preview)
        self._evidence_splitter.setStretchFactor(0, 1)
        self._evidence_splitter.setStretchFactor(1, 0)
        self._preview.hide()
        body.addWidget(self._evidence_splitter)
        # Status line for Allow/Block feedback
        self._status = _CompactStatusLabel("")
        self._status.setTextFormat(Qt.PlainText)
        self._status.hide()
        self._status.setWordWrap(True)
        self._status.setStyleSheet("color:#94a3b8; font-size:12px; padding:2px 0;")
        status_row = QHBoxLayout()
        status_row.addWidget(self._status, 1)
        self._undo_allow = _CompactUndoButton("Undo Allow")
        self._undo_allow.setToolTip(
            "Remove the most recent temporary alert-pattern suppression."
        )
        self._undo_allow.setEnabled(False)
        self._undo_allow.clicked.connect(self._undo_last_suppression)
        status_row.addWidget(self._undo_allow)
        body.addLayout(status_row)
        self._update_optional_columns()

    def _update_optional_columns(self, *_args) -> None:
        if not hasattr(self, "table"):
            return
        preview_visible = hasattr(self, "_preview") and not self._preview.isHidden()
        show_paths = self._artifact_column_action.isChecked() and not preview_visible
        show_actions = self._inline_actions_action.isChecked()
        self.table.setColumnHidden(4, not show_paths)
        for column in (5, 6, 7):
            self.table.setColumnHidden(column, not show_actions)
        self.table.fit_evidence_columns()
        enabled = int(self._artifact_column_action.isChecked()) + int(show_actions)
        self._columns_button.setText("Columns" + (f" ({enabled})" if enabled else ""))

    def resizeEvent(self, event) -> None:  # noqa: N802
        super().resizeEvent(event)
        if hasattr(self, "_preview") and self.width() < 1000 and not self._preview.isHidden():
            self._details_button.setChecked(False)

    def _toggle_preview(self, expanded: bool) -> None:
        if expanded and self.width() < 1000:
            self._details_button.blockSignals(True)
            self._details_button.setChecked(False)
            self._details_button.blockSignals(False)
            self._open_selected_details()
            return
        self._preview.setVisible(expanded)
        # Artifact paths remain fully available for the selected alert in the
        # preview; reclaim this table column so response actions stay reachable.
        self._update_optional_columns()
        if expanded:
            self._evidence_splitter.setSizes([max(460, self.width() - 350), 320])
            self._update_preview()

    def _selected_event(self):
        if not self.table.selectionModel().hasSelection():
            return None
        row = self.table.currentRow()
        item = self.table.item(row, 0) if row >= 0 else None
        return item.data(Qt.UserRole) if item is not None else None

    def _update_preview(self) -> None:
        if not hasattr(self, "_preview") or self._preview.isHidden():
            return
        event = self._selected_event()
        self._preview_event = event
        if event is None:
            self._preview.clear()
            return
        _visible_paths, paths = _event_path_display(event)
        severity = getattr(event, "severity", Severity.INFO)
        self._preview.show_evidence(
            module=str(event.module), severity=getattr(severity, "label", str(severity)),
            timestamp=str(event.time_str), message=str(event.message), paths=paths,
        )

    def _open_event_details(self, event) -> None:
        _show_nonmodal_from(
            self.table,
            lambda: AlertDetailDialog(event, self.window(), panel=self),
            _sev_color(getattr(event, "severity", Severity.INFO)),
        )

    def _open_selected_details(self) -> None:
        event = self._selected_event()
        if event is None:
            self._status.setText("Select an alert to open its evidence details.")
            return
        self._open_event_details(event)

    def _on_double_click(self, row: int, col: int) -> None:
        if not self._preview.isHidden() and col < 5:
            item = self.table.item(row, 0)
            event = item.data(Qt.UserRole) if item is not None else None
            if event is not None:
                self._open_event_details(event)

    def _copy_selected(self) -> None:
        row = self.table.currentRow()
        if row < 0:
            return
        item = self.table.item(row, 0)
        ev = item.data(Qt.UserRole) if item else None
        if ev is not None:
            _copy_event_to_clipboard(ev)
            self._status.setText("📋 Alert copied to clipboard.")

    def _on_click(self, row: int, col: int) -> None:
        item = self.table.item(row, 0)
        if item is None:
            return
        event = item.data(Qt.UserRole)
        if event is None:
            return
        if col == 5:
            self._allow_event(event)
        elif col == 6:
            self._block_event(event)
        elif col == 7:
            self._analyze_event(event, None)
        elif not self._preview.isHidden():
            self._update_preview()
        else:
            self._open_event_details(event)

    def _open_overview(self) -> None:
        if self.bus is None:
            self._status.setText("Live alert overview is still initializing.")
            return
        _show_nonmodal_from(
            self._title,
            lambda: EventsWindow(
                "Live Alerts · Expanded Evidence",
                self.bus,
                self.storage,
                min_sev=Severity.LOW,
                parent=self.window(),
            ),
            "#38bdf8",
        )

    def _make_allow_btn(self, event) -> QPushButton:
        btn = QPushButton("Allow")
        btn.setFixedHeight(22)
        btn.setStyleSheet(
            "QPushButton{background:#14532d;color:#86efac;border:none;border-radius:3px;"
            "font-size:11px;padding:0 4px;}"
            "QPushButton:hover{background:#166534;}"
        )
        btn.clicked.connect(lambda: self._allow_event(event))
        return btn

    def _make_block_btn(self, event) -> QPushButton:
        btn = QPushButton("Block")
        btn.setEnabled(event_disposition(event) in {"active", "practice"})
        if not btn.isEnabled():
            btn.setToolTip("This evidence does not establish an active threat for containment.")
        btn.setFixedHeight(22)
        btn.setStyleSheet(
            "QPushButton{background:#7f1d1d;color:#fca5a5;border:none;border-radius:3px;"
            "font-size:11px;padding:0 4px;}"
            "QPushButton:hover{background:#991b1b;}"
        )
        btn.clicked.connect(lambda: self._block_event(event))
        return btn

    def _make_analyze_btn(self, event) -> QPushButton:
        btn = QPushButton("Analyze")
        btn.setFixedHeight(22)
        btn.setStyleSheet(
            "QPushButton{background:#1e3a5f;color:#7dd3fc;border:none;border-radius:3px;"
            "font-size:11px;padding:0 4px;}"
            "QPushButton:hover{background:#1d4ed8;}"
            "QPushButton:disabled{background:#334155;color:#94a3b8;}"
        )
        btn.clicked.connect(lambda: self._analyze_event(event, btn))
        return btn

    def _set_analysis_status(self, message: str, identity: str = "") -> None:
        self._status.setText(message)
        self.analysis_status.emit(identity, message)

    def _analyze_event(self, event, btn) -> None:
        """Run operator-triggered deep triage off the GUI thread.

        Local Ollama is always tried first. Sanitized cloud fallback is used only
        when the operator explicitly enabled it in Settings.
        """
        identity = _event_record_identity(event, self.bus)
        try:
            from angerona.core.analysis_worker import AnalysisWorker
        except Exception as exc:
            self._set_analysis_status(f"Analyze unavailable: {exc}", identity)
            return
        if identity in self._analyze_inflight:
            self._set_analysis_status(
                "Analyze is already running or queued for this exact event.", identity
            )
            return
        if len(self._analyze_workers) >= self._max_analyze_workers:
            if len(self._analyze_queue) >= self._max_analyze_queue:
                self._set_analysis_status(
                    "Analyze queue is full (2 active · 6 queued); try again shortly.", identity
                )
                return
            self._analyze_inflight.add(identity)
            self._analyze_queue.append((event, btn, identity))
            if btn is not None:
                try:
                    btn.setEnabled(False)
                    btn.setText("Queued…")
                except RuntimeError:
                    pass
            self._set_analysis_status(
                f"Analyze queued ({len(self._analyze_queue)}/{self._max_analyze_queue}).", identity
            )
            return
        self._analyze_inflight.add(identity)
        self._start_analysis(event, btn, identity, AnalysisWorker)

    def _start_analysis(self, event, btn, identity: str, worker_type=None) -> None:
        """Start one bounded analysis worker; callers own in-flight identity."""
        if worker_type is None:
            try:
                from angerona.core.analysis_worker import AnalysisWorker as worker_type
            except Exception as exc:
                self._analyze_inflight.discard(identity)
                self._reset_analyze_btn(btn)
                self._set_analysis_status(f"Analyze unavailable: {exc}", identity)
                return
        if btn is not None:
            try:
                btn.setEnabled(False)
                btn.setText("Analyzing…")
            except RuntimeError:
                pass   # button may have been rebuilt by a refresh — harmless
        d = event.details or {}
        alert = {
            "pid":            d.get("pid"),
            "process_name":   d.get("name") or d.get("image") or event.module,
            "ancestry":       d.get("ancestry") or d.get("lineage") or [],
            "connections":    d.get("connections") or [],
            "memory_strings": d.get("memory_strings") or [],
            "details":        event.message,
            "type":           event.module,
        }
        worker = worker_type(
            alert,
            allow_cloud=self._allow_cloud,
            parent=self,
        )
        loading_token = begin_loading("Retrieving alert analysis…")
        self._analyze_workers.append(worker)
        worker.progress.connect(
            lambda message, event_id=identity: self._set_analysis_status(message, event_id)
        )
        worker.result_ready.connect(
            lambda res, b=btn, event_id=identity: self._on_analyze_done(res, b, event_id)
        )
        worker.error.connect(
            lambda msg, b=btn, event_id=identity: self._on_analyze_err(msg, b, event_id)
        )
        # Retain the worker until Qt confirms run() has returned. Reaping from
        # result_ready/error could delete a native QThread that is still
        # unwinding, which aborts the process on Windows.
        worker.finished.connect(
            lambda w=worker, event_id=identity: self._analysis_finished(w, event_id)
        )
        worker.finished.connect(
            lambda token=loading_token: finish_loading(token)
        )
        self._set_analysis_status("Running deep AI triage…", identity)
        worker.start()

    @staticmethod
    def _reset_analyze_btn(btn) -> None:
        if btn is None:
            return
        try:
            btn.setEnabled(True)
            btn.setText("Analyze")
        except RuntimeError:
            pass   # row was rebuilt mid-analysis — the new button is already fresh

    def _analysis_finished(self, worker, identity: str) -> None:
        try:
            self._analyze_workers.remove(worker)
        except ValueError:
            pass
        self._analyze_inflight.discard(identity)
        worker.deleteLater()
        if not self._accept_async_results or not self._analyze_queue:
            return
        event, btn, queued_identity = self._analyze_queue.pop(0)
        self._start_analysis(event, btn, queued_identity)

    def _on_analyze_done(self, result: dict, btn, identity: str = "") -> None:
        self._reset_analyze_btn(btn)
        verdict = result.get("final_verdict", "UNKNOWN")
        conf = result.get("final_confidence", 0)
        src = "cloud" if result.get("cloud") else "local"
        detail = (result.get("cloud") or result.get("local") or {})
        reason = detail.get("reasoning") or detail.get("justification") or ""
        self._set_analysis_status(f"🔍 [{verdict} · {conf}% · {src}] {reason}", identity)

    def _on_analyze_err(self, msg: str, btn, identity: str = "") -> None:
        self._reset_analyze_btn(btn)
        self._set_analysis_status(f"⚠ Analyze failed: {msg}", identity)

    def _allow_event(self, event) -> bool:
        """Confirm a reversible, expiring exact-rule/pattern suppression."""
        if _is_integrity_alert(event):
            self._status.setText(
                "Integrity alerts cannot be suppressed; investigate the trust failure."
            )
            QMessageBox.warning(
                self.window(),
                "Integrity alert cannot be allowed",
                "Angerona never suppresses integrity, signature, HMAC, ledger, or "
                "tamper failures. Review the evidence and resolve its cause.",
            )
            return False
        module, selector, description = _alert_suppression_scope(event)
        answer = QMessageBox.question(
            self.window(),
            "Temporarily suppress matching alerts",
            f"Suppress {description} for 15 minutes?\n\n"
            "This does not trust a process, change detector settings, or suppress "
            "other alerts from the module. The action is visible here and can be "
            "undone immediately.",
            QMessageBox.Yes | QMessageBox.No,
            QMessageBox.No,
        )
        if answer != QMessageBox.Yes:
            self._status.setText("No alert suppression was created.")
            return False
        scope = (module, selector)
        expires = time.time() + 15 * 60
        self._suppressions[scope] = expires
        self._last_suppression = scope
        self._undo_allow.setEnabled(True)
        self._publish_suppression_audit("created", scope, expires)
        self._status.setText(
            f"Temporary suppression active until "
            f"{time.strftime('%H:%M:%S', time.localtime(expires))}: {description}. "
            "Use Undo Allow to restore it now."
        )
        self._refresh_alert_presentation(force=True)
        self.suppression_changed.emit()
        return True

    def _publish_suppression_audit(
        self, action: str, scope: tuple[str, str], expires: float
    ) -> None:
        if self.bus is None or not hasattr(self.bus, "publish"):
            return
        try:
            from angerona.core.eventbus import Event

            self.bus.publish(Event(
                "Operator Alert Suppression",
                f"Temporary alert-pattern suppression {action}",
                Severity.INFO,
                details={
                    "action": action,
                    "expires_at": expires,
                    "module": scope[0],
                    "scope": scope[1],
                    "reversible": True,
                },
            ))
        except Exception:
            pass

    def _undo_last_suppression(self) -> None:
        self._undo_suppression(self._last_suppression)

    def _undo_event_suppression(self, event) -> None:
        module, selector, _description = _alert_suppression_scope(event)
        self._undo_suppression((module, selector))

    def _undo_suppression(self, scope) -> None:
        self._expire_suppressions()
        if scope is None or scope not in self._suppressions:
            self._undo_allow.setEnabled(self._last_suppression in self._suppressions)
            self._status.setText("No active temporary suppression to undo.")
            self.suppression_changed.emit()
            return
        expires = self._suppressions.pop(scope)
        self._publish_suppression_audit("revoked", scope, expires)
        if scope == self._last_suppression:
            self._last_suppression = next(reversed(self._suppressions), None)
        self._undo_allow.setEnabled(self._last_suppression is not None)
        self._status.setText(
            f"Temporary suppression revoked for {scope[0]}; matching alerts are visible."
        )
        self._refresh_alert_presentation(force=True)
        self.suppression_changed.emit()

    def _expire_suppressions(self, now: float | None = None) -> bool:
        current = time.time() if now is None else float(now)
        expired = [
            scope for scope, expiry in self._suppressions.items()
            if expiry <= current
        ]
        for scope in expired:
            self._suppressions.pop(scope, None)
            if scope == self._last_suppression:
                self._last_suppression = None
                self._undo_allow.setEnabled(False)
        if expired:
            self.suppression_changed.emit()
        return bool(expired)

    def _is_suppressed(self, event, *, now: float | None = None) -> bool:
        if not self._suppressions:
            return False
        current = time.time() if now is None else float(now)
        self._expire_suppressions(current)
        if _is_integrity_alert(event):
            return False
        module, selector, _description = _alert_suppression_scope(event)
        return self._suppressions.get((module, selector), 0.0) > current

    def _block_event(self, event) -> bool:
        """Directly contain a safely-bound process after one confirmation.

        The action is deliberately reversible suspension, never an implicit
        kill or file deletion. It is also persisted in SOAR history, but this
        path neither navigates to SOAR nor asks for a second approval there.
        """
        try:
            record = _new_soar_queue_record(event)
            process, _origin = _soar_process_preflight(
                record, self.bus, getattr(self.window(), "manager", None)
            )
            pid = int(process.pid)
            process_name = str(process.name() or "process")
        except Exception as exc:
            reason = str(exc)
            self._status.setText(f"⚠ Direct containment refused: {reason}")
            QMessageBox.warning(
                self.window(),
                "Direct Containment Refused",
                "Angerona did not change the host.\n\n"
                f"Reason: {reason}\n\n"
                "Only a live, signed, non-trusted process instance can be "
                "contained from this button.",
            )
            return False

        ts_str = time.strftime("%H:%M:%S", time.localtime(event.ts))
        details = (f"Module: {event.module}\n"
                   f"Severity: {event.severity.label}\n"
                   f"Time: {ts_str}\n\n"
                   f"Message: {event.message}\n\n"
                   f"Target: {process_name} (pid {pid})\n\n"
                   f"Confirming submits this exact process instance to Combat now.\n"
                   "A durable intent is written before suspension and the action is "
                   "reversible from Settings → Adversary Combat → Action history.\n"
                   f"No process is killed and no file is deleted.")
        dlg = QMessageBox(self.window())
        dlg.setWindowTitle("Confirm Direct Containment")
        dlg.setText(f"Suspend {process_name} (pid {pid})?")
        dlg.setInformativeText(details)
        dlg.setStandardButtons(QMessageBox.Ok | QMessageBox.Cancel)
        dlg.setDefaultButton(QMessageBox.Cancel)
        dlg.setIcon(QMessageBox.Warning)
        if dlg.exec() != QMessageBox.Ok:
            self._status.setText("No containment action completed (cancelled).")
            return False

        # Refuse an unaudited host mutation: history must be durable before the
        # process action. Execution then performs its own second identity/HMAC
        # check to close the confirmation-time race.
        if not _append_soar_queue_record(record):
            self._status.setText(
                "⚠ Containment refused because the SOAR audit record could not be written."
            )
            return False
        try:
            result = _execute_approved_soar_record(
                record, self.bus, getattr(self.window(), "manager", None)
            )
        except Exception as exc:
            reason = str(exc)
            _update_soar_queue_record(
                _soar_record_id(record),
                status="FAILED — no host action taken",
                execution_error=reason[:1000],
            )
            self._status.setText(f"⚠ Containment failed safely: {reason}")
            return False
        updated = _update_soar_queue_record(
            _soar_record_id(record),
            status=_SOAR_SUBMITTED,
            submitted_at=time.time(),
            execution_result=result,
        )
        suffix = "" if updated else " (SOAR history status update failed)"
        self._status.setText(f"✓ {result}{suffix}")
        return True

    def _insert_row(
        self, pos: int, e, row_identity: str | None = None,
        prepared: _PreparedAlertRow | None = None,
    ) -> None:
        if self._is_suppressed(e):
            return
        self.table.insertRow(pos)
        ts_item = _TimestampItem(e.ts)
        ts_item.setData(Qt.UserRole, e)      # store event for click lookup
        ts_item.setData(
            Qt.UserRole + 1,
            row_identity or _event_record_identity(e, self.bus) + ":0",
        )
        self.table.setItem(pos, 0, ts_item)
        # node_origin: alerts forwarded by a remote sensor node (Remote Bridge)
        # are tagged so the operator can tell them apart from local telemetry.
        details = e.details if isinstance(getattr(e, "details", None), dict) else {}
        origin = details.get("node_origin")
        mod_item = QTableWidgetItem(f"{e.module}  ⇠{origin}" if origin else e.module)
        mod_item.setToolTip(_table_text_tooltip(
            f"{e.module}\nForwarded from remote node: {origin}" if origin else e.module
        ))
        self.table.setItem(pos, 1, mod_item)
        self.table.setItem(pos, 2, _SeverityItem(e.severity))
        message_item = QTableWidgetItem(e.message)
        self.table.setItem(pos, 3, message_item)
        path_text, path_tooltip = (
            (prepared.path_text, prepared.path_tooltip) if prepared is not None
            else _event_path_display(e)
        )
        path_item = QTableWidgetItem(path_text)
        path_item.setToolTip(_table_text_tooltip(path_tooltip))
        message_item.setToolTip(_table_text_tooltip(
            f"{e.message}\n\nArtifact locations:\n{path_tooltip}"
        ))
        self.table.setItem(pos, 4, path_item)
        # Action buttons — must use setCellWidget, not setItem
        # Lightweight clickable items replace three QWidget buttons per row.
        # At 120 rows this avoids creating/reparenting 360 controls during an
        # alert burst, the exact GUI-thread stall recorded in diagnostics.
        for col, text, bg, fg in (
                (5, "Allow", "#14532d", "#86efac"),
                (6, "Block", "#7f1d1d", "#fca5a5"),
                (7, "Analyze", "#1e3a5f", "#7dd3fc")):
            action = QTableWidgetItem(text)
            action.setTextAlignment(Qt.AlignCenter)
            action.setBackground(QColor(bg))
            action.setForeground(QColor(fg))
            action.setToolTip(f"{text} this alert")
            self.table.setItem(pos, col, action)

    _MAX_ROWS = 120   # feed cap keeps table-item refresh work bounded

    def _free_row_widgets(self, r: int) -> None:
        """Explicitly delete a row's Allow/Block/Analyze cell widgets.

        CRITICAL for long-run performance: QTableWidget.setRowCount(0)/removeRow
        does NOT delete widgets installed via setCellWidget — they orphan and leak.
        In a busy EDR the feed refreshes every couple of seconds, so without this
        the suite accumulates hundreds of thousands of dead QPushButtons over a
        session (the "slower the longer it runs" symptom). Free them here."""
        for c in (5, 6, 7):
            w = self.table.cellWidget(r, c)
            if w is not None:
                self.table.removeCellWidget(r, c)
                w.deleteLater()

    def _trim_to_cap(self) -> None:
        while self.table.rowCount() > self._MAX_ROWS:
            r = self.table.rowCount() - 1
            self._free_row_widgets(r)
            self.table.removeRow(r)

    def closeEvent(self, event) -> None:  # noqa: N802 - Qt signature
        self._accept_async_results = False
        self._cancel_alert_render()
        self._events_reader.close()
        super().closeEvent(event)

    def refresh(self) -> None:
        # Expiry is wall-clock state, independent of ledger revision. Re-render
        # when a temporary suppression lapses even if no new event arrived.
        if self._expire_suppressions():
            self._refresh_alert_presentation(force=True)
        # The pre-check is an in-memory committed revision. If a writer is busy,
        # keep the current table and retry on the next two-second refresh.
        revision = self.storage.revision()
        if revision == self._last_storage_revision or self._events_reader.busy:
            return
        self._events_reader.request()

    def _prepare_alert_snapshot(self):
        storage, revision, bus = self.storage, self.storage.revision(), self.bus
        limit = self._MAX_ROWS

        def read():
            events = storage.try_recent(limit)
            if events is None:
                return revision, None, None
            rows = _prepare_alert_rows(events, bus, limit)
            return revision, tuple(row.event for row in rows), rows

        return read

    def _apply_loaded_events(self, revision, events, prepared_rows=None) -> None:
        if not self._accept_async_results:
            return
        if events is None:
            return
        if prepared_rows is None:
            # Compatibility for explicit direct callers. Routine ledger reads
            # always supply the worker's authenticated display projection.
            self._prepared_alert_rows = None
            self._rebuild_event_rows(events)
        else:
            self._prepared_alert_rows = prepared_rows
            self._queue_alert_render(prepared_rows)
        self._events = list(events)
        self._newest_ts = float(events[0].ts) if events else 0.0
        self._last_storage_revision = revision

    def _refresh_alert_presentation(self, *, force=False) -> None:
        if self._prepared_alert_rows is None:
            self._rebuild_event_rows(self._events, force=force)
        else:
            # Suppression changes only re-project the already prepared display.
            # Button preflight and execution still authenticate their originals.
            self._queue_alert_render(self._prepared_alert_rows, force=force)

    def _cancel_alert_render(self, *_args) -> None:
        self._alert_render_generation += 1
        self._alert_render_job = None
        timer = getattr(self, "_alert_render_timer", None)
        if timer is not None and isValid(timer):
            timer.stop()

    def _queue_alert_render(self, rows, *, force=False) -> None:
        """Keep one newest display job and yield between small Qt-only batches."""
        interrupted = self._alert_render_job is not None
        self._cancel_alert_render()
        if not self._accept_async_results:
            return
        selected, counts = [], {}
        for row in rows:
            if self._is_suppressed(row.event):
                continue
            ordinal = counts.get(row.identity, 0)
            counts[row.identity] = ordinal + 1
            selected.append((row, f"{row.identity}:{ordinal}"))
        identities = tuple(identity for _row, identity in selected)
        if identities == self._rendered_event_ids and not force and not interrupted:
            return
        header = self.table.horizontalHeader()
        self._alert_render_job = {
            "generation": self._alert_render_generation,
            "rows": tuple(selected), "identities": identities, "wanted": set(identities),
            "index": 0, "scroll": self.table.verticalScrollBar().value(),
            "new": bool(set(identities) - set(self._rendered_event_ids)),
            "sort_col": header.sortIndicatorSection(), "sort_order": header.sortIndicatorOrder(),
        }
        self._alert_render_timer.start()

    def _advance_alert_render(self) -> None:
        job = self._alert_render_job
        if job is None or not self._accept_async_results:
            self._cancel_alert_render()
            return
        table = self.table
        header = table.horizontalHeader()
        job["sort_col"], job["sort_order"] = header.sortIndicatorSection(), header.sortIndicatorOrder()
        sorting, updates, blocked = table.isSortingEnabled(), table.updatesEnabled(), table.blockSignals(True)
        table.setSortingEnabled(False)
        table.setUpdatesEnabled(False)
        done = False
        deadline = time.monotonic() + 0.004
        try:
            # Sorting can change between Qt turns. Within this turn new rows
            # only append and we remove from the bottom, so one pass suffices
            # even when every old alert sorts above every new one.
            retained, obsolete = {}, []
            for index in range(table.rowCount()):
                item = table.item(index, 0)
                identity = item.data(Qt.UserRole + 1) if item is not None else None
                if identity in job["wanted"]:
                    retained[identity] = item
                else:
                    obsolete.append(index)
            # Bound rows created or removed per turn. Rebinding a retained row
            # is cheap, so it is limited only by the deadline; charging it to
            # the row budget re-sorted the whole table ~15 times per refresh.
            changes = 0
            while job["index"] < len(job["rows"]) or obsolete:
                if job is not self._alert_render_job:
                    return
                if job["index"] < len(job["rows"]):
                    row, identity = job["rows"][job["index"]]
                    item = retained.get(identity)
                    if item is not None:
                        item.setData(Qt.UserRole, row.event)
                    else:
                        if changes >= 8:
                            break
                        changes += 1
                        # Make room before insertion, keeping the visible table
                        # capped while newest rows arrive ahead of old removals.
                        if table.rowCount() >= self._MAX_ROWS and obsolete:
                            index = obsolete.pop()
                            self._free_row_widgets(index)
                            table.removeRow(index)
                        pos = table.rowCount()
                        try:
                            self._insert_row(pos, row.event, identity, row)
                        except Exception:
                            # A failed cell write may leave a valid identity
                            # on an incomplete row. Never retain it on retry.
                            if table.rowCount() > pos:
                                table.removeRow(pos)
                            raise
                    job["index"] += 1
                else:
                    if changes >= 8:
                        break
                    index = obsolete.pop()
                    self._free_row_widgets(index)
                    table.removeRow(index)
                    changes += 1
                if time.monotonic() >= deadline:
                    break
            done = job["index"] == len(job["rows"]) and not obsolete
        except Exception:
            self._rendered_event_ids = ()
            self._prepared_alert_rows = None
            self._last_storage_revision = -1
            self._cancel_alert_render()
        finally:
            if isValid(table):
                # Enabling sorting already sorts by the current indicator.
                table.setSortingEnabled(sorting)
                _restore_alert_scroll(table, job["sort_col"], job["sort_order"], job["scroll"], job["new"])
                table.setUpdatesEnabled(updates)
                table.blockSignals(blocked)
        if done and job is self._alert_render_job:
            self._rendered_event_ids = job["identities"]
            self._cancel_alert_render()
            self.table.fit_evidence_columns()
            self._update_preview()

    def _rebuild_event_rows(self, events, *, force: bool = False) -> None:
        """Reconcile by full event identity so equal timestamps cannot drop rows."""
        self._cancel_alert_render()
        self._prepared_alert_rows = None
        visible = [event for event in events if not self._is_suppressed(event)][:self._MAX_ROWS]
        identities = tuple(_event_row_identities(visible, self.bus))
        if identities == self._rendered_event_ids and not force:
            return
        previous_ids = set(self._rendered_event_ids)
        has_new_identity = any(identity not in previous_ids for identity in identities)
        hdr = self.table.horizontalHeader()
        sort_col = hdr.sortIndicatorSection()
        sort_ord = hdr.sortIndicatorOrder()
        previous_scroll = self.table.verticalScrollBar().value()
        self.table.setSortingEnabled(False)
        self.table.setUpdatesEnabled(False)
        try:
            wanted = set(identities)
            # Keep unchanged items (and their selection) during an alert burst.
            # A single incoming alert must not recreate 960 table items.
            for row in range(self.table.rowCount() - 1, -1, -1):
                item = self.table.item(row, 0)
                if item is None or item.data(Qt.UserRole + 1) not in wanted:
                    self._free_row_widgets(row)
                    self.table.removeRow(row)
            retained = {
                self.table.item(row, 0).data(Qt.UserRole + 1): self.table.item(row, 0)
                for row in range(self.table.rowCount())
            }
            for event, identity in zip(visible, identities):
                if identity in retained:
                    retained[identity].setData(Qt.UserRole, event)
                else:
                    self._insert_row(self.table.rowCount(), event, identity)
        finally:
            self.table.setSortingEnabled(True)
            self.table.sortByColumn(sort_col, sort_ord)
            _restore_alert_scroll(
                self.table, sort_col, sort_ord, previous_scroll, has_new_identity
            )
            self.table.setUpdatesEnabled(True)
        self._rendered_event_ids = identities
        self.table.fit_evidence_columns()
        self._update_preview()


# ── Bottom status strip ───────────────────────────────────────────────────────
# Each chip shows: CODE (acronym, 2-5 chars) on line 1, health-% on line 2.
# Readable chips scroll horizontally instead of compressing with module count.
# Change-detection (_prev_states) skips stylesheet regeneration for chips that
# haven't changed, keeping repaint cost O(new_events) not O(all_modules).

_CHIP_FONT: QFont | None = None  # built lazily to avoid pre-QApplication issues


def _chip_font() -> QFont:
    global _CHIP_FONT
    if _CHIP_FONT is None:
        _CHIP_FONT = QFont("Consolas", 8)
        _CHIP_FONT.setBold(True)
    return _CHIP_FONT


class SoarPanel(QFrame):
    """SOAR queue: every 'Block → SOAR' request lands here (persisted, scrollable).

    Includes a smart 'Consult AI' button that sends the whole queue — enriched
    with per-item file info + VPN/interface status — to online AIs for an opinion.
    """
    def __init__(self, bus, manager=None) -> None:
        super().__init__()
        self.setObjectName("Panel")
        self.bus = bus
        self.manager = manager
        self._queue_fingerprint: str | None = None
        self._case_focus: tuple[str, str] | None = None
        self._queue_records: dict[str, dict] = {}
        self._queue_display_rows: dict[str, tuple] = {}
        self._queue_reader = AsyncSnapshot(
            self, self._prepare_queue_snapshot, self._apply_queue_snapshot,
            name="DashboardSoarReader",
            status=lambda state: self._status.setToolTip(
                "Queue current" if state == "current" else
                "Updating queue; previous records remain available" if state == "updating" else
                "Queue refresh unavailable; previous records retained until the next refresh"
            ),
        )
        self._last_clear_archive: Path | None = None
        # Approval must be acquired in this live UI session. Persisted JSONL is
        # history, not an authorization boundary, so editing it cannot enable
        # Execute after a restart.
        self._approved_requests: dict[str, str] = {}
        lay = QVBoxLayout(self)
        lay.setContentsMargins(14, 12, 14, 14)
        self._title = _ClickableSection(
            "SOAR Queue  —  Review → Approve → Execute, or Dismiss",
            "Open the expanded containment-review queue and evidence summary.",
        )
        self._title.clicked.connect(self._open_overview)
        lay.addWidget(self._title)
        self._case_refresh_timer = QTimer(self)
        self._case_refresh_timer.setSingleShot(True)
        self._case_refresh_timer.timeout.connect(self._force_queue_refresh)
        self._authority_caption = QLabel(_SOAR_AUTHORITY_CAPTION)
        self._authority_caption.setObjectName("soarAuthorityCaption")
        self._authority_caption.setWordWrap(True)
        self._authority_caption.setStyleSheet("color:#94a3b8; font-size:11px;")
        lay.addWidget(self._authority_caption)

        self.table = QTableWidget(0, 5)
        self.table.setHorizontalHeaderLabels(["Time", "Source module", "Severity", "Message", "Status"])
        hdr = self.table.horizontalHeader()
        hdr.setSectionResizeMode(3, QHeaderView.Stretch)
        self.table.verticalHeader().setVisible(False)
        self.table.setEditTriggers(QTableWidget.NoEditTriggers)
        self.table.setSelectionBehavior(QTableWidget.SelectRows)
        self.table.setSelectionMode(QTableWidget.SingleSelection)
        self.table.setAlternatingRowColors(True)
        self.table.cellDoubleClicked.connect(self._open_record)
        self.table.itemSelectionChanged.connect(self._sync_action_buttons)
        # Right-click → per-alert AI analysis
        self.table.setContextMenuPolicy(Qt.CustomContextMenu)
        self.table.customContextMenuRequested.connect(self._row_context_menu)
        lay.addWidget(self.table)

        actions = QHBoxLayout()
        self._btn_review = QPushButton("Review details")
        self._btn_review.setObjectName("soarReviewButton")
        self._btn_review.setToolTip(
            "Inspect persisted evidence and the exact proposed target. No host action."
        )
        self._btn_review.clicked.connect(self._review_selected)
        actions.addWidget(self._btn_review)
        self._btn_approve = QPushButton("Approve")
        self._btn_approve.setObjectName("soarApproveButton")
        self._btn_approve.setToolTip(
            "Approve this request for this UI session. Approval alone changes no host state."
        )
        self._btn_approve.setStyleSheet(
            "background:#14532d;color:#bbf7d0;font-weight:700;"
        )
        self._btn_approve.clicked.connect(self._approve_selected)
        actions.addWidget(self._btn_approve)
        self._btn_dismiss = QPushButton("Reject / Dismiss")
        self._btn_dismiss.setObjectName("soarDismissButton")
        self._btn_dismiss.setToolTip(
            "Close this request without changing the host. The history record remains."
        )
        self._btn_dismiss.clicked.connect(self._dismiss_selected)
        actions.addWidget(self._btn_dismiss)
        actions.addStretch(1)
        self._btn_execute = QPushButton("Execute approved containment")
        self._btn_execute.setObjectName("soarExecuteButton")
        self._btn_execute.setToolTip(
            "After approval, revalidate the signed event and exact process identity, "
            "then suspend it. A final confirmation is always required."
        )
        self._btn_execute.setStyleSheet(
            "background:#7f1d1d;color:#fecaca;font-weight:800;"
        )
        self._btn_execute.clicked.connect(self._execute_selected)
        actions.addWidget(self._btn_execute)
        lay.addLayout(actions)

        row = QHBoxLayout()
        self._status = QLabel("")
        self._status.setStyleSheet("color:#94a3b8; font-size:12px;")
        row.addWidget(self._status, 1)
        self._btn_ai_sel = QPushButton("🤖 Ask AI (selected)")
        self._btn_ai_sel.setToolTip(
            "Deep-dive AI analysis of the selected alert — includes file hash, "
            "parent process, open connections, VPN status, and system health snapshot.")
        self._btn_ai_sel.setStyleSheet("background:#1e3a5f;color:#bfdbfe;font-weight:700;")
        self._btn_ai_sel.clicked.connect(self._consult_ai_selected)
        row.addWidget(self._btn_ai_sel)
        self._btn_ai = QPushButton("🤖 Consult AI on queue")
        self._btn_ai.setToolTip("Send every queued item — with file info + VPN/interface "
                                "status — to online AIs (Claude first) for triage.")
        self._btn_ai.setStyleSheet("background:#4c1d95;color:#e9d5ff;font-weight:700;")
        self._btn_ai.clicked.connect(self._consult_ai)
        row.addWidget(self._btn_ai)
        self._btn_clear = QPushButton("Archive & clear history")
        self._btn_clear.setToolTip(
            "After confirmation, move queue evidence into a recoverable archive."
        )
        self._btn_clear.clicked.connect(self._clear)
        row.addWidget(self._btn_clear)
        self._btn_restore_clear = QPushButton("Restore last clear")
        self._btn_restore_clear.setEnabled(False)
        self._btn_restore_clear.clicked.connect(self._restore_last_clear)
        row.addWidget(self._btn_restore_clear)
        lay.addLayout(row)
        self._sync_action_buttons()

    def refresh(self) -> None:
        self._queue_reader.request()

    def _prepare_queue_snapshot(self):
        bus = self.bus
        controller = getattr(self.manager, "_breach_state_controller", None)

        def read():
            items = _read_soar_queue(strict=True)
            if _reconcile_soar_submission_receipts(items, bus):
                items = _read_soar_queue(strict=True)
            items = copy.deepcopy(items)
            # Newest rows render first, so reverse each case's kill/isolate/
            # quarantine order here to show it top-down in the table.
            items.extend(reversed(_case_response_rows(controller)))
            fingerprint = hashlib.sha256(json.dumps(
                items, sort_keys=True, default=str, separators=(",", ":"),
            ).encode("utf-8")).hexdigest()
            return items, fingerprint

        return read

    def focus_case_response(self, case_id: str, kind: str) -> None:
        """Select the requested live case row once the queue refresh finishes."""
        self.table.setCurrentItem(None)
        self._case_focus = (case_id, kind)
        self._status.setText("Finding the selected case in the response queue…")
        self._force_queue_refresh()

    def _select_case_response(self):
        if self._case_focus is None:
            return
        case_id, kind = self._case_focus
        self._case_focus = None
        from angerona.core.breach_state import response_row_id
        wanted = response_row_id(case_id, kind)
        fresh = self._fresh_case_row(wanted)
        if (fresh and fresh.get("case_id") == case_id and fresh["action"].get("kind") == kind
                and fresh == self._queue_records.get(wanted)):
            for index in range(self.table.rowCount()):
                item = self.table.item(index, 0)
                if item.data(Qt.UserRole) == wanted and item.data(Qt.UserRole + 1) == f"{wanted}:0":
                    self.table.selectRow(index)
                    self.table.scrollToItem(item)
                    self.table.setFocus()
                    return
        self.table.setCurrentItem(None)
        self._status.setText("This case row changed or is unavailable. Review the current case before continuing.")

    def _apply_queue_snapshot(self, snapshot) -> None:
        items, fingerprint = snapshot
        if fingerprint == self._queue_fingerprint:
            self._select_case_response()
            self._sync_action_buttons()
            return
        selected_item = self.table.item(self.table.currentRow(), 0)
        selected_key = selected_item.data(Qt.UserRole + 1) if selected_item else None
        scroll = self.table.verticalScrollBar().value()
        occurrences: dict[str, int] = {}
        keyed = []
        for record in reversed(items):
            request_id = _soar_record_id(record)
            ordinal = occurrences.get(request_id, 0)
            occurrences[request_id] = ordinal + 1
            keyed.append((f"{request_id}:{ordinal}", request_id, record))
        wanted = {key for key, _, _ in keyed}
        display_rows = {}
        self.table.setUpdatesEnabled(False)
        self.table.blockSignals(True)
        try:
            for r in range(self.table.rowCount() - 1, -1, -1):
                item = self.table.item(r, 0)
                if item is None or item.data(Qt.UserRole + 1) not in wanted:
                    self.table.removeRow(r)
            retained = {
                self.table.item(r, 0).data(Qt.UserRole + 1): self.table.item(r, 0)
                for r in range(self.table.rowCount())
            }
            for r, (key, request_id, rec) in enumerate(keyed):
                item = retained.get(key)
                if item is None:
                    self.table.insertRow(r)
                    for col in range(5):
                        self.table.setItem(r, col, QTableWidgetItem())
                    item = self.table.item(r, 0)
                    item.setData(Qt.UserRole, request_id)
                    item.setData(Qt.UserRole + 1, key)
                elif item.row() != r:
                    old_row = item.row()
                    cells = [self.table.takeItem(old_row, col) for col in range(5)]
                    self.table.removeRow(old_row)
                    self.table.insertRow(r)
                    for col, cell in enumerate(cells):
                        self.table.setItem(r, col, cell)
                display = (
                    rec.get("ts", 0),
                    str(rec.get("origin_module", "")), str(rec.get("severity", "")),
                    str(rec.get("message", "")), str(rec.get("status", "")),
                )
                display_rows[key] = display
                if selected_key == key:
                    self.table.selectRow(r)
                if display == self._queue_display_rows.get(key):
                    continue
                values = [time.strftime("%m-%d %H:%M:%S", time.localtime(display[0])), *display[1:]]
                for col, value in enumerate(values):
                    cell = self.table.item(r, col)
                    if cell.text() != value:
                        cell.setText(value)
                st = self.table.item(r, 4)
                status = str(rec.get("status", "")).upper()
                color = (
                    "#22c55e" if status.startswith(("EXECUTED", "LIFTED"))
                    else "#ef4444" if status.startswith(("FAILED", "DISMISSED"))
                    else "#38bdf8" if status.startswith("APPROVED")
                    else "#fb923c" if status.startswith("HELD")
                    else "#f59e0b"
                )
                if st.foreground().color() != QColor(color):
                    st.setForeground(QColor(color))
            if selected_key not in wanted:
                self.table.setCurrentItem(None)
            self.table.verticalScrollBar().setValue(scroll)
        except Exception:
            self._queue_display_rows.clear()
            raise
        finally:
            self.table.blockSignals(False)
            self.table.setUpdatesEnabled(True)
        # A failed render is retried; a display snapshot never grants approval.
        self._queue_records = {_soar_record_id(record): record for record in items}
        self._queue_display_rows = display_rows
        self._queue_fingerprint = fingerprint
        pending = sum(
            1 for record in items
            if str(record.get("status", "")).upper().startswith("PENDING")
        )
        approved = sum(
            1 for record in items
            if str(record.get("status", "")).upper().startswith("APPROVED")
        )
        self._status.setText(
            f"{len(items)} history item(s) · {pending} pending · {approved} approved. "
            "Approval does not execute; Execute always confirms and revalidates."
        )
        self._select_case_response()
        self._sync_action_buttons()

    def closeEvent(self, event) -> None:  # noqa: N802 - Qt signature
        self._case_refresh_timer.stop()
        self._queue_reader.close()
        super().closeEvent(event)

    def _selected_request_id(self) -> str:
        row = self.table.currentRow()
        item = self.table.item(row, 0) if row >= 0 else None
        return str(item.data(Qt.UserRole) or "") if item is not None else ""

    def _record_for_row(self, row: int, *, fresh: bool = False) -> dict | None:
        item = self.table.item(int(row), 0)
        request_id = str(item.data(Qt.UserRole) or "") if item is not None else ""
        if not fresh:
            return self._queue_records.get(request_id)
        if self._is_case_row(self._queue_records.get(request_id)):
            return self._fresh_case_row(request_id)
        items = _read_soar_queue()
        return next(
            (record for record in items if _soar_record_id(record) == request_id),
            None,
        )

    def _selected_record(self, *, fresh: bool = False) -> dict | None:
        row = self.table.currentRow()
        return self._record_for_row(row, fresh=fresh) if row >= 0 else None

    @staticmethod
    def _is_case_row(record) -> bool:
        return isinstance(record, dict) and record.get("case_response") is True

    def _fresh_case_row(self, request_id: str) -> dict | None:
        controller = getattr(self.manager, "_breach_state_controller", None)
        return next(
            (row for row in _case_response_rows(controller)
             if row["request_id"] == request_id),
            None,
        )

    @staticmethod
    def _terminal_record(record: dict) -> bool:
        status = str(record.get("status", "")).upper()
        if SoarPanel._is_case_row(record):
            details = record.get("details")
            details = details if isinstance(details, dict) else {}
            if details.get("case_resolved") is True or details.get("evidence_live") is not True:
                return True
            return status.startswith(
                ("SUBMITTED", "EXECUTED", "DISMISSED", "FAILED", "LIFTED")
            )
        return status.startswith(("SUBMITTED", "EXECUTED", "DISMISSED", "FAILED"))

    def _sync_action_buttons(self) -> None:
        record = self._selected_record()
        selected = record is not None
        terminal = self._terminal_record(record) if record is not None else True
        request_id = _soar_record_id(record) if record is not None else ""
        if self._is_case_row(record):
            # The breach controller owns this row's same-session approval and
            # revalidates it; the persisted/displayed status grants nothing.
            approved = bool(not terminal and record.get("status") == _SOAR_APPROVED)
            self._btn_review.setEnabled(True)
            self._btn_approve.setEnabled(not terminal and not approved)
            self._btn_dismiss.setEnabled(not terminal)
            self._btn_execute.setEnabled(approved)
            self._btn_execute.setToolTip(
                "After approval, Adversary Combat re-verifies the case evidence, "
                "installed Protect authority, saved policy and the exact target. "
                "Source Observe sessions end as HELD with the reason."
            )
            return
        approved = bool(
            request_id in self._approved_requests
            and self._approved_requests[request_id]
            == _soar_authorization_digest(record)
            and not terminal
        )
        executable = bool(
            approved
            and isinstance(record.get("action"), dict)
            and record["action"].get("kind") == "suspend_process"
        ) if record is not None else False
        self._btn_review.setEnabled(selected)
        self._btn_approve.setEnabled(selected and not terminal and not approved)
        self._btn_dismiss.setEnabled(selected and not terminal)
        self._btn_execute.setEnabled(executable)
        if approved and not executable:
            self._btn_execute.setToolTip(
                "This item is review-only and has no safely-bound process target."
            )
        else:
            self._btn_execute.setToolTip(
                "After approval, revalidate the signed event and exact process "
                "identity, then suspend it. A final confirmation is always required."
            )

    def _force_queue_refresh(self) -> None:
        self._queue_fingerprint = None
        self._sync_action_buttons()
        self._queue_reader.request(invalidate=True)

    def _review_selected(self) -> None:
        row = self.table.currentRow()
        record = self._record_for_row(row) if row >= 0 else None
        if record is None:
            self._status.setText("Select a SOAR item to review.")
            return
        if not self._is_case_row(record):
            _update_soar_queue_record(
                _soar_record_id(record), reviewed_at=time.time()
            )
        self._open_record(row, 0)

    def _case_row_decision(self, record: dict, operation: str) -> None:
        """Send one operator decision on a breach-case row to its controller."""
        kind = str(record["action"].get("kind", ""))
        targets = [str(value)[:300] for value in record["action"].get("targets", [])][:16]
        if self._terminal_record(record):
            self._status.setText("That case response is closed; open the case report for its state.")
            return
        if operation == "execute" and record.get("status") != _SOAR_APPROVED:
            self._status.setText(
                "Execute refused: approve this case response in the current session first."
            )
            return
        title, question = {
            "approve": ("Approve case response",
                        "Approve this response for the current Angerona session?\n\n"
                        "Approval alone does not change the host. Execute remains a "
                        "separate, confirmed action."),
            "execute": ("Execute approved case response",
                        "Submit this approved response to Adversary Combat now?\n\n"
                        "Combat re-verifies the signed case evidence, installed Protect "
                        "authority, saved policy and each exact target, then journals a "
                        "receipt. Without that authority the row ends as HELD."),
            "dismiss": ("Reject / Dismiss case response",
                        "Dismiss this response without changing the host? The case and "
                        "its timeline remain."),
        }[operation]
        if QMessageBox.question(
            self.window(),
            title,
            f"{record.get('origin_module', '')} · {kind}\n"
            f"{_CASE_ROW_PROMPTS.get(kind, '')}\n\n"
            + "\n".join(f"• {value}" for value in targets)
            + f"\n\n{question}",
            QMessageBox.Yes | QMessageBox.No,
            QMessageBox.No,
        ) != QMessageBox.Yes:
            return
        controller = getattr(self.manager, "_breach_state_controller", None)
        request = getattr(controller, "request_response", None)
        queued = False
        if callable(request):
            try:
                queued = request(record["request_id"], operation, expected_row=record) is True
            except Exception:
                queued = False
        self._force_queue_refresh()
        # The review worker applies the decision within a fraction of a second.
        self._case_refresh_timer.start(600)
        self._status.setText(
            {
                "approve": "Approval requested. Wait for APPROVED before selecting Execute.",
                "execute": "Execution requested. Check each target and receipt in the updated row.",
                "dismiss": "Dismissal requested. Check the updated row for confirmation.",
            }[operation] if queued
            else "The breach review controller did not accept the request; no host action was taken."
        )

    def _approve_selected(self) -> None:
        record = self._selected_record(fresh=True)
        if record is None:
            self._status.setText("Select a SOAR item to approve.")
            return
        if self._is_case_row(record):
            self._case_row_decision(record, "approve")
            return
        if self._terminal_record(record):
            self._status.setText("That request is already closed and cannot be approved.")
            return
        try:
            _soar_origin_event(record, self.bus)
        except Exception as exc:
            self._status.setText(
                f"Approval refused: authoritative origin evidence is unavailable ({exc})."
            )
            return
        action = record.get("action", {})
        action_text = (
            f"Suspend pid {action.get('pid')} (reversible)"
            if isinstance(action, dict) and action.get("kind") == "suspend_process"
            else "Review-only item; no executable target is available"
        )
        answer = QMessageBox.question(
            self.window(),
            "Approve SOAR Request",
            f"Approve this request for the current Angerona session?\n\n"
            f"Source: {record.get('origin_module', '')}\n"
            f"Proposed action: {action_text}\n\n"
            "Approval alone does not change the host. Execute remains a separate, "
            "confirmed action.",
            QMessageBox.Yes | QMessageBox.No,
            QMessageBox.No,
        )
        if answer != QMessageBox.Yes:
            return
        request_id = _soar_record_id(record)
        if not _update_soar_queue_record(
            request_id, status=_SOAR_APPROVED, approved_at=time.time()
        ):
            self._status.setText("Approval was not saved; no response was authorized.")
            return
        self._approved_requests[request_id] = _soar_authorization_digest(record)
        self._force_queue_refresh()
        if isinstance(action, dict) and action.get("kind") == "suspend_process":
            self._status.setText(
                "Approved for this session. Select Execute to revalidate and contain."
            )
        else:
            self._status.setText(
                "Reviewed and approved as evidence only; no executable target exists."
            )

    def _dismiss_selected(self) -> None:
        record = self._selected_record(fresh=True)
        if record is None:
            self._status.setText("Select a SOAR item to dismiss.")
            return
        if self._is_case_row(record):
            self._case_row_decision(record, "dismiss")
            return
        if self._terminal_record(record):
            self._status.setText("That request is already closed.")
            return
        if QMessageBox.question(
            self.window(),
            "Reject / Dismiss SOAR Request",
            "Dismiss this request without changing the host? The audit history "
            "will remain available.",
            QMessageBox.Yes | QMessageBox.No,
            QMessageBox.No,
        ) != QMessageBox.Yes:
            return
        request_id = _soar_record_id(record)
        if _update_soar_queue_record(
            request_id, status=_SOAR_DISMISSED, dismissed_at=time.time()
        ):
            self._approved_requests.pop(request_id, None)
            self._force_queue_refresh()
            self._status.setText("Request dismissed; no host action was taken.")
        else:
            self._status.setText("Could not persist the dismissal; request remains open.")

    def _execute_selected(self) -> None:
        record = self._selected_record(fresh=True)
        if record is None:
            self._status.setText("Select an approved SOAR item to execute.")
            return
        if self._is_case_row(record):
            self._case_row_decision(record, "execute")
            return
        request_id = _soar_record_id(record)
        approved_digest = (
            self._approved_requests[request_id]
            if request_id in self._approved_requests
            else None
        )
        if (
            approved_digest is None
            or approved_digest != _soar_authorization_digest(record)
        ):
            self._approved_requests.pop(request_id, None)
            self._status.setText(
                "Execute refused: the request changed or lacks current-session approval; "
                "review and approve it again."
            )
            return
        try:
            process, _origin = _soar_process_preflight(record, self.bus, self.manager)
            pid = int(process.pid)
            name = str(process.name() or "process")
        except Exception as exc:
            reason = str(exc)
            _update_soar_queue_record(
                request_id,
                status="FAILED — no host action taken",
                execution_error=reason[:1000],
            )
            self._approved_requests.pop(request_id, None)
            self._force_queue_refresh()
            self._status.setText(f"Execution refused safely: {reason}")
            return
        if QMessageBox.question(
            self.window(),
            "Execute Approved Containment",
            f"Suspend {name} (pid {pid}) now?\n\n"
            "Angerona will revalidate the signed alert, allowlist, protected-process "
            "rules, PID creation time, name, and executable again, then submit the "
            "exact suspension to Combat's durable intent/commit/undo journal.",
            QMessageBox.Yes | QMessageBox.No,
            QMessageBox.No,
        ) != QMessageBox.Yes:
            return
        # The confirmation dialog gives another local process time to replace a
        # mutable queue line. Re-read and compare the exact authorization digest
        # immediately before the response sink.
        fresh = next(
            (
                candidate
                for candidate in _read_soar_queue()
                if _soar_record_id(candidate) == request_id
            ),
            None,
        )
        if (
            fresh is None
            or approved_digest != _soar_authorization_digest(fresh)
        ):
            self._approved_requests.pop(request_id, None)
            self._force_queue_refresh()
            self._status.setText(
                "Execution refused: the approved request changed during confirmation."
            )
            return
        record = fresh
        try:
            result = _execute_approved_soar_record(record, self.bus, self.manager)
        except Exception as exc:
            reason = str(exc)
            _update_soar_queue_record(
                request_id,
                status="FAILED — no host action taken",
                execution_error=reason[:1000],
            )
            self._approved_requests.pop(request_id, None)
            self._force_queue_refresh()
            self._status.setText(f"Execution failed safely: {reason}")
            return
        updated = _update_soar_queue_record(
            request_id,
            status=_SOAR_SUBMITTED,
            submitted_at=time.time(),
            execution_result=result,
        )
        self._approved_requests.pop(request_id, None)
        self._force_queue_refresh()
        self._status.setText(
            result if updated else f"{result} Queue status update failed; bus audit retained."
        )

    def _open_record(self, row: int, _column: int) -> None:
        record = self._record_for_row(row)
        if record is None:
            return

        def _build() -> FuturisticDetailDialog:
            module = str(record.get("origin_module", "Unknown"))
            dialog = FuturisticDetailDialog(
                f"SOAR Evidence · {module}",
                "Operator-requested containment evidence. This view is read-only; "
                "AI consultation and response controls remain explicit actions.",
                "#f59e0b",
                self.window(),
                (820, 560),
            )
            dialog.add_metric("Severity", str(record.get("severity", "")), "#ef4444")
            dialog.add_metric("Status", str(record.get("status", "")), "#f59e0b")
            dialog.add_metric("Source", module, "#38bdf8")
            details = record.get("details", {}) or {}
            dialog.add_metric("PID", str(details.get("pid", "—")), "#c084fc")
            message = QLabel(str(record.get("message", "")))
            message.setWordWrap(True)
            message.setStyleSheet("font-size:14px; font-weight:700;")
            dialog.content.addWidget(message)
            evidence = QPlainTextEdit()
            evidence.setReadOnly(True)
            evidence.setPlainText(json.dumps(record, indent=2, default=str)[:40_000])
            dialog.content.addWidget(evidence, 1)
            dialog.footer_status.setText(
                "Persisted queue record · use Ask AI (selected) for live enrichment"
            )
            return dialog

        _show_nonmodal_from(self.table, _build, "#f59e0b")

    def _open_overview(self) -> None:
        def _build() -> FuturisticDetailDialog:
            items = _read_soar_queue()
            dialog = FuturisticDetailDialog(
                "SOAR Queue · Containment Review",
                "Newest-first operator Block requests. Queue entries are review "
                "artifacts—not proof that a containment action succeeded.",
                "#f59e0b",
                self.window(),
                (920, 620),
            )
            high = sum(
                1
                for record in items
                if str(record.get("severity", "")).upper()
                in {"HIGH", "CRITICAL"}
            )
            sources = {
                str(record.get("origin_module", ""))
                for record in items
                if record.get("origin_module")
            }
            dialog.add_metric("Queued", str(len(items)), "#f59e0b")
            dialog.add_metric("High / critical", str(high), "#ef4444")
            dialog.add_metric("Source modules", str(len(sources)), "#38bdf8")
            table = QTableWidget(0, 5)
            table.setHorizontalHeaderLabels(
                ["Time", "Source", "Severity", "Message", "Status"]
            )
            table.horizontalHeader().setSectionResizeMode(3, QHeaderView.Stretch)
            table.verticalHeader().setVisible(False)
            table.setEditTriggers(QTableWidget.NoEditTriggers)
            table.setSelectionBehavior(QTableWidget.SelectRows)
            for record in reversed(items[-300:]):
                table.insertRow(table.rowCount())
                current = table.rowCount() - 1
                when = time.strftime(
                    "%m-%d %H:%M:%S",
                    time.localtime(float(record.get("ts", 0.0))),
                )
                values = (
                    when,
                    str(record.get("origin_module", "")),
                    str(record.get("severity", "")),
                    str(record.get("message", "")),
                    str(record.get("status", "")),
                )
                for column, value in enumerate(values):
                    table.setItem(current, column, QTableWidgetItem(value))
            dialog.content.addWidget(table, 1)
            dialog.footer_status.setText(
                "Showing newest 300 persisted review records"
            )
            return dialog

        _show_nonmodal_from(self._title, _build, "#f59e0b")

    def _clear(self) -> bool:
        if not _read_soar_queue() and not _soar_queue_state_path().exists():
            self._status.setText("SOAR history is already empty.")
            return False
        answer = QMessageBox.question(
            self.window(),
            "Archive and clear SOAR history",
            "Move the current SOAR queue and review state into a recoverable "
            "archive, then clear the visible history?\n\nNo evidence is permanently "
            "deleted. Use Restore last clear before new queue items arrive, or "
            "recover the timestamped archive from the data directory.",
            QMessageBox.Yes | QMessageBox.No,
            QMessageBox.No,
        )
        if answer != QMessageBox.Yes:
            return False
        try:
            with _SOAR_QUEUE_CACHE_LOCK:
                archive = _archive_soar_history()
                _invalidate_soar_queue_cache()
        except Exception as exc:
            self._status.setText(f"SOAR history was not cleared: {exc}")
            QMessageBox.warning(
                self.window(),
                "SOAR archive failed",
                "The queue remains available unless the message below reports a "
                f"rollback failure.\n\n{exc}",
            )
            return False
        if archive is None:
            self._status.setText("SOAR history is already empty.")
            return False
        self._last_clear_archive = archive
        self._btn_restore_clear.setEnabled(True)
        self._approved_requests.clear()
        self._queue_fingerprint = None
        self.refresh()
        self._status.setText(f"SOAR history archived safely at {archive}")
        return True

    def _restore_last_clear(self) -> bool:
        archive = self._last_clear_archive
        if archive is None:
            self._status.setText("No same-session SOAR archive is available to restore.")
            return False
        answer = QMessageBox.question(
            self.window(),
            "Restore archived SOAR history",
            "Restore the most recently archived SOAR queue? This is refused if "
            "new queue history exists, so no newer evidence can be overwritten.",
            QMessageBox.Yes | QMessageBox.No,
            QMessageBox.No,
        )
        if answer != QMessageBox.Yes:
            return False
        try:
            with _SOAR_QUEUE_CACHE_LOCK:
                _restore_soar_archive(archive)
                _invalidate_soar_queue_cache()
        except Exception as exc:
            self._status.setText(f"SOAR archive was not restored: {exc}")
            QMessageBox.warning(
                self.window(), "SOAR restore failed", str(exc)
            )
            return False
        self._last_clear_archive = None
        self._btn_restore_clear.setEnabled(False)
        self._queue_fingerprint = None
        self.refresh()
        self._status.setText("The most recently archived SOAR history was restored.")
        return True

    # ── System context ────────────────────────────────────────────────────────
    def _gather_system_context(self) -> str:
        """Snapshot of system health at query time — sent to AI with every prompt."""
        lines = []
        try:
            lines.append(f"host={platform.node()} os={platform.version()[:60]}")
        except Exception:
            pass
        try:
            import psutil
            vm = psutil.virtual_memory()
            lines.append(f"ram_used={vm.percent}% cpu={psutil.cpu_percent(interval=0.15):.0f}%")
            lines.append(f"proc_count={len(psutil.pids())} conn_count={len(psutil.net_connections(kind='inet'))}")
            boot = time.time() - psutil.boot_time()
            h, m = divmod(int(boot // 60), 60)
            lines.append(f"uptime={h}h{m}m")
        except Exception:
            pass
        try:
            from angerona.core.net_interfaces import classify_interfaces, VIRTUAL_VPN
            ifaces = classify_interfaces()
            vpn = {n: v for n, v in ifaces.items() if v == VIRTUAL_VPN}
            lines.append(f"vpn_tunnels={'none' if not vpn else ','.join(vpn.keys())}")
        except Exception:
            pass
        # Angerona module health summary
        if self.manager:
            try:
                statuses = []
                for m in self.manager.modules:
                    h = getattr(m, "_health", None)
                    if h and h.get("pct", 100) < 50:
                        statuses.append(f"{m.name}:{h.get('pct')}%")
                if statuses:
                    lines.append(f"unhealthy_modules={';'.join(statuses)}")
            except Exception:
                pass
        # Threat level from bus
        if self.bus:
            try:
                recent = self.bus.recent(5)
                crits = sum(1 for e in recent if e.severity.value >= 4)
                lines.append(f"recent_crits_5min={crits}")
            except Exception:
                pass
        return " | ".join(lines)

    def _enrich(self, rec: dict) -> str:
        """Deep-enrich one queued item: process tree, file hash, connections, VPN."""
        d = rec.get("details", {}) or {}
        bits = []
        pid = d.get("pid")
        path = d.get("path") or d.get("image") or d.get("exe")

        # ── Process info ───────────────────────────────────────────────────
        try:
            import psutil
            if pid:
                p = psutil.Process(int(pid))
                with p.oneshot():
                    path = path or p.exe()
                    bits.append(f"proc={p.name()}(pid={pid})")
                    try:
                        parent = p.parent()
                        bits.append(f"parent={parent.name()}(pid={parent.pid})")
                    except Exception:
                        pass
                    # All TCP connections for this PID
                    try:
                        conns = p.connections(kind="inet")
                        remote_set = {
                            f"{c.raddr.ip}:{c.raddr.port}"
                            for c in conns if c.raddr
                        }
                        if remote_set:
                            bits.append(f"open_connections={','.join(sorted(remote_set)[:6])}")
                    except Exception:
                        pass
        except Exception:
            if pid:
                bits.append(f"pid={pid}")

        # ── File attributes + hash ─────────────────────────────────────────
        if path and os.path.exists(path):
            try:
                stt = os.stat(path)
                bits.append(f"path={path}")
                bits.append(
                    f"size={stt.st_size}B "
                    f"created={time.strftime('%Y-%m-%d', time.localtime(stt.st_ctime))} "
                    f"modified={time.strftime('%Y-%m-%d', time.localtime(stt.st_mtime))}"
                )
                # SHA-256 (skip files > 64 MB to stay fast in GUI thread)
                if stt.st_size < 64 * 1024 * 1024:
                    sha = hashlib.sha256()
                    with open(path, "rb") as fh:
                        for chunk in iter(lambda: fh.read(65536), b""):
                            sha.update(chunk)
                    bits.append(f"sha256={sha.hexdigest()}")
            except Exception:
                bits.append(f"path={path}")
            # Windows Authenticode / digital signature quick check
            if os.name == "nt":
                try:
                    out = _authenticode_status(path)
                    bits.append(f"signature={out}")
                except Exception:
                    pass

        # ── VPN / network ──────────────────────────────────────────────────
        try:
            from angerona.core.net_interfaces import classify_interfaces, VIRTUAL_VPN
            ifaces = classify_interfaces()
            vpn = [n for n, t in ifaces.items() if t == VIRTUAL_VPN]
            bits.append(f"vpn={'yes:' + ','.join(vpn) if vpn else 'no'}")
        except Exception:
            pass

        raddr = d.get("raddr") or d.get("remote_ip")
        if raddr:
            bits.append(f"remote={raddr}:{d.get('rport', '')}")

        return " | ".join(bits) if bits else "(no details)"

    # ── Right-click context menu ───────────────────────────────────────────────
    def _row_context_menu(self, pos) -> None:
        row = self.table.rowAt(pos.y())
        if row < 0:
            return
        self.table.setCurrentCell(row, 0)
        menu = QMenu(self)
        act_review = QAction("Review details", self)
        act_approve = QAction("Approve", self)
        act_execute = QAction("Execute approved containment", self)
        act_dismiss = QAction("Reject / Dismiss", self)
        act_ai   = QAction("🤖 Ask AI about this alert", self)
        act_copy = QAction("📋 Copy message", self)
        record = self._record_for_row(row)
        request_id = _soar_record_id(record) if record is not None else ""
        terminal = self._terminal_record(record) if record is not None else True
        act_approve.setEnabled(record is not None and not terminal)
        act_execute.setEnabled(request_id in self._approved_requests and not terminal)
        act_dismiss.setEnabled(record is not None and not terminal)
        menu.addAction(act_review)
        menu.addAction(act_approve)
        menu.addAction(act_execute)
        menu.addAction(act_dismiss)
        menu.addSeparator()
        menu.addAction(act_ai)
        menu.addAction(act_copy)
        chosen = menu.exec(self.table.viewport().mapToGlobal(pos))
        if chosen == act_review:
            self._review_selected()
        elif chosen == act_approve:
            self._approve_selected()
        elif chosen == act_execute:
            self._execute_selected()
        elif chosen == act_dismiss:
            self._dismiss_selected()
        elif chosen == act_ai:
            self._consult_ai_single(row)
        elif chosen == act_copy:
            item = self.table.item(row, 3)
            if item:
                QGuiApplication.clipboard().setText(item.text())

    def _consult_ai_selected(self) -> None:
        rows = {idx.row() for idx in self.table.selectedIndexes()}
        if not rows:
            self._status.setText("Select a row first, then click Ask AI (selected).")
            return
        self._consult_ai_single(sorted(rows)[0])

    def _consult_ai_single(self, row: int) -> None:
        """Deep-dive AI analysis of one specific SOAR queue item."""
        items = _read_soar_queue()
        # items are displayed newest-first; row 0 = items[-1]
        idx = len(items) - 1 - row
        if idx < 0 or idx >= len(items):
            self._status.setText("Row out of range — refresh and try again.")
            return
        try:
            from angerona.gui.ai_consult_dialog import AIConsultDialog
        except Exception as exc:
            self._status.setText(f"Consult AI unavailable: {exc}")
            return
        rec = items[idx]
        sys_ctx = self._gather_system_context()
        enriched = self._enrich(rec)
        prompt = (
            "You are a Tier-3 SOC analyst reviewing a single operator-flagged SOAR alert.\n"
            "Provide:\n"
            "  1. Likely intent / threat classification\n"
            "  2. Confidence (Low / Medium / High) with reasoning\n"
            "  3. Recommended immediate action (kill / suspend / isolate / allow / investigate)\n"
            "  4. Suggested next forensic steps\n"
            "  5. Any indicators of compromise to hunt for\n\n"
            f"=== Alert ===\n"
            f"Severity : {rec.get('severity','')}\n"
            f"Module   : {rec.get('origin_module','')}\n"
            f"Message  : {rec.get('message','')}\n\n"
            f"=== Enrichment ===\n{enriched}\n\n"
            f"=== System state at query time ===\n{sys_ctx}"
        )
        dlg = AIConsultDialog(
            f"SOAR — AI deep-dive: {rec.get('origin_module','')} alert",
            prompt,
            default_filename="soar_single_alert_ai.md",
            parent=self.window(),
        )
        _show_nonmodal(dlg)

    def _consult_ai(self) -> None:
        items = _read_soar_queue()
        if not items:
            self._status.setText("SOAR queue is empty.")
            return
        try:
            from angerona.gui.ai_consult_dialog import AIConsultDialog
        except Exception as exc:
            self._status.setText(f"Consult AI unavailable: {exc}")
            return
        sys_ctx = self._gather_system_context()
        lines = [
            "You are a Tier-3 SOC analyst reviewing operator-blocked containment items.\n"
            "For EACH item give:\n"
            "  • likely intent & threat classification\n"
            "  • confidence (Low/Medium/High)\n"
            "  • recommended action (kill/suspend/isolate/allow/investigate) + one-line why\n"
            "  • if multiple items share a source IP, PID, or file — call out the pattern.\n\n"
            f"=== System snapshot ===\n{sys_ctx}\n",
        ]
        for i, rec in enumerate(items[-25:], 1):
            lines.append(
                f"[{i}] {rec.get('severity','')} | {rec.get('origin_module','')} | "
                f"{rec.get('message','')}\n     {self._enrich(rec)}"
            )
        prompt = "\n\n".join(lines)
        dlg = AIConsultDialog("SOAR — AI review of the containment queue", prompt,
                              default_filename="soar_ai_review.md", parent=self.window())
        _show_nonmodal(dlg)


class _ClickableChip(QLabel):
    """A status chip that emits its module name when clicked."""
    clicked = Signal(str)

    def __init__(self, name: str) -> None:
        super().__init__()
        self._name = name
        self.setCursor(Qt.PointingHandCursor)
        self.setFocusPolicy(Qt.StrongFocus)
        self.setAccessibleName(name)
        self.setSizePolicy(QSizePolicy.Fixed, QSizePolicy.Fixed)

    def mousePressEvent(self, ev) -> None:  # noqa: N802 (Qt signature)
        if ev.button() == Qt.LeftButton:
            self.clicked.emit(self._name)
        super().mousePressEvent(ev)

    def keyPressEvent(self, event) -> None:  # noqa: N802
        if event.key() in (Qt.Key_Return, Qt.Key_Enter, Qt.Key_Space):
            self.clicked.emit(self._name)
            event.accept()
            return
        super().keyPressEvent(event)

    def focusInEvent(self, event) -> None:  # noqa: N802
        super().focusInEvent(event)
        ancestor = self.parentWidget()
        while ancestor is not None:
            if isinstance(ancestor, _ChipScrollArea):
                ancestor.interacted.emit()
                ancestor.ensureWidgetVisible(self, 12, 0)
                break
            ancestor = ancestor.parentWidget()


class _ChipScrollArea(QScrollArea):
    """Wheel/trackpad input browses a ribbon without requiring Shift."""

    interacted = Signal()

    def wheelEvent(self, event) -> None:  # noqa: N802
        self.interacted.emit()
        delta = event.pixelDelta()
        amount = delta.x() or delta.y()
        if not amount:
            angle = event.angleDelta()
            amount = (angle.x() or angle.y()) // 3
        bar = self.horizontalScrollBar()
        bar.setValue(bar.value() - amount)
        event.accept()

    def keyPressEvent(self, event) -> None:  # noqa: N802
        self.interacted.emit()
        super().keyPressEvent(event)


class _ModuleStrip(QFrame):
    """A labelled, bounded-height ribbon with readable module chips."""

    interacted = Signal()

    def __init__(self, manager, title: str, summary: str) -> None:
        super().__init__()
        self.manager = manager
        outer = QHBoxLayout(self)
        outer.setContentsMargins(8, 4, 8, 4)
        outer.setSpacing(10)
        self._caption = QWidget()
        caption_layout = QVBoxLayout(self._caption)
        caption_layout.setContentsMargins(0, 0, 0, 0)
        caption_layout.setSpacing(1)
        self._heading = QLabel(title)
        self._heading.setStyleSheet("font-weight:700; background:transparent;")
        self._summary = QLabel(summary)
        self._summary.setStyleSheet("color:#94a3b8; background:transparent;")
        caption_layout.addWidget(self._heading)
        caption_layout.addWidget(self._summary)
        outer.addWidget(self._caption)
        self._scroll = _ChipScrollArea()
        self._scroll.setFrameShape(QFrame.NoFrame)
        self._scroll.setWidgetResizable(True)
        self._scroll.setVerticalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
        self._scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarAsNeeded)
        self._scroll.setMinimumWidth(0)
        self._scroll.setAccessibleName(f"Module {title.lower()} ribbon")
        self._scroll.setToolTip("Scroll to browse modules · Tab then Enter to open details")
        self._scroll.interacted.connect(self.interacted)
        self._scroll.horizontalScrollBar().sliderPressed.connect(self.interacted)
        self._scroll.horizontalScrollBar().actionTriggered.connect(lambda _action: self.interacted.emit())
        content = QWidget()
        content.setObjectName("ModuleRibbonContent")
        self._lay = QHBoxLayout(content)
        self._lay.setContentsMargins(0, 0, 0, 0)
        self._lay.setSpacing(6)
        self._lay.setSizeConstraint(QLayout.SetMinimumSize)
        self._lay.setAlignment(Qt.AlignLeft | Qt.AlignVCenter)
        self._scroll.setWidget(content)
        outer.addWidget(self._scroll, 1)
        self._chips: dict[str, _ClickableChip] = {}
        self._prev: dict = {}
        self._built_names: tuple[str, ...] = ()
        self._dimensions_pending = False
        self._ribbon_closed = False
        self._target_names: tuple[str, ...] = ()
        self._chip_reconcile_job = None
        self._chip_reconcile_timer = QTimer(self)
        self._chip_reconcile_timer.setInterval(1)
        self._chip_reconcile_timer.timeout.connect(self._advance_chip_reconcile)
        self._dimensions_timer = QTimer(self)
        self._dimensions_timer.setSingleShot(True)
        self._dimensions_timer.timeout.connect(self._flush_dimensions)
        self.destroyed.connect(self._cancel_chip_reconcile)

    def _module_names(self) -> tuple[str, ...]:
        # Registration runs on the loader. Copy its current in-memory mapping,
        # rather than retaining an iterator across Qt operations.
        return tuple(sorted(self.manager.modules.copy()))

    def _remove_chip(self, name: str) -> None:
        chip = self._chips.pop(name, None)
        self._prev.pop(name, None)
        if chip is not None:
            self._lay.removeWidget(chip)
            chip.hide()
            chip.deleteLater()

    def _prepare_new_chip(self, name: str, chip) -> None:
        """Subclasses may paint from cached state before insertion."""

    def _insert_chip(self, name: str, callback) -> None:
        chip = _ClickableChip(name)
        chip.setParent(self._scroll.widget())
        chip.setAlignment(Qt.AlignCenter)
        chip.setFont(_chip_font())
        if callback is not None:
            chip.clicked.connect(callback)
        self._prepare_new_chip(name, chip)
        self._size_chip(name, chip)
        position = sum(existing < name for existing in self._chips)
        self._chips[name] = chip
        self._chips = dict(sorted(self._chips.items()))
        self._lay.insertWidget(position, chip)

    def _rebuild(self, callback) -> None:
        """Retain unchanged health chips and their focus/style cache."""
        if self._ribbon_closed:
            return
        names = self._module_names()
        wanted = set(names)
        for name in tuple(self._chips):
            if name not in wanted:
                self._remove_chip(name)
        for name in names:
            if name not in self._chips:
                self._insert_chip(name, callback)
        self._built_names = self._target_names = names
        self._update_strip_geometry()

    def _start_chip_reconcile(self, names, callback) -> None:
        self._cancel_chip_reconcile()
        self._target_names = names
        wanted = set(names)
        self._chip_reconcile_job = {
            "names": names, "callback": callback,
            "remove": tuple(name for name in self._chips if name not in wanted),
            "add": tuple(name for name in names if name not in self._chips),
            "remove_index": 0, "add_index": 0,
        }

    def _queue_chip_reconcile(self, callback) -> None:
        """Coalesce loader churn into one latest-target resource ribbon job."""
        if self._ribbon_closed:
            return
        names = self._module_names()
        if names == self._target_names and (
            self._chip_reconcile_job is not None or names == self._built_names
        ):
            return
        self._start_chip_reconcile(names, callback)
        self._advance_chip_reconcile()

    def _advance_chip_reconcile(self) -> None:
        job = self._chip_reconcile_job
        if job is None or self._ribbon_closed:
            self._cancel_chip_reconcile()
            return
        # Replace obsolete targets even between ordinary dashboard refreshes.
        names = self._module_names()
        if names != job["names"]:
            self._start_chip_reconcile(names, job["callback"])
            job = self._chip_reconcile_job
        deadline = time.monotonic() + 0.004
        changed = False
        for _ in range(8):
            if job is not self._chip_reconcile_job or self._ribbon_closed:
                return
            if job["remove_index"] < len(job["remove"]):
                name = job["remove"][job["remove_index"]]
                job["remove_index"] += 1
                self._remove_chip(name)
            elif job["add_index"] < len(job["add"]):
                name = job["add"][job["add_index"]]
                job["add_index"] += 1
                self._insert_chip(name, job["callback"])
            else:
                break
            changed = True
            if time.monotonic() >= deadline:
                break
        if changed:
            self._update_strip_geometry()
        if (job["remove_index"] == len(job["remove"])
                and job["add_index"] == len(job["add"])):
            self._built_names = job["names"]
            self._cancel_chip_reconcile()
        else:
            self._chip_reconcile_timer.start()

    def _cancel_chip_reconcile(self, *_args) -> None:
        self._chip_reconcile_job = None
        timer = getattr(self, "_chip_reconcile_timer", None)
        if timer is not None and isValid(timer):
            timer.stop()

    def closeEvent(self, event) -> None:  # noqa: N802
        self._ribbon_closed = True
        self._cancel_chip_reconcile()
        self._dimensions_pending = False
        self._dimensions_timer.stop()
        super().closeEvent(event)

    def _size_chip(self, name: str, chip) -> None:
        module = self.manager.modules.get(name)
        if module is None:
            return
        code = _short_code(module)
        metrics = chip.fontMetrics()
        width = max(68, metrics.horizontalAdvance(code) + 22,
                    metrics.horizontalAdvance("100%") + 22)
        height = max(42, metrics.lineSpacing() * 2 + 10)
        if chip.width() != width or chip.height() != height:
            chip.setFixedSize(width, height)

    def _update_strip_geometry(self) -> None:
        height = max((chip.height() for chip in self._chips.values()), default=42)
        metrics = self._heading.fontMetrics()
        width = max(108, metrics.horizontalAdvance("ACTIVITY") + 10,
                    metrics.horizontalAdvance("999/999 live") + 10)
        if self._caption.width() != width:
            self._caption.setFixedWidth(width)
        height = (max(height, self._caption.sizeHint().height())
                  + self._scroll.horizontalScrollBar().sizeHint().height() + 8)
        if self.height() != height:
            self.setFixedHeight(height)

    def _update_dimensions(self) -> None:
        if not hasattr(self, "_chips") or self._ribbon_closed:
            return
        # Font/theme changes still resize every chip, once per coalesced turn.
        for name, chip in self._chips.items():
            self._size_chip(name, chip)
        self._update_strip_geometry()

    def changeEvent(self, event) -> None:  # noqa: N802
        super().changeEvent(event)
        if event.type() in (QEvent.FontChange, QEvent.StyleChange):
            self._queue_dimensions()

    def _queue_dimensions(self) -> None:
        if (not hasattr(self, "_dimensions_timer") or self._ribbon_closed
                or self._dimensions_pending):
            return
        self._dimensions_pending = True
        self._dimensions_timer.start(0)

    def _flush_dimensions(self) -> None:
        self._dimensions_pending = False
        if not self._ribbon_closed:
            self._update_dimensions()

    def enterEvent(self, event) -> None:  # noqa: N802
        self.interacted.emit()
        super().enterEvent(event)


class StatusStrip(_ModuleStrip):
    def __init__(self, manager, on_chip_click=None, config=None) -> None:
        super().__init__(manager, "HEALTH", "Starting…")
        self.setObjectName("StatusStrip")
        self._config = config
        self._on_chip_click = on_chip_click   # callback(name) → open module window
        self._manual_until = time.monotonic() + 4.0
        self._pan_direction = 1
        self._motion_enabled = False
        self._companion = None
        self._pause = QPushButton("Pause")
        self._pause.setCheckable(True)
        self._pause.setAccessibleName("Pause automatic module ribbon scrolling")
        self._pause.setToolTip("Pause automatic scrolling. Wheel, scrollbar and keyboard always work.")
        self._pause.setStyleSheet("padding:2px 6px; font-size:11px;")
        self._pause.toggled.connect(self._pause_changed)
        self._caption.layout().addWidget(self._pause)
        self.interacted.connect(self.pause_for_interaction)
        from angerona.gui.presentation_timer import PresentationTimer
        self._pan_timer = PresentationTimer(self, pressure_sensitive=False, cosmetic=True)
        self._pan_timer.setInterval(80)
        self._pan_timer.timeout.connect(self._advance_pan)
        self._scroll.horizontalScrollBar().rangeChanged.connect(lambda _low, _high: self._update_motion())
        self._build()

    def _build(self) -> None:
        self._rebuild(self._on_chip_click)

    def set_companion(self, strip) -> None:
        """Keep paired resource/health ribbons aligned with one motion timer."""
        self._companion = strip
        left = self._scroll.horizontalScrollBar()
        right = strip._scroll.horizontalScrollBar()
        left.valueChanged.connect(right.setValue)
        right.valueChanged.connect(left.setValue)
        strip.interacted.connect(self.pause_for_interaction)

    def pause_for_interaction(self) -> None:
        self._manual_until = time.monotonic() + 12.0

    def _pause_changed(self, paused: bool) -> None:
        self._pause.setText("Resume" if paused else "Pause")
        self.pause_for_interaction()
        self._update_motion()

    def _update_motion(self) -> None:
        from angerona.gui.header_controls import motion_allowed
        from angerona.core.background_pacing import get_pacing_controller
        self._motion_enabled = (motion_allowed(self._config)
                                and not get_pacing_controller().chill_active())
        active = (self._motion_enabled and self.isVisible() and not self.window().isMinimized()
                  and not self._pause.isChecked()
                  and self._scroll.horizontalScrollBar().maximum() > 0)
        self._pause.setEnabled(self._motion_enabled)
        if active:
            if not self._pan_timer.isActive():
                self._pan_timer.start()
        else:
            self._pan_timer.stop()

    def _advance_pan(self) -> None:
        if not self.isVisible() or self.window().isMinimized():
            self._pan_timer.stop()
            return
        if not self._motion_enabled or self._pause.isChecked():
            return
        strips = (self, self._companion) if self._companion is not None else (self,)
        focused = QApplication.focusWidget()
        if any(strip.underMouse() or (focused is not None and
               (focused is strip._scroll or strip._scroll.isAncestorOf(focused)))
               for strip in strips):
            self.pause_for_interaction()
            return
        if time.monotonic() < self._manual_until:
            return
        bar = self._scroll.horizontalScrollBar()
        if bar.maximum() <= 0:
            return
        next_value = bar.value() + self._pan_direction
        if next_value < 0 or next_value > bar.maximum():
            self._pan_direction *= -1
            self._manual_until = time.monotonic() + 3.0
            return
        bar.setValue(next_value)

    def showEvent(self, event) -> None:  # noqa: N802
        super().showEvent(event)
        self._update_motion()

    def hideEvent(self, event) -> None:  # noqa: N802
        self._pan_timer.stop()
        super().hideEvent(event)

    def refresh(self) -> None:
        if self._built_names != tuple(sorted(self.manager.modules)):
            self._build()
        self._update_motion()
        running_count = 0
        for name, chip in self._chips.items():
            mod = self.manager.modules.get(name)
            if not mod:
                continue
            enabled = _manager_enabled(self.manager, mod)
            running_count += bool(enabled and mod.status == "running")
            state = mod.health_state if enabled else "off"
            pct_text = ((f"{mod.health}%" if mod.status == "running"
                         else mod.status[:3].upper()) if enabled else "OFF")
            note = str(mod.health_note or "")
            key = (state, pct_text, note)
            if self._prev.get(name) == key:
                continue                     # nothing changed — skip repaint
            self._prev[name] = key
            color = HEALTH_COLOR.get(state, "#6b7280")
            code  = _short_code(mod)
            text = f"{code}\n{pct_text}"
            tooltip = f"{mod.name}  {pct_text}" + (f"  [{note}]" if note else "")
            if chip.text() != text:
                chip.setText(text)
            if chip.toolTip() != tooltip:
                chip.setToolTip(tooltip)
                chip.setAccessibleDescription(tooltip)
            style = (
                f"QLabel {{background:#1a{color[1:]}; color:{color};"
                f"border:1px solid #55{color[1:]}; border-radius:8px;"
                f"padding:2px 5px; font-weight:700;}}"
                "QLabel:focus {border:1px solid #e2e8f0;}"
            )
            if chip.styleSheet() != style:
                chip.setStyleSheet(style)
        summary = f"{running_count}/{len(self._chips)} live"
        if self._summary.text() != summary:
            self._summary.setText(summary)
        self._summary.setToolTip("Running sensors / discovered sensors. Each chip shows its coverage health.")


# ── Resource-intensity strip ──────────────────────────────────────────────────
# A second row of chips, aligned under the StatusStrip, showing how resource-hungry
# each module currently is (0–100%). 0 = not running (red); low = green/good; the
# busier a module is, the higher the % and the more amber→red it becomes. Since
# modules are threads inside one process (no per-thread RSS in Python), intensity
# is a heuristic: a static heaviness weight for known heavy scanners + a live bonus
# from how many events the module has emitted recently (real, changing activity).
_HEAVY_MODULES = {
    "Process Monitor", "Network Monitor", "Memory Time-Machine",
    "Memory Injection Scanner", "YARA Scanner", "Packet Sniffer",
    "Ransomware Heuristics", "Sysmon Event Bridge", "ETW Core Listener",
    "Upstream Threat Intel Sync", "API Patch / Anti-Blinding Detector",
    "Persistence Sweep", "Network Protocol Deep Decoder", "WLAN Monitor",
    "ARP Watchdog", "AMSI Bridge", "AV Telemetry Bridge",
    "Data Provenance Graph", "Hardware-Rooted Integrity",
}


def _intensity_color(pct: int, running: bool) -> str:
    if not running or pct <= 0:
        return "#ef4444"          # off → red
    if pct < 34:
        return "#22c55e"          # low → green/good
    if pct < 67:
        return "#f59e0b"          # medium → amber
    return "#f97316"              # heavy → orange-red


class ResourceStrip(_ModuleStrip):
    """Per-module resource-intensity chips (0–100%), aligned under the StatusStrip."""

    def __init__(self, manager, bus) -> None:
        super().__init__(manager, "ACTIVITY", "Estimated")
        self.setObjectName("ResourceStrip")
        self.bus = bus
        self._latest_activity: dict[str, int] = {}
        self._summary.setToolTip("Estimated intensity from recent events and sensor workload; not measured CPU usage.")
        self._build()

    def _build(self) -> None:
        self._queue_chip_reconcile(self._open_resource)

    def _prepare_new_chip(self, name: str, chip) -> None:
        self._paint_resource_chip(name, chip, self._latest_activity)

    def _intensity(self, name: str, mod, activity: dict) -> int:
        if getattr(mod, "status", "") != "running":
            return 0
        base = 42 if name in _HEAVY_MODULES else 16
        bonus = min(52, activity.get(name, 0) * 8)
        return max(1, min(100, base + bonus))

    def refresh(self) -> None:
        # This is the existing bounded in-memory activity view. Timer turns
        # reuse it and never collect another backend snapshot.
        activity: dict[str, int] = {}
        try:
            for e in self.bus.recent(120):
                activity[e.module] = activity.get(e.module, 0) + 1
        except Exception:
            pass
        self._latest_activity = activity
        if self._built_names != self._module_names():
            self._build()
        for name, chip in self._chips.items():
            self._paint_resource_chip(name, chip, activity)

    def _paint_resource_chip(self, name: str, chip, activity: dict) -> None:
        mod = self.manager.modules.get(name)
        if not mod:
            return
        enabled = _manager_enabled(self.manager, mod)
        running = enabled and getattr(mod, "status", "") == "running"
        pct = self._intensity(name, mod, activity) if enabled else 0
        key = (pct, running, enabled)
        if self._prev.get(name) == key:
            return
        self._prev[name] = key
        color = _intensity_color(pct, running) if enabled else HEALTH_COLOR["off"]
        label = f"{pct}%" if enabled else "OFF"
        text = f"{_short_code(mod)}\n{label}"
        tooltip = (f"{mod.name} — estimated resource intensity {pct}%"
                   + ("" if running else " (stopped)")
                   + ". Based on recent events and sensor workload; not measured CPU usage.")
        if chip.text() != text:
            chip.setText(text)
        if chip.toolTip() != tooltip:
            chip.setToolTip(tooltip)
            chip.setAccessibleDescription(tooltip)
        style = (
            f"QLabel {{background:#1a{color[1:]}; color:{color};"
            f"border:1px solid #55{color[1:]}; border-radius:8px;"
            f"padding:2px 5px; font-weight:700;}}"
            "QLabel:focus {border:1px solid #e2e8f0;}")
        if chip.styleSheet() != style:
            chip.setStyleSheet(style)

    def _resource_snapshot(self, name: str) -> dict:
        module = self.manager.modules.get(name)
        if module is None:
            return {}
        recent = []
        activity: dict[str, int] = {}
        try:
            all_recent = self.bus.recent(120)
            for event in all_recent:
                activity[event.module] = activity.get(event.module, 0) + 1
            for event in reversed(all_recent):
                if event.module == name and len(recent) < 25:
                    recent.append(event)
        except Exception:
            pass
        return {
            "intensity": self._intensity(name, module, activity),
            "health": int(getattr(module, "health", 0)),
            "status": str(getattr(module, "status", "unknown")),
            "events": recent,
        }

    def _open_resource(self, name: str) -> None:
        source = self._chips.get(name)
        if source is None:
            return
        _show_nonmodal_from(
            source,
            lambda: ModuleResourceDialog(
                name, self._resource_snapshot, self.window()
            ),
            "#fb923c",
        )


# ── Command console (interactive prompt + AI) ────────────────────────────────
class CommandConsolePanel(QFrame):
    """Embedded console — now ARIA's home. Type an IR command (try 'help') or just
    talk to ARIA in plain language; ARIA's replies stream in live. Everything runs
    on a background thread so AI calls never freeze the UI. This is the single ARIA
    prompt bar: the orb HUD sits beside it and the Live Alerts stay in their own
    panel so you can watch alerts and talk to ARIA at the same time."""
    _result = Signal(str)
    _token = Signal(str)     # one streamed ARIA chunk (live typing effect)

    def __init__(self, backend) -> None:
        super().__init__()
        self.setObjectName("Panel")
        self.backend = backend
        self._stream_ask = None          # optional fn(text, on_token)->str (ARIA)
        aria_enabled = bool(getattr(getattr(backend, "config", None), "aria_enabled", False))
        self._prompt_label = "ARIA#" if aria_enabled else "IR#"
        lay = QVBoxLayout(self)
        lay.setContentsMargins(14, 12, 14, 12)
        self._title = _ClickableSection(
            "ARIA Console" if aria_enabled else "Incident Response Console",
            "Open the expanded guarded-command operations deck. "
            + ("Ask ARIA in plain language, or type 'help' for commands."
               if aria_enabled else "ARIA is optional and currently off; enable it in Settings > ARIA."),
        )
        self._title.clicked.connect(self._open_detail)
        lay.addWidget(self._title)

        self.out = QPlainTextEdit()
        self.out.setReadOnly(True)
        self.out.setMaximumBlockCount(4000)
        self.out.setFont(QFont("Fira Code", 10))
        self.out.setStyleSheet("background:#0b0d12; color:#cbd5e1; border:1px solid #232a36; border-radius:8px;")
        lay.addWidget(self.out)

        row = QHBoxLayout()
        self.spin = QLabel("")
        # No fixed min-width (was 150px) so the prompt bar can shrink; the label
        # sizes to its transient "WORKING…" text only while a command runs.
        self.spin.setStyleSheet("color:#1f9cff; font-weight:800; font-size:14px; "
                                "letter-spacing:1px;")
        row.addWidget(self.spin)
        prompt = QLabel(self._prompt_label)
        prompt.setStyleSheet("color:#22c55e; font-weight:700; font-family:Consolas;")
        row.addWidget(prompt)
        self.inp = QLineEdit()
        self.inp.setPlaceholderText(
            "what's my posture?   ·   ps   ·   kill 1234   ·   trust my running apps"
            if aria_enabled else
            "help   ·   ps   ·   modules   ·   threat   ·   enable ARIA in Settings > ARIA"
        )
        self.inp.setStyleSheet("font-family:Consolas;")
        self.inp.returnPressed.connect(self._submit)
        row.addWidget(self.inp)
        lay.addLayout(row)

        # Spinner (braille dots) shown while a command / self-test runs.
        self._busy = 0
        self._frames = "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏"
        self._frame = 0
        self._spin_timer = QTimer(self)
        self._spin_timer.timeout.connect(self._tick)

        self._result.connect(self._on_result)
        self._token.connect(self._on_token)
        self._append(
            "ARIA console ready — ask me anything, or type 'help' for commands."
            if aria_enabled else
            "Incident-response console ready. ARIA, voice, awareness, and hand controls "
            "are off; enable them explicitly in Settings > ARIA."
        )

    def set_stream_ask(self, fn) -> None:
        """Wire ARIA's streaming brain. fn(text, on_token)->str; free-form input
        (anything that isn't a known command) streams through it token-by-token."""
        self._stream_ask = fn

    def _submit(self) -> None:
        text = self.inp.text().strip()
        self.inp.clear()
        if not text:
            return
        if text.lower() == "clear":
            self.out.clear()
            return
        self._append(f"{self._prompt_label} {text}")
        self._start_busy()
        threading.Thread(target=self._work, args=(text,), daemon=True).start()

    def run_command(self, text: str) -> None:
        """Run a command programmatically (e.g. from a toolbar button)."""
        self._append(f"{self._prompt_label} {text}")
        self._start_busy()
        threading.Thread(target=self._work, args=(text,), daemon=True).start()

    def _work(self, text: str) -> None:
        # Free-form text → stream through ARIA if wired; real commands run normally.
        try:
            if self._stream_ask is not None and not self.backend.is_command(text):
                emitted = {"n": 0}

                def _tok(chunk: str) -> None:
                    if chunk:
                        emitted["n"] += 1
                        self._token.emit(chunk)

                self._token.emit("ARIA: ")
                ans = str(self._stream_ask(text, _tok))
                if emitted["n"] == 0:        # instant / non-streaming answer
                    self._token.emit(ans)
                self._result.emit("")         # finalize turn (newline + end busy)
                return
            result = self.backend.run(text)
        except Exception as exc:
            result = f"error: {exc}"
        self._result.emit(result)

    def _on_token(self, chunk: str) -> None:
        """Append one streamed ARIA chunk inline at the end (GUI thread)."""
        self.out.moveCursor(QTextCursor.End)
        self.out.insertPlainText(chunk)
        self.out.moveCursor(QTextCursor.End)
        self.out.verticalScrollBar().setValue(self.out.verticalScrollBar().maximum())

    def _on_result(self, text: str) -> None:
        self._append(text)
        self._end_busy()

    # ── Spinner ──────────────────────────────────────────────────────────────
    def _start_busy(self) -> None:
        self._busy += 1
        if not self._spin_timer.isActive():
            self._spin_timer.start(90)

    def _end_busy(self) -> None:
        self._busy = max(0, self._busy - 1)
        if self._busy == 0:
            self._spin_timer.stop()
            self.spin.setText("")

    def _tick(self) -> None:
        self._frame = (self._frame + 1) % len(self._frames)
        self.spin.setText(f"{self._frames[self._frame]}  WORKING…")

    def _append(self, text: str) -> None:
        if text:
            self.out.appendPlainText(text)
        self.out.verticalScrollBar().setValue(self.out.verticalScrollBar().maximum())

    def refresh(self) -> None:
        pass  # console is event-driven; nothing to poll

    def _open_detail(self) -> None:
        _show_nonmodal_from(
            self._title,
            lambda: ConsoleDetailDialog(self, self.window()),
            "#2dd4bf",
        )


# ── Shark Attack — live offense monitor (non-modal) ───────────────────────────
class SharkMonitorDialog(QDialog):
    """Live narration window for a running Shark Attack drill — what it's
    doing and where, as it happens. Deliberately non-modal: it's meant to sit
    next to the main dashboard so you can watch the OFFENSE narration here
    and the DEFENSE side (Alerts panel, Modules table, status strip) react
    live in the main window at the same time. Closing this window does not
    stop the drill — it only hides the narration; the AAR review window
    still opens automatically when the run finishes."""

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self.setWindowTitle("Live Offense Monitor")
        self.setMinimumSize(980, 520)
        if parent:
            self.setStyleSheet(parent.styleSheet())
        # Non-modal + not auto-deleted on close, so MainWindow can keep
        # reusing/showing the same instance across multiple drills.
        self.setWindowModality(Qt.NonModal)
        self.setAttribute(Qt.WA_DeleteOnClose, False)
        lay = QVBoxLayout(self)

        from angerona.gui.animations import RunSpinner
        title = QLabel("\U0001F988  Offense — a live view of what the drill is doing")
        title.setObjectName("PageTitle")
        self.run_spinner = RunSpinner()
        trow = QHBoxLayout()
        trow.addWidget(title)
        trow.addStretch(1)
        trow.addWidget(self.run_spinner)
        lay.addLayout(trow)
        hint = QLabel("This window narrates the simulated attack as it unfolds. Keep the "
                     "main dashboard in view — its Alerts panel, Modules table, and status "
                     "strip show the defense reacting in real time.")
        hint.setWordWrap(True)
        hint.setStyleSheet("color:#9aa4b2;")
        lay.addWidget(hint)

        # ── Flight Instructor Mode — Cyber Security Academy's live AI coach ──
        # Purely additive: when off, this dialog behaves exactly as before
        # (raw engine narration only). When on, MainWindow also streams a
        # short AI explanation of each stage into this same log, using the
        # same append() path — so it's one interleaved, timestamped feed.
        fi_row = QHBoxLayout()
        self.fi_check = QCheckBox("\U0001F393 Flight Instructor Mode — AI coaching narration")
        self.fi_style = QComboBox()
        self.fi_style.addItems(["analogy", "technical"])
        self.fi_style.setToolTip("Explanation register: plain-language analogy, or precise technical detail.")
        fi_row.addWidget(self.fi_check)
        fi_row.addWidget(self.fi_style)
        fi_row.addStretch(1)
        lay.addLayout(fi_row)

        panes = QHBoxLayout()
        # Left pane: the OFFENSE — the test running and its results.
        left = QVBoxLayout()
        lh = QLabel("\U0001F5E1️  OFFENSE — test run & results")
        lh.setStyleSheet("color:#f87171; font-weight:700;")
        left.addWidget(lh)
        self.log = QPlainTextEdit()
        self.log.setReadOnly(True)
        self.log.setMaximumBlockCount(4000)
        self.log.setFont(QFont("Fira Code", 10))
        self.log.setStyleSheet(
            "background:#0b0d12; color:#7dd3fc; border:1px solid #232a36; border-radius:8px;")
        left.addWidget(self.log)
        panes.addLayout(left, 1)
        # Right pane: the FLIGHT INSTRUCTOR — analogy/technical coaching per step.
        right = QVBoxLayout()
        rh = QLabel("\U0001F393  FLIGHT INSTRUCTOR — what it's doing & why")
        rh.setStyleSheet("color:#a78bfa; font-weight:700;")
        right.addWidget(rh)
        self.instructor = QPlainTextEdit()
        self.instructor.setReadOnly(True)
        self.instructor.setMaximumBlockCount(4000)
        self.instructor.setFont(QFont("Fira Code", 10))
        self.instructor.setStyleSheet(
            "background:#0b0d12; color:#c4b5fd; border:1px solid #232a36; border-radius:8px;")
        self.instructor.setPlaceholderText(
            "Enable 'Flight Instructor Mode' above to stream a plain-language ANALOGY or a "
            "precise TECHNICAL explanation of each step here (pick the register in the dropdown).")
        right.addWidget(self.instructor)
        panes.addLayout(right, 1)
        lay.addLayout(panes)

        row = QHBoxLayout()
        row.addStretch(1)
        close = QPushButton("Close (drill keeps running)")
        close.clicked.connect(self.hide)
        row.addWidget(close)
        lay.addLayout(row)

    def reset(self) -> None:
        self.log.clear()
        self.instructor.clear()
        self.run_spinner.stop()

    def begin_run(self, estimated_seconds: float) -> None:
        """Start the live progress wheel for a drill of roughly this duration.
        The bar eases toward ~95% over the estimate, then finish_run() completes it."""
        self.run_spinner.begin_estimated(estimated_seconds, "Simulation running")

    def finish_run(self) -> None:
        """Snap the wheel to a green 100% — the drill has finished."""
        self.run_spinner.finish("Simulation complete")

    def append(self, line: str) -> None:
        ts = time.strftime("%H:%M:%S")
        self.log.appendPlainText(f"[{ts}] {line}")
        self.log.verticalScrollBar().setValue(self.log.verticalScrollBar().maximum())

    def append_instructor(self, line: str) -> None:
        ts = time.strftime("%H:%M:%S")
        self.instructor.appendPlainText(f"[{ts}] {line}")
        self.instructor.verticalScrollBar().setValue(self.instructor.verticalScrollBar().maximum())


# ── Shark Attack — After-Action Report (dialog) ───────────────────────────────


def _load_verified_aar_text(
    data_dir: Path,
    *,
    basename: str,
    expected_kind: str,
    expected_run_id: str = "",
    expected_report_sha256: str = "",
    expected_head_sha256: str = "",
    expected_sequence: int = 0,
) -> str:
    """Load one identity-held AAR pair bound to the review window.

    A valid older HMAC is still valid history, not permission to replace the
    newer report already opened by this dialog.  The expected run and JSON-byte
    digest therefore become immutable refresh high-water marks.
    """
    from angerona.core import report_attest

    root = Path(data_dir).resolve(strict=False)
    json_path = root / f"{basename}.json"
    text_path = root / f"{basename}.txt"
    head_path = root / f"{basename}.head.json"

    def read_member(path: Path) -> bytes:
        flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
        descriptor: int | None = None
        try:
            descriptor = os.open(path, flags)
            before = os.fstat(descriptor)
            path_stat = path.stat(follow_symlinks=False)
            if (
                not stat.S_ISREG(before.st_mode)
                or not stat.S_ISREG(path_stat.st_mode)
                or bool(getattr(before, "st_file_attributes", 0) & 0x400)
                or bool(getattr(path_stat, "st_file_attributes", 0) & 0x400)
                or int(getattr(before, "st_nlink", 1)) != 1
                or int(getattr(path_stat, "st_nlink", 1)) != 1
                or (before.st_dev, before.st_ino)
                != (path_stat.st_dev, path_stat.st_ino)
                or not 0 < before.st_size <= 16 * 1024 * 1024
            ):
                raise ValueError(
                    f"persisted report file has an unsafe identity: {path.name}"
                )
            remaining = int(before.st_size)
            chunks: list[bytes] = []
            while remaining:
                chunk = os.read(descriptor, min(128 * 1024, remaining))
                if not chunk:
                    raise ValueError(
                        f"persisted report file changed during read: {path.name}"
                    )
                chunks.append(chunk)
                remaining -= len(chunk)
            after = os.fstat(descriptor)
            final_path = path.stat(follow_symlinks=False)
            if (
                (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns)
                != (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns)
                or (after.st_dev, after.st_ino)
                != (final_path.st_dev, final_path.st_ino)
                or int(getattr(after, "st_nlink", 1)) != 1
                or int(getattr(final_path, "st_nlink", 1)) != 1
            ):
                raise ValueError(
                    f"persisted report file identity changed during read: {path.name}"
                )
            return b"".join(chunks)
        except OSError as exc:
            raise ValueError(
                f"authenticated persisted report file is unavailable: {path.name}"
            ) from exc
        finally:
            if descriptor is not None:
                try:
                    os.close(descriptor)
                except OSError:
                    pass

    try:
        raw_json = read_member(json_path)
        payload = json.loads(raw_json.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError("persisted report metadata is unreadable") from exc
    if not isinstance(payload, dict) or report_attest.verify(payload) != "ok":
        raise ValueError("persisted report HMAC is missing or invalid")
    if (
        payload.get("report_basename") != basename
        or payload.get("report_kind") != expected_kind
        or not str(payload.get("run_id") or "").strip()
    ):
        raise ValueError("persisted report identity does not match this review window")
    run_id = str(payload.get("run_id") or "")
    raw_json_digest = hashlib.sha256(raw_json).hexdigest()
    if expected_run_id and not hmac.compare_digest(run_id, str(expected_run_id)):
        raise ValueError("persisted report run is older or different from this review window")
    if expected_report_sha256 and (
        not re.fullmatch(r"[0-9a-f]{64}", str(expected_report_sha256).casefold())
        or not hmac.compare_digest(
            raw_json_digest, str(expected_report_sha256).casefold()
        )
    ):
        raise ValueError("persisted report metadata was replaced after this review opened")
    if head_path.exists() or expected_head_sha256:
        try:
            raw_head = read_member(head_path)
            head = json.loads(raw_head.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ValueError("persisted report head is unreadable") from exc
        if not isinstance(head, dict) or report_attest.verify(head) != "ok":
            raise ValueError("persisted report head HMAC is missing or invalid")
        if (
            head.get("schema") not in {
                "angerona.aar-report-head.v1",
                "angerona.aar-report-head.v2",
            }
            or head.get("report_basename") != basename
            or head.get("report_kind") != expected_kind
            or head.get("run_id") != run_id
            or head.get("report_json_sha256") != raw_json_digest
        ):
            raise ValueError("persisted report pair does not match its authenticated head")
        head_digest = hashlib.sha256(raw_head).hexdigest()
        if expected_head_sha256 and not hmac.compare_digest(
            head_digest, str(expected_head_sha256).casefold()
        ):
            raise ValueError("persisted report head was replaced after this review opened")
        if expected_sequence and int(head.get("sequence", 0)) != int(expected_sequence):
            raise ValueError("persisted report head sequence changed after review opened")
    raw_text = read_member(text_path)
    supplied_digest = str(payload.get("report_text_sha256") or "")
    actual_digest = hashlib.sha256(raw_text).hexdigest()
    if not re.fullmatch(r"[0-9a-f]{64}", supplied_digest) or not hmac.compare_digest(
        supplied_digest,
        actual_digest,
    ):
        raise ValueError("persisted report text does not match its authenticated metadata")
    try:
        return raw_text.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError("persisted report text is not valid UTF-8") from exc


def _read_aar_review(data_dir, redteam, binding, expected, services):
    """Read and authenticate detached report inputs; never touch Qt widgets."""
    from types import SimpleNamespace
    owner = SimpleNamespace(storage=services[0], bus=services[1], manager=services[2])
    state = SimpleNamespace(data_dir=data_dir, _redteam=redteam,
                            _report_binding=copy.deepcopy(binding), parent=lambda: owner)
    fields = ("_expected_report_run_id", "_expected_report_sha256",
              "_expected_head_sha256", "_expected_report_sequence")
    for name, value in zip(fields, expected):
        setattr(state, name, value)
    saved_verified = False
    read_saved = state._redteam or (isinstance(state._report_binding, dict)
                                   and state._report_binding.get("session_owned") is True)
    try:
        if read_saved:
            # The one-use validation lease is deliberately revoked after a
            # Session report. Post-lease refresh must never rescore
            # ledger rows without those live authorities; reload the text
            # whose digest is covered by the attested JSON instead.
            binding = (
                state._report_binding
                if isinstance(state._report_binding, dict)
                else {}
            )
            expected_run_id = str(
                getattr(state, "_expected_report_run_id", "")
                or binding.get("run_id")
                or ""
            )
            expected_report_sha256 = str(
                getattr(state, "_expected_report_sha256", "")
                or binding.get("sha256")
                or ""
            )
            expected_head_sha256 = str(
                getattr(state, "_expected_head_sha256", "")
                or binding.get("head_sha256")
                or ""
            )
            expected_sequence = int(
                getattr(state, "_expected_report_sequence", 0)
                or binding.get("sequence")
                or 0
            )
            text = _load_verified_aar_text(
                state.data_dir,
                basename="redteam_aar" if state._redteam else "shark_aar",
                expected_kind="red_team" if state._redteam else "shark",
                expected_run_id=expected_run_id,
                expected_report_sha256=expected_report_sha256,
                expected_head_sha256=expected_head_sha256,
                expected_sequence=expected_sequence,
            )
            saved_verified = True
        else:
            from angerona.shark.aar_report import generate_aar

            owner = state.parent()
            text = generate_aar(
                state.data_dir, settle_seconds=0,
                recorder=getattr(owner, "storage", None),
                bus=getattr(owner, "bus", None),
                manager=getattr(owner, "manager", None),
            )
    except Exception as exc:
        if read_saved and isinstance(state._report_binding, dict):
            state._report_binding["error"] = str(exc)
        text = (
            f"Could not load authenticated report: {exc}"
            if read_saved
            else f"Could not generate report: {exc}"
        )
    if state._report_binding is not None and not text.startswith("Could not"):
        path = Path(state.data_dir) / (
            "redteam_aar.json" if state._redteam else "shark_aar.json"
        )
        try:
            raw = path.read_bytes()
            payload = json.loads(raw.decode("utf-8"))
            current_run_id = str(payload.get("run_id") or "")
            current_sha256 = hashlib.sha256(raw).hexdigest()
            head_path = Path(state.data_dir) / ("redteam_aar.head.json" if state._redteam else "shark_aar.head.json")
            current_head_sha256 = ""
            current_sequence = 0
            if head_path.is_file() and not head_path.is_symlink():
                raw_head = head_path.read_bytes()
                head_payload = json.loads(raw_head.decode("utf-8"))
                current_head_sha256 = hashlib.sha256(raw_head).hexdigest()
                current_sequence = int(head_payload.get("sequence", 0))
            pinned_run_id = str(
                getattr(state, "_expected_report_run_id", "") or ""
            )
            pinned_sha256 = str(
                getattr(state, "_expected_report_sha256", "") or ""
            )
            pinned_head_sha256 = str(
                getattr(state, "_expected_head_sha256", "") or ""
            )
            pinned_sequence = int(
                getattr(state, "_expected_report_sequence", 0) or 0
            )
            if not pinned_run_id and not pinned_sha256:
                # A compatibility-created dialog without an opening
                # binding may establish it exactly once. It is immutable
                # after this successful authenticated load.
                state._expected_report_run_id = current_run_id
                state._expected_report_sha256 = current_sha256
                state._expected_head_sha256 = current_head_sha256
                state._expected_report_sequence = current_sequence
                state._report_binding.update({
                    "run_id": current_run_id,
                    "sha256": current_sha256,
                    "error": "",
                    "head_sha256": current_head_sha256,
                    "sequence": current_sequence,
                })
            elif (
                current_run_id != pinned_run_id
                or not hmac.compare_digest(current_sha256, pinned_sha256)
                or (
                    pinned_head_sha256
                    and not hmac.compare_digest(
                        current_head_sha256, pinned_head_sha256
                    )
                )
                or (pinned_sequence and current_sequence != pinned_sequence)
            ):
                raise ValueError(
                    "persisted report changed after the review binding was established"
                )
            else:
                state._report_binding["error"] = ""
            state._report_binding["diagnostic_only"] = payload.get("diagnostic_only") is True
            state._report_binding["coverage_score_eligible"] = payload.get("coverage_score_eligible") is True
        except (OSError, UnicodeDecodeError, ValueError, TypeError) as exc:
            state._report_binding["error"] = str(exc)
            saved_verified = False
    return (text, state._report_binding,
            tuple(getattr(state, name) for name in fields), saved_verified)


class AARDialog(QDialog):
    """Read-only review window for a completed Shark Attack drill. Shows the
    same formatted report that's printed to the terminal (see
    angerona.shark.aar_report), with a button to re-run the comparison —
    A refresh re-renders already-recorded evidence; a fresh drill is required
    to test detector coverage after the originating evidence was cleaned."""

    _fix_done = Signal(str)
    _apply_done = Signal(str)
    _fix_progress = Signal(int, str)

    def __init__(self, data_dir, parent=None, on_attempt_fix=None, on_apply=None,
                 on_clean=None, redteam=False, report_binding=None, apply_hold_reason="", on_patch=None,
                 on_diagnostics=None) -> None:
        super().__init__(parent)
        self.data_dir = data_dir
        self._angerona_preserve_on_close = True
        self.setAttribute(Qt.WA_DeleteOnClose, False)
        self._work_results = queue.Queue(maxsize=1)
        self._work_progress = queue.Queue(maxsize=1)
        self._work_thread = None
        self._work_kind = ""
        self._close_requested = False
        self._clean_after_work = False
        self._apply_hold_reason = str(apply_hold_reason)
        self._report_appendix = ""
        self._work_timer = QTimer(self)
        self._work_timer.setInterval(100)
        self._work_timer.timeout.connect(self._poll_work)
        self._on_attempt_fix = on_attempt_fix
        self._on_apply = on_apply
        self._on_clean = on_clean
        self._on_patch = on_patch
        self._on_diagnostics = on_diagnostics
        self._saved_report_verified = False
        self._redteam = bool(redteam)
        self._report_binding = report_binding
        initial_binding = report_binding if isinstance(report_binding, dict) else {}
        self._expected_report_run_id = str(initial_binding.get("run_id") or "")
        self._expected_report_sha256 = str(initial_binding.get("sha256") or "")
        self._expected_head_sha256 = str(
            initial_binding.get("head_sha256") or ""
        )
        self._expected_report_sequence = int(initial_binding.get("sequence") or 0)
        self._fix_done.connect(self._show_fix_result)
        self._apply_done.connect(lambda t: self.body.appendPlainText("\n" + t))
        self._fix_progress.connect(self._on_fix_progress)
        report_title = "Red Team Attack" if self._redteam else "Shark Attack"
        self.setWindowTitle(f"{report_title} — After-Action Report")
        self.setMinimumSize(760, 600)
        if parent:
            self.setStyleSheet(parent.styleSheet())
        lay = QVBoxLayout(self)
        lay.setSizeConstraint(QLayout.SetNoConstraint)

        title = QLabel(f"{report_title} — After-Action Report")
        title.setObjectName("PageTitle")
        lay.addWidget(title)

        self._report_status = QLabel()
        self._report_status.setObjectName("AARReportIntegrityStatus")
        self._report_status.setAccessibleName("Report integrity status")
        self._report_status.setTextFormat(Qt.PlainText)
        self._report_status.setTextInteractionFlags(Qt.TextSelectableByMouse)
        self._report_status.setWordWrap(True)
        lay.addWidget(self._report_status)

        self.body = QPlainTextEdit()
        self.body.setReadOnly(True)
        self.body.setFont(QFont("Fira Code", 10))
        self.body.setStyleSheet(
            "background:#0b0d12; color:#cbd5e1; border:1px solid #232a36; border-radius:8px;")
        lay.addWidget(self.body)

        patch_row = QHBoxLayout()
        self._patch_btn = QPushButton("AngeronaPatch")
        self._patch_btn.setObjectName("AngeronaPatch")
        self._patch_btn.setToolTip("Open a modeless exact-report gap and typed OS-control review. No host change happens until one concrete reviewed plan is applied.")
        self._patch_btn.clicked.connect(self._open_patch_center)
        patch_row.addWidget(self._patch_btn)
        self._diagnostics_btn = QPushButton("Diagnostics / Explain failures")
        self._diagnostics_btn.setObjectName("AARSimulationDiagnostics")
        self._diagnostics_btn.setToolTip("Read exact-report per-step evidence, reasons, coverage gaps and supported next steps. Imported text does not grant any action.")
        self._diagnostics_btn.clicked.connect(self._open_diagnostics)
        patch_row.addWidget(self._diagnostics_btn)
        patch_scope = QLabel("Verified gaps · exact typed plans · durable receipts · rollback and recurrence review")
        patch_scope.setWordWrap(True)
        patch_scope.setMinimumWidth(0)
        patch_row.addWidget(patch_scope, 1)
        lay.addLayout(patch_row)

        row = QGridLayout()
        refresh = QPushButton(
            "Reload verified report" if self._redteam or initial_binding.get("session_owned") is True else "Re-run report"
        )
        self._reload_btn = refresh
        refresh.setObjectName("Primary")
        refresh.clicked.connect(self.refresh)
        row.addWidget(refresh, 0, 0)
        self._fix_btn = QPushButton("\U0001F6E0  " +
                                    ("Apply Practice Fix" if self._redteam else "Attempt Fix"))
        self._fix_btn.setObjectName("Primary")
        self._fix_btn.setToolTip(
            "Install reviewed detector candidates and clean inert markers. Findings stay open "
            "until a fresh drill proves the fixes end to end." if self._redteam else
            "Ask the local AI to generate a remediation for each open weakness, then "
            + (self._apply_hold_reason or "optionally apply it (with your confirmation)."))
        self._fix_btn.clicked.connect(self._attempt_fix)
        row.addWidget(self._fix_btn, 0, 1)
        from angerona.gui.animations import RunSpinner
        self._fix_spinner = RunSpinner(bounded_text=True)
        row.addWidget(self._fix_spinner, 1, 2)
        self._test_fix_btn = QPushButton("✓  Test Fix Again")
        self._test_fix_btn.setToolTip(
            "Replay the exact inert positive and benign negative controls through the "
            "installed detector, recorder, SOAR response, and cleanup checks."
        )
        self._test_fix_btn.clicked.connect(self._attempt_fix)
        self._test_fix_btn.hide()
        row.addWidget(self._test_fix_btn, 1, 0)
        self._source_btn = QPushButton("</>  Open Fix Source")
        self._source_btn.setToolTip(
            "Open the exact Purple Remediation Guard implementation in Angerona's "
            "syntax-checked Live-Fire Sandbox."
        )
        self._source_btn.clicked.connect(self._open_fix_source)
        self._source_btn.hide()
        row.addWidget(self._source_btn, 1, 1)
        close = QPushButton("\U0001F9F9  Clean & Close")
        close.setToolTip("Erase every benign drill marker / persistence-marker file used during "
                         "the simulation, then close this report.")
        close.clicked.connect(self._clean_and_close)
        row.addWidget(close, 0, 2)
        lay.addLayout(row)
        self._update_report_status()
        from angerona.gui.window_controls import configure_work_window
        configure_work_window(self)
        from angerona.gui.window_fit import install_window_fit
        install_window_fit(self)

    def _open_patch_center(self) -> None:
        if self.has_active_work():
            return
        if not callable(self._on_patch):
            self.body.appendPlainText("\nAngeronaPatch is unavailable: this report has no exact authenticated patch-workspace callback.")
            return
        try:
            self._on_patch()
        except Exception as exc:
            self.body.appendPlainText("\nAngeronaPatch could not open: " + str(exc)[:512])

    def _open_diagnostics(self) -> None:
        if not callable(self._on_diagnostics):
            self.body.appendPlainText("\nDiagnostics are unavailable: no exact report review callback was supplied.")
            return
        try:
            self._on_diagnostics()
        except Exception as exc:
            self.body.appendPlainText("\nDiagnostics could not open: " + str(exc)[:512])

    def _update_report_status(self, *, saved_verified: bool = False) -> None:
        """Separate delivered report text from saved-copy authentication."""
        binding = self._report_binding if isinstance(self._report_binding, dict) else {}
        error = str(binding.get("error") or "").strip()
        if saved_verified:
            self._saved_report_verified = True
        if error:
            self._saved_report_verified = False
        authenticated = self._saved_report_verified or binding.get("handoff_verified") is True
        eligible = binding.get("coverage_score_eligible") is True and binding.get("diagnostic_only") is not True
        if error:
            message = (
                "Report verification failed: " + error[:300]
                + ". Practice Fix is unavailable until a verified report loads."
            )
            color = "#f87171"
        elif not eligible:
            message = ("Authenticated diagnostic report; coverage, Practice Fix and host-fix authority remain held. "
                       if authenticated else "Report scope is incomplete or unverified; fixes remain held. ")
            message += "AngeronaPatch can review diagnostics and preserved history without applying controls."
            color = "#fbbf24"
        elif saved_verified and binding.get("run_id") and binding.get("sha256"):
            message = "Saved after-action report authenticated for this run."
            color = "#4ade80"
        else:
            message = (
                "Report text delivered. Reload verified report to authenticate "
                "the saved copy."
            )
            color = "#9fb3c8"
        self._report_status.setText(message)
        self._report_status.show()
        self._report_status.setStyleSheet(f"color:{color}; font-weight:600;")
        can_fix = authenticated and eligible and not error and not self.has_active_work()
        self._fix_btn.setEnabled(can_fix)
        self._test_fix_btn.setEnabled(can_fix)
        self._patch_btn.setEnabled(callable(self._on_patch) and not self.has_active_work())
        if not callable(self._on_patch):
            self._patch_btn.setToolTip("Exact authenticated patch-workspace callback unavailable for this report")

    def _clean_and_close(self) -> None:
        """Sweep the drill's marker files, then close the report."""
        if self.has_active_work():
            self._clean_after_work = True
            self.done(QDialog.DialogCode.Accepted)
            return
        if self._on_clean:
            self._start_work("clean", self._on_clean)
        else:
            self.accept()

    @staticmethod
    def _safe(fn):
        try:
            return fn()
        except Exception as exc:
            return f"[error] {exc}"

    def _attempt_fix(self) -> None:
        binding = self._report_binding if isinstance(self._report_binding, dict) else {}
        if (binding.get("error") or binding.get("diagnostic_only") is True
                or binding.get("coverage_score_eligible") is not True
                or not (self._saved_report_verified or binding.get("handoff_verified") is True)):
            self.body.appendPlainText("\nFix held: an exact authenticated complete report is required; diagnostic history cannot authorize learning, candidates, host changes or closure.")
            return
        if self.has_active_work() or self._close_requested:
            return
        if not self._on_attempt_fix:
            self.body.appendPlainText("\n[Attempt Fix] Posture Hardening module not available.")
            return
        self._fix_btn.setEnabled(False)
        self._test_fix_btn.setEnabled(False)
        if self._redteam:
            # A prior receipt does not authorize controls during a new retest.
            # Hide them until this run produces its own green verification.
            self._test_fix_btn.hide()
            self._source_btn.hide()
            self.body.appendPlainText("\n[Purple remediation] Building reviewed detector "
                                      "candidates, then running positive/negative controls…")
            self._fix_spinner.begin_estimated(8.0, "Practice fix")
        else:
            self.body.appendPlainText("\n[Attempt Fix] Asking the local AI for a remediation "
                                      "(temperature 0) — this may take a few seconds…")
        callback = self._on_attempt_fix
        if self._redteam:
            progress = self._queue_fix_progress
            work = lambda: callback(progress)
        else:
            work = callback
        self._start_work("fix", work)

    def _on_fix_progress(self, percent: int, text: str) -> None:
        self._fix_spinner.set_text(text)
        self._fix_spinner.set_pct(percent)

    def _show_fix_result(self, text: str) -> None:
        binding = self._report_binding if isinstance(self._report_binding, dict) else {}
        can_fix = (not binding.get("error") and binding.get("diagnostic_only") is not True
                   and binding.get("coverage_score_eligible") is True
                   and (self._saved_report_verified or binding.get("handoff_verified") is True))
        self._fix_btn.setEnabled(can_fix)
        self._test_fix_btn.setEnabled(can_fix)
        verified = "[PRACTICE FIX VERIFIED]" in text and can_fix
        if self._redteam:
            if verified:
                # The practice receipt updates the lifecycle state, so re-render
                # immediately instead of leaving the operator staring at the
                # pre-fix 0% score.  Append the proof summary after the refreshed
                # report so neither result is lost.
                self._report_appendix = "\n\n" + text
                if not self._close_requested:
                    self.refresh()
                self.body.appendPlainText("\n\n" + text)
                self._fix_spinner.succeed("Practice fix verified")
                # Only reveal retest/source inspection after signed green proof.
                self._test_fix_btn.show()
                self._source_btn.show()
            else:
                self.body.appendPlainText("\n" + text)
                self._fix_spinner.stop()
                self._test_fix_btn.hide()
                self._source_btn.hide()
        else:
            self.body.appendPlainText("\n" + text)
        # Only offer to apply when a remediation was actually generated. If the
        # posture is clean (no open weaknesses), there is nothing to run.
        if self._apply_hold_reason:
            self.body.appendPlainText("\n[Apply held] " + self._apply_hold_reason)
            return
        if self._close_requested or not self._on_apply or "[vetted plan ready]" not in text.lower():
            return
        from PySide6.QtWidgets import QMessageBox
        if QMessageBox.question(
                self, "Apply vetted remediation",
                "Apply the reviewed typed remediation plan now? Local-AI advisory text "
                "will remain inert and will not execute.",
                QMessageBox.Yes | QMessageBox.No, QMessageBox.No) == QMessageBox.Yes:
            self.body.appendPlainText("\n[Apply] Running remediation…")
            self._start_work("apply", self._on_apply)

    def _open_fix_source(self) -> None:
        """Open the exact detector source, not a copied report or generated script."""
        try:
            parent = self.parent()
            from angerona.gui.sandbox_editor import launch_sandbox_editor

            self._sandbox = launch_sandbox_editor(
                parent.manager,
                parent.bus,
                parent=parent,
                preselect="Purple Remediation Guard",
            )
        except Exception as exc:
            QMessageBox.warning(self, "Sandbox", f"Could not open fix source: {exc}")

    def set_text(self, text: str) -> None:
        self.body.setPlainText(text)

    def _report_inputs(self):
        owner = self.parent() if hasattr(self, "parent") else None
        expected = tuple(getattr(self, name, default) for name, default in (
            ("_expected_report_run_id", ""), ("_expected_report_sha256", ""),
            ("_expected_head_sha256", ""), ("_expected_report_sequence", 0)))
        services = tuple(getattr(owner, name, None) for name in ("storage", "bus", "manager"))
        return self.data_dir, self._redteam, copy.deepcopy(self._report_binding), expected, services

    def _apply_report_snapshot(self, result):
        text, binding, expected, saved_verified = result
        if isinstance(self._report_binding, dict) and isinstance(binding, dict):
            self._report_binding.update(binding)
        for name, value in zip(("_expected_report_run_id", "_expected_report_sha256",
                                "_expected_head_sha256", "_expected_report_sequence"), expected):
            setattr(self, name, value)
        self.body.setPlainText(text + getattr(self, "_report_appendix", ""))
        if isinstance(self, AARDialog):
            self._update_report_status(saved_verified=saved_verified)

    def refresh(self) -> None:
        # Preserve the pure unbound compatibility seam used by report readers.
        # A real Qt dialog always reads on its one retained worker.
        inputs = AARDialog._report_inputs(self)
        if not isinstance(self, AARDialog):
            AARDialog._apply_report_snapshot(self, _read_aar_review(*inputs))
            return
        if self.has_active_work():
            return
        if self._start_work("refresh", lambda: _read_aar_review(*inputs)):
            self.body.setPlainText("Loading the authenticated persisted report…" if self._redteam
                                   else "Re-evaluating against the flight-recorder ledger…")

    def has_active_work(self) -> bool:
        # A completed native thread stays retained until Qt consumes its result.
        return self._work_thread is not None

    def showEvent(self, event) -> None:  # noqa: N802
        super().showEvent(event)
        if self._close_requested:
            if self._clean_after_work:
                self.body.appendPlainText("\nPending Clean & Close canceled because this report was reopened.")
            self._close_requested = self._clean_after_work = False

    def _start_work(self, kind, work) -> bool:
        if self.has_active_work() or self._close_requested:
            return False
        owner = self.parent()
        admit = getattr(owner, "_admit_aar_work", None)
        if (kind != "refresh" or not self._redteam) and callable(admit) and not admit(self, kind):
            self.body.appendPlainText("\nReport action held while another drill or report action is running.")
            self._fix_spinner.stop()
            self._update_report_status()
            return False
        results = self._work_results

        def run():
            try:
                result = work()
            except Exception as exc:
                result = f"[error] {exc}"
            results.put_nowait(result)

        worker = threading.Thread(target=run, name=f"AAR-{kind}", daemon=True)
        self._work_kind, self._work_thread = kind, worker
        self._fix_btn.setEnabled(False)
        self._test_fix_btn.setEnabled(False)
        self._reload_btn.setEnabled(False)
        self._patch_btn.setEnabled(False)
        self._angerona_work_window_retained = True
        try:
            worker.start()
        except Exception as exc:
            self._work_thread = None
            release = getattr(owner, "_release_aar_work", None)
            if callable(release):
                release(self)
            self._angerona_work_window_retained = False
            self._reload_btn.setEnabled(True)
            self._fix_spinner.stop()
            self._update_report_status()
            self.body.appendPlainText(f"\nCould not start report work: {exc}")
            return False
        self._work_timer.start()
        return True

    def _queue_fix_progress(self, percent, message):
        # Replace one cosmetic progress observation; never discard completion.
        try:
            self._work_progress.get_nowait()
        except queue.Empty:
            pass
        self._work_progress.put_nowait((percent, message))

    def _poll_work(self):
        try:
            percent, message = self._work_progress.get_nowait()
        except queue.Empty:
            pass
        else:
            self._on_fix_progress(percent, message)
        worker = self._work_thread
        if worker is None or worker.is_alive():
            return
        # is_alive False proves this exact Python worker returned before any
        # completion handler may close/release its QObject owner.
        try:
            result = self._work_results.get_nowait()
        except queue.Empty:
            result = "[error] Report worker exited without a result."
        kind, self._work_kind = self._work_kind, ""
        self._work_thread = None
        self._work_timer.stop()
        self._angerona_work_window_retained = False
        release = getattr(self.parent(), "_release_aar_work", None)
        if callable(release):
            release(self)
        self._reload_btn.setEnabled(True)
        if kind == "refresh" and isinstance(result, tuple):
            self._apply_report_snapshot(result)
        elif kind == "fix":
            self._show_fix_result(str(result))
        elif kind == "clean":
            if type(result) is int:
                self.body.appendPlainText(f"\nCleaned {result} drill marker/file(s). Closing.")
                self._close_requested = False
                self.accept()
                return
            self.body.appendPlainText("\nCleanup held or failed: " + str(result))
            self._close_requested = False
            self.show()
            self._update_report_status()
        else:
            self.body.appendPlainText("\n" + str(result))
            self._update_report_status()
        self._update_report_status()
        if self._close_requested and not self.has_active_work():
            self._close_requested = False
            if self._clean_after_work:
                self._clean_after_work = False
                self._clean_and_close()
            else:
                self.reject()

    def done(self, result: int) -> None:
        if self.has_active_work():
            self._close_requested = True
            self._angerona_work_window_retained = True
            self.hide()
            return
        super().done(result)

    def closeEvent(self, event) -> None:  # noqa: N802
        if self.has_active_work():
            self._close_requested = True
            self._angerona_work_window_retained = True
            self.hide()
            event.ignore()
            return
        super().closeEvent(event)



# ── Settings dialog ───────────────────────────────────────────────────────────

class SettingsDialog(QDialog):
    """Settings, capability guide and contextual help for the dashboard."""

    # Only these explicitly registered widget names can be scrolled into view.
    # Search does not read field values, transfer focus, or activate controls.
    _SEARCH_TARGETS = {
        "ollama": "_ollama_host",
        "blood": "_blood_indicator",
        "theme": "_theme_combo",
        "dashboard": "_dashboard_mode_combo",
        "scale": "_ui_scale_combo",
        "motion": "_ui_motion_chk",
        "compact header": "_ui_compact_header_chk",
        "scan pacing": "_adaptive_scan_pacing_chk",
        "orb": "_holographic_orb_chk",
        "administrator": "_administrator_mode",
        "signed aar": "_require_signed_aar_chk",
        "entropy": "_entropy_pool_chk",
        "daily": "_github_daily_check",
        "update": "_github_auto_update",
        "auto install": "_github_auto_install",
        "github tools": "_github_tools_enabled",
        "breach auto isolate": "_breach_auto_isolate",
        "startup recovery": "_startup_recovery_enabled",
        "startup": "_autostart_chk",
        "mcp": "_mcp_chk",
        "chill": "_eco_chk",
        "retention": "_alert_retention_chk",
        "recovery storage": "_storage_controls",
        "normal log": "_normal_log_controls",
        "telemetry storage": "_telemetry_storage_controls",
        "recorder integrity": "_recorder_integrity_controls",
        "usb": "_usb_pin",
        "black box": "_blackbox_chk",
        "identity session": "_identity_session_collection_chk",
        "browser extension": "_browser_extension_inventory_chk",
        "live debug": "_live_debug_chk",
        "deception": "_deception_user_folders_chk",
        "ebpf": "_ebpf_chk",
        "sgx": "_sgx_status",
        "lockdown": "_combat_host_isolation_chk",
        "quarantine": "_combat_quarantine_chk",
        "honeypot": "_combat_honeypot_chk",
        "undo": "_combat_undo_selector",
        "fleet": "_fleet_service_chk",
        "readiness": "_enterprise_score",
        "siem": "_siem_host",
        "remote bridge": "_bridge_mode",
        "ioc": "_ioc_url",
        "persona": "_aria_persona_combo",
        "overdrive": "_aria_perf_chk",
        "voice": "_aria_voice_chk",
        "microphone": "_aria_mic_combo",
        "cloud": "_aria_cloud_fallback_chk",
        "alert analysis": "_alert_analysis_cloud_chk",
        "conversation": "_aria_awareness_chk",
        "hand controls": "_aria_hands_chk",
        "webhook": "_aria_push_chk",
        "mail": "_aria_inbox_chk",
        "research": "_aria_egress_chk",
        "teams": "_teams_chk",
        "baseline": "_process_baseline_chk",
        "command pin": "_mob_pin",
        "provider order": "_ai_order_list",
    }

    # Background ARIA setup tests post their result here (thread-safe → GUI).
    aria_test_result = Signal(str)
    voice_model_result = Signal(str, bool)
    process_baseline_result = Signal(str, bool)
    combat_history_result = Signal(object, object, str)

    _SANDBOX_TARGETS = {
        "Overview": ("src/angerona/gui/pages.py", "def _tab_overview"),
        "Information": ("src/angerona/gui/pages.py", "def _tab_information"),
        "General": ("src/angerona/gui/pages.py", "def _tab_general"),
        "Watchdog": ("src/angerona/gui/watchdog_settings.py", "class WatchdogSettingsPanel"),
        "System": ("src/angerona/gui/pages.py", "def _tab_system"),
        "Adversary Combat": (
            "src/angerona/gui/pages.py",
            "def _tab_adversary_combat",
        ),
        "Enterprise": ("src/angerona/gui/pages.py", "def _tab_enterprise"),
        "Integrations": ("src/angerona/gui/pages.py", "def _tab_integrations"),
        "ARIA": ("src/angerona/gui/pages.py", "def _tab_aria"),
        "Trusted Processes": (
            "src/angerona/gui/pages.py",
            "def _tab_trusted_processes",
        ),
        "Mobile Integration": ("src/angerona/gui/pages.py", "def _tab_mobile"),
        "API Keys": ("src/angerona/gui/pages.py", "def _tab_apikeys"),
        "Self-Test": ("src/angerona/gui/selftest_settings.py", "class SelfTestSettingsPanel"),
    }

    def __init__(self, config, check_updates_fn, apply_theme_fn, parent=None,
                 initial_tab: str | None = None, process_baseline=None):
        super().__init__(parent)
        self._cfg            = config
        self._check_updates  = check_updates_fn
        self._apply_theme    = apply_theme_fn
        self._process_baseline = process_baseline
        self._accept_async_results = True
        self._settings_owned_workers = {}
        self._settings_retirement_callback = None
        self._settings_retirement_timer = QTimer(self)
        self._settings_retirement_timer.setSingleShot(True)
        self._settings_retirement_timer.setInterval(40)
        self._settings_retirement_timer.timeout.connect(self._poll_settings_retirement)
        self._combat_history_loading = False
        self._combat_history_refresh_pending = False
        self._combat_history_reversible = False
        self._combat_start_pending = bool(getattr(
            getattr(parent, "manager", None),
            "_settings_combat_activation_pending", False,
        ))
        self.combat_history_result.connect(self._apply_combat_history_result)
        parent_signal = getattr(parent, "_settings_combat_status", None)
        self._combat_parent_signal = parent_signal
        if parent_signal is not None:
            parent_signal.connect(self._on_combat_activation_status)
        self._voice_model_loading_token: str | None = None
        self._aria_test_loading_tokens: list[str] = []

        self.setWindowTitle("Angerona — Settings")
        self.setMinimumWidth(720)
        self.setModal(False)
        self._angerona_preserve_on_close = True
        self.setAttribute(Qt.WA_DeleteOnClose, False)

        root = QVBoxLayout(self)
        root.setSpacing(10)
        root.setContentsMargins(16, 16, 16, 16)
        # Every functional tab already scrolls. Let the dialog fit a smaller
        # work area without promoting a long page's minimum to the window.
        root.setSizeConstraint(QLayout.SetNoConstraint)

        search_row = QHBoxLayout()
        self._settings_search = QLineEdit()
        self._settings_search.setMaxLength(256)
        self._settings_search.setAccessibleName("Find a setting")
        self._settings_search.setClearButtonEnabled(True)
        self._settings_search.setPlaceholderText(
            "Try USB PIN, live debug, microphone, startup recovery or a tab name…")
        find_label = QLabel("&Find")
        find_label.setBuddy(self._settings_search)
        search_row.addWidget(find_label)
        search_row.addWidget(self._settings_search, 1)
        self._settings_match = QLabel()
        self._settings_match.setTextFormat(Qt.PlainText)
        search_row.addWidget(self._settings_match)
        self._find_shortcut = QShortcut(QKeySequence.StandardKey.Find, self)
        self._find_shortcut.activated.connect(self._settings_search.setFocus)
        self._find_shortcut.activated.connect(self._settings_search.selectAll)
        root.addLayout(search_row)

        self.tabs = QTabWidget()
        tabs = self.tabs
        root.addWidget(tabs)

        def _scroll(inner: QWidget) -> QScrollArea:
            """Wrap a tab so long panels (ARIA especially) get a scroll bar."""
            sa = QScrollArea()
            sa.setWidgetResizable(True)
            sa.setFrameShape(QScrollArea.NoFrame)
            sa.setWidget(inner)
            return sa

        tabs.addTab(_scroll(self._tab_overview()), "Overview")
        tabs.addTab(_scroll(self._tab_information()), "Information")
        tabs.addTab(_scroll(self._tab_general()), "General")
        tabs.addTab(_scroll(self._tab_system()),  "System")
        from angerona.gui.watchdog_settings import WatchdogSettingsPanel
        self._watchdog_settings = WatchdogSettingsPanel(config, self)
        tabs.addTab(_scroll(self._watchdog_settings), "Watchdog")
        tabs.addTab(_scroll(self._tab_adversary_combat()), "Adversary Combat")
        tabs.addTab(_scroll(self._tab_enterprise()), "Enterprise")
        tabs.addTab(_scroll(self._tab_integrations()), "Integrations")
        tabs.addTab(_scroll(self._tab_aria()),    "ARIA")
        tabs.addTab(_scroll(self._tab_trusted_processes()), "Trusted Processes")
        tabs.addTab(_scroll(self._tab_mobile()), "Mobile Integration")
        tabs.addTab(_scroll(self._tab_apikeys()), "API Keys")
        from angerona.gui.selftest_settings import SelfTestSettingsPanel
        self._selftest_settings = SelfTestSettingsPanel(parent, config, _read_trusted_source, self)
        tabs.addTab(_scroll(self._selftest_settings), "Self-Test")
        from angerona.gui.context_info import attach_context_info
        self._context_info = attach_context_info(tabs, "settings")
        self._settings_sandbox_dialogs: dict[str, QDialog] = {}
        self._settings_search.textChanged.connect(self._find_setting)
        self._settings_search.returnPressed.connect(
            lambda: self._find_setting(self._settings_search.text())
        )

        # Give each long action its own row; Save and Cancel stay together even
        # when a scaled desktop temporarily lowers the normal window floor.
        privacy_row = QHBoxLayout()
        self._privacy_btn = QPushButton("Restore privacy defaults")
        self._privacy_btn.setToolTip(
            "Turns off optional cloud, mailbox, channel, Teams, mobile, and research "
            "egress.")
        self._privacy_btn.clicked.connect(self._restore_privacy_defaults)
        privacy_row.addWidget(self._privacy_btn)
        privacy_row.addStretch()
        root.addLayout(privacy_row)
        sandbox_row = QHBoxLayout()
        self._settings_sandbox_btn = QPushButton("Open Tab Code Sandbox")
        self._settings_sandbox_btn.setObjectName("SettingsTabSandbox")
        self._settings_sandbox_btn.clicked.connect(self._open_current_tab_sandbox)
        sandbox_row.addWidget(self._settings_sandbox_btn)
        sandbox_row.addStretch()
        root.addLayout(sandbox_row)
        btn_row = QHBoxLayout()
        btn_row.addStretch()
        self._btn_save   = QPushButton("Save")
        self._btn_cancel = QPushButton("Cancel")
        self._btn_save.setFixedWidth(90)
        self._btn_cancel.setFixedWidth(90)
        self._btn_save.setDefault(True)
        btn_row.addWidget(self._btn_cancel)
        btn_row.addWidget(self._btn_save)
        root.addLayout(btn_row)

        self._btn_save.clicked.connect(self._save)
        self._btn_cancel.clicked.connect(self.close)
        tabs.currentChanged.connect(self._update_settings_sandbox_button)
        self._update_settings_sandbox_button()
        # Route background ARIA-test results back to the status label on the GUI thread.
        try:
            self.aria_test_result.connect(self._aria_test_finished)
            self.voice_model_result.connect(self._voice_model_finished)
            self.process_baseline_result.connect(
                self._process_baseline_action_finished
            )
        except Exception:
            pass
        if initial_tab:
            self._select_tab(initial_tab)
        from angerona.gui.window_fit import install_window_fit
        install_window_fit(self)

    def keyPressEvent(self, event) -> None:  # noqa: N802 - Qt signature
        # Focused controls handle Enter first. Search fields and item views
        # propagate it even after emitting returnPressed or cellActivated.
        # Never let that same keypress additionally invoke the default Save.
        if event.key() in (Qt.Key_Return, Qt.Key_Enter):
            event.accept()
            return
        super().keyPressEvent(event)

    def done(self, result: int) -> None:
        self._accept_async_results = False
        self._finish_settings_loading()
        integrity_controls = getattr(self, "_recorder_integrity_controls", None)
        if integrity_controls is not None:
            integrity_controls.shutdown_reader()
        storage_controls = getattr(self, "_storage_controls", None)
        if storage_controls is not None:
            storage_controls.close()
        normal_log_controls = getattr(self, "_normal_log_controls", None)
        if normal_log_controls is not None:
            normal_log_controls.close()
        telemetry_controls = getattr(self, "_telemetry_storage_controls", None)
        if telemetry_controls is not None:
            telemetry_controls.close()
        reader = getattr(self, "_update_check_reader", None)
        if reader is not None:
            reader.close()
        watchdog_controls = getattr(self, "_watchdog_settings", None)
        if watchdog_controls is not None:
            watchdog_controls.shutdown()
        self._detach_update_controller()
        self._detach_combat_parent_signal()
        super().done(result)

    def closeEvent(self, event) -> None:  # noqa: N802 - Qt signature
        self._accept_async_results = False
        self._finish_settings_loading()
        integrity_controls = getattr(self, "_recorder_integrity_controls", None)
        if integrity_controls is not None:
            integrity_controls.shutdown_reader()
        storage_controls = getattr(self, "_storage_controls", None)
        if storage_controls is not None:
            storage_controls.close()
        normal_log_controls = getattr(self, "_normal_log_controls", None)
        if normal_log_controls is not None:
            normal_log_controls.close()
        telemetry_controls = getattr(self, "_telemetry_storage_controls", None)
        if telemetry_controls is not None:
            telemetry_controls.close()
        reader = getattr(self, "_update_check_reader", None)
        if reader is not None:
            reader.close()
        watchdog_controls = getattr(self, "_watchdog_settings", None)
        if watchdog_controls is not None:
            watchdog_controls.shutdown()
        self._detach_update_controller()
        self._detach_combat_parent_signal()
        super().closeEvent(event)

    def _settings_worker_available(self, name):
        if not self._accept_async_results:
            return False
        self._settings_owned_workers = {
            key: worker for key, worker in self._settings_owned_workers.items() if worker.is_alive()
        }
        return name not in self._settings_owned_workers

    def _start_settings_worker(self, name, target):
        if not self._settings_worker_available(name):
            return False
        worker = threading.Thread(target=target, name=name, daemon=True)
        self._settings_owned_workers[name] = worker
        try:
            worker.start()
        except Exception:
            self._settings_owned_workers.pop(name, None)
            if name == "VoiceModelInstall":
                token, self._voice_model_loading_token = self._voice_model_loading_token, None
                if token is not None:
                    finish_loading(token)
            elif name in {"SettingsVoiceTest", "SettingsEmailTest", "SettingsPushTest", "SettingsTeamsTest"}:
                if self._aria_test_loading_tokens:
                    finish_loading(self._aria_test_loading_tokens.pop())
            status = getattr(self, "_aria_test_status", None)
            if status is not None:
                status.setText("Settings background work could not start; retry the explicit action.")
            if name == "VoiceModelInstall":
                button = getattr(self, "_aria_model_btn", None)
                if button is not None:
                    button.setEnabled(True)
            if name == "ProcessBaselineAction":
                for button in getattr(self, "_baseline_action_buttons", ()):
                    button.setEnabled(True)
            return False
        return True

    def _finish_settings_loading(self):
        update_activities = getattr(self, "_update_activities", None)
        if update_activities is not None:
            update_activities.close()
            self._update_activity = None
        token, self._voice_model_loading_token = self._voice_model_loading_token, None
        if token is not None:
            finish_loading(token)
        tokens, self._aria_test_loading_tokens = self._aria_test_loading_tokens, []
        for token in tokens:
            finish_loading(token)

    def retire_after_workers(self, callback):
        """Retain one closed generation until its exact Python workers return."""
        self._accept_async_results = False
        self._finish_settings_loading()
        self._settings_retirement_callback = callback
        self._poll_settings_retirement()

    def _poll_settings_retirement(self):
        # AsyncSnapshot.close() wakes its worker but cannot cancel an in-flight
        # read. Retain that exact Settings-owned reader generation too.
        workers = list(self._settings_owned_workers.values())
        reader = getattr(self, "_update_check_reader", None)
        thread = getattr(reader, "thread", None)
        if thread is not None:
            workers.append(thread)
        watchdog_controls = getattr(self, "_watchdog_settings", None)
        if watchdog_controls is not None:
            workers.extend(watchdog_controls.reader_threads)
        startup_controls = getattr(self, "_installed_startup_controls", None)
        startup_thread = getattr(getattr(startup_controls, "_reader", None), "thread", None)
        if startup_thread is not None:
            workers.append(startup_thread)
        # A session switch started just before closing must finish once.
        # Retain its Qt owner until the worker has delivered its result.
        blood = getattr(self, "_blood_indicator", None)
        if (getattr(blood, "_worker", None) is not None
                or any(worker.is_alive() for worker in workers)):
            timer = self._settings_retirement_timer
            timer.start(min(1000, max(40, timer.interval() * 2)))
            return
        self._settings_retirement_timer.stop()
        self._settings_owned_workers.clear()
        callback, self._settings_retirement_callback = self._settings_retirement_callback, None
        if callback is not None:
            callback(self)

    def _detach_combat_parent_signal(self) -> None:
        signal = self._combat_parent_signal
        self._combat_parent_signal = None
        if signal is not None:
            try:
                signal.disconnect(self._on_combat_activation_status)
            except (RuntimeError, TypeError):
                pass

    def focus_watchdog_signing(self) -> None:
        self._select_tab("Watchdog")
        panel = getattr(self, "_watchdog_settings", None)
        if panel is not None:
            QTimer.singleShot(0, panel.focus_signing)

    def _find_setting(self, query: str) -> None:
        """Navigate only to a known unique owner, leaving edits and focus alone."""
        from angerona.core.settings_catalog import resolve_setting

        self._settings_match.clear()
        if not query.strip():
            return
        match = resolve_setting(query)
        if match is None:
            if not self._select_tab(query):
                self._settings_match.setText("No unique match")
            return
        area, section = match
        if not self._select_tab(area.title):
            self._settings_match.setText("Tab unavailable")
            return
        name = self._SEARCH_TARGETS.get(section)
        target = getattr(self, name, None) if name else None
        page = self.tabs.currentWidget()
        if target is not None and page.widget().isAncestorOf(target):
            if isinstance(target, QGroupBox):
                # Taller groups can exceed the viewport. Show their heading.
                page.ensureVisible(0, target.mapTo(page.widget(), QPoint()).y() + 20, 0, 32)
            else:
                page.ensureWidgetVisible(target)

    def _select_tab(self, title: str) -> bool:
        from angerona.core.settings_catalog import exact_area

        area = exact_area(title)
        wanted = (area.title if area else str(title).strip()).casefold()
        for index in range(self.tabs.count()):
            if self.tabs.tabText(index).casefold() == wanted:
                self.tabs.setCurrentIndex(index)
                return True
        return False

    def _current_settings_tab_label(self) -> str:
        """Return the functional tab represented by the current Settings view."""
        index = self.tabs.currentIndex()
        if self.tabs.tabText(index) == "Info":
            index = int(getattr(self._context_info, "last_functional_index", index))
        if 0 <= index < self.tabs.count():
            return self.tabs.tabText(index)
        return ""

    def _settings_sandbox_target(self):
        from angerona.core.menu_info import get_menu_info

        label = self._current_settings_tab_label()
        topic = get_menu_info("settings", label)
        target = self._SANDBOX_TARGETS.get(label)
        if topic is None or target is None:
            return label, None, "", ""
        return label, topic, target[0], target[1]

    def _update_settings_sandbox_button(self, _index: int = -1) -> None:
        label, topic, preselect, _find_text = self._settings_sandbox_target()
        enabled = bool(topic and preselect)
        self._settings_sandbox_btn.setEnabled(enabled)
        self._settings_sandbox_btn.setText(
            f"Open {label} Code Sandbox" if enabled else "Code Sandbox Unavailable"
        )
        if enabled:
            paths = ", ".join(topic.source_paths)
            self._settings_sandbox_btn.setToolTip(
                f"Open isolated editable copies for {label}. Related files: {paths}"
            )
        else:
            self._settings_sandbox_btn.setToolTip(
                "No editable implementation files are registered for this tab."
            )

    def _open_current_tab_sandbox(self) -> None:
        """Open this tab's related source files at its UI implementation."""
        label, topic, preselect, find_text = self._settings_sandbox_target()
        if topic is None:
            QMessageBox.warning(
                self,
                "Code Sandbox",
                f"No sandbox source mapping is registered for {label or 'this tab'}.",
            )
            return
        existing = self._settings_sandbox_dialogs.get(topic.key)
        if existing is not None:
            existing.show()
            existing.raise_()
            existing.activateWindow()
            return
        try:
            from angerona.core.source_sandbox import SourceSandboxWorkspace
            from angerona.gui.context_info import SourceSandboxDialog

            workspace = SourceSandboxWorkspace(topic.key, topic.source_paths)
            if not workspace.available:
                raise ValueError("the registered source files are unavailable")
            dialog = SourceSandboxDialog(
                workspace,
                self,
                preselect=preselect,
                find_text=find_text,
            )
            self._settings_sandbox_dialogs[topic.key] = dialog
            dialog.destroyed.connect(
                lambda *_args, key=topic.key: self._settings_sandbox_dialogs.pop(
                    key, None
                )
            )
            dialog.show()
            dialog.raise_()
            dialog.activateWindow()
        except Exception as exc:
            QMessageBox.warning(
                self,
                "Code Sandbox",
                f"Could not open the {label} sandbox:\n{exc}",
            )

    def _restore_privacy_defaults(self) -> None:
        """Stage safe local-only defaults; Save applies them."""
        for name in ("_aria_voice_cloud_chk", "_aria_cloud_fallback_chk",
                     "_alert_analysis_cloud_chk",
                     "_aria_push_chk", "_aria_inbox_chk", "_aria_egress_chk",
                     "_aria_awareness_chk", "_aria_always_listen_chk",
                     "_aria_hands_chk", "_teams_chk", "_teams_skip_chk", "_mob_chk",
                     "_github_daily_check", "_github_auto_update", "_github_auto_install",
                     "_github_tools_allow_download"):
            widget = getattr(self, name, None)
            if widget is not None:
                widget.setChecked(False)
        for name in ("_siem_raw_chk", "_siem_plaintext_chk", "_bridge_nonloop_chk"):
            widget = getattr(self, name, None)
            if widget is not None:
                widget.setChecked(False)
        if hasattr(self, "_siem_host"):
            self._siem_host.clear()
        if hasattr(self, "_bridge_mode"):
            self._bridge_mode.setCurrentIndex(0)
        if hasattr(self, "_ioc_url"):
            self._ioc_url.clear()
            self._ioc_sha256.clear()
        self._select_tab("ARIA")
        self._aria_test_status.setText(
            "Privacy defaults staged: optional cloud, mobile, and remote egress are "
            "off. Click Save.")

    # ── Tab builders ──────────────────────────────────────────────────────────

    def _tab_overview(self) -> QWidget:
        """One map of every canonical configuration owner."""
        from angerona.core.settings_catalog import AREAS

        w = QWidget()
        lay = QVBoxLayout(w)
        lay.setSpacing(10)
        lay.addWidget(self._section("Configuration map"))
        intro = QLabel(
            "Double-click an area or press Enter to open it. The Apply column shows "
            "whether saved changes take effect immediately or after a restart."
        )
        intro.setWordWrap(True)
        lay.addWidget(intro)
        self._settings_map = QTableWidget(len(AREAS), 4)
        self._settings_map.setAccessibleName("Settings areas and privacy impact")
        self._settings_map.setWordWrap(True)
        self._settings_map.setVerticalScrollMode(QTableWidget.ScrollPerPixel)
        self._settings_map.setHorizontalScrollMode(QTableWidget.ScrollPerPixel)
        self._settings_map.setHorizontalHeaderLabels(
            ["Area", "Purpose", "Privacy", "Apply"]
        )
        self._settings_map.verticalHeader().setVisible(False)
        self._settings_map.setEditTriggers(QTableWidget.NoEditTriggers)
        self._settings_map.setSelectionBehavior(QTableWidget.SelectRows)
        self._settings_map.setAlternatingRowColors(True)
        for row, area in enumerate(AREAS):
            for column, value in enumerate((
                area.title,
                area.purpose,
                area.privacy,
                "Restart" if area.restart else "Live",
            )):
                item = QTableWidgetItem(value)
                item.setData(Qt.UserRole, area.title)
                item.setToolTip(_table_text_tooltip(value))
                self._settings_map.setItem(row, column, item)
        # Start in a predictable order. Sort on the display column only.
        self._settings_map.sortItems(0, Qt.AscendingOrder)
        self._settings_map.setSortingEnabled(True)
        header = self._settings_map.horizontalHeader()
        header.setSectionResizeMode(0, QHeaderView.ResizeToContents)
        header.setSectionResizeMode(1, QHeaderView.Stretch)
        # A long privacy label used to consume the entire purpose column.
        # Fit both descriptions to the viewport, including after a scale change.
        header.setSectionResizeMode(2, QHeaderView.Stretch)
        header.setSectionResizeMode(3, QHeaderView.ResizeToContents)
        self._settings_map.verticalHeader().setSectionResizeMode(QHeaderView.ResizeToContents)
        self._settings_map.cellActivated.connect(
            lambda row, _column: self._select_tab(
                self._settings_map.item(row, 0).data(Qt.UserRole)
            )
        )
        lay.addWidget(self._settings_map, 1)
        return w

    def _tab_information(self) -> QWidget:
        """Searchable capability definitions, procedures and direct navigation."""
        w = QWidget()
        lay = QVBoxLayout(w)
        lay.setSpacing(10)
        lay.addWidget(self._section("Capability guide"))
        intro = QLabel(
            "Search by task or feature. Every entry explains what it does, how "
            "to configure it, how to verify it, its privacy boundary, and the "
            "single canonical place that owns it."
        )
        intro.setWordWrap(True)
        intro.setStyleSheet("color:#94a3b8; font-size:11px;")
        lay.addWidget(intro)
        self._info_search = QLineEdit()
        self._info_search.setMaxLength(256)
        self._info_search.setAccessibleName("Search the capability guide")
        self._info_search.setClearButtonEnabled(True)
        self._info_search.setPlaceholderText(
            "Search capabilities - try VPN, custody, microphone, fleet, performance..."
        )
        lay.addWidget(self._info_search)
        body = QHBoxLayout()
        self._info_list = QListWidget()
        self._info_list.setMinimumWidth(220)
        self._info_detail = QPlainTextEdit()
        self._info_detail.setReadOnly(True)
        self._info_detail.setLineWrapMode(QPlainTextEdit.WidgetWidth)
        body.addWidget(self._info_list, 1)
        body.addWidget(self._info_detail, 3)
        lay.addLayout(body, 1)
        nav = QHBoxLayout()
        nav.addStretch()
        self._info_take_me = QPushButton("Take me there")
        self._info_take_me.setObjectName("Primary")
        self._info_take_me.clicked.connect(self._info_navigate)
        nav.addWidget(self._info_take_me)
        lay.addLayout(nav)
        self._info_search.textChanged.connect(self._refresh_information)
        self._info_list.currentRowChanged.connect(self._show_information)
        self._refresh_information("")
        return w

    def _refresh_information(self, query: str) -> None:
        from angerona.core.capability_guide import search_guides

        self._visible_guides = search_guides(query)
        self._info_list.clear()
        for guide in self._visible_guides:
            item = QListWidgetItem(
                f"{guide.name}\n{guide.category} · {guide.maturity_label}"
            )
            item.setData(Qt.UserRole, guide.key)
            item.setToolTip(
                f"{guide.maturity_label} · {guide.destination_label}"
            )
            self._info_list.addItem(item)
        self._info_list.setCurrentRow(0 if self._visible_guides else -1)
        if not self._visible_guides:
            self._info_detail.setPlainText(
                "No capability matched. Try a broader task or feature name."
            )
            self._info_take_me.setEnabled(False)

    def _show_information(self, row: int) -> None:
        if row < 0 or row >= len(getattr(self, "_visible_guides", ())):
            self._info_take_me.setEnabled(False)
            return
        guide = self._visible_guides[row]
        steps = "\n".join(
            f"{index}. {step}" for index, step in enumerate(guide.steps, 1)
        )
        evidence = "\n".join(f"• {item}" for item in guide.evidence)
        limitations = "\n".join(f"• {item}" for item in guide.limitations)
        destination = guide.destination_label
        if not guide.is_actionable:
            destination += " (no operator navigation in this build)"
        self._info_detail.setPlainText(
            f"{guide.name}\n"
            f"{'=' * len(guide.name)}\n\n"
            f"MATURITY\n{guide.maturity_label}\n\n"
            f"WHAT IT DOES\n{guide.definition}\n\n"
            f"HOW TO USE IT\n{steps}\n\n"
            f"VERIFY\n{guide.verify}\n\n"
            f"PRIVACY AND SAFETY\n{guide.privacy}\n\n"
            f"EVIDENCE\n{evidence}\n\n"
            f"KNOWN LIMITATIONS\n{limitations}\n\n"
            f"CANONICAL DESTINATION\n{destination}"
        )
        self._info_take_me.setEnabled(guide.is_actionable)
        self._info_take_me.setText(
            "Take me there" if guide.is_actionable else "Guidance only"
        )

    def _info_navigate(self) -> None:
        row = self._info_list.currentRow()
        if row < 0 or row >= len(getattr(self, "_visible_guides", ())):
            return
        guide = self._visible_guides[row]
        if not guide.is_actionable:
            return
        if guide.destination_kind == "settings":
            if not self._select_tab(guide.destination):
                self._info_take_me.setEnabled(False)
                self._info_take_me.setText("Destination unavailable")
                self._info_detail.appendPlainText(
                    "\n\nNAVIGATION\nThe declared Settings destination is unavailable "
                    "in this build. No action was taken."
                )
            return
        owner = self.parent()
        callback = getattr(owner, guide.destination, None)
        if callable(callback):
            # Let this dialog finish its reverse-close animation before the next
            # real destination performs its own reveal.
            self.close()
            QTimer.singleShot(420, callback)
            return
        self._info_take_me.setEnabled(False)
        self._info_take_me.setText("Destination unavailable")
        self._info_detail.appendPlainText(
            "\n\nNAVIGATION\nThe declared window is unavailable in this build. "
            "No action was taken."
        )

    def _tab_general(self) -> QWidget:
        w   = QWidget()
        lay = QVBoxLayout(w)
        lay.setSpacing(10)

        lay.addWidget(self._section("Ollama (local AI)"))

        grid = QGridLayout()
        grid.setColumnStretch(1, 1)
        grid.addWidget(QLabel("Host:"), 0, 0)
        self._ollama_host = QLineEdit(self._cfg.ollama_host)
        grid.addWidget(self._ollama_host, 0, 1)
        grid.addWidget(QLabel("Model:"), 1, 0)
        self._ollama_model = QLineEdit(self._cfg.ollama_model)
        grid.addWidget(self._ollama_model, 1, 1)
        lay.addLayout(grid)
        from angerona.gui.ollama_status import OllamaStatusPanel
        self._ollama_status = OllamaStatusPanel(
            lambda: self._ollama_host.text().strip(), w, retry=True,
        )
        lay.addWidget(self._ollama_status)

        from angerona.gui.blood_indicator import BloodIndicator
        lay.addWidget(self._section("Experimental Flow counter"))
        blood_row = QHBoxLayout()
        self._blood_indicator = BloodIndicator(w)
        self._blood_indicator.setEnabled(not getattr(self.parentWidget(), "_ugcap_workspace_locked", False))
        blood_row.addWidget(self._blood_indicator)
        status = QLabel(self._blood_indicator.accessibleName())
        status.setWordWrap(True)
        self._blood_indicator.status_changed.connect(status.setText)
        blood_row.addWidget(status, 1)
        lay.addLayout(blood_row)
        hint = QLabel("Click the droplet to switch between Python and Blood. "
                      "Changes apply immediately for this session only.")
        hint.setWordWrap(True)
        lay.addWidget(hint)

        lay.addWidget(self._section("Appearance"))
        theme_row = QHBoxLayout()
        from PySide6.QtCore import QSize
        from angerona.gui.theme import theme_swatch
        theme_label = QLabel("Theme")
        self._theme_combo = QComboBox()
        self._theme_combo.setIconSize(QSize(44, 16))
        self._theme_combo.setAccessibleName("Appearance theme")
        self._theme_combo.setToolTip(
            "Choose a theme, then Save to apply it. Your optional custom accent is preserved."
        )
        theme_label.setBuddy(self._theme_combo)
        theme_row.addWidget(theme_label)
        # available_themes() returns (key, label) tuples — add the label as the
        # visible text and stash the key as item data. addItem(tuple) is invalid
        # and was throwing during construction, which is why the Settings dialog
        # "did nothing" when the gear button was clicked.
        for t in available_themes():
            if isinstance(t, (tuple, list)):
                key = str(t[0])
                label = str(t[1]) if len(t) > 1 else key
            else:
                key = label = str(t)
            self._theme_combo.addItem(theme_swatch(key), label, key)
        idx = self._theme_combo.findData(self._cfg.theme)
        if idx < 0:
            idx = self._theme_combo.findText(self._cfg.theme)
        if idx >= 0:
            self._theme_combo.setCurrentIndex(idx)
        theme_row.addWidget(self._theme_combo)
        theme_row.addStretch()
        lay.addLayout(theme_row)

        dashboard_row = QHBoxLayout()
        dashboard_row.addWidget(QLabel("Startup dashboard:"))
        self._dashboard_mode_combo = QComboBox()
        self._dashboard_mode_combo.addItem("Classic dashboard", "classic")
        self._dashboard_mode_combo.addItem(
            "Flow Dashboard · Local SOC", "flow")
        self._dashboard_mode_combo.setToolTip(
            "Classic keeps the familiar monitoring screen. Flow opens the "
            "interactive Local SOC workspace for cases, hunts, assets, signed "
            "detections, and tamper-evident audit history. You can switch back "
            "at any time and both modes stay entirely local.")
        _dashboard_index = self._dashboard_mode_combo.findData(
            str(getattr(self._cfg, "dashboard_mode", "classic")).lower())
        self._dashboard_mode_combo.setCurrentIndex(
            _dashboard_index if _dashboard_index >= 0 else 0)
        dashboard_row.addWidget(self._dashboard_mode_combo)
        dashboard_row.addStretch()
        lay.addLayout(dashboard_row)

        display_row = QHBoxLayout()
        display_row.addWidget(QLabel("Dashboard display:"))
        self._dashboard_display = QComboBox()
        self._dashboard_display.addItem("Standard dashboard", "standard")
        self._dashboard_display.addItem("Orbital dashboard", "orbital")
        self._dashboard_display.setToolTip(
            "Standard shows the monitoring panels. Orbital arranges module sensors "
            "around the live system core. This changes the classic dashboard; "
            "the Flow workspace is separate."
        )
        display_index = self._dashboard_display.findData(
            str(getattr(self._cfg, "dashboard_display", "standard")).lower()
        )
        self._dashboard_display.setCurrentIndex(display_index if display_index >= 0 else 0)
        display_row.addWidget(self._dashboard_display)
        display_row.addStretch()
        lay.addLayout(display_row)

        # UI scale — Auto grows/shrinks buttons + text with the window; Fixed
        # pins a size (useful on large or high-DPI monitors). Values match the
        # readable clamp band in gui/theme.clamp_scale (75–135%).
        scale_row = QHBoxLayout()
        scale_row.addWidget(QLabel("UI scale:"))
        self._ui_scale_combo = QComboBox()
        self._ui_scale_combo.addItem("Auto (fit to window)", "auto")
        for _pct in (75, 90, 100, 110, 125, 135):
            self._ui_scale_combo.addItem(f"Fixed · {_pct}%", _pct)
        self._ui_scale_combo.setToolTip(
            "Auto scales buttons and text with the window size. Fixed pins the "
            "size regardless of the window — handy on large or high-DPI screens.")
        if str(getattr(self._cfg, "ui_scale_mode", "auto")).lower() == "fixed":
            _want = int(round(float(getattr(self._cfg, "ui_scale_fixed", 1.0)) * 100))
            _sidx = self._ui_scale_combo.findData(_want)
            self._ui_scale_combo.setCurrentIndex(_sidx if _sidx >= 0 else 0)
        else:
            self._ui_scale_combo.setCurrentIndex(0)
        scale_row.addWidget(self._ui_scale_combo)
        scale_row.addStretch()
        lay.addLayout(scale_row)
        self._ui_motion_chk = QCheckBox("Enable interface motion")
        self._ui_motion_chk.setToolTip(
            "Allows window transitions, slow module-ribbon scrolling, and orbital "
            "motion. Angerona still honors Windows reduced-motion accessibility "
            "settings, and ANGERONA_REDUCE_MOTION=1 always disables it.")
        self._ui_motion_chk.setChecked(
            bool(getattr(self._cfg, "ui_motion_enabled", True)))
        lay.addWidget(self._ui_motion_chk)
        self._ui_compact_header_chk = QCheckBox("Compact header: group tools into tree menus")
        self._ui_compact_header_chk.setToolTip(
            "Folds the header's destination icons into three labelled menus (Views, "
            "Defense, System) that open while the pointer rests on them. Every "
            "destination stays one click away and items that need attention are "
            "counted on their menu. Turn this off to show every icon in the header.")
        self._ui_compact_header_chk.setChecked(
            bool(getattr(self._cfg, "ui_compact_header", True)))
        lay.addWidget(self._ui_compact_header_chk)
        self._adaptive_scan_pacing_chk = QCheckBox("Adaptive background scan pacing")
        self._adaptive_scan_pacing_chk.setChecked(
            bool(getattr(self._cfg, "adaptive_scan_pacing_enabled", True)))
        self._adaptive_scan_pacing_chk.setToolTip(
            "Enabled by default. Dashboard frame delays or high CPU load increase "
            "the pauses between routine scans and process inventories. Scans may "
            "finish later; urgent alerts, active responses, and stop controls "
            "keep their normal priority. The footer shows FPS and active pacing.")
        lay.addWidget(self._adaptive_scan_pacing_chk)
        self._holographic_orb_chk = QCheckBox(
            "Show the holographic Angerona Orb when windows minimize")
        self._holographic_orb_chk.setToolTip(
            "Collapses Angerona windows into a lightweight spinning globe. "
            "Click it for radial Core, Watchdog, Scanner, and Black Box controls. "
            "Reduced-motion mode keeps the token but removes spinning and "
            "transition motion.")
        self._holographic_orb_chk.setChecked(
            bool(getattr(self._cfg, "holographic_orb_enabled", True)))
        lay.addWidget(self._holographic_orb_chk)

        # ── Integrity / performance (advanced) ──────────────────────────────
        lay.addWidget(self._section("Integrity & Performance"))
        from angerona.core.privilege import OPERATOR_ELEVATION_WARNING, is_admin

        self._administrator_mode = QCheckBox("Run Angerona with administrator privileges")
        self._administrator_mode.setEnabled(False)
        if sys.platform != "win32":
            administrator_status = "This setting applies to signed Windows installations."
        elif not getattr(sys, "frozen", False):
            administrator_status = "This source checkout runs in Observe mode. Administrator mode requires the signed Windows installation."
        else:
            from angerona.core.windows_package_identity import verify_current_msix_authority

            active = verify_current_msix_authority().trusted and is_admin()
            self._administrator_mode.setChecked(active)
            administrator_status = (
                "Administrator mode is active for this session. Use STOP to end the session, "
                "then open Angerona normally to start with this setting off."
                if active else "Open the installed Angerona status console to request administrator mode."
            )
        lay.addWidget(self._administrator_mode)
        administrator_warning = QLabel(OPERATOR_ELEVATION_WARNING + "\n" + administrator_status)
        administrator_warning.setWordWrap(True)
        lay.addWidget(administrator_warning)
        self._require_signed_aar_chk = QCheckBox(
            "Require signed After-Action Reports (refuse unsigned/forged self-hardening input)")
        self._require_signed_aar_chk.setToolTip(
            "Strict mode: the self-hardening loop refuses to learn from any AAR that "
            "isn't HMAC-authenticated. Tampered reports are always refused regardless; "
            "this also blocks unsigned/legacy reports instead of just warning. "
            "Recommended once you've run at least one drill so signed reports exist.")
        self._require_signed_aar_chk.setChecked(bool(getattr(self._cfg, "require_signed_aar", True)))
        lay.addWidget(self._require_signed_aar_chk)
        self._entropy_pool_chk = QCheckBox(
            "Offload ransomware entropy scanning to worker processes (experimental)")
        self._entropy_pool_chk.setToolTip(
            "Runs the CPU-bound entropy/hash scan in a small pool of worker processes "
            "so it no longer competes for the main interpreter's GIL — keeps the UI and "
            "response path snappier during big scans on multi-core hosts. Experimental; "
            "leave off if you prefer the in-process path.")
        self._entropy_pool_chk.setChecked(bool(getattr(self._cfg, "entropy_pool_enabled", False)))
        lay.addWidget(self._entropy_pool_chk)

        lay.addWidget(self._section("Updates"))
        repo_row = QHBoxLayout()
        repo_row.addWidget(QLabel("GitHub repo:"))
        self._github_repo = QLineEdit("Ag3nt47/AngeronaSuite")
        self._github_repo.setReadOnly(True)
        repo_row.addWidget(self._github_repo)
        self._btn_check = QPushButton("Check now")
        self._btn_check.clicked.connect(self._on_check_updates)
        repo_row.addWidget(self._btn_check)
        lay.addLayout(repo_row)
        self._github_daily_check = QCheckBox("Check Angerona source and releases once a day while open (network)")
        self._github_daily_check.setChecked(bool(getattr(self._cfg, "github_daily_check_enabled", False)))
        self._github_daily_check.setToolTip("Checks canonical Angerona metadata. Prompts before downloading an isolated source candidate, preserves user edits, and keeps activation as a separate reviewed phase.")
        lay.addWidget(self._github_daily_check)
        # Opt-in automation of the same reviewed phases. Both start off.
        self._github_auto_update = QCheckBox(
            "Check GitHub every 30 minutes and download new versions in the background (network)")
        self._github_auto_update.setChecked(getattr(self._cfg, "github_auto_update_enabled", False) is True)
        self._github_auto_update.setToolTip(
            "Downloads a newer canonical source revision into an isolated, verified candidate without "
            "asking first. Local edits are preserved and the running installation stays unchanged until "
            "you choose Update Now. Conflicts, dependency changes or a changed checkout wait for your review.")
        lay.addWidget(self._github_auto_update)
        self._github_auto_install = QCheckBox(
            "Install downloaded updates and restart automatically (waits for running work)")
        self._github_auto_install.setChecked(
            self._github_auto_update.isChecked()
            and getattr(self._cfg, "github_auto_install_enabled", False) is True)
        self._github_auto_install.setEnabled(self._github_auto_update.isChecked())
        self._github_auto_install.setToolTip(
            "Applies a verified update through the normal STOP and the external launch controller, then "
            "restarts Angerona. This trusts what the canonical repository's main branch publishes; plan "
            "verification, exact native retirement and maintenance checks still apply. A failed attempt "
            "is retried after 30 minutes.")
        self._github_auto_update.toggled.connect(self._on_auto_update_staged)
        lay.addWidget(self._github_auto_install)
        availability = QLabel(
            "Automatic install and restart require a verified Windows source launcher. "
            "On macOS and Linux, Angerona can prepare a source update for manual installation."
        )
        availability.setWordWrap(True)
        lay.addWidget(availability)
        self._update_status = QLabel("Update status has not been checked. Downloads preserve the running installation.")
        self._update_status.setTextFormat(Qt.PlainText)
        self._update_status.setWordWrap(True)
        lay.addWidget(self._update_status)
        from angerona.gui.async_snapshot import AsyncSnapshot
        self._shared_update_controller = None
        self._update_check_reader = None
        from angerona.gui.update_controller import UpdateController
        if isinstance(self._check_updates, UpdateController):
            self._shared_update_controller = self._check_updates
            self._shared_update_controller.report_ready.connect(self._apply_update_check)
            self._shared_update_controller.status_changed.connect(self._shared_update_status)
            self._shared_update_controller.check_busy_changed.connect(self._shared_update_busy)
            self._github_daily_check.toggled.connect(self._on_daily_update_staged)
            self._github_auto_update.toggled.connect(self._on_daily_update_staged)
            from angerona.gui.action_progress import ActionProgressView
            self._update_progress_view = ActionProgressView(self._shared_update_controller.activities,
                self, config=self._cfg)
            lay.addWidget(self._update_progress_view)
        else:
            from angerona.gui.action_progress import ActionActivities, ActionProgressView
            self._update_activities = ActionActivities(self)
            self._update_activity = None
            self._update_progress_view = ActionProgressView(self._update_activities, self, config=self._cfg)
            lay.addWidget(self._update_progress_view)
            self._update_check_reader = AsyncSnapshot(
                self, self._prepare_update_check, self._apply_update_check,
                name="Settings GitHub Update Check", status=self._update_check_status)
        lay.addWidget(self._section("GitHub tools and integrated scanners"))
        self._github_tools_enabled = QCheckBox("Enable maintained scanner integrations")
        self._github_tools_enabled.setChecked(bool(getattr(self._cfg, "github_tools_enabled", True)))
        self._github_tools_auto_prepare = QCheckBox("Prepare the pinned Zero-Breach scanner after the dashboard opens")
        self._github_tools_auto_prepare.setChecked(bool(getattr(self._cfg, "github_tools_auto_prepare", True)))
        self._github_tools_allow_download = QCheckBox("Allow verified downloads for missing scanner files")
        self._github_tools_allow_download.setChecked(bool(getattr(self._cfg, "github_tools_allow_download", True)))
        self._github_tools_daily_update = QCheckBox("Check maintained GitHub tools daily; prepare and test reviewed managed updates")
        self._github_tools_daily_update.setChecked(bool(getattr(self._cfg, "github_tools_daily_update_enabled", False)))
        self._github_tools_daily_update.setToolTip("Checks all maintained repositories. Exact reviewed Zero-Breach updates may be prepared and metadata-tested; data packs request review and external servers are report-only.")
        for control in (self._github_tools_enabled, self._github_tools_auto_prepare,
                        self._github_tools_allow_download, self._github_tools_daily_update):
            lay.addWidget(control)
        if self._shared_update_controller is not None:
            self._github_tools_daily_update.toggled.connect(self._on_daily_update_staged)
        tool_limits = QGridLayout()
        self._github_tool_limits = {}
        for row, (name, title, default, low, high) in enumerate((
            ("github_tools_job_limit_mib", "Working data per job (MiB)", 256, 64, 1024),
            ("github_tools_report_limit_mib", "Retained reports (MiB)", 64, 8, 256),
            ("github_tools_timeout_seconds", "Standalone toolkit deadline (seconds)", 300, 30, 900),
            ("spyware_scan_timeout_seconds", "Spyware Scan default budget (seconds)", 3600, 30, 14400),
        )):
            spin = QSpinBox()
            spin.setRange(low, high)
            spin.setValue(int(getattr(self._cfg, name, default)))
            self._github_tool_limits[name] = spin
            tool_limits.addWidget(QLabel(title), row, 0)
            tool_limits.addWidget(spin, row, 1)
        lay.addLayout(tool_limits)
        tool_note = QLabel(
            "The GitHub button and SpywareGuard share scanner setup, reports and cancellation. "
            "Preparation does not start a host scan. Source review and its analysis sandbox "
            "keep their separate permissions; imported projects do not become executable tools.")
        tool_note.setWordWrap(True)
        lay.addWidget(tool_note)
        self._breach_auto_isolate = QCheckBox("Automatically request network lockdown for confirmed breaches")
        self._breach_auto_isolate.setChecked(bool(getattr(self._cfg, "breach_auto_isolate_enabled", True)))
        self._breach_auto_isolate.setToolTip(
            "Uses first-party confirmed evidence and existing installed response authority. "
            "External scanner leads do not trigger lockdown. Lift Lockdown releases only this case's owned controls.")
        lay.addWidget(self._breach_auto_isolate)
        lay.addWidget(self._section("Automatic startup recovery"))
        self._startup_recovery_enabled = QCheckBox("Automatically try verified recovery when source startup fails")
        self._startup_recovery_enabled.setChecked(self._cfg.startup_recovery_enabled)
        lay.addWidget(self._startup_recovery_enabled)
        self._startup_recovery_github_enabled = QCheckBox("Allow public GitHub source candidates during startup recovery")
        self._startup_recovery_github_enabled.setChecked(self._cfg.startup_recovery_github_enabled)
        self._startup_recovery_github_enabled.setEnabled(self._startup_recovery_enabled.isChecked())
        self._startup_recovery_enabled.toggled.connect(self._startup_recovery_github_enabled.setEnabled)
        lay.addWidget(self._startup_recovery_github_enabled)
        recovery_note = QLabel(
            "Changes apply at the next source startup. Automatic recovery can try verified runtime repair "
            "and preserved local working source; the GitHub option also permits downloads of public "
            "Angerona source candidates. Host logs, files and credentials are never uploaded. "
            "Turning recovery off keeps startup checks and the independent recovery screen available. "
            "Turning only GitHub off keeps local recovery available. Original edits are preserved privately; "
            "startup recovery never clears alerts or resets security baselines.")
        recovery_note.setWordWrap(True)
        recovery_note.setStyleSheet("color: #94a3b8; font-size: 11px;")
        lay.addWidget(recovery_note)
        lay.addStretch()
        return w

    def _tab_adversary_combat(self) -> QWidget:
        w = QWidget()
        lay = QVBoxLayout(w)
        lay.setSpacing(10)

        from angerona.gui.response_status import ResponseStatusPanel

        self._combat_readiness = ResponseStatusPanel(self._combat_module, w)
        lay.addWidget(self._combat_readiness)
        lay.addWidget(self._section("Standing autonomous response authority"))
        warning = QLabel(
            "When armed, Angerona acts on detector evidence immediately without "
            "asking for per-incident permission. Maximum mode accepts outage risk: "
            "it can terminate processes and isolate all remote network traffic."
        )
        warning.setWordWrap(True)
        warning.setStyleSheet(
            "color:#fecaca; background:#450a0a; border:1px solid #991b1b; "
            "border-radius:6px; padding:10px; font-weight:700;"
        )
        lay.addWidget(warning)

        self._combat_enabled_chk = QCheckBox(
            "Arm Adversary Combat and act automatically on my behalf"
        )
        self._combat_enabled_chk.setChecked(
            bool(getattr(self._cfg, "adversary_combat_enabled", True))
            and self._cfg.module_states.get("Adversary Combat", True) is True
        )
        lay.addWidget(self._combat_enabled_chk)
        self._combat_arm_status = QLabel()
        self._combat_arm_status.setWordWrap(True)
        lay.addWidget(self._combat_arm_status)

        grid = QGridLayout()
        grid.addWidget(QLabel("Response level:"), 0, 0)
        self._combat_mode_combo = QComboBox()
        self._combat_mode_combo.addItem("Contain · suspend and quarantine", "contain")
        self._combat_mode_combo.addItem("Aggressive · terminate exact targets", "aggressive")
        self._combat_mode_combo.addItem("Maximum · terminate + host isolation", "maximum")
        mode_index = self._combat_mode_combo.findData(str(getattr(
            self._cfg, "adversary_combat_mode", "maximum"
        )).lower())
        self._combat_mode_combo.setCurrentIndex(mode_index if mode_index >= 0 else 2)
        grid.addWidget(self._combat_mode_combo, 0, 1)

        grid.addWidget(QLabel("Minimum detector severity:"), 1, 0)
        self._combat_severity_combo = QComboBox()
        for severity in ("LOW", "MEDIUM", "HIGH", "CRITICAL"):
            self._combat_severity_combo.addItem(severity.title(), severity)
        severity_index = self._combat_severity_combo.findData(str(getattr(
            self._cfg, "adversary_combat_min_severity", "LOW"
        )).upper())
        self._combat_severity_combo.setCurrentIndex(
            severity_index if severity_index >= 0 else 0
        )
        grid.addWidget(self._combat_severity_combo, 1, 1)

        grid.addWidget(QLabel("Process response:"), 2, 0)
        self._combat_process_combo = QComboBox()
        self._combat_process_combo.addItem("Suspend (reversible)", "suspend")
        self._combat_process_combo.addItem("Terminate (not reversible)", "terminate")
        process_index = self._combat_process_combo.findData(str(getattr(
            self._cfg, "adversary_combat_process_action", "terminate"
        )).lower())
        self._combat_process_combo.setCurrentIndex(
            process_index if process_index >= 0 else 1
        )
        grid.addWidget(self._combat_process_combo, 2, 1)

        grid.addWidget(QLabel("Host-isolation trigger count (30s):"), 3, 0)
        self._combat_isolation_threshold = QLineEdit(str(getattr(
            self._cfg, "adversary_combat_isolation_threshold", 3
        )))
        self._combat_isolation_threshold.setValidator(
            QRegularExpressionValidator(QRegularExpression(r"[1-9][0-9]?|100"))
        )
        grid.addWidget(self._combat_isolation_threshold, 3, 1)
        lay.addLayout(grid)

        self._combat_block_chk = QCheckBox(
            "Block the named remote IP and offending program at Windows Firewall"
        )
        self._combat_block_chk.setChecked(bool(getattr(
            self._cfg, "adversary_combat_block_network", True
        )))
        self._combat_quarantine_chk = QCheckBox(
            "Quarantine the exact file artifact (reversible)"
        )
        self._combat_quarantine_chk.setChecked(bool(getattr(
            self._cfg, "adversary_combat_quarantine_files", True
        )))
        self._combat_host_isolation_chk = QCheckBox(
            "Automatically isolate the whole host on critical/correlated attack evidence"
        )
        self._combat_host_isolation_chk.setChecked(bool(getattr(
            self._cfg, "adversary_combat_isolate_host", True
        )))
        self._combat_honeypot_chk = QCheckBox(
            "Keep Smart Deception honeypots active automatically"
        )
        self._combat_honeypot_chk.setChecked(bool(getattr(
            self._cfg, "adversary_combat_activate_honeypots", True
        )))
        for widget in (
            self._combat_block_chk,
            self._combat_quarantine_chk,
            self._combat_host_isolation_chk,
            self._combat_honeypot_chk,
        ):
            lay.addWidget(widget)

        lay.addWidget(self._section("Action history and undo"))
        self._combat_history_status = QLabel()
        self._combat_history_status.setWordWrap(True)
        lay.addWidget(self._combat_history_status)
        select_row = QHBoxLayout()
        select_row.addWidget(QLabel("Reversible action:"))
        self._combat_undo_selector = QComboBox()
        self._combat_undo_selector.setMinimumContentsLength(36)
        select_row.addWidget(self._combat_undo_selector, 1)
        lay.addLayout(select_row)
        undo_row = QHBoxLayout()
        self._combat_refresh_btn = QPushButton("Refresh action history")
        self._combat_undo_btn = QPushButton("Undo selected")
        self._combat_undo_all_btn = QPushButton("Undo all reversible")
        self._combat_refresh_btn.clicked.connect(self._refresh_combat_actions)
        self._combat_undo_btn.clicked.connect(self._undo_selected_combat_action)
        self._combat_undo_all_btn.clicked.connect(self._undo_all_combat_actions)
        undo_row.addWidget(self._combat_refresh_btn)
        undo_row.addWidget(self._combat_undo_btn)
        undo_row.addWidget(self._combat_undo_all_btn)
        undo_row.addStretch()
        lay.addLayout(undo_row)
        self._refresh_combat_actions()
        lay.addStretch()
        return w

    def _combat_module(self):
        parent = self.parent()
        manager = getattr(parent, "manager", None)
        return getattr(manager, "modules", {}).get("Adversary Combat") if manager else None

    def _on_combat_activation_status(self, state: str, message: str) -> None:
        if not self._accept_async_results:
            return
        manager = getattr(self.parent(), "manager", None)
        self._combat_start_pending = bool(getattr(
            manager, "_settings_combat_activation_pending", False,
        ))
        self._combat_arm_status.setText(message)
        allow_undo = (
            self._combat_history_reversible
            and not self._combat_history_loading
            and not self._combat_start_pending
        )
        for control in (
            self._combat_undo_selector,
            self._combat_undo_btn,
            self._combat_undo_all_btn,
        ):
            control.setEnabled(allow_undo)
        if state != "pending":
            self._combat_readiness.refresh()

    def _request_combat_activation(self, manager, combat) -> None:
        """Start and check Combat off the GUI thread after settings commit."""
        config = self._cfg
        parent_signal = getattr(self.parent(), "_settings_combat_status", None)
        active_worker = getattr(manager, "_settings_combat_activation_worker", None)
        if (getattr(manager, "_settings_combat_activation_pending", False)
                and active_worker is not None and active_worker.is_alive()):
            message = "Combat activation is already pending; check live readiness."
            if parent_signal is not None:
                parent_signal.emit("pending", message)
            else:
                self._on_combat_activation_status("pending", message)
            return
        generation = int(getattr(
            manager, "_settings_combat_activation_generation", 0,
        )) + 1
        manager._settings_combat_activation_generation = generation
        manager._settings_combat_activation_pending = True
        message = "Combat activation is pending; saved policy alone is not readiness."
        if parent_signal is not None:
            parent_signal.emit("pending", message)
        else:
            self._on_combat_activation_status("pending", message)

        def selected() -> bool:
            return (
                getattr(manager, "modules", {}).get("Adversary Combat") is combat
                and config.adversary_combat_enabled is True
                and config.module_states.get("Adversary Combat") is True
            )

        def current() -> bool:
            return getattr(
                manager, "_settings_combat_activation_generation", None,
            ) == generation

        def activate() -> None:
            state = "failed"
            detail = "Combat did not reach armed readiness."
            try:
                if not selected() or not current():
                    state = "canceled"
                    detail = "Combat activation was superseded before startup."
                elif not manager.start_if_enabled(combat):
                    if not selected() or not current():
                        state = "canceled"
                        detail = "Combat activation was superseded or disarmed."
                    else:
                        detail = "The module manager refused to start Combat."
                else:
                    deadline = time.monotonic() + 30.0
                    while True:
                        if not selected() or not current():
                            if not selected() and config.adversary_combat_enabled is False:
                                combat.stop()
                            state = "canceled"
                            detail = "Combat activation was superseded or disarmed."
                            break
                        snapshot = combat.response_snapshot()
                        if not isinstance(snapshot, dict):
                            detail = "Combat returned no live readiness state."
                            break
                        status = snapshot.get("state")
                        if type(status) is str and status == "AUTHORITY HELD":
                            state = "held"
                            reason = snapshot.get("reason")
                            reason = (
                                " ".join(reason[:500].split())[:120]
                                if isinstance(reason, str) else ""
                            ) or "Installed host-response authority is unavailable."
                            detail = f"Host response remains held: {reason} "
                            if snapshot.get("canary_ready") is True:
                                detail += (
                                    "Practice canaries may be eligible; each action "
                                    "requires a fresh issuer lease, exact target "
                                    "checks and authenticated receipts."
                                )
                            else:
                                detail += "Practice canaries are not currently eligible."
                            break
                        if snapshot.get("ready") is True:
                            state = "ready"
                            detail = "Combat is armed and ready for authenticated response."
                            break
                        status = str(status or "UNKNOWN")
                        if status in {"RECOVERY REQUIRED", "JOURNAL FULL", "DISABLED"}:
                            detail = f"Combat is not ready: {status}."
                            break
                        if time.monotonic() >= deadline:
                            detail = f"Combat readiness timed out: {status}."
                            break
                        time.sleep(0.1)
            except Exception as exc:
                detail = f"Combat startup failed: {type(exc).__name__}: {exc}"
            finally:
                if current():
                    manager._settings_combat_activation_pending = False
                if state in {"ready", "held"} and (not selected() or not current()):
                    state = "canceled"
                    detail = "Combat activation was superseded or disarmed."
                if parent_signal is not None:
                    try:
                        parent_signal.emit(state, detail[:300])
                    except RuntimeError:
                        pass

        worker = threading.Thread(
            target=activate, name="CombatSettingsActivation", daemon=True,
        )
        manager._settings_combat_activation_worker = worker
        try:
            worker.start()
        except Exception as exc:
            manager._settings_combat_activation_pending = False
            if parent_signal is not None:
                parent_signal.emit(
                    "failed", f"Combat activation could not start: {type(exc).__name__}.",
                )

    def _refresh_combat_actions(self) -> None:
        label = getattr(self, "_combat_history_status", None)
        if label is None:
            return
        if self._combat_history_loading:
            self._combat_history_refresh_pending = True
            return
        selector = getattr(self, "_combat_undo_selector", None)
        undo_button = getattr(self, "_combat_undo_btn", None)
        undo_all_button = getattr(self, "_combat_undo_all_btn", None)
        if selector is not None:
            selector.clear()
        self._combat_history_reversible = False
        module = self._combat_module()
        if module is None:
            label.setText("Adversary Combat is not attached to this Settings window yet.")
            if selector is not None:
                selector.setEnabled(False)
            if undo_button is not None:
                undo_button.setEnabled(False)
            if undo_all_button is not None:
                undo_all_button.setEnabled(False)
            return
        label.setText("Loading verified Combat action history…")
        if selector is not None:
            selector.setEnabled(False)
        if undo_button is not None:
            undo_button.setEnabled(False)
        if undo_all_button is not None:
            undo_all_button.setEnabled(False)
        self._combat_history_loading = True
        owner_ref = weakref.ref(self)

        def load() -> None:
            try:
                actions = module.list_actions(limit=100)
                if not isinstance(actions, list) or any(
                    not isinstance(action, dict) for action in actions
                ):
                    raise ValueError("Combat returned an invalid action history")
                error = ""
            except Exception as exc:
                actions = []
                error = f"{type(exc).__name__}: {exc}"
            owner = owner_ref()
            if owner is not None:
                _emit_if_accepting(
                    owner, "combat_history_result", module, actions, error[:300],
                )

        self._start_settings_worker("CombatHistoryLoad", load)

    def _apply_combat_history_result(self, module, actions: list, error: str) -> None:
        if not self._accept_async_results:
            return
        self._combat_history_loading = False
        if (self._combat_history_refresh_pending
                or module is not self._combat_module()):
            self._combat_history_refresh_pending = False
            self._refresh_combat_actions()
            return
        label = self._combat_history_status
        selector = self._combat_undo_selector
        undo_button = self._combat_undo_btn
        undo_all_button = self._combat_undo_all_btn
        if error:
            label.setText(f"Combat action history unavailable: {error}")
            return
        if not actions:
            label.setText("No combat actions have been recorded.")
            if selector is not None:
                selector.setEnabled(False)
            if undo_button is not None:
                undo_button.setEnabled(False)
            if undo_all_button is not None:
                undo_all_button.setEnabled(False)
            return
        rows = []
        for action in actions[:5]:
            status = "UNDONE" if action.get("undone") else "APPLIED"
            stamp = time.strftime(
                "%Y-%m-%d %H:%M:%S",
                time.localtime(float(action.get("applied_at") or 0.0)),
            )
            rows.append(
                f"{stamp} · {status} · {action.get('action')} · {action.get('target')}"
            )
        label.setText("\n".join(rows))

        reversible = [
            action for action in actions
            if action.get("reversible") is True
            and not action.get("undone")
            and action.get("integrity_status") == "verified"
            and action.get("status") == "applied"
        ]
        self._combat_history_reversible = bool(reversible)
        if selector is not None:
            for action in reversible:
                target = str(action.get("target") or "")
                if len(target) > 70:
                    target = "…" + target[-69:]
                selector.addItem(
                    f"{action.get('action')} · {target}",
                    str(action.get("action_id") or ""),
                )
            selector.setEnabled(bool(reversible) and not self._combat_start_pending)
        if undo_button is not None:
            undo_button.setEnabled(bool(reversible) and not self._combat_start_pending)
        if undo_all_button is not None:
            undo_all_button.setEnabled(bool(reversible) and not self._combat_start_pending)

    def _undo_selected_combat_action(self) -> None:
        module = self._combat_module()
        selector = getattr(self, "_combat_undo_selector", None)
        action_id = str(selector.currentData() or "") if selector is not None else ""
        if module is None or not action_id:
            self._combat_history_status.setText(
                "No verified reversible action is selected; no action was changed."
            )
            return
        result = module.undo_action(action_id)
        if result.get("ok"):
            self._combat_history_status.setText(
                f"Undo completed: {result.get('action')} ({result.get('action_id')})."
            )
        else:
            self._combat_history_status.setText(
                f"Undo did not run: {result.get('error', 'unknown error')}"
            )
        QTimer.singleShot(500, self._refresh_combat_actions)

    def _undo_all_combat_actions(self) -> None:
        module = self._combat_module()
        if module is None:
            self._combat_history_status.setText(
                "Adversary Combat is unavailable; no action was changed."
            )
            return
        result = module.undo_all()
        if result.get("ok"):
            self._combat_history_status.setText(
                f"Undo all completed: {result.get('undone', 0)} reversible "
                "action(s) restored."
            )
        else:
            self._combat_history_status.setText(
                f"Undo all completed with {len(result.get('failures', []))} "
                "failure(s); review the verified action journal."
            )
        QTimer.singleShot(500, self._refresh_combat_actions)

    def _undo_last_combat_action(self) -> None:
        """Compatibility hook for older UI callers; newest action is selected."""
        module = self._combat_module()
        if module is None:
            self._combat_history_status.setText(
                "Adversary Combat is unavailable; no action was changed."
            )
            return
        result = module.undo_last()
        if result.get("ok"):
            self._combat_history_status.setText(
                f"Undo completed: {result.get('action')} ({result.get('action_id')})."
            )
        else:
            self._combat_history_status.setText(
                f"Undo did not run: {result.get('error', 'unknown error')}"
            )
        QTimer.singleShot(500, self._refresh_combat_actions)

    def _tab_system(self) -> QWidget:
        w   = QWidget()
        lay = QVBoxLayout(w)
        lay.setSpacing(10)

        # ── Startup on boot ──
        from angerona.core.autostart import ui_copy as _autostart_ui_copy
        startup_section, startup_checkbox, startup_note, _backend = _autostart_ui_copy()
        lay.addWidget(self._section(startup_section))

        boot_box = QGroupBox()
        boot_box.setFlat(True)
        boot_lay = QVBoxLayout(boot_box)
        boot_lay.setContentsMargins(0, 0, 0, 0)

        from angerona.core.autostart import is_enabled as _autostart_is_enabled
        currently_enabled = _autostart_is_enabled()
        # The checkbox mirrors the OS entry, which can drift from the saved
        # config; Save compares against this so unchecking always applies.
        self._autostart_os_state = currently_enabled

        self._autostart_chk = QCheckBox(startup_checkbox)
        self._autostart_chk.setChecked(
            currently_enabled if currently_enabled is not None
            else self._cfg.autostart_enabled
        )
        boot_lay.addWidget(self._autostart_chk)

        note = QLabel(startup_note)
        note.setWordWrap(True)
        note.setStyleSheet("color: #94a3b8; font-size: 11px;")
        boot_lay.addWidget(note)

        self._autostart_status = QLabel()
        self._autostart_status.setStyleSheet("font-size: 11px;")
        self._refresh_autostart_status(currently_enabled)
        boot_lay.addWidget(self._autostart_status)

        lay.addWidget(boot_box)

        from angerona.gui.installed_startup_controls import InstalledStartupControls
        self._installed_startup_controls = InstalledStartupControls(retirement_owner=self, parent=w)
        lay.addWidget(self._installed_startup_controls)

        lay.addWidget(self._section("MCP Server (Claude Desktop integration)"))
        self._mcp_chk = QCheckBox("Enable local MCP server on port")
        self._mcp_chk.setChecked(self._cfg.mcp_enabled)
        self._mcp_port = QLineEdit(str(self._cfg.mcp_port))
        self._mcp_port.setFixedWidth(70)
        self._mcp_port.setEnabled(self._cfg.mcp_enabled)
        self._mcp_chk.toggled.connect(self._mcp_port.setEnabled)
        mcp_row = QHBoxLayout()
        mcp_row.addWidget(self._mcp_chk); mcp_row.addWidget(self._mcp_port); mcp_row.addStretch()
        lay.addLayout(mcp_row)
        mcp_note = QLabel("Loopback only (127.0.0.1). Restart required for changes to take effect.")
        mcp_note.setWordWrap(True); mcp_note.setStyleSheet("color: #94a3b8; font-size: 11px;")
        lay.addWidget(mcp_note)

        lay.addWidget(self._section("Performance"))
        self._eco_chk = QCheckBox(
            "Start in Chill Mode (network-first, low-resource all-day monitoring)"
        )
        self._eco_chk.setChecked(getattr(self._cfg, "eco_mode", True))
        lay.addWidget(self._eco_chk)
        eco_note = QLabel(
            "Recommended. Network, Defender/AMSI, USB, ETW/Sysmon, watchdog and "
            "response stay live. Deep file/memory scanners and background AI sleep; "
            "a genuine active threat wakes verification modules sequentially, then "
            "Angerona returns to Chill after a quiet window."
        )
        eco_note.setWordWrap(True); eco_note.setStyleSheet("color: #94a3b8; font-size: 11px;")
        lay.addWidget(eco_note)

        lay.addWidget(self._alert_retention_controls())
        from angerona.gui.storage_controls import StorageControls
        self._storage_controls = StorageControls(
            self._cfg, getattr(self.parent(), "manager", None), self)
        lay.addWidget(self._storage_controls)
        from angerona.gui.normal_log_controls import NormalLogControls
        self._normal_log_controls = NormalLogControls(self._cfg, self)
        lay.addWidget(self._normal_log_controls)
        from angerona.gui.telemetry_storage_controls import TelemetryStorageControls
        self._telemetry_storage_controls = TelemetryStorageControls(
            self._cfg, getattr(self.parent(), "manager", None), self)
        lay.addWidget(self._telemetry_storage_controls)
        from angerona.gui.recorder_integrity_controls import RecorderIntegrityControls
        self._recorder_integrity_controls = RecorderIntegrityControls(
            self._cfg, getattr(self.parent(), "manager", None), self)
        lay.addWidget(self._recorder_integrity_controls)

        lay.addWidget(self._section("Removable media (USB)"))
        usb_grid = QGridLayout()
        usb_grid.setColumnStretch(1, 1)
        usb_grid.addWidget(QLabel("New approval PIN (4–12 digits):"), 0, 0)
        self._usb_pin = QLineEdit()
        self._usb_pin.setEchoMode(QLineEdit.Password)
        self._usb_pin.setMaxLength(12)
        self._usb_pin.setPlaceholderText("Create a new protected PIN")
        self._usb_pin.setValidator(
            QRegularExpressionValidator(
                QRegularExpression(r"[0-9]{0,12}"), self._usb_pin
            )
        )
        usb_grid.addWidget(self._usb_pin, 0, 1)
        usb_grid.addWidget(QLabel("Confirm new PIN:"), 1, 0)
        self._usb_pin_confirm = QLineEdit()
        self._usb_pin_confirm.setEchoMode(QLineEdit.Password)
        self._usb_pin_confirm.setMaxLength(12)
        self._usb_pin_confirm.setPlaceholderText("Re-enter the new PIN")
        self._usb_pin_confirm.setValidator(
            QRegularExpressionValidator(
                QRegularExpression(r"[0-9]{0,12}"), self._usb_pin_confirm
            )
        )
        usb_grid.addWidget(self._usb_pin_confirm, 1, 1)
        self._usb_pin_reset = QPushButton("Confirm & reset USB PIN")
        self._usb_pin_reset.setToolTip(
            "Writes a new PIN to protected storage, clears the session lock, and "
            "revokes every current Angerona removable-media approval."
        )
        self._usb_pin_reset.clicked.connect(self._reset_usb_pin)
        usb_grid.addWidget(self._usb_pin_reset, 2, 1)
        lay.addLayout(usb_grid)
        try:
            from angerona.core.usb_policy import usb_pin_configured
            _usb_ready = usb_pin_configured()
        except Exception:
            _usb_ready = False
        self._usb_pin_status = QLabel(
            "Protected PIN configured" if _usb_ready else "No protected PIN configured"
        )
        self._usb_pin_status.setStyleSheet(
            "color: #22c55e; font-size: 11px;"
            if _usb_ready else "color: #f59e0b; font-size: 11px;"
        )
        lay.addWidget(self._usb_pin_status)
        usb_note = QLabel(
            "New removable media stays untrusted until a protected PIN is enrolled "
            "and then entered separately in the approval window. One incorrect PIN "
            "locks USB approval until this confirmed reset workflow creates a new "
            "PIN. Resetting revokes trust and never approves an attached device. "
            "Approval grants only Angerona permission to inspect "
            "the currently inserted media. It does not change operating-system access. "
            "Where Windows enforces the deny policy, AutoRun and AutoPlay remain disabled "
            "after approval. The PIN is stored only in your "
            "operating-system protected credential store, never in settings.json."
        )
        usb_note.setWordWrap(True)
        usb_note.setStyleSheet("color: #94a3b8; font-size: 11px;")
        lay.addWidget(usb_note)

        lay.addWidget(self._section("Black Box (out-of-band diagnostic recorder)"))
        self._blackbox_chk = QCheckBox("Launch the Black Box recorder automatically with Angerona")
        self._blackbox_chk.setChecked(getattr(self._cfg, "blackbox_enabled", True))
        import sys as _platform_sys
        if not _platform_sys.platform.startswith("win"):
            self._blackbox_chk.setChecked(False)
            self._blackbox_chk.setEnabled(False)
        lay.addWidget(self._blackbox_chk)
        bb_note = QLabel(
            ("A separate, strictly read-only Windows process that tails crash/diagnostic "
             "files and survives a main-suite deadlock."
             if _platform_sys.platform.startswith("win") else
             "The decoupled Black Box currently consumes Windows-only evidence and is "
             "disabled on this platform; portable crash logging remains active.")
        )
        bb_note.setWordWrap(True); bb_note.setStyleSheet("color: #94a3b8; font-size: 11px;")
        lay.addWidget(bb_note)

        lay.addWidget(self._section("Identity and browser sensor inputs"))
        self._identity_session_collection_chk = QCheckBox(
            "Collect Windows session security events after restart (read-only)"
        )
        self._identity_session_collection_chk.setChecked(
            getattr(self._cfg, "identity_session_collection_enabled", False))
        self._identity_session_collection_chk.setEnabled(_platform_sys.platform.startswith("win"))
        lay.addWidget(self._identity_session_collection_chk)
        self._browser_extension_inventory_chk = QCheckBox(
            "Inventory current-user Chromium extension manifests after restart"
        )
        self._browser_extension_inventory_chk.setChecked(
            getattr(self._cfg, "browser_extension_inventory_enabled", False))
        self._browser_extension_inventory_chk.setEnabled(_platform_sys.platform.startswith("win"))
        lay.addWidget(self._browser_extension_inventory_chk)
        identity_note = QLabel(
            "Identity Session Guard must be enabled. Session collection reads bounded Windows "
            "Security events and reports access or continuity gaps. Extension inventory reads "
            "manifest IDs, versions and permissions only. It does not read credentials, "
            "history, cookies or page contents. Unsupported sources remain coverage gaps."
        )
        identity_note.setWordWrap(True)
        lay.addWidget(identity_note)

        lay.addWidget(self._section("Live AI debug and evidence review"))
        self._live_debug_chk = QCheckBox(
            "Enable same-user live diagnostic sharing after restart"
        )
        self._live_debug_chk.setChecked(getattr(self._cfg, "live_debug_enabled", False))
        self._live_debug_chk.setEnabled(_platform_sys.platform.startswith("win"))
        lay.addWidget(self._live_debug_chk)
        debug_note = QLabel(
            "Windows: shares redacted alert/error copies over an outbound-only local pipe. "
            "Black Box's Live AI Review tab and tools/live_debug.py can connect using the "
            "process ID below. Source launches can also use --live-debug for one session. "
            "Review labels never approve files or change protection. Free-text redaction "
            "is best effort; inspect captures before sharing them with an external AI."
        )
        debug_note.setWordWrap(True)
        lay.addWidget(debug_note)
        self._live_debug_status = QLabel()
        self._live_debug_status.setTextFormat(Qt.PlainText)
        self._live_debug_status.setWordWrap(True)
        lay.addWidget(self._live_debug_status)
        debug_buttons = QHBoxLayout()
        debug_refresh = QPushButton("Refresh connection status")
        debug_refresh.clicked.connect(self._refresh_live_debug_status)
        debug_copy = QPushButton("Copy AI reader command")
        debug_copy.clicked.connect(self._copy_live_debug_command)
        debug_buttons.addWidget(debug_refresh)
        debug_buttons.addWidget(debug_copy)
        debug_buttons.addStretch()
        lay.addLayout(debug_buttons)
        self._refresh_live_debug_status()

        lay.addWidget(self._section("Deception data boundary"))
        self._deception_user_folders_chk = QCheckBox(
            "Place hidden honeytokens in my Desktop/Documents/AppData (advanced opt-in)"
        )
        self._deception_user_folders_chk.setChecked(
            bool(getattr(self._cfg, "deception_user_folders", False))
        )
        self._deception_user_folders_chk.setToolTip(
            "Off keeps every Angerona-created decoy under the configured D-drive data root."
        )
        lay.addWidget(self._deception_user_folders_chk)
        deception_note = QLabel(
            "Default: D-drive only. Enabling this deliberately writes and later removes "
            "hidden inert canary files in personal folders for broader ransomware coverage; "
            "existing real files are never overwritten. A restart applies the change."
        )
        deception_note.setWordWrap(True)
        deception_note.setStyleSheet("color: #94a3b8; font-size: 11px;")
        lay.addWidget(deception_note)

        lay.addWidget(self._section("Linux kernel telemetry (optional supplement)"))
        self._ebpf_chk = QCheckBox("Enable native eBPF kernel telemetry (Linux + BCC + root only)")
        self._ebpf_chk.setChecked(getattr(self._cfg, "ebpf_enabled", False))
        lay.addWidget(self._ebpf_chk)
        ebpf_note = QLabel(
            "Off by default. Rootless Linux Observe works without this option. BCC/eBPF "
            "adds privileged execve + tcp_sendmsg kernel visibility on a dedicated sensor "
            "deployment; do not run the desktop GUI as root."
        )
        ebpf_note.setWordWrap(True); ebpf_note.setStyleSheet("color: #94a3b8; font-size: 11px;")
        lay.addWidget(ebpf_note)

        lay.addWidget(self._section("Confidential Compute (Intel SGX / Gramine)"))
        try:
            from angerona.core.sgx_guard import is_confidential_compute_active
            _sgx_on = is_confidential_compute_active()
        except Exception:
            _sgx_on = False
        sgx_lbl = QLabel(("SGX/Gramine runtime hints detected. "
                          if _sgx_on else "No SGX/Gramine runtime hint detected. ") +
                         "Hardware attestation and flight-cache encryption are unverified.")
        sgx_lbl.setWordWrap(True)
        self._sgx_status = sgx_lbl
        sgx_lbl.setStyleSheet(f"color: {'#f59e0b' if _sgx_on else '#94a3b8'}; font-size: 11px;")
        lay.addWidget(sgx_lbl)

        lay.addStretch()
        return w

    def _live_debug_snapshot(self) -> dict:
        manager = getattr(self.parent(), "manager", None)
        service = getattr(manager, "live_debug_service", None)
        return service.status() if service is not None else {}

    def _refresh_live_debug_status(self) -> None:
        import os
        status = self._live_debug_snapshot()
        state = "running" if status.get("running") else "disabled or unavailable"
        self._live_debug_status.setText(
            f"This Angerona process: PID {os.getpid()}. Reader: {state}. "
            f"Queue drops: {status.get('queue_dropped', 0)}. "
            f"{status.get('error', '')}"
        )

    def _copy_live_debug_command(self) -> None:
        import os
        import sys
        from angerona.core.data_paths import resource_root
        quote = lambda value: "'" + str(value).replace("'", "''") + "'"
        script = resource_root() / "tools" / "live_debug.py"
        command = f"& {quote(sys.executable)} {quote(script)} --pid {os.getpid()} --follow"
        birth = self._live_debug_snapshot().get("birth")
        if type(birth) in (int, float) and birth > 0:
            command += f" --birth {birth}"
        QApplication.clipboard().setText(command)

    def _alert_retention_controls(self) -> QWidget:
        from angerona.core.alert_retention import RetentionPolicy
        policy = RetentionPolicy.from_config(self._cfg)
        box = QGroupBox("Automatic alert archive cleanup")
        layout = QVBoxLayout(box)
        self._alert_retention_chk = QCheckBox("Automatically remove old runtime alert archives")
        self._alert_retention_chk.setChecked(policy.enabled)
        layout.addWidget(self._alert_retention_chk)
        limits = QHBoxLayout()
        limits.addWidget(QLabel("Keep for:"))
        self._alert_retention_days = QSpinBox()
        self._alert_retention_days.setRange(1, 3650)
        self._alert_retention_days.setSuffix(" days")
        self._alert_retention_days.setValue(policy.days)
        limits.addWidget(self._alert_retention_days)
        limits.addWidget(QLabel("Size limit:"))
        self._alert_retention_mib = QSpinBox()
        self._alert_retention_mib.setRange(8, 16384)
        self._alert_retention_mib.setSuffix(" MiB")
        self._alert_retention_mib.setValue(policy.max_mib)
        limits.addWidget(self._alert_retention_mib)
        limits.addStretch()
        layout.addLayout(limits)
        for widget in (self._alert_retention_days, self._alert_retention_mib):
            widget.setEnabled(policy.enabled)
            self._alert_retention_chk.toggled.connect(widget.setEnabled)
        note = QLabel(
            "Cleanup permanently deletes closed runtime alert diagnostic files after the age limit "
            "or oldest first to meet the size limit. The active file counts toward that limit and "
            "rotates at 4 MiB. Signed alert history, pending events, case evidence, action receipts, "
            "recovery data and exports are excluded. Archives with a .keep sidecar are preserved. "
            "Disabling cleanup allows archives to keep growing. Changes apply when you save."
        )
        note.setWordWrap(True)
        note.setStyleSheet("font-size: 12px;")
        layout.addWidget(note)
        buttons = QHBoxLayout()
        self._alert_cleanup_btn = QPushButton("Clean archives now")
        self._alert_cleanup_btn.setToolTip("Uses your saved retention settings; never deletes active files.")
        self._alert_cleanup_btn.clicked.connect(self._request_alert_cleanup)
        buttons.addWidget(self._alert_cleanup_btn)
        refresh = QPushButton("Refresh status")
        refresh.clicked.connect(self._refresh_alert_cleanup)
        buttons.addWidget(refresh)
        buttons.addStretch()
        layout.addLayout(buttons)
        self._alert_cleanup_status = QLabel()
        self._alert_cleanup_status.setWordWrap(True)
        layout.addWidget(self._alert_cleanup_status)
        self._refresh_alert_cleanup()
        return box

    def _alert_retention_worker(self):
        return getattr(self.parent(), "alert_retention_worker", None)

    def _refresh_alert_cleanup(self) -> None:
        worker = self._alert_retention_worker()
        if worker is None:
            self._alert_cleanup_btn.setEnabled(False)
            self._alert_cleanup_status.setText("Cleanup worker unavailable in this session.")
            return
        state = worker.snapshot()
        self._alert_cleanup_btn.setEnabled(bool(state.get("enabled", False)))
        status = str(state.get("status", "unknown"))
        labels = {
            "waiting": "First automatic check starts after one minute",
            "clean": "Archive limits satisfied", "disabled": "Automatic cleanup disabled",
            "quota-pressure": "Size limit could not be met; active or pinned files are preserved",
            "incomplete": "Some files could not be safely checked or removed",
            "unavailable": "Cleanup unavailable; another writer or unsafe path prevented access",
        }
        self._alert_cleanup_status.setText(
            f"{labels.get(status, status)}. Managed files: "
            f"{int(state.get('managed_bytes', 0)) / 1024**2:.1f} MiB; "
            f"last check removed {int(state.get('deleted_files', 0))} archives; "
            f"pinned {int(state.get('pinned_files', 0))}. "
            f"Diagnostic queue drops: {int(state.get('dropped', 0))}; "
            f"write failures: {int(state.get('writer_errors', 0))}."
        )

    def _request_alert_cleanup(self) -> None:
        worker = self._alert_retention_worker()
        if worker is not None:
            worker.request_cleanup()
            self._alert_cleanup_status.setText("Cleanup requested with the saved settings.")
            QTimer.singleShot(500, self._refresh_alert_cleanup)

    def _tab_enterprise(self) -> QWidget:
        """Evidence-based readiness, extension trust, and proof status."""
        w = QWidget()
        lay = QVBoxLayout(w)
        lay.setSpacing(10)

        lay.addWidget(self._section("Local fleet control plane"))
        self._fleet_service_chk = QCheckBox(
            "Enable authenticated local fleet service"
        )
        self._fleet_service_chk.setChecked(
            bool(getattr(self._cfg, "fleet_service_enabled", False))
        )
        lay.addWidget(self._fleet_service_chk)
        fleet_grid = QGridLayout()
        fleet_grid.addWidget(QLabel("Tenant ID:"), 0, 0)
        self._fleet_tenant = QLineEdit(
            str(getattr(self._cfg, "fleet_tenant_id", "local"))
        )
        self._fleet_tenant.setPlaceholderText("local")
        fleet_grid.addWidget(self._fleet_tenant, 0, 1)
        fleet_grid.addWidget(QLabel("Loopback port:"), 1, 0)
        self._fleet_port = QLineEdit(
            str(getattr(self._cfg, "fleet_service_port", 47930))
        )
        self._fleet_port.setFixedWidth(90)
        fleet_grid.addWidget(self._fleet_port, 1, 1)
        fleet_grid.setColumnStretch(2, 1)
        lay.addLayout(fleet_grid)
        fleet_note = QLabel(
            "Binds only to 127.0.0.1 and requires signed, fresh, replay-protected "
            "requests. Enabling it creates a protected random service key. "
            "Remote fleet access remains disabled until mutual TLS is deployed."
        )
        fleet_note.setWordWrap(True)
        fleet_note.setStyleSheet("color:#94a3b8; font-size:11px;")
        lay.addWidget(fleet_note)

        lay.addWidget(self._section("Enterprise readiness"))
        intro = QLabel(
            "This is a live engineering assessment, not a marketing grade. It "
            "shows which local controls are proven and keeps fleet-scale gaps "
            "visible until they are actually implemented."
        )
        intro.setWordWrap(True)
        intro.setStyleSheet("color:#94a3b8; font-size:11px;")
        lay.addWidget(intro)

        self._enterprise_score = QLabel("Assessing...")
        self._enterprise_score.setStyleSheet(
            "font-size:18px; font-weight:700; color:#38bdf8;"
        )
        lay.addWidget(self._enterprise_score)

        self._enterprise_gate_summary = QLabel("")
        self._enterprise_gate_summary.setWordWrap(True)
        self._enterprise_gate_summary.setStyleSheet(
            "color:#f59e0b; font-size:11px;"
        )
        lay.addWidget(self._enterprise_gate_summary)

        self._enterprise_report = QPlainTextEdit()
        self._enterprise_report.setReadOnly(True)
        self._enterprise_report.setMinimumHeight(360)
        self._enterprise_report.setLineWrapMode(QPlainTextEdit.WidgetWidth)
        lay.addWidget(self._enterprise_report, 1)

        buttons = QHBoxLayout()
        refresh = QPushButton("Refresh assessment")
        causal = QPushButton("Build current causal snapshot")
        copy_api = QPushButton("Copy fleet API contract")
        copy_api.setToolTip(
            "Copies the versioned OpenAPI contract for the authenticated, "
            "loopback-only fleet preview. No key or local identifier is included."
        )
        copy_evidence = QPushButton("Copy public-safe evidence")
        copy_evidence.setToolTip(
            "Copies a bounded, content-addressed readiness report without host "
            "names, user names, paths, credentials, or event payloads."
        )
        refresh.clicked.connect(self._refresh_enterprise_assessment)
        causal.clicked.connect(self._refresh_enterprise_causal)
        copy_api.clicked.connect(self._copy_fleet_api_contract)
        copy_evidence.clicked.connect(self._copy_enterprise_evidence)
        buttons.addWidget(refresh)
        buttons.addWidget(causal)
        buttons.addWidget(copy_api)
        buttons.addWidget(copy_evidence)
        buttons.addStretch()
        lay.addLayout(buttons)

        note = QLabel(
            "External Python capabilities are checked before import against a "
            "detached manifest, exact source digest, declared permissions/privacy "
            "budget, and trusted Ed25519 publisher. Remediation closures use "
            "signed, hash-chained proof receipts."
        )
        note.setWordWrap(True)
        note.setStyleSheet("color:#94a3b8; font-size:11px;")
        lay.addWidget(note)
        self._refresh_enterprise_assessment()
        return w

    def _enterprise_context(self):
        window = self.parent()
        return (
            getattr(window, "manager", None),
            getattr(window, "bus", None),
            getattr(window, "enterprise_runtime_provider", None),
        )

    def _refresh_enterprise_assessment(self) -> None:
        manager, bus, runtime_provider = self._enterprise_context()
        if manager is None or bus is None:
            self._enterprise_score.setText("Assessment unavailable")
            self._enterprise_report.setPlainText(
                "The main runtime services are not attached to this Settings window."
            )
            return
        try:
            from angerona.core.enterprise_readiness import assess, render_text
            from angerona.core.remediation_log import get_log

            runtime = (
                runtime_provider() if callable(runtime_provider) else {}
            )
            report = assess(manager, bus, self._cfg, get_log(), runtime)
            self._enterprise_assessment = report
            self._enterprise_score.setText(
                f"{report['percent']}% - {report['band']}"
            )
            gates = int(report.get("summary", {}).get("external_gates", 0))
            self._enterprise_gate_summary.setText(
                f"Deployment class: {report.get('deployment_class', 'local')}  |  "
                f"{gates} production gate(s) require external infrastructure and "
                "are not included in the local engineering score."
            )
            self._enterprise_report.setPlainText(render_text(report))
        except Exception as exc:
            self._enterprise_score.setText("Assessment error")
            self._enterprise_gate_summary.setText("")
            self._enterprise_report.setPlainText(
                f"Assessment unavailable ({type(exc).__name__})."
            )

    def _copy_enterprise_evidence(self) -> None:
        """Copy only the redacted, deterministic enterprise evidence surface."""
        try:
            from angerona.core.enterprise_readiness import evidence_pack

            report = getattr(self, "_enterprise_assessment", None)
            if not isinstance(report, dict):
                self._refresh_enterprise_assessment()
                report = getattr(self, "_enterprise_assessment", None)
            if not isinstance(report, dict):
                raise RuntimeError("readiness evidence is unavailable")
            packed = json.dumps(
                evidence_pack(report), indent=2, sort_keys=True, ensure_ascii=False
            )
            QGuiApplication.clipboard().setText(packed)
            self._enterprise_gate_summary.setText(
                "Public-safe readiness evidence copied to the clipboard."
            )
        except Exception as exc:
            self._enterprise_gate_summary.setText(
                f"Evidence copy unavailable ({type(exc).__name__})."
            )

    def _copy_fleet_api_contract(self) -> None:
        """Copy the deterministic loopback API contract without credentials."""
        try:
            from angerona.core.fleet_service import openapi_contract

            packed = json.dumps(
                openapi_contract(), indent=2, sort_keys=True, ensure_ascii=False
            )
            QGuiApplication.clipboard().setText(packed)
            self._enterprise_gate_summary.setText(
                "Versioned fleet API contract copied; no service key or local "
                "identifier is included."
            )
        except Exception as exc:
            self._enterprise_gate_summary.setText(
                f"Fleet API contract unavailable ({type(exc).__name__})."
            )

    def _refresh_enterprise_causal(self) -> None:
        manager, bus, _runtime_provider = self._enterprise_context()
        if manager is None or bus is None:
            return
        try:
            from angerona.core.causal_incident_graph import build_graph

            graph = build_graph(
                bus.recent(500),
                max_events=500,
                max_nodes=1_250,
                max_edges=2_500,
            )
            stats = graph["stats"]
            self._refresh_enterprise_assessment()
            self._enterprise_report.appendPlainText(
                "\n\nCURRENT CAUSAL SNAPSHOT\n"
                f"  incidents: {stats['incidents']}\n"
                f"  evidence nodes: {stats['nodes']}\n"
                f"  explained edges: {stats['edges']}\n"
                f"  dropped by bounds: "
                f"{stats['dropped_events'] + stats['dropped_nodes'] + stats['dropped_edges']}"
            )
        except Exception as exc:
            self._enterprise_report.appendPlainText(
                f"\n\nCausal snapshot unavailable ({type(exc).__name__})."
            )

    def _tab_integrations(self) -> QWidget:
        """Canonical, schema-validated interoperability configuration."""
        w = QWidget()
        lay = QVBoxLayout(w)
        lay.setSpacing(10)

        intro = QLabel(
            "All connectors are off until configured. SIEM delivery uses a "
            "durable retry outbox, Remote Bridge requires a protected 256-bit "
            "key, and unpinned IOC data remains advisory-only. Restart the "
            "affected module after Save."
        )
        intro.setWordWrap(True)
        intro.setStyleSheet("color:#94a3b8; font-size:11px;")
        lay.addWidget(intro)

        lay.addWidget(self._section("SIEM / CEF export"))
        siem = QGridLayout()
        self._siem_host = QLineEdit(str(getattr(self._cfg, "siem_host", "")))
        self._siem_host.setPlaceholderText("collector.example.test (blank = off)")
        self._siem_port = QLineEdit(str(getattr(self._cfg, "siem_port", 6514)))
        self._siem_port.setFixedWidth(90)
        self._siem_proto = QComboBox()
        for label, value in (
            ("TLS", "tls"),
            ("TCP (plaintext)", "tcp"),
            ("UDP (plaintext)", "udp"),
        ):
            self._siem_proto.addItem(label, value)
        index = self._siem_proto.findData(
            str(getattr(self._cfg, "siem_protocol", "tls")).casefold()
        )
        self._siem_proto.setCurrentIndex(max(0, index))
        self._siem_severity = QComboBox()
        self._siem_severity.addItems(
            ["INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"]
        )
        index = self._siem_severity.findText(
            str(getattr(self._cfg, "siem_min_severity", "MEDIUM")).upper()
        )
        self._siem_severity.setCurrentIndex(max(0, index))
        self._siem_ca = QLineEdit(str(getattr(self._cfg, "siem_ca_file", "")))
        self._siem_ca.setPlaceholderText("Optional absolute CA bundle path")
        choose_ca = QPushButton("Browse…")

        def select_ca_file() -> None:
            selected, _selected_filter = QFileDialog.getOpenFileName(
                self, "Select SIEM CA bundle", self._siem_ca.text().strip()
            )
            if selected:
                self._siem_ca.setText(selected)

        choose_ca.clicked.connect(select_ca_file)
        siem.addWidget(QLabel("Collector host:"), 0, 0)
        siem.addWidget(self._siem_host, 0, 1)
        siem.addWidget(QLabel("Port:"), 0, 2)
        siem.addWidget(self._siem_port, 0, 3)
        siem.addWidget(QLabel("Transport:"), 1, 0)
        siem.addWidget(self._siem_proto, 1, 1)
        siem.addWidget(QLabel("Minimum severity:"), 1, 2)
        siem.addWidget(self._siem_severity, 1, 3)
        siem.addWidget(QLabel("TLS CA bundle:"), 2, 0)
        siem.addWidget(self._siem_ca, 2, 1, 1, 2)
        siem.addWidget(choose_ca, 2, 3)
        siem.setColumnStretch(1, 1)
        lay.addLayout(siem)
        self._siem_plaintext_chk = QCheckBox(
            "I explicitly approve plaintext TCP/UDP export"
        )
        self._siem_plaintext_chk.setChecked(
            bool(getattr(self._cfg, "siem_allow_plaintext", False))
        )
        self._siem_raw_chk = QCheckBox(
            "Include raw event summaries instead of privacy-redacted summaries"
        )
        self._siem_raw_chk.setChecked(
            bool(getattr(self._cfg, "siem_include_raw", False))
        )
        self._siem_raw_chk.setToolTip(
            "May export local identifiers and paths. Event details are still not exported."
        )
        lay.addWidget(self._siem_plaintext_chk)
        lay.addWidget(self._siem_raw_chk)

        lay.addWidget(self._section("Remote Bridge"))
        bridge = QGridLayout()
        self._bridge_mode = QComboBox()
        for label, value in (
            ("Off", ""), ("Sender", "SENDER"), ("Receiver", "RECEIVER")
        ):
            self._bridge_mode.addItem(label, value)
        index = self._bridge_mode.findData(
            str(getattr(self._cfg, "remote_bridge_mode", "")).upper()
        )
        self._bridge_mode.setCurrentIndex(max(0, index))
        self._bridge_peer = QLineEdit(
            str(getattr(self._cfg, "remote_bridge_peer", ""))
        )
        self._bridge_peer.setPlaceholderText("receiver.example.test:47924")
        self._bridge_bind = QLineEdit(
            str(getattr(self._cfg, "remote_bridge_bind", "127.0.0.1"))
        )
        self._bridge_port = QLineEdit(
            str(getattr(self._cfg, "remote_bridge_port", 47924))
        )
        self._bridge_port.setFixedWidth(90)
        self._bridge_node = QLineEdit(
            str(getattr(self._cfg, "remote_bridge_node_id", ""))
        )
        self._bridge_node.setPlaceholderText("Optional privacy-safe label")
        self._bridge_key = QLineEdit()
        self._bridge_key.setEchoMode(QLineEdit.Password)
        self._bridge_key.setPlaceholderText(
            "Leave blank to keep key; paste 64+ hexadecimal characters to replace"
        )
        bridge.addWidget(QLabel("Mode:"), 0, 0)
        bridge.addWidget(self._bridge_mode, 0, 1)
        bridge.addWidget(QLabel("Peer (sender):"), 0, 2)
        bridge.addWidget(self._bridge_peer, 0, 3)
        bridge.addWidget(QLabel("Bind (receiver):"), 1, 0)
        bridge.addWidget(self._bridge_bind, 1, 1)
        bridge.addWidget(QLabel("Port:"), 1, 2)
        bridge.addWidget(self._bridge_port, 1, 3)
        bridge.addWidget(QLabel("Node label:"), 2, 0)
        bridge.addWidget(self._bridge_node, 2, 1, 1, 3)
        bridge.addWidget(QLabel("Shared key:"), 3, 0)
        bridge.addWidget(self._bridge_key, 3, 1, 1, 3)
        bridge.setColumnStretch(1, 1)
        bridge.setColumnStretch(3, 1)
        lay.addLayout(bridge)
        self._bridge_nonloop_chk = QCheckBox(
            "I explicitly approve a non-loopback receiver bind"
        )
        self._bridge_nonloop_chk.setChecked(
            bool(getattr(self._cfg, "remote_bridge_allow_nonloopback", False))
        )
        lay.addWidget(self._bridge_nonloop_chk)

        lay.addWidget(self._section("Inbound IOC intelligence"))
        ioc = QGridLayout()
        self._ioc_url = QLineEdit(str(getattr(self._cfg, "ioc_feed_url", "")))
        self._ioc_url.setPlaceholderText("https://… (blank = off)")
        self._ioc_sha256 = QLineEdit(
            str(getattr(self._cfg, "ioc_feed_sha256", ""))
        )
        self._ioc_sha256.setPlaceholderText(
            "Optional exact 64-character response SHA-256 pin"
        )
        ioc.addWidget(QLabel("Feed URL:"), 0, 0)
        ioc.addWidget(self._ioc_url, 0, 1)
        ioc.addWidget(QLabel("Response pin:"), 1, 0)
        ioc.addWidget(self._ioc_sha256, 1, 1)
        ioc.setColumnStretch(1, 1)
        lay.addLayout(ioc)

        details = QPushButton("Explain trust and delivery details")
        details.clicked.connect(self._show_integration_details)
        lay.addWidget(details)
        storage = QLabel(
            "Durable queues: " + str(self._cfg.data_dir / "outbox")
            + "\nConnector secrets: operating-system protected credential store"
        )
        storage.setTextFormat(Qt.PlainText)
        storage.setTextInteractionFlags(Qt.TextSelectableByMouse)
        storage.setWordWrap(True)
        storage.setStyleSheet(
            "color:#94a3b8; font-family:Consolas; font-size:10px;"
        )
        lay.addWidget(storage)
        lay.addStretch()
        return w

    def _show_integration_details(self) -> None:
        QMessageBox.information(
            self,
            "Integration trust and delivery",
            "SIEM: events are staged in an authenticated, bounded SQLite outbox "
            "before its EventBus cursor advances. Delivery is at least once; "
            "stable IDs make duplicates identifiable.\n\n"
            "Remote Bridge: only HIGH/CRITICAL summaries cross the link. Peers "
            "prove the protected key, frames use AES-GCM, receivers deduplicate "
            "stable IDs, and routable listening requires separate approval.\n\n"
            "IOC feed: the client accepts bounded public HTTPS responses. Without "
            "a valid exact SHA-256 pin, matches are advisory-only and cannot "
            "authorize response. Private model chain-of-thought is never exposed.",
        )

    def _tab_aria(self) -> QWidget:
        """ARIA assistant layer — HUD, Overdrive, voice, auto-brief, inbox, research.
        Everything here is local-first, independently optional, and off by default."""
        from angerona.gui.setup_wizard import ARIA_CLOUD_NOTICE

        w = QWidget()
        lay = QVBoxLayout(w)
        lay.setSpacing(10)

        def _note(text: str) -> None:
            n = QLabel(text)
            n.setWordWrap(True)
            n.setStyleSheet("color:#94a3b8; font-size:11px;")
            lay.addWidget(n)

        lay.addWidget(self._section("ARIA assistant"))
        self._aria_chk = QCheckBox("Enable ARIA (HUD + local assistant)")
        self._aria_chk.setChecked(getattr(self._cfg, "aria_enabled", False))
        lay.addWidget(self._aria_chk)
        profile_row = QHBoxLayout()
        profile_row.addWidget(QLabel("Presentation profile:"))
        self._aria_persona_combo = QComboBox()
        self._aria_persona_combo.addItems(["aria", "friday", "ultron"])
        _persona = str(getattr(self._cfg, "aria_persona", "aria") or "aria").lower()
        _pi = self._aria_persona_combo.findText(_persona)
        self._aria_persona_combo.setCurrentIndex(_pi if _pi >= 0 else 0)
        profile_row.addWidget(self._aria_persona_combo)
        profile_row.addStretch()
        lay.addLayout(profile_row)
        _note("Local, defensive-only, and disabled on a fresh install. Friday changes warmth; "
              "Ultron makes incident analysis terse and risk-ranked. Profiles never change "
              "tools, authority, or confirm-then-execute. Restart to apply the ARIA master switch.")

        lay.addWidget(self._section("ARIA Overdrive — adaptive performance governor"))
        self._aria_perf_chk = QCheckBox(
            "Scale cosmetic/UI work to live load (never throttles detection/response)")
        self._aria_perf_chk.setChecked(getattr(self._cfg, "perf_governor_enabled", False))
        lay.addWidget(self._aria_perf_chk)

        lay.addWidget(self._section("Voice (local, opt-in)"))
        self._aria_voice_chk = QCheckBox("Speak threat narration and accept voice commands ('hey aria')")
        self._aria_voice_chk.setChecked(getattr(self._cfg, "aria_voice_enabled", False))
        lay.addWidget(self._aria_voice_chk)
        self._aria_voice_cloud_chk = QCheckBox("Allow ElevenLabs cloud TTS (opt-in egress; else local SAPI/pyttsx3)")
        self._aria_voice_cloud_chk.setChecked(getattr(self._cfg, "aria_voice_cloud_tts", False))
        lay.addWidget(self._aria_voice_cloud_chk)
        self._aria_cloud_fallback_chk = QCheckBox(
            "Allow sanitized cloud-AI fallback when local Ollama is offline")
        self._aria_cloud_fallback_chk.setChecked(
            getattr(self._cfg, "aria_cloud_fallback", False))
        self._aria_cloud_fallback_chk.setToolTip(ARIA_CLOUD_NOTICE)
        lay.addWidget(self._aria_cloud_fallback_chk)
        _note(ARIA_CLOUD_NOTICE)
        self._alert_analysis_cloud_chk = QCheckBox(
            "Allow privacy-sanitized live-alert evidence to use cloud AI after local triage")
        self._alert_analysis_cloud_chk.setChecked(
            getattr(self._cfg, "alert_analysis_cloud_fallback", False))
        self._alert_analysis_cloud_chk.setToolTip(
            "Separate, default-off consent. When enabled, Analyze may send a bounded, "
            "recursively redacted alert summary to the configured cloud provider. "
            "Credentials, identities, local paths, URLs, and network addresses are removed.")
        lay.addWidget(self._alert_analysis_cloud_chk)
        # Microphone source: computer mic by default, or an added/external device.
        mrow = QHBoxLayout()
        mrow.addWidget(QLabel("Microphone:"))
        self._aria_mic_combo = QComboBox()
        self._aria_mic_combo.addItem("Computer microphone (default)", "")
        try:
            from angerona.connectors.voice import Voice
            for _idx, _name in Voice.list_input_devices():
                self._aria_mic_combo.addItem(f"Added mic — {_name}", str(_idx))
        except Exception:
            pass
        _saved_mic = str(getattr(self._cfg, "aria_mic_device", "") or "")
        _mi = self._aria_mic_combo.findData(_saved_mic)
        self._aria_mic_combo.setCurrentIndex(_mi if _mi >= 0 else 0)
        mrow.addWidget(self._aria_mic_combo, 1)
        lay.addLayout(mrow)
        model_row = QHBoxLayout()
        self._aria_model_btn = QPushButton("Download verified offline speech model (39 MB)")
        self._aria_model_btn.clicked.connect(self._install_voice_model)
        try:
            from angerona.connectors.voice import offline_model_status
            _model_ready, _model_note = offline_model_status()
        except Exception:
            _model_ready, _model_note = False, "Speech model status unavailable"
        self._aria_model_btn.setEnabled(not _model_ready)
        self._aria_model_status = QLabel(
            ("Ready — " if _model_ready else "Not ready — ") + _model_note)
        self._aria_model_status.setWordWrap(True)
        model_row.addWidget(self._aria_model_btn)
        model_row.addWidget(self._aria_model_status, 1)
        lay.addLayout(model_row)
        _note("Uses your computer's built-in microphone by default; pick an added/external mic "
              "here if you have one. A live level bar next to ARIA shows when it can hear you. "
              "Needs a local TTS/STT backend (pyttsx3/SAPI, vosk/whisper) — install via ARIA "
              "('install voice'). Degrades silently if absent; the mic stays off unless enabled.")

        lay.addWidget(self._section("Conversational awareness (local, transient, opt-in)"))
        self._aria_awareness_chk = QCheckBox(
            "Remember a short room discussion and allow no-wake follow-up questions")
        self._aria_awareness_chk.setChecked(
            getattr(self._cfg, "aria_conversation_awareness", False))
        lay.addWidget(self._aria_awareness_chk)
        self._aria_always_listen_chk = QCheckBox(
            "Always-listen: accept every multi-word utterance without saying ARIA")
        self._aria_always_listen_chk.setChecked(
            getattr(self._cfg, "aria_always_listen", False))
        lay.addWidget(self._aria_always_listen_chk)
        follow_row = QHBoxLayout()
        follow_row.addWidget(QLabel("No-wake follow-up window (seconds):"))
        self._aria_follow_up = QLineEdit(str(
            getattr(self._cfg, "aria_follow_up_seconds", 12)))
        self._aria_follow_up.setFixedWidth(60)
        follow_row.addWidget(self._aria_follow_up)
        follow_row.addStretch()
        lay.addLayout(follow_row)
        _note("Awareness keeps only a bounded, redacted in-memory window and discards it when "
              "ARIA stops. It suppresses likely speaker echo and accepts 'stop', 'wait', or "
              "'quiet' while ARIA is speaking. Always-listen requires voice + awareness and "
              "has a larger privacy footprint; wake-word mode is the safer choice.")

        lay.addWidget(self._section("Hand controls (local camera, opt-in)"))
        self._aria_hands_chk = QCheckBox("Enable camera hand-gesture navigation")
        self._aria_hands_chk.setChecked(getattr(self._cfg, "aria_hand_controls", False))
        lay.addWidget(self._aria_hands_chk)
        camera_row = QHBoxLayout()
        camera_row.addWidget(QLabel("Camera index:"))
        self._aria_camera_index = QLineEdit(str(
            getattr(self._cfg, "aria_camera_index", 0)))
        self._aria_camera_index.setFixedWidth(60)
        camera_row.addWidget(self._aria_camera_index)
        try:
            from angerona.connectors.hand_controls import HandControls
            _hand_status = HandControls(enabled=True).status()
        except Exception:
            _hand_status = "hand controls unavailable"
        self._aria_hand_status = QLabel(_hand_status)
        self._aria_hand_status.setWordWrap(True)
        camera_row.addWidget(self._aria_hand_status, 1)
        lay.addLayout(camera_row)
        _note("Open palm focuses the ARIA prompt; swipe left/right changes evidence tabs; "
              "victory opens Help; fist interrupts speech and cancels a pending ARIA action. "
              "Pinch/point/thumbs-up only focus or acknowledge navigation. Gestures never "
              "confirm a write. Frames are processed locally and are never saved or uploaded. "
              "Install the optional 'hand-controls' capability if OpenCV/MediaPipe are missing.")

        lay.addWidget(self._section("Auto-brief a channel (outbound, opt-in)"))
        self._aria_push_chk = QCheckBox("Push CRITICAL posture to a channel")
        self._aria_push_chk.setChecked(getattr(self._cfg, "aria_push_enabled", False))
        lay.addWidget(self._aria_push_chk)
        prow = QHBoxLayout()
        prow.addWidget(QLabel("Kind:"))
        self._aria_push_kind = QComboBox()
        self._aria_push_kind.addItems(["slack", "teams", "ntfy", "webhook"])
        _ci = self._aria_push_kind.findText(getattr(self._cfg, "aria_push_kind", "slack"))
        if _ci >= 0:
            self._aria_push_kind.setCurrentIndex(_ci)
        prow.addWidget(self._aria_push_kind)
        prow.addWidget(QLabel("Webhook URL:"))
        self._aria_push_url = QLineEdit(getattr(self._cfg, "aria_push_url", ""))
        self._aria_push_url.setPlaceholderText("https://hooks.slack.com/services/…")
        prow.addWidget(self._aria_push_url, 1)
        lay.addLayout(prow)
        _note("Off by default. Only sends text you'd already see (secret-redacted) — never raw "
              "telemetry, files, or credentials.")

        lay.addWidget(self._section("Email scanning (inbox phishing triage)"))
        self._aria_inbox_chk = QCheckBox("Scan a mailbox for phishing (read-only IMAP, local scoring)")
        self._aria_inbox_chk.setChecked(getattr(self._cfg, "aria_inbox_enabled", False))
        lay.addWidget(self._aria_inbox_chk)
        igrid = QGridLayout()
        igrid.setColumnStretch(1, 1)
        igrid.addWidget(QLabel("IMAP host:"), 0, 0)
        self._aria_imap_host = QLineEdit(getattr(self._cfg, "aria_imap_host", ""))
        self._aria_imap_host.setPlaceholderText("imap.gmail.com")
        igrid.addWidget(self._aria_imap_host, 0, 1)
        igrid.addWidget(QLabel("Mailbox:"), 1, 0)
        self._aria_imap_user = QLineEdit(getattr(self._cfg, "aria_imap_user", ""))
        self._aria_imap_user.setPlaceholderText("you@example.com")
        igrid.addWidget(self._aria_imap_user, 1, 1)
        igrid.addWidget(QLabel("Password / app-password:"), 2, 0)
        from angerona.core.secure_store import read_secret_values

        protected_secrets = read_secret_values(
            ("ARIA_IMAP_PASS", "ANGERONA_TEAMS_APP_PASSWORD"),
            self._cfg.data_dir,
        )
        self._initial_connector_secret_values = dict(protected_secrets)
        self._aria_imap_pass = QLineEdit(
            protected_secrets.get("ARIA_IMAP_PASS", "")
        )
        self._aria_imap_pass.setEchoMode(QLineEdit.Password)
        self._aria_imap_pass.setPlaceholderText(
            "protected by the operating-system credential store"
        )
        igrid.addWidget(self._aria_imap_pass, 2, 1)
        igrid.addWidget(QLabel("Scan every (min):"), 3, 0)
        self._aria_inbox_interval = QLineEdit(str(getattr(self._cfg, "aria_inbox_interval_min", 5)))
        self._aria_inbox_interval.setFixedWidth(60)
        igrid.addWidget(self._aria_inbox_interval, 3, 1, Qt.AlignLeft)
        lay.addLayout(igrid)
        _note("Gmail / Outlook with 2FA need an app-password. Read-only: never marks read, moves, "
              "or deletes. Scoring is 100% local; flagged mail becomes an alert on the bus.")

        lay.addWidget(self._section("Research"))
        self._aria_egress_chk = QCheckBox(
            "Allow headless research fetches (else open vetted lookups in the browser)")
        self._aria_egress_chk.setChecked(getattr(self._cfg, "aria_research_egress", False))
        lay.addWidget(self._aria_egress_chk)
        _note("Research classifies an indicator (hash / IP / domain / CVE) and uses only allow-listed "
              "reputation/advisory sites (VirusTotal, NVD, CISA KEV, AbuseIPDB, URLhaus).")

        lay.addWidget(self._section("Microsoft Teams bot (two-way, opt-in)"))
        self._teams_chk = QCheckBox("Chat with ARIA from Microsoft Teams (needs an Azure Bot)")
        self._teams_chk.setChecked(getattr(self._cfg, "teams_bot_enabled", False))
        lay.addWidget(self._teams_chk)
        tgrid = QGridLayout()
        tgrid.setColumnStretch(1, 1)
        tgrid.addWidget(QLabel("App (client) ID:"), 0, 0)
        self._teams_app_id = QLineEdit(getattr(self._cfg, "teams_app_id", ""))
        self._teams_app_id.setPlaceholderText("Azure Bot Microsoft App ID")
        tgrid.addWidget(self._teams_app_id, 0, 1)
        tgrid.addWidget(QLabel("App password:"), 1, 0)
        self._teams_pw = QLineEdit(
            protected_secrets.get("ANGERONA_TEAMS_APP_PASSWORD", "")
        )
        self._teams_pw.setEchoMode(QLineEdit.Password)
        self._teams_pw.setPlaceholderText(
            "protected by the operating-system credential store"
        )
        tgrid.addWidget(self._teams_pw, 1, 1)
        tgrid.addWidget(QLabel("Allowed Teams AAD object ID(s):"), 2, 0)
        self._teams_users = QLineEdit(getattr(self._cfg, "teams_allowed_users", ""))
        self._teams_users.setPlaceholderText("immutable AAD object IDs (comma-separated)")
        tgrid.addWidget(self._teams_users, 2, 1)
        tgrid.addWidget(QLabel("Endpoint port:"), 3, 0)
        self._teams_port = QLineEdit(str(getattr(self._cfg, "teams_bot_port", 3978)))
        self._teams_port.setFixedWidth(80)
        tgrid.addWidget(self._teams_port, 3, 1, Qt.AlignLeft)
        lay.addLayout(tgrid)
        self._teams_skip_chk = QCheckBox(
            "JWT bypass unavailable in saved settings (direct-loopback tests only)"
        )
        self._teams_skip_chk.setChecked(False)
        self._teams_skip_chk.setEnabled(False)
        lay.addWidget(self._teams_skip_chk)
        _note("Create an Azure Bot, set its messaging endpoint to https://<your-tunnel>/api/messages, "
              "add the Microsoft Teams channel, then 'pip install pyjwt'. Only your allow-listed user "
              "is answered; chat/reads only (no remote state changes). Restart to apply.")

        lay.addWidget(self._section("Verify setup"))
        trow = QHBoxLayout()
        b_voice = QPushButton("\U0001F50A  Test voice")
        b_email = QPushButton("✉  Test email")
        b_push  = QPushButton("\U0001F4E3  Test channel push")
        b_teams = QPushButton("\U0001F4AC  Test Teams creds")
        b_voice.clicked.connect(self._aria_test_voice)
        b_email.clicked.connect(self._aria_test_email)
        b_push.clicked.connect(self._aria_test_push)
        b_teams.clicked.connect(self._aria_test_teams)
        trow.addWidget(b_voice); trow.addWidget(b_email); trow.addWidget(b_push)
        trow.addWidget(b_teams); trow.addStretch()
        lay.addLayout(trow)
        self._aria_test_status = QLabel("Save first, then use these to verify each feature end-to-end.")
        self._aria_test_status.setWordWrap(True)
        self._aria_test_status.setStyleSheet("color:#94a3b8; font-size:11px;")
        lay.addWidget(self._aria_test_status)

        lay.addStretch()
        return w

    # ── ARIA setup: live verification (each runs off-thread; result via signal) ─
    def _install_voice_model(self) -> None:
        if not self._settings_worker_available("VoiceModelInstall"):
            return
        """The only in-app path that may download a Vosk model: explicit click."""
        self._aria_model_btn.setEnabled(False)
        self._aria_model_status.setText("Downloading and verifying 39 MB to Angerona data…")
        self._voice_model_loading_token = begin_loading(
            "Downloading and verifying offline speech model…"
        )

        def _run() -> None:
            try:
                from angerona.connectors.voice import install_offline_model, offline_model_status
                message = install_offline_model()
                ready, _path = offline_model_status()
            except Exception as exc:
                message = f"Speech model setup failed: {exc}"
                ready = False
            self.voice_model_result.emit(message, ready)
        self._start_settings_worker("VoiceModelInstall", _run)

    def _voice_model_finished(self, message: str, ready: bool) -> None:
        if not self._accept_async_results:
            return
        finish_loading(self._voice_model_loading_token)
        self._voice_model_loading_token = None
        self._aria_model_status.setText(message)
        self._aria_model_btn.setEnabled(not ready)
        self._aria_test_status.setText(message)

    def _aria_test_voice(self) -> None:
        if not self._settings_worker_available("SettingsVoiceTest"):
            return
        self._aria_test_status.setText("Speaking a test line…")
        self._aria_test_loading_tokens.append(begin_loading("Testing local voice…"))

        allow_cloud_tts = self._aria_voice_cloud_chk.isChecked()

        def _run() -> None:
            try:
                from angerona.connectors.voice import Voice
                v = Voice(enabled=True, allow_cloud_tts=allow_cloud_tts)
                ok = v.speak("ARIA voice test. Angerona narration is online.")
                msg = (f"Voice OK — you should have heard ARIA.  ({v.status()})" if ok
                       else f"No audio produced. {v.last_error or 'no TTS backend found'}")
            except Exception as exc:
                msg = f"Voice test error: {exc}"
            self.aria_test_result.emit(msg)
        self._start_settings_worker("SettingsVoiceTest", _run)

    def _aria_test_email(self) -> None:
        if not self._settings_worker_available("SettingsEmailTest"):
            return
        host = self._aria_imap_host.text().strip()
        user = self._aria_imap_user.text().strip()
        pw   = self._aria_imap_pass.text()
        if not (host and user and pw):
            self._aria_test_status.setText("Enter IMAP host, mailbox, and password first.")
            return
        self._aria_test_status.setText(f"Connecting to {host} as {user}…")
        self._aria_test_loading_tokens.append(begin_loading("Retrieving mailbox status…"))

        def _run() -> None:
            try:
                from angerona.connectors.inbox_watcher import InboxWatcher
                w = InboxWatcher(host=host, user=user, password=pw, limit=15)
                r = w.test_connection()
                msg = (f"Email OK — scanned {r['scanned']} message(s), flagged {r['flagged']} suspicious."
                       if r["ok"] else f"Email connect failed: {r['error']}")
            except Exception as exc:
                msg = f"Email test error: {exc}"
            self.aria_test_result.emit(msg)
        self._start_settings_worker("SettingsEmailTest", _run)

    def _aria_test_push(self) -> None:
        if not self._settings_worker_available("SettingsPushTest"):
            return
        url = self._aria_push_url.text().strip()
        if not url:
            self._aria_test_status.setText("Enter a webhook URL first.")
            return
        kind = self._aria_push_kind.currentText()
        self._aria_test_status.setText(f"Sending a test message to your {kind} webhook…")
        self._aria_test_loading_tokens.append(begin_loading("Testing notification channel…"))

        def _run() -> None:
            try:
                from angerona.connectors.channel_push import ChannelPush, Target
                cp = ChannelPush(enabled=True, targets=[Target(kind, url)])
                res = cp.push("Angerona ARIA — channel push test. If you can read this, it works.",
                              level="CRITICAL")
                r0 = res[0] if res else None
                msg = (f"Push OK — delivered (HTTP {r0.status})." if r0 and r0.ok
                       else f"Push failed: {(r0.reason if r0 else 'no target')}.")
            except Exception as exc:
                msg = f"Push test error: {exc}"
            self.aria_test_result.emit(msg)
        self._start_settings_worker("SettingsPushTest", _run)

    def _aria_test_teams(self) -> None:
        if not self._settings_worker_available("SettingsTeamsTest"):
            return
        app_id = self._teams_app_id.text().strip()
        pw = self._teams_pw.text().strip()
        if not (app_id and pw):
            self._aria_test_status.setText("Enter the Teams App ID and password first.")
            return
        self._aria_test_status.setText("Validating Teams bot credentials with Azure…")
        self._aria_test_loading_tokens.append(begin_loading("Validating Teams connection…"))

        def _run() -> None:
            try:
                from angerona.connectors.teams_bot import TeamsBot
                bot = TeamsBot(enabled=True, app_id=app_id, app_password=pw)
                token = bot._get_token()          # real OAuth against Azure (no tunnel needed)
                if token:
                    msg = ("Teams credentials OK — Azure issued a bot token. Finish setup: set "
                           "the messaging endpoint to https://<tunnel>/api/messages, add the "
                           "Teams channel, and 'pip install pyjwt' for inbound auth.")
                else:
                    msg = f"No token returned. {bot.last_error or 'check App ID / password'}"
            except Exception as exc:
                msg = f"Teams test error: {exc}"
            self.aria_test_result.emit(msg)
        self._start_settings_worker("SettingsTeamsTest", _run)

    def _aria_test_finished(self, message: str) -> None:
        if not self._accept_async_results:
            return
        self._aria_test_status.setText(message)
        if self._aria_test_loading_tokens:
            finish_loading(self._aria_test_loading_tokens.pop(0))

    def _tab_trusted_processes(self) -> QWidget:
        """Operator-supervised process learning and exact allowlisting."""
        w = QWidget()
        lay = QVBoxLayout(w)
        lay.setSpacing(8)
        lay.addWidget(self._section("Trusted process policy"))
        note = QLabel(
            "Trusted executables are excluded from process-attributed threat posture and "
            "automatic response. Angerona discovers candidates, but never silently trusts "
            "them: select only software you recognize. Exact executable paths are safest.")
        note.setWordWrap(True)
        note.setStyleSheet("color:#f59e0b; font-size:11px;")
        lay.addWidget(note)

        self._trusted_process_list = QListWidget()
        self._trusted_process_list.setMinimumHeight(120)
        lay.addWidget(self._trusted_process_list)

        add_row = QHBoxLayout()
        self._trusted_process_name = QLineEdit()
        self._trusted_process_name.setPlaceholderText("Exact process name, e.g. ProtonVPN.Client.exe")
        add_name = QPushButton("Trust name")
        browse = QPushButton("Browse executable…")
        remove = QPushButton("Remove selected")
        add_name.clicked.connect(self._trust_process_name)
        browse.clicked.connect(self._browse_trusted_process)
        remove.clicked.connect(self._remove_trusted_process)
        add_row.addWidget(self._trusted_process_name, 1)
        add_row.addWidget(add_name)
        add_row.addWidget(browse)
        add_row.addWidget(remove)
        lay.addLayout(add_row)

        lay.addWidget(self._section("Conservative normal-process learning"))
        self._process_baseline_chk = QCheckBox(
            "Learn stable signed executables and suggest them for review"
        )
        self._process_baseline_chk.setChecked(
            bool(getattr(self._cfg, "process_baseline_enabled", False))
        )
        self._process_baseline_chk.setToolTip(
            "Opt-in and local only. Observation never suppresses an alert. "
            "A candidate needs repeated observations across separate UTC days, "
            "a protected Windows/Program Files location, valid Authenticode, "
            "and an explicit Approve action."
        )
        lay.addWidget(self._process_baseline_chk)
        baseline_note = QLabel(
            "Learning stores only executable identity metadata locally: exact path, "
            "SHA-256, publisher, first/last observation, and counts. It never stores "
            "command lines, usernames, parent processes, or network activity. A "
            "changed executable becomes a new candidate and an approved hash mismatch "
            "immediately stops matching trust."
        )
        baseline_note.setWordWrap(True)
        baseline_note.setStyleSheet("color:#94a3b8; font-size:11px;")
        lay.addWidget(baseline_note)
        self._baseline_candidate_list = QListWidget()
        self._baseline_candidate_list.setMinimumHeight(150)
        lay.addWidget(self._baseline_candidate_list)
        baseline_row = QHBoxLayout()
        refresh_baseline = QPushButton("Refresh learned candidates")
        approve_baseline = QPushButton("Approve eligible candidate")
        dismiss_baseline = QPushButton("Dismiss for 30 days")
        reset_baseline = QPushButton("Reset learned state")
        refresh_baseline.clicked.connect(self._refresh_process_baseline)
        approve_baseline.clicked.connect(self._approve_process_baseline)
        dismiss_baseline.clicked.connect(self._dismiss_process_baseline)
        reset_baseline.clicked.connect(self._reset_process_baseline)
        for button in (
            refresh_baseline,
            approve_baseline,
            dismiss_baseline,
            reset_baseline,
        ):
            baseline_row.addWidget(button)
        baseline_row.addStretch(1)
        lay.addLayout(baseline_row)
        self._baseline_action_buttons = (
            approve_baseline,
            dismiss_baseline,
            reset_baseline,
        )
        self._baseline_status = QLabel("")
        self._baseline_status.setWordWrap(True)
        self._baseline_status.setStyleSheet("color:#94a3b8; font-size:11px;")
        lay.addWidget(self._baseline_status)

        lay.addWidget(self._section("Supervised learning — processes running now"))
        learn_note = QLabel(
            "Scan the current system, select a recognized executable, then trust its exact "
            "path immediately. This manual path remains available when a legitimate "
            "unsigned or user-installed application cannot qualify for conservative "
            "baseline review.")
        learn_note.setWordWrap(True)
        learn_note.setStyleSheet("color:#94a3b8; font-size:11px;")
        lay.addWidget(learn_note)
        self._running_process_list = QListWidget()
        self._running_process_list.setMinimumHeight(150)
        lay.addWidget(self._running_process_list)
        learn_row = QHBoxLayout()
        scan = QPushButton("Scan running processes")
        trust_selected = QPushButton("Trust selected exact path")
        scan.clicked.connect(self._scan_running_processes)
        trust_selected.clicked.connect(self._trust_selected_process)
        learn_row.addWidget(scan)
        learn_row.addWidget(trust_selected)
        learn_row.addStretch(1)
        self._trusted_process_status = QLabel("")
        self._trusted_process_status.setStyleSheet("color:#94a3b8; font-size:11px;")
        learn_row.addWidget(self._trusted_process_status)
        lay.addLayout(learn_row)

        self._refresh_trusted_processes()
        self._refresh_process_baseline()
        return w

    def _refresh_trusted_processes(self) -> None:
        from angerona.core import process_allowlist
        self._trusted_process_list.clear()
        for row in process_allowlist.entries(self._cfg.data_dir):
            label = row.get("path") or row.get("name") or "(unnamed)"
            digest = str(row.get("sha256") or "")
            source = str(row.get("source") or "legacy")
            binding = "hash-bound" if digest else "legacy path/name only"
            item = QListWidgetItem(f"{label}  [{binding}; {source}]")
            tooltip = (
                "Exact path" if row.get("path") else
                "Exact basename — applies only to pathless telemetry"
            )
            if digest:
                tooltip += f"\nSHA-256: {digest}"
            else:
                tooltip += (
                    "\nLegacy policy is not bound to file contents. Browse/re-approve "
                    "the executable to add a SHA-256 binding."
                )
            if row.get("publisher"):
                tooltip += f"\nPublisher: {row.get('publisher')}"
            item.setToolTip(tooltip)
            item.setData(Qt.UserRole, row.get("id"))
            self._trusted_process_list.addItem(item)

    def _refresh_process_baseline(self) -> None:
        learner = self._process_baseline
        self._baseline_candidate_list.clear()
        if learner is None:
            self._baseline_status.setText(
                "Normal-process learning is unavailable in this launch mode."
            )
            self._process_baseline_chk.setEnabled(False)
            for button in self._baseline_action_buttons:
                button.setEnabled(False)
            return
        snapshot = learner.snapshot()
        integrity_error = str(snapshot.get("integrity_error") or "")
        candidates = snapshot.get("candidates") or []
        for row in candidates:
            observations = int(row.get("observations", 0))
            days = len(row.get("days") or ())
            if row.get("eligible"):
                stage = "READY FOR OPERATOR REVIEW"
            elif not row.get("trusted_root"):
                stage = "MANUAL REVIEW ONLY — unprotected install location"
            elif str(row.get("signature_status", "")).casefold() != "valid":
                stage = (
                    "MANUAL REVIEW ONLY — Authenticode "
                    f"{row.get('signature_status') or 'unavailable'}"
                )
            else:
                stage = (
                    f"LEARNING — {observations}/3 observations, "
                    f"{days}/2 UTC days"
                )
            item = QListWidgetItem(
                f"{row.get('name', '?')}  —  {stage}\n"
                f"{row.get('path', '')}"
            )
            item.setData(Qt.UserRole, row.get("id"))
            item.setData(Qt.UserRole + 1, bool(row.get("eligible")))
            item.setToolTip(
                f"SHA-256: {row.get('sha256', '')}\n"
                f"Publisher: {row.get('publisher') or '(not available)'}\n"
                f"Root: {row.get('root_class') or '(not protected)'}\n"
                f"First seen: {time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(float(row.get('first_seen', 0))))}\n"
                f"Last seen: {time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(float(row.get('last_seen', 0))))}\n"
                f"Assessment: {row.get('reason', '')}"
            )
            self._baseline_candidate_list.addItem(item)
        metrics = snapshot.get("metrics") or {}
        if integrity_error:
            self._baseline_status.setText(
                "INTEGRITY LOCK: learned state could not be authenticated. "
                f"{integrity_error} Use Reset learned state to quarantine it."
            )
        else:
            self._baseline_status.setText(
                f"{len(candidates)} candidate(s) · "
                f"{metrics.get('accepted', 0)} accepted observation(s) · "
                f"{metrics.get('rejected', 0)} rejected · "
                f"{metrics.get('dropped', 0)} queue drop(s) · "
                f"queue {snapshot.get('queue_depth', 0)}/"
                f"{snapshot.get('queue_capacity', 0)}"
            )
        self._baseline_action_buttons[0].setEnabled(
            not integrity_error
            and any(bool(row.get("eligible")) for row in candidates)
        )
        self._baseline_action_buttons[1].setEnabled(
            not integrity_error and bool(candidates)
        )
        self._baseline_action_buttons[2].setEnabled(True)

    def _selected_process_baseline(self) -> tuple[str, bool]:
        item = self._baseline_candidate_list.currentItem()
        if item is None:
            return "", False
        return (
            str(item.data(Qt.UserRole) or ""),
            bool(item.data(Qt.UserRole + 1)),
        )

    def _run_process_baseline_action(self, label: str, action) -> None:
        if not self._settings_worker_available("ProcessBaselineAction"):
            return
        for button in self._baseline_action_buttons:
            button.setEnabled(False)
        self._baseline_status.setText(f"{label}…")

        def _run() -> None:
            try:
                action()
                self.process_baseline_result.emit(f"{label}: complete.", True)
            except Exception as exc:
                self.process_baseline_result.emit(f"{label}: {exc}", False)

        self._start_settings_worker("ProcessBaselineAction", _run)

    def _approve_process_baseline(self) -> None:
        candidate_id, eligible = self._selected_process_baseline()
        if not candidate_id:
            self._baseline_status.setText("Select a learned candidate first.")
            return
        if not eligible:
            self._baseline_status.setText(
                "That candidate is not eligible for conservative approval. "
                "Use the manual exact-path review below if you recognize it."
            )
            return
        self._run_process_baseline_action(
            "Revalidating and approving candidate",
            lambda: self._process_baseline.approve(candidate_id),
        )

    def _dismiss_process_baseline(self) -> None:
        candidate_id, _eligible = self._selected_process_baseline()
        if not candidate_id:
            self._baseline_status.setText("Select a learned candidate first.")
            return
        self._run_process_baseline_action(
            "Dismissing candidate for 30 days",
            lambda: self._process_baseline.dismiss(candidate_id),
        )

    def _reset_process_baseline(self) -> None:
        if QMessageBox.question(
            self,
            "Reset learned process state",
            "Quarantine all learned candidates and counters, then create a new "
            "empty authenticated state? Trusted-process approvals are not removed.",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        ) != QMessageBox.StandardButton.Yes:
            return
        self._run_process_baseline_action(
            "Resetting authenticated learned state",
            self._process_baseline.reset_state,
        )

    def _process_baseline_action_finished(self, message: str, ok: bool) -> None:
        if not self._accept_async_results:
            return
        self._refresh_trusted_processes()
        self._refresh_process_baseline()
        self._baseline_status.setStyleSheet(
            f"color:{'#22c55e' if ok else '#ef4444'}; font-size:11px;"
        )
        self._baseline_status.setText(message)

    def _trust_process_name(self) -> None:
        from angerona.core import process_allowlist
        name = self._trusted_process_name.text().strip()
        try:
            process_allowlist.add(name=name, data_dir=self._cfg.data_dir)
        except Exception as exc:
            QMessageBox.warning(self, "Trust process", str(exc))
            return
        self._trusted_process_name.clear()
        self._refresh_trusted_processes()

    def _browse_trusted_process(self) -> None:
        from angerona.core import process_allowlist
        path, _ = QFileDialog.getOpenFileName(
            self, "Choose a trusted executable", "", "Executables (*.exe);;All files (*.*)")
        if not path:
            return
        try:
            process_allowlist.add(path=path, data_dir=self._cfg.data_dir)
        except Exception as exc:
            QMessageBox.warning(self, "Trust process", str(exc))
            return
        self._refresh_trusted_processes()

    def _remove_trusted_process(self) -> None:
        from angerona.core import process_allowlist
        item = self._trusted_process_list.currentItem()
        if item is None:
            return
        process_allowlist.remove(str(item.data(Qt.UserRole) or ""), self._cfg.data_dir)
        self._refresh_trusted_processes()

    def _scan_running_processes(self) -> None:
        from angerona.core import process_allowlist
        self._running_process_list.clear()
        rows = process_allowlist.running_processes()
        for row in rows:
            if process_allowlist.is_allowed(row.get("name", ""), row.get("path", ""),
                                              self._cfg.data_dir):
                continue
            label = f"{row.get('name', '?')}  —  {row.get('path') or 'path unavailable'}"
            item = QListWidgetItem(label)
            item.setData(Qt.UserRole, row)
            self._running_process_list.addItem(item)
        self._trusted_process_status.setText(
            f"{self._running_process_list.count()} candidate(s)")

    def _trust_selected_process(self) -> None:
        from angerona.core import process_allowlist
        item = self._running_process_list.currentItem()
        if item is None:
            return
        row = item.data(Qt.UserRole) or {}
        if not row.get("path"):
            if QMessageBox.question(
                    self, "Trust by name",
                    f"The exact path for {row.get('name', 'this process')} is unavailable. "
                    "Trust its basename everywhere instead?",
                    QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                    QMessageBox.StandardButton.No) != QMessageBox.StandardButton.Yes:
                return
        try:
            process_allowlist.add(row.get("name", ""), row.get("path", ""),
                                  self._cfg.data_dir)
        except Exception as exc:
            QMessageBox.warning(self, "Trust process", str(exc))
            return
        self._refresh_trusted_processes()
        self._scan_running_processes()

    def _tab_mobile(self) -> QWidget:
        """Mobile Response Bridge (Signal) config."""
        w = QWidget()
        lay = QVBoxLayout(w)
        lay.setSpacing(10)
        lay.addWidget(self._section("Mobile Response Bridge (Signal / signal-cli)"))

        self._mob_chk = QCheckBox("Enable Mobile Response Bridge")
        self._mob_chk.setChecked(getattr(self._cfg, "mobile_enabled", False))
        lay.addWidget(self._mob_chk)

        warn = QLabel(
            "⚠  Requires signal-cli installed and a registered Signal phone number. "
            "The executable must match both an exact SHA-256 and Authenticode subject. "
            "Commands are rate-limited and PIN-gated; the PIN stays in the operating-"
            "system protected credential store — never in plain text."
        )
        warn.setWordWrap(True)
        warn.setStyleSheet("color: #f59e0b; font-size: 11px;")
        lay.addWidget(warn)

        grid = QGridLayout(); grid.setColumnStretch(1, 1)
        grid.addWidget(QLabel("signal-cli path:"), 0, 0)
        self._mob_cli = QLineEdit(getattr(self._cfg, "mobile_signal_cli", ""))
        self._mob_cli.setPlaceholderText("C:\\Program Files\\signal-cli\\signal-cli.exe")
        grid.addWidget(self._mob_cli, 0, 1)
        self._mob_browse = QPushButton("Browse…")
        self._mob_browse.clicked.connect(self._browse_signal_cli)
        grid.addWidget(self._mob_browse, 0, 2)

        grid.addWidget(QLabel("Executable SHA-256 pin:"), 1, 0)
        self._mob_sha256 = QLineEdit(
            getattr(self._cfg, "mobile_signal_cli_sha256", "")
        )
        self._mob_sha256.setMaxLength(64)
        self._mob_sha256.setPlaceholderText("64 lowercase hexadecimal characters")
        grid.addWidget(self._mob_sha256, 1, 1, 1, 2)

        grid.addWidget(QLabel("Authenticode subject pin:"), 2, 0)
        self._mob_publisher = QLineEdit(
            getattr(self._cfg, "mobile_signal_cli_publisher", "")
        )
        self._mob_publisher.setMaxLength(512)
        self._mob_publisher.setPlaceholderText("Exact signer certificate Subject")
        grid.addWidget(self._mob_publisher, 2, 1, 1, 2)

        grid.addWidget(QLabel("Host number (this machine):"), 3, 0)
        self._mob_host = QLineEdit(getattr(self._cfg, "mobile_host_number", ""))
        self._mob_host.setPlaceholderText("+15551234567")
        grid.addWidget(self._mob_host, 3, 1, 1, 2)

        grid.addWidget(QLabel("Operator destination #:"), 4, 0)
        self._mob_dest = QLineEdit(getattr(self._cfg, "mobile_dest_number", ""))
        self._mob_dest.setPlaceholderText("+15557654321")
        grid.addWidget(self._mob_dest, 4, 1, 1, 2)

        grid.addWidget(QLabel("Remote response PIN (6–12 digits):"), 5, 0)
        self._mob_pin = QLineEdit()
        self._mob_pin.setEchoMode(QLineEdit.Password)
        self._mob_pin.setMaxLength(12)
        self._mob_pin.setPlaceholderText("Enter locally to enroll or rearm")
        self._mob_pin_confirm = QLineEdit()
        self._mob_pin_confirm.setEchoMode(QLineEdit.Password)
        self._mob_pin_confirm.setMaxLength(12)
        self._mob_pin_confirm.setPlaceholderText("Repeat the response PIN")
        from PySide6.QtCore import QRegularExpression
        from PySide6.QtGui import QRegularExpressionValidator
        for field in (self._mob_pin, self._mob_pin_confirm):
            field.setValidator(QRegularExpressionValidator(QRegularExpression("[0-9]{0,12}"), field))
        grid.addWidget(self._mob_pin, 5, 1, 1, 2)
        grid.addWidget(QLabel("Confirm response PIN:"), 6, 0)
        grid.addWidget(self._mob_pin_confirm, 6, 1, 1, 2)
        self._mob_rearm = QPushButton("Save PIN and rearm remote commands…")
        self._mob_rearm.clicked.connect(self._save_mobile_pin)
        grid.addWidget(self._mob_rearm, 7, 1, 1, 2)
        self._mob_auth_status = QLabel(
            "Local rearm required for new or legacy credentials. Existing PINs are preserved; "
            "four-digit PINs cannot authorize remote changes."
        )
        self._mob_auth_status.setTextFormat(Qt.PlainText)
        self._mob_auth_status.setWordWrap(True)
        grid.addWidget(self._mob_auth_status, 8, 0, 1, 3)
        lay.addLayout(grid)

        note = QLabel(
            "The PIN uses current-user DPAPI on Windows, Keychain on macOS, or "
            "Secret Service on Linux. General Save leaves the PIN and attempt counter untouched. "
            "Use the separate local rearm button after saving connection settings. "
            "Ten failed PIN attempts hold remote changes until local rearm. "
            "Signal identity, delivery and response authority remain separate checks."
        )
        note.setWordWrap(True); note.setStyleSheet("color: #94a3b8; font-size: 11px;")
        lay.addWidget(note)

        self._mob_fields = [
            self._mob_cli,
            self._mob_browse,
            self._mob_sha256,
            self._mob_publisher,
            self._mob_host,
            self._mob_dest,
            self._mob_pin,
            self._mob_pin_confirm,
            self._mob_rearm,
        ]
        def _lock(on: bool) -> None:
            for f in self._mob_fields:
                f.setEnabled(on)
        _lock(self._mob_chk.isChecked())
        self._mob_chk.toggled.connect(_lock)

        lay.addStretch()
        return w

    def _browse_signal_cli(self) -> None:
        path, _ = QFileDialog.getOpenFileName(self, "Locate signal-cli", "",
                                              "signal-cli (signal-cli*);;All files (*.*)")
        if path:
            self._mob_cli.setText(path)

    def _tab_apikeys(self) -> QWidget:
        w   = QWidget()
        lay = QVBoxLayout(w)
        lay.setSpacing(8)

        info = QLabel(HELP_TEXT_SHORT)
        info.setWordWrap(True)
        info.setStyleSheet("color: #94a3b8; font-size: 11px;")
        lay.addWidget(info)

        lay.addWidget(self._section("Cloud escalation API keys (optional)"))

        from angerona.core.provider_credentials import (
            PROVIDER_CREDENTIALS,
            provider_form_values,
        )

        grid = QGridLayout()
        grid.setColumnStretch(1, 1)
        current_values = provider_form_values()
        self._initial_key_values = dict(current_values)
        self._api_keys_dirty = False
        self._key_fields: dict[str, QLineEdit] = {}
        for _row, provider in enumerate(PROVIDER_CREDENTIALS):
            label = provider.label
            if provider.supports_pool:
                label += " (comma-separated pool)"
            grid.addWidget(QLabel(f"{label}:"), _row, 0)
            field = QLineEdit(current_values[provider.provider_id])
            field.setEchoMode(QLineEdit.Password)
            field.setPlaceholderText("(not set — clear and Save to remove)")
            grid.addWidget(field, _row, 1)
            self._key_fields[provider.provider_id] = field
            field.textChanged.connect(self._mark_api_keys_dirty)
        lay.addLayout(grid)

        btn_keys = QPushButton("Save keys")
        btn_keys.setFixedWidth(110)
        btn_keys.clicked.connect(lambda: self._save_api_keys(notify=True))
        lay.addWidget(btn_keys)

        lay.addWidget(self._section("Online AI consult order (first with a key wins)"))
        order_info = QLabel(
            "Use ▲ / ▼ to reorder. Consult AI, Sandbox Ask-AI, and SOAR AI review "
            "all try providers top-to-bottom; the first one with a key set above wins."
        )
        order_info.setWordWrap(True); order_info.setStyleSheet("color: #94a3b8; font-size: 11px;")
        lay.addWidget(order_info)

        _labels = {provider.provider_id: provider.label
                   for provider in PROVIDER_CREDENTIALS}
        _labels["ollama"] = "Local Ollama (offline fallback)"
        self._ai_order_list = QListWidget()
        configured_order = list(
            getattr(self._cfg, "ai_provider_order", None)
            or []
        )
        cur_order: list[str] = []
        for key in configured_order:
            if key in _labels and key not in cur_order:
                cur_order.append(key)
        for provider in PROVIDER_CREDENTIALS:
            if provider.provider_id in cur_order:
                continue
            insert_at = (
                cur_order.index("ollama")
                if "ollama" in cur_order else len(cur_order)
            )
            cur_order.insert(insert_at, provider.provider_id)
        if "ollama" not in cur_order:
            cur_order.append("ollama")
        for key in cur_order:
            it = QListWidgetItem(_labels.get(key, key))
            it.setData(Qt.UserRole, key)
            self._ai_order_list.addItem(it)
        self._ai_order_list.setFixedHeight(135)

        order_row = QHBoxLayout()
        order_row.addWidget(self._ai_order_list, 1)
        order_col = QVBoxLayout()
        btn_up = QPushButton("▲  Up"); btn_dn = QPushButton("▼  Down")
        btn_up.clicked.connect(lambda: self._move_ai_order(-1))
        btn_dn.clicked.connect(lambda: self._move_ai_order(1))
        order_col.addWidget(btn_up); order_col.addWidget(btn_dn); order_col.addStretch()
        order_row.addLayout(order_col)
        lay.addLayout(order_row)

        lay.addStretch()
        return w

    # ── SettingsDialog helpers & save ─────────────────────────────────────────

    def _move_ai_order(self, delta: int) -> None:
        lw = self._ai_order_list
        r = lw.currentRow()
        if r < 0: return
        nr = r + delta
        if 0 <= nr < lw.count():
            it = lw.takeItem(r); lw.insertItem(nr, it); lw.setCurrentRow(nr)

    def _section(self, title: str) -> QLabel:
        lbl = QLabel(title)
        lbl.setObjectName("SettingsSection")
        return lbl

    def _refresh_autostart_status(self, enabled) -> None:
        from angerona.core.autostart import ui_copy as _autostart_ui_copy
        _section, _checkbox, _note, backend = _autostart_ui_copy()
        if enabled:
            self._autostart_status.setText(f"Status: enabled via {backend}")
            self._autostart_status.setStyleSheet("color: #22c55e; font-size: 11px;")
        elif enabled is False:
            self._autostart_status.setText("Status: no startup task found")
            self._autostart_status.setStyleSheet("color: #94a3b8; font-size: 11px;")
        else:
            self._autostart_status.setText(f"Status: could not detect ({backend})")
            self._autostart_status.setStyleSheet("color: #f59e0b; font-size: 11px;")

    def _on_check_updates(self) -> None:
        controller = self._shared_update_controller
        if controller is not None:
            controller.check_now()
        else:
            if not self._accept_async_results or self._update_check_reader._closed:
                return
            self._update_activity = self._update_activities.begin("settings-update", "Checking canonical GitHub metadata")
            self._update_check_reader.request()

    @Slot(bool)
    def _on_daily_update_staged(self, enabled: bool) -> None:
        controller = self._shared_update_controller
        if controller is not None:
            controller.set_daily_preference(
                self._github_daily_check.isChecked() or self._github_tools_daily_update.isChecked()
                or self._github_auto_update.isChecked(),
            )

    @Slot(bool)
    def _on_auto_update_staged(self, enabled: bool) -> None:
        """Automatic install is only offered together with automatic updates."""
        self._github_auto_install.setEnabled(enabled)
        if not enabled:
            self._github_auto_install.setChecked(False)

    def _detach_update_controller(self) -> None:
        controller = getattr(self, "_shared_update_controller", None)
        self._shared_update_controller = None
        if controller is not None and controller.alive():
            for signal, receiver in ((controller.report_ready, self._apply_update_check),
                                     (controller.status_changed, self._shared_update_status),
                                     (controller.check_busy_changed, self._shared_update_busy)):
                try:
                    signal.disconnect(receiver)
                except (RuntimeError, TypeError):
                    pass
            controller.preferences_changed(check_due=False)

    @Slot(str)
    def _shared_update_status(self, message: str) -> None:
        if not isValid(self) or not self._accept_async_results:
            return
        self._update_status.setText(message[:4096])
        controller = self._shared_update_controller
        if controller is not None and controller.alive():
            self._btn_check.setEnabled(not controller._check.busy)

    @Slot(bool)
    def _shared_update_busy(self, busy: bool) -> None:
        if isValid(self) and self._accept_async_results:
            self._btn_check.setEnabled(not busy)

    def _prepare_update_check(self):
        check = self._check_updates
        def read():
            try:
                return check() if callable(check) else "Update checker is unavailable."
            except Exception as exc:
                return f"Update check failed ({type(exc).__name__}); update status is unknown."
        return read

    @Slot(object)
    def _apply_update_check(self, report) -> None:
        if not isValid(self) or not self._accept_async_results:
            return
        self._update_status.setText((report.summary() if hasattr(report, "summary") else str(report))[:4096])

    def _update_check_status(self, status: str) -> None:
        if status in {"current", "unavailable"}:
            handle = getattr(self, "_update_activity", None)
            if handle is not None:
                self._update_activities.finish(handle)
                self._update_activity = None
        self._btn_check.setEnabled(status != "updating")
        if status == "updating":
            self._update_status.setText("Checking canonical GitHub metadata in the background…")
        elif status == "unavailable":
            self._update_status.setText("Update check failed; update status is unknown.")

    def _mark_api_keys_dirty(self, _text: str = "") -> None:
        self._api_keys_dirty = True

    def _save_api_keys(self, notify: bool = True) -> bool:
        from angerona.core.provider_credentials import save_provider_credentials

        updates = {
            provider_id: field.text().strip()
            for provider_id, field in self._key_fields.items()
        }
        try:
            save_provider_credentials(updates)
            self._initial_key_values = dict(updates)
            self._api_keys_dirty = False
            if notify:
                QMessageBox.information(
                    self,
                    "Keys saved",
                    "API keys were saved to the operating-system protected credential "
                    "store. Active modules pick them up without exposing the values.",
                )
            return True
        except Exception as exc:
            self._select_tab("API Keys")
            QMessageBox.warning(self, "Save failed", str(exc))
            return False

    def _save_mobile_pin(self) -> None:
        """Explicit host-only enrollment/reset; never reached by Signal ARM."""
        from angerona.core.mobile_command_auth import MobileCommandAuthorization

        pin = self._mob_pin.text()
        confirmation = self._mob_pin_confirm.text()
        if re.fullmatch(r"[0-9]{6,12}", pin) is None or pin != confirmation:
            QMessageBox.warning(self, "Mobile PIN not saved",
                                "Enter the same 6–12 ASCII digits in both PIN fields.")
            return
        fields = {
            "cli": (self._mob_cli, "mobile_signal_cli"),
            "sha256": (self._mob_sha256, "mobile_signal_cli_sha256"),
            "publisher": (self._mob_publisher, "mobile_signal_cli_publisher"),
            "host": (self._mob_host, "mobile_host_number"),
            "dest": (self._mob_dest, "mobile_dest_number"),
        }
        scope = {name: str(getattr(self._cfg, attr, "") or "")
                 for name, (_field, attr) in fields.items()}
        if (not getattr(self._cfg, "mobile_enabled", False)
                or any((field.text().strip().casefold() if name == "sha256" else field.text().strip())
                       != (scope[name].casefold() if name == "sha256" else scope[name])
                       for name, (field, _attr) in fields.items())):
            QMessageBox.warning(self, "Save connection settings first",
                                "Save the enabled Mobile Integration and its connection fields first, "
                                "then use this separate local PIN and rearm action.")
            return
        if QMessageBox.question(
                self, "Rearm mobile commands",
                "Save this response PIN and reset the cumulative PIN failure limit for the saved "
                "mobile connection? Previous response tokens and administrative nonces will be invalid. "
                "This does not trust a Signal identity, verify delivery, or bypass response policy.",
                QMessageBox.Yes | QMessageBox.No, QMessageBox.No) != QMessageBox.Yes:
            return
        try:
            auth = MobileCommandAuthorization(getattr(self._cfg, "data_dir", None), scope=scope)
            result = auth.rearm_local(pin, confirmation)
            if not result.ready:
                self._mob_auth_status.setText(result.reason)
                QMessageBox.warning(self, "Mobile authorization held", result.reason)
                return
            self._mob_auth_status.setText("PIN enrollment verified. Prior mobile tokens and nonces are invalid.")
            self._mob_pin.clear()
            self._mob_pin_confirm.clear()
            # The live worker may have a conservative uncertain-write latch.
            # Refresh its view only after this distinct local enrollment verified.
            try:
                manager = getattr(self.parent(), "manager", None)
                bridge = getattr(manager, "modules", {}).get("Mobile Response Bridge")
                refresh = getattr(bridge, "_accept_local_rearm", None)
                if callable(refresh):
                    refresh(result.generation)
            except Exception:
                self._mob_auth_status.setText("PIN saved; running bridge refresh is unverified. Review or restart the bridge locally.")
        except Exception:
            self._mob_auth_status.setText("Protected mobile authorization could not be verified; review locally before retrying.")
            QMessageBox.warning(self, "Mobile authorization held",
                                "The protected enrollment could not complete verification. "
                                "Review the local credential store before retrying; no remote command was sent.")

    def _reset_usb_pin(self) -> bool:
        """Explicitly confirm a protected reset; never approve attached media."""
        pin = self._usb_pin.text().strip()
        confirmation = self._usb_pin_confirm.text().strip()
        if not re.fullmatch(r"\d{4,12}", pin):
            self._select_tab("System")
            QMessageBox.warning(
                self,
                "USB PIN not reset",
                "The removable-media approval PIN must contain 4–12 digits.",
            )
            return False
        if pin != confirmation:
            self._select_tab("System")
            QMessageBox.warning(
                self,
                "USB PIN not reset",
                "The new PIN and confirmation do not match.",
            )
            return False
        answer = QMessageBox.question(
            self,
            "Reset USB approval PIN",
            "Create this new protected USB PIN and revoke every current Angerona "
            "removable-media approval?\n\nAttached devices will remain untrusted "
            "until separately approved. This user-mode gate does not prevent raw "
            "operating-system file access.",
            QMessageBox.Yes | QMessageBox.No,
            QMessageBox.No,
        )
        if answer != QMessageBox.Yes:
            return False
        try:
            from angerona.core.usb_policy import configure_usb_pin

            result = configure_usb_pin(pin, confirmation)
            if not result.updated:
                raise RuntimeError(result.reason)
            self._usb_pin.clear()
            self._usb_pin_confirm.clear()
            self._usb_pin_status.setText("Protected PIN configured; approvals revoked")
            self._usb_pin_status.setStyleSheet("color: #22c55e; font-size: 11px;")
            QMessageBox.information(
                self,
                "USB PIN reset",
                "The new PIN is protected and all current Angerona USB approvals "
                "were revoked. Resetting did not approve any attached device.",
            )
            return True
        except Exception as exc:
            self._select_tab("System")
            QMessageBox.warning(
                self,
                "USB PIN not reset",
                "Could not save the removable-media PIN to the protected "
                f"credential store: {exc}",
            )
            return False

    def _save_usb_pin(self) -> bool:
        """Compatibility alias for the explicit, confirmed reset workflow."""
        return self._reset_usb_pin()

    def _save(self) -> None:
        """Validate, stage, and commit settings as one compensating transaction."""
        from angerona.core import autostart as autostart_module
        from angerona.core import config as config_module
        from angerona.core.fleet_credentials import (
            INTERNAL_FLEET_CREDENTIALS_KEY,
            LEGACY_FLEET_SERVICE_KEY,
        )
        from angerona.core.provider_credentials import canonical_updates
        from angerona.core.secure_store import read_secret_map

        # All widget values are copied into a detached Config first. Nothing
        # live, persisted, protected, or scheduled changes during validation.
        candidate = copy.deepcopy(self._cfg)
        watchdog_controls = getattr(self, "_watchdog_settings", None)
        if watchdog_controls is not None:
            candidate.watchdog3_unsigned_enabled = watchdog_controls.unsigned_enabled.isChecked()
        candidate.selftest_timeout_seconds = self._selftest_settings.time_budget.currentData()
        candidate.selftest_auto_recover_modules = self._selftest_settings.auto_recovery_modules()
        if self._fleet_service_chk.isChecked():
            tenant = self._fleet_tenant.text().strip()
            if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:-]{2,127}", tenant):
                self._select_tab("Enterprise")
                QMessageBox.warning(
                    self, "Invalid fleet tenant",
                    "Use 3-128 letters, numbers, dots, underscores, colons or hyphens.",
                )
                return
            try:
                port = int(self._fleet_port.text().strip())
                if not 1024 <= port <= 65535:
                    raise ValueError
            except ValueError:
                self._select_tab("Enterprise")
                QMessageBox.warning(
                    self, "Invalid fleet port",
                    "Choose an unused loopback port from 1024 through 65535.",
                )
                return
        if self._teams_chk.isChecked() and not self._teams_users.text().strip():
            self._select_tab("ARIA")
            QMessageBox.warning(
                self, "Teams allowlist required",
                "Add at least one immutable Teams AAD object ID. The bot fails "
                "closed when its allowlist is empty.",
            )
            return
        if self._aria_push_chk.isChecked() and not self._aria_push_url.text().strip():
            self._select_tab("ARIA")
            QMessageBox.warning(
                self, "Channel URL required",
                "Enter the approved channel/webhook URL or turn push off.",
            )
            return
        if self._aria_inbox_chk.isChecked() and not (
            self._aria_imap_host.text().strip()
            and self._aria_imap_user.text().strip()
        ):
            self._select_tab("ARIA")
            QMessageBox.warning(
                self, "Mailbox settings required",
                "Enter the IMAP host and mailbox, or turn inbox triage off.",
            )
            return

        candidate.ollama_host = self._ollama_host.text().strip()
        candidate.ollama_model = self._ollama_model.text().strip()
        candidate.github_repo = self._github_repo.text().strip()
        candidate.github_daily_check_enabled = self._github_daily_check.isChecked()
        candidate.github_auto_update_enabled = self._github_auto_update.isChecked()
        candidate.github_auto_install_enabled = (
            self._github_auto_update.isChecked() and self._github_auto_install.isChecked())
        candidate.github_tools_enabled = self._github_tools_enabled.isChecked()
        candidate.github_tools_auto_prepare = self._github_tools_auto_prepare.isChecked()
        candidate.github_tools_allow_download = self._github_tools_allow_download.isChecked()
        candidate.github_tools_daily_update_enabled = self._github_tools_daily_update.isChecked()
        candidate.breach_auto_isolate_enabled = self._breach_auto_isolate.isChecked()
        for name, spin in self._github_tool_limits.items():
            setattr(candidate, name, spin.value())
        candidate.startup_recovery_enabled = self._startup_recovery_enabled.isChecked()
        candidate.startup_recovery_github_enabled = self._startup_recovery_github_enabled.isChecked()
        theme_key = self._theme_combo.currentData() or self._theme_combo.currentText()
        candidate.theme = theme_key or candidate.theme
        scale = self._ui_scale_combo.currentData()
        if scale == "auto" or scale is None:
            candidate.ui_scale_mode = "auto"
        else:
            candidate.ui_scale_mode = "fixed"
            try:
                candidate.ui_scale_fixed = float(int(scale)) / 100.0
            except (TypeError, ValueError):
                pass
        candidate.ui_motion_enabled = self._ui_motion_chk.isChecked()
        candidate.ui_compact_header = self._ui_compact_header_chk.isChecked()
        candidate.adaptive_scan_pacing_enabled = self._adaptive_scan_pacing_chk.isChecked()
        candidate.dashboard_mode = str(
            self._dashboard_mode_combo.currentData() or "classic"
        )
        candidate.dashboard_display = str(self._dashboard_display.currentData() or "standard")
        candidate.holographic_orb_enabled = self._holographic_orb_chk.isChecked()
        candidate.process_baseline_enabled = self._process_baseline_chk.isChecked()
        candidate.require_signed_aar = self._require_signed_aar_chk.isChecked()
        candidate.entropy_pool_enabled = self._entropy_pool_chk.isChecked()
        candidate.adversary_combat_enabled = self._combat_enabled_chk.isChecked()
        # Arming must also select the module for the manager's lifecycle gate.
        # Disarming clears both sources of authority in the same settings save.
        candidate.module_states["Adversary Combat"] = (
            candidate.adversary_combat_enabled
        )
        candidate.adversary_combat_mode = str(
            self._combat_mode_combo.currentData() or "maximum"
        )
        candidate.adversary_combat_min_severity = str(
            self._combat_severity_combo.currentData() or "LOW"
        )
        candidate.adversary_combat_block_network = self._combat_block_chk.isChecked()
        candidate.adversary_combat_quarantine_files = (
            self._combat_quarantine_chk.isChecked()
        )
        candidate.adversary_combat_process_action = str(
            self._combat_process_combo.currentData() or "terminate"
        )
        candidate.adversary_combat_isolate_host = (
            self._combat_host_isolation_chk.isChecked()
        )
        candidate.adversary_combat_activate_honeypots = (
            self._combat_honeypot_chk.isChecked()
        )
        try:
            candidate.adversary_combat_isolation_threshold = max(
                1,
                min(100, int(self._combat_isolation_threshold.text().strip() or "3")),
            )
        except ValueError:
            candidate.adversary_combat_isolation_threshold = 3
        candidate.autostart_enabled = self._autostart_chk.isChecked()
        candidate.eco_mode = self._eco_chk.isChecked()
        candidate.blackbox_enabled = self._blackbox_chk.isChecked()
        candidate.live_debug_enabled = self._live_debug_chk.isChecked()
        candidate.identity_session_collection_enabled = self._identity_session_collection_chk.isChecked()
        candidate.browser_extension_inventory_enabled = self._browser_extension_inventory_chk.isChecked()
        candidate.alert_retention_enabled = self._alert_retention_chk.isChecked()
        candidate.alert_retention_days = self._alert_retention_days.value()
        candidate.alert_retention_max_mib = self._alert_retention_mib.value()
        storage_controls = getattr(self, "_storage_controls", None)
        if storage_controls is not None:
            storage_controls.write_candidate(candidate)
        normal_log_controls = getattr(self, "_normal_log_controls", None)
        if normal_log_controls is not None:
            normal_log_controls.write_candidate(candidate)
        telemetry_controls = getattr(self, "_telemetry_storage_controls", None)
        if telemetry_controls is not None:
            telemetry_controls.write_candidate(candidate)
        integrity_controls = getattr(self, "_recorder_integrity_controls", None)
        if integrity_controls is not None:
            integrity_controls.write_candidate(candidate)
        candidate.deception_user_folders = self._deception_user_folders_chk.isChecked()
        candidate.mcp_enabled = self._mcp_chk.isChecked()
        try:
            candidate.mcp_port = int(self._mcp_port.text().strip() or "47923")
        except ValueError:
            pass
        candidate.ebpf_enabled = self._ebpf_chk.isChecked()
        candidate.fleet_service_enabled = self._fleet_service_chk.isChecked()
        candidate.fleet_tenant_id = self._fleet_tenant.text().strip() or "local"
        try:
            candidate.fleet_service_port = int(self._fleet_port.text().strip())
        except ValueError:
            pass
        candidate.siem_host = self._siem_host.text().strip()
        try:
            candidate.siem_port = int(self._siem_port.text().strip())
        except ValueError:
            candidate.siem_port = 0
        candidate.siem_protocol = str(self._siem_proto.currentData() or "tls")
        candidate.siem_min_severity = self._siem_severity.currentText()
        candidate.siem_allow_plaintext = self._siem_plaintext_chk.isChecked()
        candidate.siem_ca_file = self._siem_ca.text().strip()
        candidate.siem_include_raw = self._siem_raw_chk.isChecked()
        candidate.remote_bridge_mode = str(self._bridge_mode.currentData() or "")
        candidate.remote_bridge_peer = self._bridge_peer.text().strip()
        candidate.remote_bridge_bind = self._bridge_bind.text().strip()
        try:
            candidate.remote_bridge_port = int(self._bridge_port.text().strip())
        except ValueError:
            candidate.remote_bridge_port = 0
        candidate.remote_bridge_node_id = self._bridge_node.text().strip()
        candidate.remote_bridge_allow_nonloopback = (
            self._bridge_nonloop_chk.isChecked()
        )
        candidate.ioc_feed_url = self._ioc_url.text().strip()
        candidate.ioc_feed_sha256 = self._ioc_sha256.text().strip().casefold()

        candidate.aria_enabled = self._aria_chk.isChecked()
        candidate.perf_governor_enabled = (
            candidate.aria_enabled and self._aria_perf_chk.isChecked()
        )
        candidate.aria_persona = self._aria_persona_combo.currentText()
        candidate.aria_voice_enabled = (
            candidate.aria_enabled and self._aria_voice_chk.isChecked()
        )
        candidate.aria_conversation_awareness = (
            candidate.aria_enabled and self._aria_awareness_chk.isChecked()
        )
        candidate.aria_always_listen = (
            candidate.aria_enabled
            and candidate.aria_voice_enabled
            and candidate.aria_conversation_awareness
            and self._aria_always_listen_chk.isChecked()
        )
        try:
            candidate.aria_follow_up_seconds = max(
                0, min(60, int(self._aria_follow_up.text().strip() or "12"))
            )
        except ValueError:
            candidate.aria_follow_up_seconds = 12
        candidate.aria_hand_controls = (
            candidate.aria_enabled and self._aria_hands_chk.isChecked()
        )
        try:
            candidate.aria_camera_index = max(
                0, min(16, int(self._aria_camera_index.text().strip() or "0"))
            )
        except ValueError:
            candidate.aria_camera_index = 0
        candidate.aria_voice_cloud_tts = (
            candidate.aria_voice_enabled and self._aria_voice_cloud_chk.isChecked()
        )
        candidate.aria_cloud_fallback = (
            candidate.aria_enabled and self._aria_cloud_fallback_chk.isChecked()
        )
        candidate.alert_analysis_cloud_fallback = (
            self._alert_analysis_cloud_chk.isChecked()
        )
        candidate.aria_mic_device = str(self._aria_mic_combo.currentData() or "")
        candidate.aria_push_enabled = (
            candidate.aria_enabled and self._aria_push_chk.isChecked()
        )
        candidate.aria_push_kind = self._aria_push_kind.currentText()
        candidate.aria_push_url = self._aria_push_url.text().strip()
        candidate.aria_inbox_enabled = (
            candidate.aria_enabled and self._aria_inbox_chk.isChecked()
        )
        candidate.aria_imap_host = self._aria_imap_host.text().strip()
        candidate.aria_imap_user = self._aria_imap_user.text().strip()
        try:
            candidate.aria_inbox_interval_min = max(
                1, int(self._aria_inbox_interval.text().strip() or "5")
            )
        except ValueError:
            pass
        candidate.aria_research_egress = (
            candidate.aria_enabled and self._aria_egress_chk.isChecked()
        )
        candidate.teams_bot_enabled = (
            candidate.aria_enabled and self._teams_chk.isChecked()
        )
        candidate.teams_app_id = self._teams_app_id.text().strip()
        candidate.teams_allowed_users = self._teams_users.text().strip()
        candidate.teams_bot_skip_auth = False
        try:
            candidate.teams_bot_port = int(
                self._teams_port.text().strip() or "3978"
            )
        except ValueError:
            pass
        candidate.mobile_enabled = self._mob_chk.isChecked()
        candidate.mobile_signal_cli = self._mob_cli.text().strip()
        candidate.mobile_signal_cli_sha256 = (
            self._mob_sha256.text().strip().casefold()
        )
        candidate.mobile_signal_cli_publisher = self._mob_publisher.text().strip()
        candidate.mobile_host_number = self._mob_host.text().strip()
        candidate.mobile_dest_number = self._mob_dest.text().strip()
        order = [
            self._ai_order_list.item(index).data(Qt.UserRole)
            for index in range(self._ai_order_list.count())
            if self._ai_order_list.item(index).data(Qt.UserRole)
        ]
        if order:
            candidate.ai_provider_order = order

        bridge_key = self._bridge_key.text().strip()
        if bridge_key and (
            len(bridge_key) < 64
            or len(bridge_key) % 2
            or re.fullmatch(r"[0-9a-fA-F]+", bridge_key) is None
        ):
            QMessageBox.warning(
                self, "Remote Bridge key refused",
                "The shared key must contain at least 64 hexadecimal characters "
                "(32 bytes).",
            )
            self._select_tab("Integrations")
            return
        try:
            candidate.validate_mobile_settings()
        except ValueError as exc:
            QMessageBox.warning(self, "Mobile Bridge settings refused", str(exc))
            self._select_tab("Mobile Integration")
            return
        try:
            candidate.validate_integration_settings()
        except ValueError as exc:
            QMessageBox.warning(self, "Integration settings refused", str(exc))
            self._select_tab("Integrations")
            return

        provider_values = {
            provider_id: field.text().strip()
            for provider_id, field in self._key_fields.items()
        }
        try:
            secret_updates = (
                canonical_updates(provider_values) if self._api_keys_dirty else {}
            )
        except (KeyError, ValueError) as exc:
            self._select_tab("API Keys")
            QMessageBox.warning(self, "Provider credentials refused", str(exc))
            return
        if bridge_key:
            secret_updates["ANGERONA_BRIDGE_KEY"] = bridge_key.casefold()
        initial_connectors = getattr(
            self, "_initial_connector_secret_values", {}
        )
        imap_password = self._aria_imap_pass.text()
        teams_password = self._teams_pw.text()
        if imap_password != initial_connectors.get("ARIA_IMAP_PASS", ""):
            secret_updates["ARIA_IMAP_PASS"] = imap_password
        if teams_password != initial_connectors.get(
            "ANGERONA_TEAMS_APP_PASSWORD", ""
        ):
            secret_updates["ANGERONA_TEAMS_APP_PASSWORD"] = teams_password

        protected_before: dict[str, str] | None = None
        secure_store_touched = bool(
            secret_updates
            or candidate.aria_push_url
            or os.environ.get("ANGERONA_ARIA_PUSH_URL")
            or candidate.fleet_service_enabled
        )
        if secure_store_touched:
            try:
                try:
                    protected_before = read_secret_map(
                        candidate.data_dir, strict=True
                    )
                except TypeError as type_exc:
                    # Compatibility for an injected/legacy store adapter that
                    # predates the strict keyword. Production's canonical store
                    # supports strict reads; still validate the fallback shape.
                    if "strict" not in str(type_exc):
                        raise
                    protected_before = read_secret_map(candidate.data_dir)
                if not isinstance(protected_before, dict) or any(
                    not isinstance(name, str) or not isinstance(value, str)
                    for name, value in protected_before.items()
                ):
                    raise RuntimeError(
                        "protected credential snapshot has an invalid shape"
                    )
            except Exception as exc:
                QMessageBox.warning(
                    self, "Protected settings unavailable",
                    "No settings were changed because the existing protected "
                    f"credential map could not be read safely.\n\n{exc}",
                )
                return
        if candidate.fleet_service_enabled:
            import secrets

            protected = protected_before or {}
            if not protected.get(INTERNAL_FLEET_CREDENTIALS_KEY) and not protected.get(
                LEGACY_FLEET_SERVICE_KEY
            ):
                secret_updates[LEGACY_FLEET_SERVICE_KEY] = secrets.token_urlsafe(48)

        settings_path = candidate.settings_path
        settings_existed = settings_path.exists()
        try:
            settings_before = settings_path.read_bytes() if settings_existed else b""
        except OSError as exc:
            QMessageBox.warning(
                self, "Settings unavailable",
                f"The current settings file could not be snapshotted safely.\n\n{exc}",
            )
            return
        config_before = copy.deepcopy(vars(self._cfg))
        # Only these non-secret settings are published by this save path and
        # Config.save(). A process-wide rollback would undo background updates
        # and resurrect credentials deliberately scrubbed by the secure store.
        environment_before = {
            name: os.environ.get(name)
            for name in (
                "ANGERONA_SIEM_HOST", "ANGERONA_SIEM_PORT", "ANGERONA_SIEM_PROTO",
                "ANGERONA_SIEM_MINSEV", "ANGERONA_SIEM_CA_FILE", "ANGERONA_BRIDGE_MODE",
                "ANGERONA_BRIDGE_PEER", "ANGERONA_BRIDGE_BIND", "ANGERONA_BRIDGE_PORT",
                "ANGERONA_BRIDGE_NODE_ID", "ANGERONA_IOC_FEED", "ANGERONA_IOC_FEED_SHA256",
                "ANGERONA_SIEM_ALLOW_PLAINTEXT", "ANGERONA_SIEM_INCLUDE_RAW",
                "ANGERONA_BRIDGE_ALLOW_NONLOOPBACK", "ANGERONA_REQUIRE_SIGNED_AAR",
                "ANGERONA_ENTROPY_POOL", "ANGERONA_ADVERSARY_COMBAT_ENABLED",
                "ANGERONA_USER_FOLDER_DECEPTION", "ANGERONA_ADVERSARY_COMBAT_MODE",
                "ANGERONA_AI_ORDER",
            )
        }
        previous_autostart = bool(config_before["autostart_enabled"])
        os_autostart = getattr(self, "_autostart_os_state", None)
        autostart_requested = (
            candidate.autostart_enabled != previous_autostart
            or (os_autostart is not None
                and candidate.autostart_enabled != bool(os_autostart))
        )
        # A Windows Task Scheduler query can wait up to ten seconds. The OS
        # state is needed for an actual autostart change and its rollback, but
        # not for a save that leaves the checkbox unchanged.
        current_autostart = (
            bool(autostart_module.is_enabled())
            if autostart_requested else previous_autostart
        )
        autostart_changed = False

        def _restore_settings_bytes() -> None:
            if not settings_existed:
                settings_path.unlink(missing_ok=True)
                return
            settings_path.parent.mkdir(parents=True, exist_ok=True)
            temp = settings_path.with_name(
                f".{settings_path.name}.{uuid.uuid4().hex}.rollback"
            )
            try:
                with temp.open("x+b") as handle:
                    handle.write(settings_before)
                    handle.flush()
                    os.fsync(handle.fileno())
                os.replace(temp, settings_path)
            finally:
                temp.unlink(missing_ok=True)

        try:
            # One protected-map write prevents bridge/provider/mail/mobile/fleet
            # secrets from landing in different partial generations.
            if secret_updates:
                config_module.write_env_keys(secret_updates)
            candidate.save()
            # Make the settings persistence failure observable before changing
            # scheduled startup state or the live Config object.
            with settings_path.open("r+b") as handle:
                os.fsync(handle.fileno())
            if autostart_requested and current_autostart != candidate.autostart_enabled:
                result = (
                    autostart_module.enable_autostart()
                    if candidate.autostart_enabled
                    else autostart_module.disable_autostart()
                )
                if result is not True:
                    raise RuntimeError("the operating system refused the autostart change")
                autostart_changed = True
                self._autostart_os_state = candidate.autostart_enabled

            # Commit the detached object only after both durable settings and
            # autostart have succeeded.
            self._cfg.__dict__.clear()
            self._cfg.__dict__.update(copy.deepcopy(vars(candidate)))
            for name, enabled in {
                "ANGERONA_REQUIRE_SIGNED_AAR": candidate.require_signed_aar,
                "ANGERONA_ENTROPY_POOL": candidate.entropy_pool_enabled,
                "ANGERONA_ADVERSARY_COMBAT_ENABLED": (
                    candidate.adversary_combat_enabled
                ),
                "ANGERONA_USER_FOLDER_DECEPTION": (
                    candidate.deception_user_folders
                ),
            }.items():
                if enabled:
                    os.environ[name] = "1"
                else:
                    os.environ.pop(name, None)
            if candidate.adversary_combat_enabled:
                os.environ["ANGERONA_ADVERSARY_COMBAT_MODE"] = (
                    candidate.adversary_combat_mode
                )
            else:
                os.environ.pop("ANGERONA_ADVERSARY_COMBAT_MODE", None)
            if order:
                os.environ["ANGERONA_AI_ORDER"] = ",".join(order)
            os.environ.pop("ANGERONA_FLEET_SERVICE_KEY", None)
            os.environ.pop(LEGACY_FLEET_SERVICE_KEY, None)
        except Exception as exc:
            rollback_errors: list[str] = []
            try:
                _restore_settings_bytes()
            except Exception as rollback_exc:
                rollback_errors.append(f"settings bytes: {rollback_exc}")
            if protected_before is not None:
                try:
                    restore_names = set(protected_before) | set(secret_updates) | {
                        "ANGERONA_ARIA_PUSH_URL"
                    }
                    # Mobile attempts and explicit local rearm can advance while
                    # ordinary settings save; never replay their old snapshot.
                    from angerona.core.mobile_command_auth import MOBILE_AUTH_SECRET_NAMES
                    restore_names.difference_update(MOBILE_AUTH_SECRET_NAMES)
                    config_module.write_env_keys({
                        name: protected_before.get(name, "")
                        for name in restore_names
                    })
                except Exception as rollback_exc:
                    rollback_errors.append(
                        f"protected credentials: {rollback_exc}"
                    )
            if autostart_changed:
                try:
                    restored = (
                        autostart_module.enable_autostart()
                        if current_autostart
                        else autostart_module.disable_autostart()
                    )
                    if restored is not True:
                        raise RuntimeError("operating system refused restoration")
                    self._autostart_os_state = current_autostart
                except Exception as rollback_exc:
                    rollback_errors.append(f"autostart: {rollback_exc}")
            self._cfg.__dict__.clear()
            self._cfg.__dict__.update(config_before)
            for name, value in environment_before.items():
                try:
                    if value is None:
                        os.environ.pop(name, None)
                    else:
                        os.environ[name] = value
                except Exception as rollback_exc:
                    rollback_errors.append(f"runtime setting {name}: {rollback_exc}")
            if rollback_errors:
                QMessageBox.critical(
                    self, "Settings rollback incomplete",
                    "The save failed and one or more original resources could not "
                    "be restored. Review the listed resources before retrying.\n\n"
                    f"Save failure: {exc}\nRollback failure: "
                    + "; ".join(rollback_errors),
                )
            else:
                QMessageBox.warning(
                    self, "Settings not saved",
                    "The save failed. The prior config object, settings bytes, "
                    "protected credentials, runtime setting values, and autostart state were "
                    f"restored.\n\n{exc}",
                )
            return

        if self._api_keys_dirty:
            self._initial_key_values = dict(provider_values)
            self._api_keys_dirty = False
        self._initial_connector_secret_values = {
            "ARIA_IMAP_PASS": imap_password,
            "ANGERONA_TEAMS_APP_PASSWORD": teams_password,
        }
        self._bridge_key.clear()
        if callable(self._apply_theme):
            try:
                self._apply_theme(self._cfg.theme)
            except Exception:
                pass
        combat = self._combat_module()
        combat_to_start = None
        if combat is not None:
            try:
                manager = getattr(self.parent(), "manager", None)
                if self._cfg.adversary_combat_enabled:
                    if manager is None:
                        raise RuntimeError("the module manager is unavailable")
                    combat_to_start = (manager, combat)
                else:
                    if manager is not None:
                        manager._settings_combat_activation_generation = int(
                            getattr(manager, "_settings_combat_activation_generation", 0)
                        ) + 1
                        manager._settings_combat_activation_pending = False
                    combat.stop()
            except Exception as exc:
                QMessageBox.warning(
                    self,
                    "Adversary Combat policy saved",
                    "The standing policy was saved, but its live module state "
                    f"could not be changed: {exc}",
                )
        if self._process_baseline is not None:
            self._process_baseline.set_enabled(
                self._cfg.process_baseline_enabled
            )
        retention_worker = self._alert_retention_worker()
        if retention_worker is not None:
            from angerona.core.alert_retention import RetentionPolicy
            retention_worker.update_policy(RetentionPolicy.from_config(self._cfg))
        from angerona.gui.storage_controls import apply_storage_policy, shadow_module
        apply_storage_policy(shadow_module(getattr(self.parent(), "manager", None)), self._cfg)
        from angerona.gui.normal_log_controls import apply_normal_log_policy
        normal_log_result = apply_normal_log_policy(self._cfg)
        from angerona.core.config import apply_telemetry_storage_policy
        manager = getattr(self.parent(), "manager", None)
        apply_telemetry_storage_policy(self._cfg, getattr(manager, "recorder", None))
        if normal_log_result.get("accepted") is not True:
            QMessageBox.warning(
                self, "Settings saved; normal log policy not applied",
                "Your preferences were saved, but the live log writer did not accept "
                "this policy. Existing active limits remain in force. Reopen General "
                "settings and choose Apply now / retry to apply it without restarting.")
        if combat_to_start is not None:
            self._request_combat_activation(*combat_to_start)
        self.accept()

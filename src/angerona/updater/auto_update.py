"""Opt-in automatic update schedule, installation gate and candidate ledger.

This is the Qt-free policy core of the automatic update mode. It decides *when*
the existing reviewed phases run; it performs none of them and grants no new
authority. Candidate preparation, static validation, the immutable activation
plan, exact consent recording, normal STOP and externally supervised
publication all remain with ``source_stage`` and ``core.source_activation``.

Three independent pieces live here:

* the check cadence (every 30 minutes while the operator has opted in);
* ``AutoInstallGate``, which picks a safe moment to request installation and
  spaces retries after a failure; and
* a small durable ledger that makes automatic preparation idempotent, so a
  restart reuses the one isolated candidate instead of preparing another and
  exhausting the two-candidate retention limit.

The persisted opt-in settings are the operator's standing consent. Nothing in
this module can turn them on.
"""
from __future__ import annotations

import math
import os
import re
import stat
import time
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Callable

from angerona.core.file_lease import ExclusiveFileLease
from angerona.updater.github_updater import (
    CANONICAL_REPOSITORY,
    DAILY_SECONDS,
    MANUAL_MIN_SECONDS,
    MAX_STATE_BYTES,
    _json,
    _safe_state_root,
    _write_state,
)

# How often an opted-in installation asks GitHub for a newer version. Each
# attempt makes at most two anonymous metadata requests, far below the public
# 60-per-hour limit, and a failed attempt counts against the same interval.
AUTO_CHECK_SECONDS = 30 * 60
# A failed automatic installation request is retried after this long.
INSTALL_RETRY_SECONDS = 30 * 60
# How often the gate looks for a safe moment while an update is ready.
INSTALL_POLL_SECONDS = 30
# Returning to the window rechecks at most this often; the persisted interval
# still decides whether any network request is made.
RESUME_MIN_SECONDS = 30
# One failed preparation of a target revision may be retried this many times.
MAX_PREPARE_ATTEMPTS = 3

_LEDGER_SCHEMA = "angerona.auto-update/v1"
_LEDGER_NAME = "auto-update.json"
_SHA = re.compile(r"^[0-9a-f]{40}$")
_STAGE = re.compile(r"^[A-Za-z0-9_-]{1,96}$")
_DIGEST = re.compile(r"^[0-9a-f]{64}$")
_STATUSES = frozenset({"prepared", "conflicts", "failed", "held"})


def check_interval(automatic: bool) -> int:
    """Seconds between unattended attempts for the current preference."""
    return AUTO_CHECK_SECONDS if automatic is True else DAILY_SECONDS


def valid_interval(interval: object) -> bool:
    return (type(interval) is int and MANUAL_MIN_SECONDS <= interval <= DAILY_SECONDS)


def automatic_update_check(state_dir, source_root, *, interval: int = AUTO_CHECK_SECONDS,
                           check=None, clock=time.time):
    """Make the unattended check on the opted-in cadence.

    The shared reader (``check_installed_updates``) is part of the pinned
    startup-recovery bundle and is used unchanged. Its unattended floor is one
    day, and a not-due answer says when the last attempt was. Once ``interval``
    has passed since that attempt, the same attempt is requested through the
    reader's existing retry path, so the lease, the durable attempt record
    written before any request, the 60-second retry floor and the clock-rollback
    hold all still apply, and a failed attempt still counts. Only the reported
    next-due time is rewritten to this cadence.
    """
    if not valid_interval(interval):
        raise ValueError("invalid automatic update interval")
    if check is None:
        from angerona.updater.github_updater import check_installed_updates as check

    def rescheduled(report):
        if report.status in {"checked", "partial"}:
            return replace(report, next_check_at=report.checked_at + interval)
        return report

    first = check(state_dir, source_root, force=False)
    if first.status != "not_due" or interval >= DAILY_SECONDS:
        return rescheduled(first)
    last = first.next_check_at - DAILY_SECONDS
    now = clock()
    if (type(now) not in (int, float) or not math.isfinite(now)
            or not math.isfinite(last) or now < last + interval):
        return replace(first, next_check_at=last + interval)
    return rescheduled(check(state_dir, source_root, force=True))


def next_check_delay(next_check_at: float, now: float, interval: int) -> float:
    """Seconds until the next scheduled attempt, at least one second.

    A missing schedule (a failed or coalesced attempt records none) or a clock
    that moved backwards waits one full interval rather than retrying at once.
    """
    if not valid_interval(interval):
        raise ValueError("invalid automatic update interval")
    for value in (next_check_at, now):
        if type(value) not in (int, float) or not math.isfinite(value):
            return float(interval)
    remaining = next_check_at - now
    if remaining <= 0 or remaining > interval:
        return float(interval)
    return max(1.0, float(remaining))


def short_revision(revision: object) -> str:
    return revision[:10] if isinstance(revision, str) and _SHA.fullmatch(revision) else "update"


@dataclass(frozen=True)
class InstallDecision:
    """``install`` requests installation now; ``wait`` keeps polling."""
    action: str
    reason: str = ""

    @property
    def install(self) -> bool:
        return self.action == "install"


class AutoInstallGate:
    """Choose a safe moment for one prepared update; never performs the install.

    Installation is requested only when the operator's automatic-install
    preference is on, an update is prepared, no work is running, and the same
    update has not failed to start within the retry interval.
    """

    def __init__(self, retry_seconds: float = INSTALL_RETRY_SECONDS) -> None:
        if type(retry_seconds) not in (int, float) or not math.isfinite(retry_seconds) or retry_seconds <= 0:
            raise ValueError("invalid automatic install retry interval")
        self._retry = float(retry_seconds)
        self._failed: tuple[str, float] | None = None

    def decide(self, *, enabled: bool, staged: str, busy: str, now: float) -> InstallDecision:
        if enabled is not True:
            return InstallDecision("idle", "Automatic install is off.")
        if not staged:
            return InstallDecision("idle", "No update is prepared.")
        if busy:
            return InstallDecision("wait", str(busy)[:240])
        failed = self._failed
        if failed is not None and failed[0] == staged:
            # A clock that moved backwards must not shorten the retry interval.
            if now < failed[1] or now < failed[1] + self._retry:
                return InstallDecision("wait", "The last automatic install did not start; it is retried later.")
        return InstallDecision("install")

    def record_failure(self, staged: str, now: float) -> None:
        self._failed = (staged, float(now))

    def retry_at(self, staged: str) -> float | None:
        failed = self._failed
        return failed[1] + self._retry if failed is not None and failed[0] == staged else None

    def clear(self) -> None:
        self._failed = None


@dataclass(frozen=True)
class PreparedCandidate:
    """The immutable binding a later review needs; never activation authority."""
    stage_id: str
    manifest_sha256: str
    target_revision: str
    status: str = "prepared"
    preserved_changes: int = 0
    conflict_count: int = 0


def conflict_count(result: object) -> int:
    """Conflicts of a fresh ``StageResult`` or a recorded candidate."""
    recorded = getattr(result, "conflict_count", None)
    if type(recorded) is int:
        return max(0, recorded)
    return len(tuple(getattr(result, "conflicts", ()) or ()))


def _ledger_path(state_dir: Path) -> Path:
    return _safe_state_root(state_dir) / _LEDGER_NAME


def _read_ledger(path: Path) -> dict:
    """An unreadable or foreign ledger is no record, never a reusable one."""
    try:
        if not os.path.lexists(path):
            return {}
        info = path.lstat()
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or path.is_symlink()
                or getattr(info, "st_file_attributes", 0) & 0x400 or info.st_size > MAX_STATE_BYTES):
            return {}
        value = _json(path.read_bytes(), MAX_STATE_BYTES)
        if (value.get("schema") != _LEDGER_SCHEMA or value.get("repository") != CANONICAL_REPOSITORY
                or type(value.get("target_revision")) is not str
                or not _SHA.fullmatch(value["target_revision"])
                or value.get("status") not in _STATUSES
                or type(value.get("attempts")) is not int or not 0 <= value["attempts"] <= 1024
                or type(value.get("updated_at")) not in (int, float)
                or not math.isfinite(value["updated_at"]) or value["updated_at"] < 0):
            return {}
        if value["status"] in {"prepared", "conflicts", "held"}:
            if (type(value.get("stage_id")) is not str or not _STAGE.fullmatch(value["stage_id"])
                    or type(value.get("manifest_sha256")) is not str
                    or not _DIGEST.fullmatch(value["manifest_sha256"])):
                return {}
        return value
    except Exception:
        return {}


def _ledger_document(target: str, status: str, attempts: int, now: float, *,
                     stage_id: str = "", manifest_sha256: str = "", preserved_changes: int = 0,
                     conflicts: int = 0) -> dict:
    return {"schema": _LEDGER_SCHEMA, "repository": CANONICAL_REPOSITORY,
            "target_revision": target, "status": status, "attempts": attempts,
            "updated_at": float(now), "stage_id": stage_id, "manifest_sha256": manifest_sha256,
            "preserved_changes": int(preserved_changes), "conflicts": int(conflicts)}


def _candidate(record: dict) -> PreparedCandidate:
    return PreparedCandidate(record["stage_id"], record["manifest_sha256"], record["target_revision"],
                             record["status"], _count(record.get("preserved_changes")),
                             _count(record.get("conflicts")))


def _count(value: object) -> int:
    return value if type(value) is int and 0 <= value <= 8192 else 0


def prepare_automatic_candidate(
    source_root: Path, state_dir: Path, target_revision: str, *,
    cancelled: Callable[[], bool] = lambda: False, now: float | None = None,
    prepare: Callable | None = None,
) -> dict:
    """Prepare one isolated candidate per target revision, or reuse it.

    Runs on a worker. The original installation is never changed here. A
    recorded candidate for this exact revision is reused while its stage
    directory still exists; conflicts and held reviews wait for the operator;
    a failed preparation is retried only after the retry interval and a
    bounded number of times. Reuse proves nothing: the later review still
    verifies the stage, its manifest and the unchanged source inventory.
    """
    when = time.time() if now is None else now
    try:
        if cancelled():
            return {"ok": False, "error": "Automatic preparation was cancelled.", "retry": True}
        if not isinstance(target_revision, str) or not _SHA.fullmatch(target_revision):
            return {"ok": False, "error": "A full canonical target revision is required.", "retry": False}
        if prepare is None:
            from angerona.updater.source_stage import prepare_source_update as prepare
        state_dir = Path(state_dir)
        path = _ledger_path(state_dir)
        with ExclusiveFileLease(path.with_name(_LEDGER_NAME + ".lock")):
            record = _read_ledger(path)
            attempts = 0
            if record.get("target_revision") == target_revision:
                attempts = record["attempts"]
                status = record["status"]
                staged = status != "failed" and os.path.lexists(state_dir / "stages" / record["stage_id"])
                if status == "prepared" and staged:
                    return {"ok": True, "result": _candidate(record), "reused": True}
                if status == "conflicts" and staged:
                    return {"ok": False, "result": _candidate(record), "reused": True, "retry": False,
                            "error": "The prepared candidate has conflicts that need your review."}
                if status == "held" and staged:
                    return {"ok": False, "reused": True, "retry": False,
                            "error": "Review of the prepared candidate was held; automatic retry is off for this revision."}
                if status == "failed":
                    if attempts >= MAX_PREPARE_ATTEMPTS:
                        return {"ok": False, "retry": False,
                                "error": "Automatic preparation failed repeatedly; use Check GitHub now to retry."}
                    if when < record["updated_at"] or when < record["updated_at"] + INSTALL_RETRY_SECONDS:
                        return {"ok": False, "retry": True,
                                "error": "The last automatic preparation failed; it is retried later."}
            try:
                result = prepare(Path(source_root), state_dir / "stages", target_revision, cancelled=cancelled)
            except Exception as exc:
                if not cancelled():
                    _write_state(path, _ledger_document(target_revision, "failed", attempts + 1, when))
                return {"ok": False, "error": str(exc)[:2048], "error_type": type(exc).__name__,
                        "retry": not cancelled() and attempts + 1 < MAX_PREPARE_ATTEMPTS}
            conflicts = tuple(getattr(result, "conflicts", ()) or ())
            status = "conflicts" if conflicts or getattr(result, "status", "") != "prepared" else "prepared"
            _write_state(path, _ledger_document(
                target_revision, status, attempts + 1, when, stage_id=result.stage_id,
                manifest_sha256=result.manifest_sha256,
                preserved_changes=int(getattr(result, "preserved_changes", 0) or 0), conflicts=len(conflicts)))
            if status == "conflicts":
                return {"ok": False, "result": result, "reused": False, "retry": False,
                        "error": "The prepared candidate has conflicts that need your review."}
            return {"ok": True, "result": result, "reused": False}
    except Exception as exc:
        return {"ok": False, "error": f"Automatic preparation is held ({type(exc).__name__}).",
                "error_type": type(exc).__name__, "retry": False}


def mark_automatic_candidate(state_dir: Path, target_revision: str, status: str, *,
                             now: float | None = None) -> bool:
    """Record that the recorded candidate for a revision must not be retried.

    Only the status of the matching record changes; an absent or different
    record is left alone. Returns whether a record was updated.
    """
    if status not in {"held", "conflicts"}:
        raise ValueError("unsupported automatic candidate status")
    when = time.time() if now is None else now
    try:
        path = _ledger_path(Path(state_dir))
        with ExclusiveFileLease(path.with_name(_LEDGER_NAME + ".lock")):
            record = _read_ledger(path)
            if record.get("target_revision") != target_revision or record.get("status") == "failed":
                return False
            if record["status"] == status:
                return True
            _write_state(path, dict(record, status=status, updated_at=float(when)))
            return True
    except Exception:
        return False

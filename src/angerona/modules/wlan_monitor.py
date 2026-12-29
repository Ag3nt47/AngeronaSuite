"""WLAN Monitor — G2-F (part 1 of 2).

Detects Evil Twin / rogue access point attacks by monitoring SSID and BSSID
changes on the active wireless interface.

Attack scenario:
  An attacker sets up a hotspot with the same SSID as a known-good network but
  uses their own BSSID (MAC address) and often a stronger signal, causing the
  victim machine to roam to the attacker's AP.  All traffic then passes through
  the attacker who can strip TLS, inject content, or harvest credentials.

Detection method:
  We poll `netsh wlan show interfaces` every POLL_INTERVAL seconds and parse:
    - SSID          (network name)
    - BSSID         (AP MAC address)
    - Signal        (%)
    - RadioType     (802.11ac/ax/n)

  On each tick we compare against the last known state:
    1. If the BSSID changes while the SSID stays the same → Evil Twin candidate.
    2. Compare authentication and cipher with the explicitly approved baseline.
    3. Report signal jumps alongside BSSID changes.

Limitation:
  `netsh` only reports the currently connected AP.  To see all nearby BSSIDs
  including the rogue one, we'd need a native wifi scan (Wlan API) or admin
  rights.  The module therefore detects *after* the roam, not before — but this
  is still useful because most exfiltration tools take seconds to minutes to run.

Fallback:
  If `netsh wlan` is unavailable (no wireless adapter, non-Windows, or subprocess
  error) the module reports degraded collection and retains the last identity
  for comparison on reconnect. Only a current connected sample can be approved.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import subprocess
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

from angerona.core.atomic_io import replace_with_retry
from angerona.core.data_paths import data_dir
from angerona.core.module_base import BaseModule, Severity
from angerona.core.win import check_output_hidden

_POLL_INTERVAL        = 15.0   # seconds between netsh polls
_SIGNAL_JUMP_THRESHOLD = 25    # % signal change in one tick = suspicious

# Horizontal whitespace only. An empty value must never consume the next line.
_RE_SSID = re.compile(r"^[ \t]*SSID[ \t]*:[ \t]*([^\r\n]+)", re.MULTILINE)
_RE_BSSID = re.compile(r"^[ \t]*(?:AP )?BSSID[ \t]*:[ \t]*([^\r\n]+)", re.MULTILINE)
_RE_SIGNAL = re.compile(r"^[ \t]*Signal[ \t]*:[ \t]*(\d{1,3})%", re.MULTILINE)
_RE_RADIO = re.compile(r"^[ \t]*Radio type[ \t]*:[ \t]*([^\r\n]+)", re.MULTILINE)
_RE_STATE = re.compile(r"^[ \t]*State[ \t]*:[ \t]*([^\r\n]*)", re.MULTILINE)
_RE_AUTH = re.compile(r"^[ \t]*Authentication[ \t]*:[ \t]*([^\r\n]+)", re.MULTILINE)
_RE_CIPHER = re.compile(r"^[ \t]*Cipher[ \t]*:[ \t]*([^\r\n]+)", re.MULTILINE)
_BSSID = re.compile(r"^(?:[0-9A-F]{2}:){5}[0-9A-F]{2}$")
_BASELINE_SCHEMA = "angerona.wlan-approved-baseline.v1"
_BASELINE_SIG = "hmac_sha256"
_BASELINE_LIMIT = 64 * 1024
_PENDING_REMINDER_SECONDS = 900.0


@dataclass(frozen=True)
class _WLANQuery:
    status: str
    state: Optional[dict]
    reason: str = ""


def _parse_interface(text: str) -> Optional[dict]:
    """Read the first connected interface without mixing rows across adapters."""
    states = list(_RE_STATE.finditer(text))
    for index, match in enumerate(states):
        if match.group(1).strip().casefold() != "connected":
            continue
        end = states[index + 1].start() if index + 1 < len(states) else len(text)
        block = text[match.end():end]

        def field(pattern: re.Pattern) -> str:
            value = pattern.search(block)
            return value.group(1).strip() if value else ""

        ssid = field(_RE_SSID)
        bssid = field(_RE_BSSID).upper()
        if not ssid or not _BSSID.fullmatch(bssid):
            return None
        return {
            "ssid": ssid,
            "bssid": bssid,
            "signal": int(field(_RE_SIGNAL) or 0),
            "radio": field(_RE_RADIO) or "unknown",
            "authentication": field(_RE_AUTH) or "unknown",
            "cipher": field(_RE_CIPHER) or "unknown",
        }
    return None


def _netsh_interfaces() -> str:
    """Read WLAN state through the OS-owned utility without PATH/cwd lookup."""
    from angerona.core.privilege import sanitized_child_environment, trusted_windows_directories

    native = trusted_windows_directories()[1]
    return check_output_hidden(
        [str(native / "netsh.exe"), "wlan", "show", "interfaces"],
        cwd=str(native),
        env=sanitized_child_environment(source={}),
        stdin=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        close_fds=True,
        shell=False,
        timeout=10,
        text=True,
        errors="replace",
    )


def _query_netsh() -> Optional[dict]:
    """Run `netsh wlan show interfaces` and return parsed data for the first connected interface."""
    try:
        out = _netsh_interfaces()
    except Exception:
        return None
    return _parse_interface(out)


def _query_wlan() -> _WLANQuery:
    """Distinguish a successful disconnected observation from collector failure."""
    try:
        out = _netsh_interfaces()
    except Exception as exc:
        return _WLANQuery("error", None, str(exc)[:300])
    parsed = _parse_interface(out)
    if parsed is not None:
        return _WLANQuery("connected", parsed)
    states = [value.strip().casefold() for value in _RE_STATE.findall(out)]
    if states and all(value == "disconnected" for value in states):
        return _WLANQuery("disconnected", None)
    if states:
        return _WLANQuery("error", None, "netsh returned an incomplete or unknown interface state")
    return _WLANQuery("error", None, "netsh returned no parseable interface state")


class WLANMonitorModule(BaseModule):
    CODE = "WLAN"
    NAME = "WLAN Monitor"
    name = "WLAN Monitor"
    version = "1.14.0"
    description = (
        "Detects Evil Twin / rogue AP attacks by monitoring SSID and BSSID "
        "changes on the active wireless interface via netsh."
    )
    category = "Network"

    @property
    def state(self) -> str:
        return self.status

    @property
    def health_pct(self) -> int:
        return self.health

    def __init__(self) -> None:
        super().__init__()
        # The last connected observation survives disconnects and collector
        # failures, preventing a reconnect from becoming a fresh trust event.
        self._last: Optional[dict] = None
        self._current: Optional[dict] = None
        self._last_pending_notice = 0.0
        self._observed_bssids: dict[str, set[str]] = {}
        self._baseline: dict[str, object] = {
            "schema": _BASELINE_SCHEMA,
            "sequence": 0,
            "networks": {},
        }
        self._baseline_status = "unloaded"
        self._collector_failures = 0
        self._last_query_success_at = 0.0
        self._last_query_alert = ""

    @staticmethod
    def _baseline_path() -> Path:
        return data_dir() / "baselines" / "wlan-approved.json"

    @staticmethod
    def _baseline_key() -> bytes | None:
        try:
            key = bytes.fromhex((data_dir() / "bus.key").read_text(encoding="ascii").strip())
        except Exception:
            return None
        return key if len(key) == 32 else None

    @staticmethod
    def _canonical(value: dict[str, object]) -> bytes:
        body = {key: item for key, item in value.items() if key != _BASELINE_SIG}
        return json.dumps(
            body,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
        ).encode("utf-8")

    @staticmethod
    def _clean_security(value: object) -> str:
        return str(value).replace("\x00", "").strip()[:120] or "unknown"

    @classmethod
    def _validate_networks(cls, value: object) -> dict[str, dict[str, object]]:
        if not isinstance(value, dict) or len(value) > 64:
            raise ValueError("WLAN baseline network inventory is invalid")
        clean: dict[str, dict[str, object]] = {}
        for ssid, record in value.items():
            if (
                not isinstance(ssid, str)
                or not 1 <= len(ssid) <= 128
                or "\x00" in ssid
                or not isinstance(record, dict)
                or set(record) != {"bssids", "authentication", "cipher", "approved_at"}
            ):
                raise ValueError("WLAN baseline record is invalid")
            bssids = record["bssids"]
            if not isinstance(bssids, list) or not 1 <= len(bssids) <= 32:
                raise ValueError("WLAN baseline BSSID set is invalid")
            normalized = sorted({str(item).upper() for item in bssids})
            if len(normalized) != len(bssids) or any(not _BSSID.fullmatch(item) for item in normalized):
                raise ValueError("WLAN baseline BSSID is invalid")
            approved_at = float(record["approved_at"])
            if not 0.0 <= approved_at <= time.time() + 300.0:
                raise ValueError("WLAN baseline approval timestamp is invalid")
            clean[ssid] = {
                "bssids": normalized,
                "authentication": cls._clean_security(record["authentication"]),
                "cipher": cls._clean_security(record["cipher"]),
                "approved_at": approved_at,
            }
        return clean

    def _load_baseline(self) -> str:
        key = self._baseline_key()
        if key is None:
            self._baseline_status = "key-unavailable"
            return self._baseline_status
        try:
            with self._baseline_path().open("rb") as handle:
                raw = handle.read(_BASELINE_LIMIT + 1)
        except FileNotFoundError:
            self._baseline_status = "missing" if self._baseline["sequence"] else "new"
            return self._baseline_status
        except OSError:
            self._baseline_status = "unreadable"
            return self._baseline_status
        try:
            if len(raw) > _BASELINE_LIMIT:
                raise ValueError("WLAN baseline exceeds 64 KiB")
            value = json.loads(raw.decode("utf-8"))
            if not isinstance(value, dict) or set(value) != {
                "schema", "sequence", "networks", _BASELINE_SIG,
            }:
                raise ValueError("WLAN baseline schema mismatch")
            if value["schema"] != _BASELINE_SCHEMA or int(value["sequence"]) < 0:
                raise ValueError("WLAN baseline version/sequence invalid")
            expected = hmac.new(key, self._canonical(value), hashlib.sha256).hexdigest()
            if not hmac.compare_digest(str(value[_BASELINE_SIG]), expected):
                raise ValueError("WLAN baseline authentication failed")
            networks = self._validate_networks(value["networks"])
            self._baseline = {
                "schema": _BASELINE_SCHEMA,
                "sequence": int(value["sequence"]),
                "networks": networks,
            }
        except (TypeError, ValueError, OverflowError, RecursionError):
            self._baseline_status = "invalid"
            return self._baseline_status
        self._baseline_status = "ok"
        return self._baseline_status

    def _save_baseline(self, networks: dict) -> bool:
        if self._baseline_status not in {"new", "ok"}:
            return False
        key = self._baseline_key()
        if key is None:
            self._baseline_status = "key-unavailable"
            return False
        payload = dict(self._baseline, networks=networks)
        payload["sequence"] = int(payload.get("sequence", 0)) + 1
        payload[_BASELINE_SIG] = hmac.new(
            key, self._canonical(payload), hashlib.sha256,
        ).hexdigest()
        encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        if len(encoded) > _BASELINE_LIMIT:
            return False
        path = self._baseline_path()
        temporary = path.with_name(
            f"{path.name}.{os.getpid()}.{threading.get_ident()}.tmp"
        )
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            with temporary.open("wb") as handle:
                handle.write(encoded)
                handle.flush()
                os.fsync(handle.fileno())
            replace_with_retry(temporary, path)
        except OSError as exc:
            self.last_error = str(exc)
            self._baseline_status = "write-failed"
            return False
        finally:
            try:
                temporary.unlink(missing_ok=True)
            except OSError as exc:
                self.last_error = str(exc)
        self._baseline = {key: value for key, value in payload.items() if key != _BASELINE_SIG}
        self._baseline_status = "ok"
        return True

    def approve_current_network(self) -> tuple[bool, str]:
        """Persist an explicit approval for the exact live SSID/BSSID/security tuple."""
        state = self._current
        age = time.monotonic() - self._last_query_success_at
        if state is None or self.stopping or not 0 <= age <= 2 * _POLL_INTERVAL:
            return False, "no connected WLAN observation is available for approval"
        if self._baseline_status in {"unloaded", "new", "ok"}:
            # An earlier successful load does not authorize overwriting a
            # subsequently removed or unreadable baseline.
            self._load_baseline()
        if self._baseline_status not in {"new", "ok"}:
            return False, f"WLAN baseline is not writable ({self._baseline_status})"
        ssid = str(state.get("ssid", ""))
        bssid = str(state.get("bssid", "")).upper()
        if not ssid or len(ssid) > 128 or "\x00" in ssid or not _BSSID.fullmatch(bssid):
            return False, "live WLAN identity is incomplete"
        if not self._security_observed(state):
            return False, "live WLAN authentication or cipher is unavailable"
        inventory = self._baseline.get("networks")
        if not isinstance(inventory, dict):
            return False, "WLAN baseline inventory is invalid"
        if ssid not in inventory and len(inventory) >= 64:
            return False, "approved WLAN network limit reached"
        # Do not mutate active trust until the replacement is durable.
        networks = dict(inventory)
        existing = networks.get(ssid, {})
        approved = set(existing.get("bssids", [])) if isinstance(existing, dict) else set()
        if approved - {bssid} and any(
            self._clean_security(state.get(key)) != existing.get(key)
            for key in ("authentication", "cipher")
        ):
            return False, "changing this security tuple would also affect other approved BSSIDs"
        approved.add(bssid)
        if len(approved) > 32:
            return False, "approved BSSID limit reached for this SSID"
        networks[ssid] = {
            "bssids": sorted(approved),
            "authentication": self._clean_security(state.get("authentication")),
            "cipher": self._clean_security(state.get("cipher")),
            "approved_at": time.time(),
        }
        if self._current is not state or self.stopping:
            return False, "WLAN observation changed during approval"
        if not self._save_baseline(networks):
            if self._baseline_status in {"new", "ok"}:
                return False, "approval would exceed the WLAN baseline size limit"
            return False, f"WLAN baseline persistence failed ({self._baseline_status})"
        self.emit(
            "Operator approved the exact current WLAN identity and security tuple.",
            Severity.INFO,
            ssid=ssid,
            bssid=bssid,
            response_authorized=True,
        )
        return True, f"approved {ssid!r} via {bssid}"

    @staticmethod
    def _security_observed(state: dict) -> bool:
        return all(str(state.get(key) or "").strip().casefold() not in {"", "unknown"}
                   for key in ("authentication", "cipher"))

    def run(self) -> None:
        self._current = None
        baseline_status = self._load_baseline()
        if baseline_status not in {"new", "ok"}:
            self.set_health(35, f"authenticated WLAN baseline unavailable ({baseline_status})")
        while not self.stopping:
            self._tick()
            self.sleep(_POLL_INTERVAL)

    def _tick(self) -> None:
        self._observe_query(_query_wlan())

    def _observe_query(self, query: _WLANQuery) -> None:
        previous_current = self._current
        self._current = None
        if query.status == "error":
            self._collector_failures += 1
            reason = query.reason or "collector returned no usable evidence"
            self.last_error = reason
            self.set_health(
                35,
                f"WLAN collector failed ({self._collector_failures} consecutive): {reason}",
            )
            if reason != self._last_query_alert:
                self._last_query_alert = reason
                self.emit(
                    f"WLAN observation failed; last connected identity retained: {reason}",
                    Severity.MEDIUM,
                    finding_code="wlan.collection.failed",
                    response_authorized=False,
                )
            return
        self._collector_failures = 0
        self._last_query_success_at = time.monotonic()
        self._last_query_alert = ""
        if query.status == "disconnected":
            self.set_health(
                70 if self._baseline_status in {"new", "ok"} else 35,
                "WLAN disconnected; last connected identity retained for reconnect validation",
            )
            return
        state = query.state
        if query.status != "connected" or not isinstance(state, dict):
            self.set_health(35, "WLAN query returned an invalid observation state")
            return

        prev = self._last
        ssid = str(state.get("ssid", ""))
        bssid = str(state.get("bssid", "")).upper()
        if not ssid or not _BSSID.fullmatch(bssid):
            self.set_health(35, "WLAN observation omitted a valid SSID/BSSID identity")
            return
        state = dict(state)
        state["bssid"] = bssid

        networks = self._baseline.get("networks", {})
        approved = networks.get(ssid) if isinstance(networks, dict) else None
        approved_bssids = (
            set(approved.get("bssids", [])) if isinstance(approved, dict) else set()
        )
        exact_approved = bssid in approved_bssids
        security_changed = bool(
            isinstance(approved, dict)
            and (
                self._clean_security(state.get("authentication"))
                != self._clean_security(approved.get("authentication"))
                or self._clean_security(state.get("cipher"))
                != self._clean_security(approved.get("cipher"))
            )
        )

        if self._baseline_status not in {"new", "ok"}:
            self.set_health(
                30,
                f"connected WLAN cannot be authenticated against baseline "
                f"({self._baseline_status})",
            )
            self.emit(
                "WLAN connected while its approved baseline is unavailable; trust withheld.",
                Severity.HIGH,
                **state,
                finding_code="wlan.baseline.unavailable",
                response_authorized=False,
            )
        elif isinstance(approved, dict) and not exact_approved:
            self.set_health(25, f"unapproved BSSID {bssid} is serving approved SSID {ssid!r}")
            self.emit(
                f"EVIL TWIN SUSPECT: approved SSID {ssid!r} reconnected through "
                f"unapproved BSSID {bssid}.",
                Severity.CRITICAL,
                ssid=ssid,
                old_bssid=(prev or {}).get("bssid"),
                new_bssid=bssid,
                mitre_tags=["T1557.002"],
                finding_code="wlan.identity.unapproved_bssid",
                response_authorized=False,
            )
        elif not self._security_observed(state):
            self.set_health(35, "WLAN authentication or cipher unavailable. Approval withheld.")
        elif security_changed:
            self.set_health(25, f"WLAN security tuple changed for approved SSID {ssid!r}")
            self.emit(
                f"WLAN SECURITY DOWNGRADE SUSPECT: {ssid!r} no longer matches its "
                "operator-approved authentication/cipher tuple.",
                Severity.CRITICAL,
                ssid=ssid,
                bssid=bssid,
                authentication=state.get("authentication"),
                cipher=state.get("cipher"),
                finding_code="wlan.security.changed",
                mitre_tags=["T1557.002"],
                response_authorized=False,
            )
        elif exact_approved:
            self.set_health(100, "connected WLAN matches approved BSSID/security baseline")
        else:
            self.set_health(
                65,
                f"connected WLAN {ssid!r}/{bssid} is observed but not operator-approved",
            )
            # Alert on every transition or reconnect, but do not flood the
            # event bus with the same pending prompt every fifteen seconds.
            if (
                previous_current is None
                or any(previous_current.get(key) != state.get(key)
                       for key in ("ssid", "bssid", "authentication", "cipher"))
                or self._last_query_success_at - self._last_pending_notice >= _PENDING_REMINDER_SECONDS
            ):
                self._last_pending_notice = self._last_query_success_at
                self.emit(
                    f"Unapproved WLAN observed: SSID={ssid!r} BSSID={bssid}. "
                    "Use explicit approval before treating it as trusted.",
                    Severity.MEDIUM,
                    **state,
                    finding_code="wlan.identity.pending_approval",
                    response_authorized=False,
                )

        if prev is not None:
            same_ssid = ssid == prev.get("ssid")
            same_bssid = bssid == prev.get("bssid")
            signal_delta = abs(int(state.get("signal", 0)) - int(prev.get("signal", 0)))
            if same_ssid and not same_bssid and not exact_approved:
                # This remains an independent live-transition signal even if
                # baseline persistence is unavailable.
                self.emit(
                    f"Wireless identity changed for {ssid!r}: {prev.get('bssid')} → {bssid}.",
                    Severity.CRITICAL,
                    ssid=ssid,
                    old_bssid=prev.get("bssid"),
                    new_bssid=bssid,
                    finding_code="wlan.identity.transition",
                    mitre_tags=["T1557.002"],
                    response_authorized=False,
                )
            if signal_delta >= _SIGNAL_JUMP_THRESHOLD and not same_bssid:
                self.emit(
                    f"Wireless signal jumped {signal_delta}% alongside BSSID change — "
                    f"possible boosted rogue AP (SSID={ssid!r})",
                    Severity.HIGH,
                    ssid=ssid,
                    signal_before=prev.get("signal"),
                    signal_after=state.get("signal"),
                    delta=signal_delta,
                    new_bssid=bssid,
                    mitre_tags=["T1557.002"],
                    response_authorized=False,
                )

        self._update_history(state)
        self._last = state
        self._current = state

    def _update_history(self, state: dict) -> None:
        ssid  = state["ssid"]
        bssid = state["bssid"]
        if ssid not in self._observed_bssids:
            self._observed_bssids[ssid] = set()
        self._observed_bssids[ssid].add(bssid)
        if len(self._observed_bssids[ssid]) > 64:
            self._observed_bssids[ssid] = {bssid}
        if len(self._observed_bssids) > 128:
            oldest = next(iter(self._observed_bssids))
            self._observed_bssids.pop(oldest, None)

    def self_test(self) -> tuple[bool, str]:
        from angerona.core.eventbus import EventBus

        sample = ("    State : connected\n    SSID : angerona-fixture\n"
                  "    BSSID : 02:11:22:33:44:55\n    Signal : 45%\n"
                  "    Authentication : WPA2-Personal\n    Cipher : CCMP\n")
        approved = _parse_interface(sample)
        changed = _parse_interface(sample.replace("02:11:22:33:44:55", "02:11:22:33:44:56"))
        disconnected = _parse_interface(sample.replace("State : connected", "State : disconnected"))
        if approved is None or changed is None or disconnected is not None:
            return False, "WLAN sample connected/disconnected identity parsing failed"
        probe = WLANMonitorModule()
        bus = EventBus()
        probe.bind(bus)
        probe._baseline_status = "ok"
        probe._baseline["networks"] = {"angerona-fixture": {
            "bssids": ["02:11:22:33:44:55"], "authentication": "WPA2-Personal", "cipher": "CCMP",
        }}
        probe._observe_query(_WLANQuery("connected", approved))
        if bus.recent(1):
            return False, "Approved WLAN identity sample was incorrectly flagged"
        probe._observe_query(_WLANQuery("disconnected", None))
        probe._observe_query(_WLANQuery("connected", changed))
        if not any(
            event.details.get("finding_code") == "wlan.identity.unapproved_bssid"
            and event.details.get("response_authorized") is False
            for event in bus.recent(4)
        ):
            return False, "Changed WLAN identity sample was missed or received response authority"
        detail = "Offline WLAN sample: approved BSSID quiet; unapproved reconnect flagged. "
        query = _query_wlan()
        if query.status == "connected" and query.state:
            return True, detail + "Live WLAN query reported a connected interface."
        if query.status == "disconnected":
            return True, detail + "Live WLAN query reported a disconnected interface."
        return False, detail + f"netsh WLAN query failed: {query.reason}"


def register() -> WLANMonitorModule:
    return WLANMonitorModule()

"""Strict scalar decoding shared by local Sysmon consumers. No module discovery."""
from __future__ import annotations

from datetime import datetime, timezone
import re

_GUID = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\Z", re.I | re.ASCII)
_UTC = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}[ T][0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,6})?\Z")


def _positive_int(value, maximum):
    if type(value) is str and 0 < len(value) <= 10 and value.isascii() and value.isdecimal():
        value = int(value)
    return value if type(value) is int and 0 < value <= maximum else None


def _guid(value):
    if type(value) is not str or len(value) not in (36, 38):
        return None
    value = value[1:-1] if value.startswith("{") and value.endswith("}") else value
    return value.lower() if _GUID.fullmatch(value) and value != "00000000-0000-0000-0000-000000000000" else None


def _event_utc(value):
    if type(value) is not str or len(value) > 26 or not _UTC.fullmatch(value):
        return None
    try:
        return datetime.fromisoformat(value).replace(tzinfo=timezone.utc).timestamp()
    except (OSError, OverflowError, ValueError):
        return None

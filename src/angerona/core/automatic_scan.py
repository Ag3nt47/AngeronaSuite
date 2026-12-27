"""Eligibility for a bounded, passive Scan Center review.

The event selects only whether to run the fixed review. No path, address,
command, response or other input from the event is supplied to a scanner.
"""
from __future__ import annotations

import time

from angerona.core.eventbus import Event, EventBus, Severity

COOLDOWN_SECONDS = 300
MAX_ALERT_AGE_SECONDS = 30
MAX_CANDIDATES = 8
COMPONENT_SECONDS = 3


def eligible_alert(bus: EventBus, manager, revision: int, event: Event) -> bool:
    """Require fresh, verified active evidence from a live built-in detector."""
    from angerona.core.module_base import BaseModule
    from angerona.core.threat import is_active_threat

    if (type(event) is not Event or type(event.severity) is not Severity
            or event.severity < Severity.HIGH or type(event.module) is not str
            or type(event.ts) not in (int, float)
            or not 0 <= time.time() - event.ts <= MAX_ALERT_AGE_SECONDS
            or type(event.details) is not dict or manager.ugcap_paused
            or event.module in {"Scan Center", "Automatic Scan", "Active Response SOAR"}):
        return False
    producer = manager.modules.get(event.module)
    if (not isinstance(producer, BaseModule)
            or not type(producer).__module__.startswith("angerona.modules.")
            or getattr(producer, "_angerona_origin", None) != "builtin"
            or producer.name != event.module or producer._bus is not bus
            or producer.status != "running"):
        return False
    # This extra filter is only for optional background work. It never
    # downgrades an alert or alters the shared threat classification.
    if any(event.details.get(key) for key in (
        "practice", "training", "simulated", "synthetic", "imported", "remote",
        "observation_only", "auto_scan",
    )):
        return False
    return bus.verified_local_alert(revision, event, producer) and is_active_threat(event)

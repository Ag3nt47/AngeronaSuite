"""Checks for joining a connection snapshot with process observations."""
from __future__ import annotations

import math


def possible_socket_owner(created: float, collected_at: float | None) -> bool:
    """A process born after collection cannot have owned the sampled socket."""
    return (
        math.isfinite(created) and created > 0
        and (collected_at is None or (
            type(collected_at) in (float, int)
            and math.isfinite(collected_at) and created <= collected_at
        ))
    )


def check_process_generation(process, created: float) -> None:
    """Check ownership again after reading process metadata.

    psutil caches create_time on the Process object. Its is_running() also
    checks a fresh process identity for PID reuse. Keep the second birth read
    for providers that expose live timestamps instead.
    """
    is_running = getattr(process, "is_running", None)
    if (float(process.create_time()) != created
            or (is_running is not None and not is_running())):
        raise ValueError("process generation changed during lookup")

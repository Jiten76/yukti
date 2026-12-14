"""The receive clock: one recorded time per ingest request (criterion SC5).

Every piece of engine state a verdict can depend on (the read-taint window, the
exporter-retry window, flow retention, session age) reads time through
:func:`receive_clock`. The serving path sets it once per request to the server's
receive time and records that time on the ledger, and ``yukti replay`` sets it
to the recorded value. So no verdict depends on a wall clock that was not
written down, and a replay runs on exactly the clock the original run saw.

The value lives in a :class:`contextvars.ContextVar`, so concurrent requests
(each its own asyncio task) never see each other's time. Outside a
:func:`received_at` block the clock falls back to the wall clock.
"""

from __future__ import annotations

import time
from collections.abc import Iterator
from contextlib import contextmanager
from contextvars import ContextVar

_RECEIVED_AT: ContextVar[float | None] = ContextVar("yukti_received_at", default=None)


def receive_clock() -> float:
    """The current request's recorded receive time, else the wall clock."""
    value = _RECEIVED_AT.get()
    return time.time() if value is None else value


@contextmanager
def received_at(value: float) -> Iterator[float]:
    """Run a block on the recorded receive time ``value``."""
    token = _RECEIVED_AT.set(value)
    try:
        yield value
    finally:
        _RECEIVED_AT.reset(token)

"""Session age for authenticated principals (review criterion SC8).

A session is one authenticated principal's continuous activity: it starts at the
principal's first judged span and ends when the principal has been idle longer
than an owner-set gap (``idle`` seconds, env ``YUKTI_SESSION_IDLE_SECONDS``).
Age is measured on the server's receive clock
(:func:`~yukti.core.clock.receive_clock`), never on span timestamps, which the
actor writes.

Detect, not enforce (second-line rule). A session older than the owner-set
maximum (``max_age`` seconds, env ``YUKTI_SESSION_MAX_SECONDS``) produces ONE
``session_age_exceeded`` finding per session, evidenced on the ledger, and
increments a KRI (:meth:`SessionTracker.kri`, served at ``/api/kri``). It never
changes a verdict. ``max_age=None`` keeps tracking and reporting age without the
finding.

Bounded with the same discipline as the read-taint store: at most
``max_principals`` live sessions (least recently active evicted first). An
evicted session is not forgotten silently: it moves to a tombstone that keeps
its start time and whether it was already reported, so a principal that returns
within the idle gap resumes the same session and its age is not reset by
eviction. A tombstone is dropped once the idle gap has passed (the session
would have ended anyway) or, past ``max_tombstones``, oldest first. That last
case is the stated limit: a principal whose tombstone was dropped for capacity
starts a new session on return.
"""

from __future__ import annotations

from collections import OrderedDict
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from yukti.core.clock import receive_clock


@dataclass
class Session:
    started_at: float
    last_seen: float
    reported: bool = False


class SessionTracker:
    def __init__(
        self,
        *,
        idle: float = 1_800.0,
        max_age: float | None = 28_800.0,
        max_principals: int = 4_096,
        max_tombstones: int = 100_000,
        clock: Callable[[], float] = receive_clock,
    ) -> None:
        self.idle = idle
        self.max_age = max_age
        self.max_principals = max_principals
        self.max_tombstones = max_tombstones
        self._clock = clock
        self._live: OrderedDict[str, Session] = OrderedDict()
        self._tombstones: OrderedDict[str, Session] = OrderedDict()
        #: KRI: sessions that crossed the owner-set maximum (one per session)
        self.exceeded_total = 0

    def __len__(self) -> int:
        return len(self._live)

    def _expire_tombstones(self, now: float) -> None:
        # Live sessions are evicted least recently active first, so tombstones are
        # in last_seen order: drop from the front while the session has ended.
        while self._tombstones:
            key, state = next(iter(self._tombstones.items()))
            if now - state.last_seen <= self.idle:
                break
            del self._tombstones[key]

    def observe(self, principal: str) -> dict[str, Any] | None:
        """Record activity by ``principal`` now. Returns the
        ``session_age_exceeded`` finding the first time this session is older
        than the maximum, else ``None``."""
        now = self._clock()
        self._expire_tombstones(now)
        session = self._live.pop(principal, None)
        if session is None:
            session = self._tombstones.pop(principal, None)
        if session is None or now - session.last_seen > self.idle:
            session = Session(started_at=now, last_seen=now)
        session.last_seen = now
        self._live[principal] = session
        while len(self._live) > self.max_principals:
            evicted, state = self._live.popitem(last=False)
            self._tombstones[evicted] = state
            while len(self._tombstones) > self.max_tombstones:
                self._tombstones.popitem(last=False)
        age = now - session.started_at
        if self.max_age is not None and age > self.max_age and not session.reported:
            session.reported = True
            self.exceeded_total += 1
            return {
                "finding": "session_age_exceeded",
                "principal": principal,
                "session_started_at": session.started_at,
                "age_seconds": age,
                "max_seconds": self.max_age,
                "idle_seconds": self.idle,
            }
        return None

    def kri(self) -> dict[str, Any]:
        """The session KRIs, on the receive clock."""
        now = self._clock()
        active = [s for s in self._live.values() if now - s.last_seen <= self.idle]
        return {
            "session_age_exceeded_total": self.exceeded_total,
            "sessions_active": len(active),
            "oldest_active_session_age_seconds": max(
                (now - s.started_at for s in active), default=0.0
            ),
            "session_max_seconds": self.max_age,
            "session_idle_seconds": self.idle,
        }

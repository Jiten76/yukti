"""Exporter retries must be idempotent (review criterion SC4).

OTLP exporters retry a whole export when they see no acknowledgement in time, so
a span the engine already judged can arrive again. Before, the resend crashed on
the existing flow and came back as ERROR (a second CRITICAL work item for a
human). This keeps a bounded record of span ids already judged and the digest of
what was judged:

* same id, same content: an idempotent replay. The original verdict is returned,
  marked ``duplicate``; nothing is written, broadcast or enqueued.
* same id, different content: two different actions claim one span id. That is
  never silently merged: the caller GATEs it (``span_id_conflict``).

The digest is a SHA-256 over the canonical JSON of the span payload after
identity binding. Only the digest is kept, in memory, never in the ledger.
"""

from __future__ import annotations

import hashlib
import json
from collections import OrderedDict
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from yukti.core.clock import receive_clock


def payload_digest(payload: dict[str, Any]) -> str:
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(canonical.encode()).hexdigest()


@dataclass(frozen=True)
class SeenSpan:
    digest: str
    decision: str
    patterns: tuple[str, ...]
    evidence_sha256: str | None
    seen_at: float


class SeenSpans:
    """Bounded span-id -> :class:`SeenSpan` map: at most ``max_spans`` entries
    (oldest judged evicted first) and none older than ``ttl`` seconds. A span
    resent after its entry aged out is judged afresh, and then collides with its
    existing flow, which the ingest path records as an evidenced ERROR: the
    bound trades memory for that (rare, visible) case, never for a silent pass."""

    def __init__(
        self,
        *,
        max_spans: int = 100_000,
        ttl: float = 3600.0,
        clock: Callable[[], float] = receive_clock,
    ) -> None:
        self.max_spans = max_spans
        self.ttl = ttl
        self._clock = clock
        self._seen: OrderedDict[str, SeenSpan] = OrderedDict()

    def __len__(self) -> int:
        return len(self._seen)

    def _expire(self, now: float) -> None:
        while self._seen:
            key, entry = next(iter(self._seen.items()))
            if now - entry.seen_at <= self.ttl:
                break
            self._seen.pop(key)

    def get(self, span_key: str) -> SeenSpan | None:
        self._expire(self._clock())
        # No reordering on a lookup: eviction follows the order spans were
        # judged, so it depends only on judged (ledger-recorded) spans and a
        # replay reproduces it exactly (criterion SC5). A duplicate resend writes
        # nothing, so it must not change which entry is evicted next.
        return self._seen.get(span_key)

    def remember(
        self,
        span_key: str,
        digest: str,
        decision: str,
        patterns: list[str],
        evidence_sha256: str | None,
    ) -> None:
        now = self._clock()
        self._seen[span_key] = SeenSpan(digest, decision, tuple(patterns), evidence_sha256, now)
        self._seen.move_to_end(span_key)
        while len(self._seen) > self.max_spans:
            self._seen.popitem(last=False)

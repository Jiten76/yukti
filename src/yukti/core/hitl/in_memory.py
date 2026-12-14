"""In-memory HITL backend - the core default :class:`HITLBackend`.

Process-local intervention queue ordered by priority then age; the
zero-config default. Durable and adaptive backends are roadmap (see
``docs/ROADMAP.md``) and would plug in through the same
:class:`HITLBackend` ABC.
"""

from __future__ import annotations

import time
from collections import OrderedDict
from typing import Any

from yukti.core.hitl.base import HITLBackend, Intervention, Priority

# Lower number = dequeued first.
_PRIORITY_ORDER: dict[Priority, int] = {
    Priority.CRITICAL: 0,
    Priority.HIGH: 1,
    Priority.MEDIUM: 2,
    Priority.LOW: 3,
}


def _coalesce_key(iv: Intervention) -> tuple[str, str, tuple[str, ...]] | None:
    """Work items for the same principal, decision and pattern set are one human
    decision. ``None`` (never coalesced) when the item names no patterns."""
    patterns = iv.payload.get("patterns")
    if not patterns:
        return None
    return (
        str(iv.payload.get("agent") or ""),
        str(iv.payload.get("decision") or ""),
        tuple(sorted(str(p) for p in patterns)),
    )


class InMemoryHITLBackend(HITLBackend):
    """An in-process intervention queue ordered by priority, then age.

    Bounded without losing work: a PENDING item is never evicted. Instead,
    ``coalesce`` folds a new item into a pending one with the same
    (principal, decision, patterns), so an agent looping on one violation is one
    work item with a count, not ten thousand. ``max_pending_per_principal`` caps
    distinct pending items per principal; past it, further items for that principal
    fold into a single CRITICAL ``queue_saturated`` item. ``max_resolved`` keeps
    only the most recent resolved items. A folded item's id still resolves through
    :meth:`get` (bounded alias map). All unbounded / off by default.
    """

    def __init__(
        self,
        *,
        coalesce: bool = False,
        max_pending_per_principal: int | None = None,
        max_resolved: int | None = None,
        max_aliases: int = 100_000,
    ) -> None:
        self._pending: dict[str, Intervention] = {}
        self._resolved: dict[str, Intervention] = {}
        self.coalesce = coalesce
        self.max_pending_per_principal = max_pending_per_principal
        self.max_resolved = max_resolved
        self.max_aliases = max_aliases
        self._by_key: dict[tuple[str, str, tuple[str, ...]], str] = {}
        self._aliases: OrderedDict[str, str] = OrderedDict()
        self._per_principal: dict[str, int] = {}
        self._counted: set[str] = set()

    def _fold(self, into: str, iv: Intervention) -> None:
        target = self._pending[into]
        count = int(target.extra.get("coalesced_count", 1)) + 1
        recent = [*list(target.extra.get("coalesced_ids", []))[-49:], iv.intervention_id]
        target.extra = {**target.extra, "coalesced_count": count, "coalesced_ids": recent}
        self._aliases[iv.intervention_id] = into
        self._aliases.move_to_end(iv.intervention_id)
        while len(self._aliases) > self.max_aliases:
            self._aliases.popitem(last=False)

    async def enqueue(self, intervention: Intervention) -> None:
        iid = intervention.intervention_id
        if iid in self._pending or iid in self._resolved or iid in self._aliases:
            raise ValueError(f"intervention {iid!r} already exists")
        if self.coalesce:
            key = _coalesce_key(intervention)
            if key is not None and self._by_key.get(key) in self._pending:
                self._fold(self._by_key[key], intervention)
                return
            principal = str(intervention.payload.get("agent") or "")
            cap = self.max_pending_per_principal
            if cap is not None and self._per_principal.get(principal, 0) >= cap:
                sat_id = f"queue-saturated-{principal or 'unknown'}"
                if sat_id not in self._pending:
                    self._pending[sat_id] = Intervention(
                        intervention_id=sat_id,
                        flow_id=intervention.flow_id,
                        intervention_type=intervention.intervention_type,
                        priority=Priority.CRITICAL,
                        payload={
                            "decision": "GATE",
                            "rationale": (
                                f"queue_saturated: principal {principal!r} has {cap} "
                                "open work items; further items are folded here"
                            ),
                            "agent": principal,
                            "patterns": ["queue_saturated"],
                        },
                        created_at=intervention.created_at,
                        sla_deadline=intervention.created_at,
                        assigned_to=intervention.assigned_to,
                    )
                self._fold(sat_id, intervention)
                return
            if key is not None:
                self._by_key[key] = iid
            self._per_principal[principal] = self._per_principal.get(principal, 0) + 1
            self._counted.add(iid)
        self._pending[iid] = intervention

    async def dequeue(self, priority: Priority | None = None) -> Intervention | None:
        ranked = self._ranked_pending(priority)
        return ranked[0] if ranked else None

    async def resolve(
        self,
        intervention_id: str,
        resolution: dict[str, Any],
        resolved_by: str,
    ) -> None:
        intervention = self._pending.pop(intervention_id, None)
        if intervention is None:
            raise KeyError(f"unknown or already-resolved intervention {intervention_id!r}")
        intervention.resolved_at = time.time()
        # Keep ``assigned_to`` as the accountable owner; record who closed it in
        # the resolution. (Previously ``assigned_to`` was overwritten with the
        # resolver, erasing who owned the item.)
        intervention.resolution = {**resolution, "resolved_by": resolved_by}
        self._resolved[intervention_id] = intervention
        key = _coalesce_key(intervention)
        if key is not None and self._by_key.get(key) == intervention_id:
            del self._by_key[key]
        if intervention_id in self._counted:
            self._counted.discard(intervention_id)
            principal = str(intervention.payload.get("agent") or "")
            self._per_principal[principal] = max(0, self._per_principal.get(principal, 0) - 1)
        if self.max_resolved is not None:
            while len(self._resolved) > self.max_resolved:
                self._resolved.pop(next(iter(self._resolved)))

    async def list_pending(self, priority: Priority | None = None) -> list[Intervention]:
        return self._ranked_pending(priority)

    async def list_overdue(self) -> list[Intervention]:
        now = time.time()
        return [i for i in self._pending.values() if i.sla_deadline < now]

    async def acknowledge(self, intervention_id: str, by: str) -> None:
        intervention = self._pending.get(intervention_id)
        if intervention is None:
            raise KeyError(f"unknown or already-resolved intervention {intervention_id!r}")
        intervention.acknowledged_at = time.time()
        intervention.assigned_to = by

    async def escalate_overdue(
        self, *, backup_owner: str, now: float | None = None
    ) -> list[Intervention]:
        ts = time.time() if now is None else now
        escalated: list[Intervention] = []
        for iv in self._pending.values():
            if iv.acknowledged_at is None and iv.sla_deadline < ts:
                iv.assigned_to = backup_owner
                iv.priority = Priority.CRITICAL
                iv.extra = {
                    **iv.extra,
                    "escalated_at": ts,
                    "escalated_from_sla": iv.sla_deadline,
                }
                escalated.append(iv)
        return escalated

    def _ranked_pending(self, priority: Priority | None) -> list[Intervention]:
        items = [i for i in self._pending.values() if priority is None or i.priority == priority]
        items.sort(key=lambda i: (_PRIORITY_ORDER[i.priority], i.created_at))
        return items

    @property
    def pending_count(self) -> int:
        """Number of unresolved interventions."""
        return len(self._pending)

    @property
    def resolved_count(self) -> int:
        """Number of resolved interventions."""
        return len(self._resolved)

    async def iter_all_pending(self) -> list[Intervention]:
        """Every pending intervention (V1 dashboard aggregator helper)."""
        return list(self._pending.values())

    async def iter_all_resolved(self) -> list[Intervention]:
        """Every resolved intervention (V1 dashboard aggregator helper)."""
        return list(self._resolved.values())

    async def get(self, intervention_id: str) -> Intervention | None:
        """Look up an intervention by id, pending or resolved.

        V1 dashboard convenience for the action-detail endpoint.
        """
        intervention_id = self._aliases.get(intervention_id, intervention_id)
        if intervention_id in self._pending:
            return self._pending[intervention_id]
        return self._resolved.get(intervention_id)

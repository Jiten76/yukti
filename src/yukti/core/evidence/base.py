"""Evidence ledger - the 5-layer chain-of-custody store.

Every decision Yukti participates in (a policy evaluation, a HITL
intervention, an agent action, a pattern match) produces an evidence
record. Evidence records are:

1. **Integrity-checked** - content-addressed by SHA-256, so an edited record
   no longer matches its address (see ``chain_file`` for the ledger's
   unkeyed-chain scope)
2. **Layered** - raw inputs, normalized canonical forms, derived rollups,
   and source/query maps that link them
3. **Cross-referenceable** - every claim links to the evidence that
   supports it (and the queries that produced that evidence)
4. **Decision-grade-classified** - discovery vs. proxy vs. decision-grade
5. **Credibility-protected** - what we explicitly *do not* claim

This pattern is adapted from the public engineering practice of layered
evidence packages in regulated industries.
"""

from __future__ import annotations

import hashlib
import json
import math
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from enum import StrEnum
from json.encoder import encode_basestring_ascii as _encode_str
from typing import Any


class EvidenceTier(StrEnum):
    """Classification of evidence rigor."""

    DISCOVERY = "discovery"
    """Initial signals; should not be cited as conclusions."""

    PROXY = "proxy"
    """Approximate signals; explicitly labeled as proxies for the real thing."""

    DECISION_GRADE = "decision_grade"
    """Triangulated and reproducible; safe to use as basis for action."""


@dataclass
class EvidenceRecord:
    """A single evidence entry."""

    sha256: str
    trace_id: str
    tier: EvidenceTier
    payload: dict[str, Any]
    timestamp: float
    source_query: str | None = None
    """The exact query (Cypher, SQL, PromQL, Humio, etc.) that produced this evidence."""

    parent_sha256s: list[str] = field(default_factory=list)
    """SHA-256 of evidence records this one was derived from (the source/query map)."""

    do_not_claim: list[str] = field(default_factory=list)
    """Explicit statements about what this evidence does NOT support."""

    extra: dict[str, Any] = field(default_factory=dict)


class EvidenceStore(ABC):
    """Persist and retrieve evidence records.

    Shipped implementations:

    - **InMemoryEvidenceStore** - the zero-config default
    - **ChainFileEvidenceStore** - append-only, hash-chained JSONL ledger;
      durable across restarts, offline-verifiable

    SQL / object-store backends are roadmap (see ``docs/ROADMAP.md``).
    """

    async def sync(self) -> None:  # noqa: B027 - a real default, not a forgotten override
        """Return once everything written is durable. A store with nothing to flush
        (in memory) has nothing to wait for."""

    @abstractmethod
    async def write(self, record: EvidenceRecord) -> str:
        """Persist the record and return its SHA-256."""

    @abstractmethod
    async def read(self, sha256: str) -> EvidenceRecord | None:
        """Retrieve a record by SHA-256, or None if not found."""

    @abstractmethod
    async def list_by_trace(self, trace_id: str) -> list[EvidenceRecord]:
        """List all evidence for a given trace, ordered by timestamp."""

    @abstractmethod
    async def lineage(self, sha256: str) -> list[EvidenceRecord]:
        """Return the full lineage of the record (all parent records, transitively)."""

    @staticmethod
    def compute_sha256(payload: bytes) -> str:
        """Convenience: compute SHA-256 of a byte payload."""
        return hashlib.sha256(payload).hexdigest()

    @staticmethod
    def content_address(record: EvidenceRecord) -> str:
        """Compute the canonical content-address (SHA-256) of a record's identity.

        The address covers everything that defines the record **except** the
        ``sha256`` field itself - crucially including ``trace_id``. Two
        different traces that produce structurally identical evidence still
        get distinct, independently-auditable records: evidence belongs to a
        trace, and audit integrity demands per-trace attribution. Within a
        single trace, an identical record yields an identical address (true
        content addressing - genuine duplicates still dedup).

        ``payload`` and ``extra`` must be JSON-serializable - enforced here,
        at the canonical addressing path, so every write rejects rather than
        coerces. Coercing (``default=str``) would hash ``repr`` output, and
        for types with unstable iteration order (e.g. frozensets) the same
        record would address differently across interpreter runs, silently
        breaking address determinism.
        """
        try:
            canonical = identity_json(record).encode()
        except (TypeError, ValueError) as exc:
            raise ValueError(
                "evidence payload/extra must be JSON-serializable "
                f"(trace {record.trace_id!r}): {exc}"
            ) from exc
        return hashlib.sha256(canonical).hexdigest()


def dumps_sorted(value: Any) -> str:
    """The one JSON encoding of evidence content: sorted keys, default separators,
    no coercion. Every hash and ledger line is built from these bytes."""
    return json.dumps(value, sort_keys=True)


def _compose(fields: list[tuple[str, str]]) -> str:
    # ``json.dumps(d, sort_keys=True)`` of a dict whose values were each encoded
    # by ``dumps_sorted``: same encoder, same separators, keys in sorted order
    # (every key here is a plain ASCII identifier, so it needs no escaping)
    return "{" + ", ".join(f'"{k}": {v}' for k, v in sorted(fields)) + "}"


def identity_json(
    record: EvidenceRecord, *, payload_json: str | None = None, extra_json: str | None = None
) -> str:
    """The canonical identity bytes :meth:`EvidenceStore.content_address` hashes:
    ``json.dumps(identity, sort_keys=True)`` of the record's identity (everything
    but ``sha256``, with parents sorted).

    A caller that already encoded the payload and ``extra`` (the durable ledger
    does, once per record) passes those bytes in; the identity is then assembled
    around them instead of encoding them again. The result is the same bytes.
    """
    if payload_json is None or extra_json is None:
        return dumps_sorted(
            {
                "trace_id": record.trace_id,
                "tier": record.tier.value,
                "timestamp": record.timestamp,
                "payload": record.payload,
                "source_query": record.source_query,
                "parent_sha256s": sorted(record.parent_sha256s),
                "do_not_claim": record.do_not_claim,
                "extra": record.extra,
            }
        )
    return _compose(
        [
            ("trace_id", _small_json(record.trace_id)),
            ("tier", _small_json(record.tier.value)),
            ("timestamp", _small_json(record.timestamp)),
            ("payload", payload_json),
            ("source_query", _small_json(record.source_query)),
            ("parent_sha256s", _small_json(sorted(record.parent_sha256s))),
            ("do_not_claim", _small_json(record.do_not_claim)),
            ("extra", extra_json),
        ]
    )


def record_json(record: EvidenceRecord, *, payload_json: str, extra_json: str) -> str:
    """``json.dumps(asdict(record) with tier as its value, sort_keys=True)``: the
    ledger's record document, assembled around already-encoded payload/extra."""
    return _compose(
        [
            ("sha256", _small_json(record.sha256)),
            ("trace_id", _small_json(record.trace_id)),
            ("tier", _small_json(record.tier.value)),
            ("payload", payload_json),
            ("timestamp", _small_json(record.timestamp)),
            ("source_query", _small_json(record.source_query)),
            ("parent_sha256s", _small_json(record.parent_sha256s)),
            ("do_not_claim", _small_json(record.do_not_claim)),
            ("extra", extra_json),
        ]
    )


def _small_json(value: Any) -> str:
    """``json.dumps`` of a record's scalar fields, with the encoder's own C string
    escaper for the common types (same bytes; anything else goes to json.dumps)."""
    t = type(value)
    if t is str:
        return _encode_str(value)
    if value is None:
        return "null"
    if t is float and math.isfinite(value):
        return float.__repr__(value)
    if t is list and all(type(v) is str for v in value):
        return "[" + ", ".join(_encode_str(v) for v in value) + "]"
    return dumps_sorted(value)

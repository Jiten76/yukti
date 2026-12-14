"""In-memory evidence store - the core default :class:`EvidenceStore`.

Dict-backed, single-process, keyed by SHA-256 content address. The
enterprise ``MultiTenantEvidenceStore`` (with retention policies and
audit-log exports) plugs in through the same :class:`EvidenceStore` ABC.

For durability, :class:`~yukti.core.evidence.chain_file.ChainFileEvidenceStore`
extends this store with an append-only hash-chained ledger file; this
in-memory store is the zero-config default.

Secrets are redacted on write (enabled by default), so no credential is held in
any backend - durable or in-memory - nor serialized back to a dashboard or an
API client. The durable ledger inherits this from the same code path, so
redaction is a store guarantee, not a ledger-only feature.
"""

from __future__ import annotations

from yukti.core.evidence.base import EvidenceRecord, EvidenceStore
from yukti.core.evidence.redaction import DEFAULT_REDACT_KEYS, Redacted, redact


class InMemoryEvidenceStore(EvidenceStore):
    """Store evidence records in a process-local dict keyed by SHA-256."""

    @property
    def redacts_in_place(self) -> bool:
        """True when ``write`` redacts the record it is given in place, so after a
        write the caller's record holds the stored (redacted) payload. The runtime
        reuses it for the broadcast instead of running redaction a second time.
        False when redaction is switched off, so the transport redacts itself."""
        return self._redact_secrets

    def __init__(
        self,
        *,
        redact_secrets: bool = True,
        redact_keys: frozenset[str] = DEFAULT_REDACT_KEYS,
        redact_salt: str = "yukti-evidence",
        max_records: int | None = None,
    ) -> None:
        #: When set, only the most recent ``max_records`` records are held (oldest
        #: evicted first): a bounded window for a zero-config, non-durable
        #: dashboard. The durable ledger (``ChainFileEvidenceStore``) uses the
        #: same window for its in-memory index only; its file is never capped.
        self.max_records = max_records
        self._records: dict[str, EvidenceRecord] = {}
        self._redact_secrets = redact_secrets
        self._redact_keys = redact_keys
        self._redact_salt = redact_salt

    def _apply_redaction(self, record: EvidenceRecord) -> None:
        """Redact secrets in ``record`` in place before it is addressed or stored.

        A secret under a sensitive key, or matching a secret shape, is replaced
        before the content address is computed, so no credential is ever hashed
        into a record or held in any backend. The redacted key paths are
        recorded under ``extra.redactions``.

        Every payload and ``extra`` is walked unless it is a
        :class:`~yukti.core.evidence.redaction.Redacted` value made under this
        store's own keys and salt: that type is the proof the content was already
        redacted (the serving path redacts each span once, before judging it, and
        the same value reaches the store). After this call both are such values,
        so a second call (the durable subclass calls ``super().write``) changes
        nothing. There is no caller-settable way to skip redaction.
        """
        if not self._redact_secrets:
            return
        keys, salt = self._redact_keys, self._redact_salt
        payload, extra = record.payload, record.extra
        if (
            type(payload) is Redacted
            and payload.proves(keys, salt)
            and type(extra) is Redacted
            and extra.proves(keys, salt)
        ):
            return
        payload_red, p_paths = redact(payload, redact_keys=keys, salt=salt)
        extra_red, e_paths = redact(dict(extra or {}), redact_keys=keys, salt=salt)
        paths = sorted([*p_paths, *(f"extra.{p}" for p in e_paths)])
        record.payload = payload_red
        if paths:
            extra_red, _ = redact({**extra_red, "redactions": paths}, redact_keys=keys, salt=salt)
        record.extra = extra_red

    async def write(self, record: EvidenceRecord) -> str:
        """Persist a record. If it has no ``sha256``, a content address is
        computed from the record's full identity - including ``trace_id`` -
        and assigned in place, so two traces never share an evidence record.
        See :meth:`EvidenceStore.content_address`. Secrets are redacted first
        (see :meth:`_apply_redaction`)."""
        self._apply_redaction(record)
        if not record.sha256:
            record.sha256 = self.content_address(record)
        self._records[record.sha256] = record
        if self.max_records is not None:
            while len(self._records) > self.max_records:
                # dicts keep insertion order: the first key is the oldest record
                self._records.pop(next(iter(self._records)))
        return record.sha256

    async def read(self, sha256: str) -> EvidenceRecord | None:
        return self._records.get(sha256)

    async def list_by_trace(self, trace_id: str) -> list[EvidenceRecord]:
        return sorted(
            (r for r in self._records.values() if r.trace_id == trace_id),
            key=lambda r: r.timestamp,
        )

    async def lineage(self, sha256: str) -> list[EvidenceRecord]:
        """Walk ``parent_sha256s`` transitively, breadth-first, deduplicated.

        Returns the starting record first, then its parents, then their
        parents, and so on. Unknown parent hashes are silently skipped
        (they may live in another store).
        """
        seen: set[str] = set()
        order: list[EvidenceRecord] = []
        queue: list[str] = [sha256]
        while queue:
            current = queue.pop(0)
            if current in seen:
                continue
            seen.add(current)
            record = self._records.get(current)
            if record is None:
                continue
            order.append(record)
            queue.extend(record.parent_sha256s)
        return order

    @property
    def count(self) -> int:
        """Number of stored evidence records."""
        return len(self._records)

    async def iter_all(self) -> list[EvidenceRecord]:
        """Return every record. In-memory convenience for the V1 dashboard
        aggregator - not part of the EvidenceStore ABC because SQL stores
        will query directly instead of iterating."""
        return list(self._records.values())

"""Append-only evidence chain file - the durable ledger backend.

The storage model follows the audit-log tradition (append-only file, path via
config) rather than a database: an evidence *ledger* wants durability,
integrity, and verifiability - properties of a hash chain, not of SQL.
Queries stay on the in-memory index this class inherits; the file is the
ledger of record.

Scope: the chain is **unkeyed**, so this is an integrity checksum - it detects
corruption and naive in-place edits, and reproduces on restart. It is *not*
tamper-evident against an adversary who can rewrite the whole file (they can
re-stitch the chain end to end), and **tail truncation** - deleting lines from
the end - is invisible to the offline verifier, which has no out-of-band
knowledge of where the chain should stop. Tamper-evidence against both needs
the tip anchored out of band. ``yukti.core.evidence.anchor`` provides exactly
that: ``tip_of`` recomputes the tip from the current bytes, and a signature
over it, made with a key the pack holder does not have and published to an
append-only repo, is checked by ``yukti verify-anchor`` - a rebuilt ledger has
a different tip the holder cannot re-sign.

Two independent integrity properties, checkable offline:

1. **Content addressing** (per record): each record's ``sha256`` is the hash
   of its full identity - edit a record and its address no longer matches.
2. **Ledger chaining** (per line): each line carries
   ``sha256(record + previous line's entry hash)`` - delete, reorder, or
   rewrite any *interior* line and every subsequent entry hash breaks
   (tail truncation is the exception; see the scope note above).

``yukti verify-evidence <path>`` walks both. Restart-safe: on startup the
chain is replayed into the in-memory index.

Bounded memory (review criterion SC2): with ``max_index`` set, the in-memory
index holds only the most recent records; the FILE always holds every record
and is never capped. ``read`` falls back to the file for an older record, and
duplicate detection stays exact without an unbounded index: a fixed-size bloom
filter over every address ever written answers "certainly new" in memory, and
only a "maybe seen" triggers an exact scan of the file, so a record is never
appended twice and never skipped. ``list_by_trace`` / ``iter_all`` /
``lineage`` see the window; full-history questions go to the file
(``verify_chain_file``, ``tip_of``, a replay).
"""

from __future__ import annotations

import asyncio
import fcntl
import hashlib
import json
import os
import time
import weakref
from collections.abc import Iterator
from dataclasses import asdict
from pathlib import Path
from typing import Any

from yukti.core.evidence.base import (
    EvidenceRecord,
    EvidenceStore,
    EvidenceTier,
    dumps_sorted,
    identity_json,
    record_json,
)
from yukti.core.evidence.in_memory import InMemoryEvidenceStore
from yukti.core.evidence.redaction import DEFAULT_REDACT_KEYS, Redacted
from yukti.core.evidence.regional import genesis_for, region_genesis

_GENESIS = "0" * 64


class LedgerInUseError(RuntimeError):
    """Another process is writing this ledger, or it changed while being opened. Two
    writers would each extend the same entry and break the chain, so the second one is
    refused before it writes anything."""


class LedgerFlushError(RuntimeError):
    """The disk did not confirm a flush. What reached it is unknown, so this store
    accepts nothing more until the server restarts and re-reads the file."""


def _record_to_dict(record: EvidenceRecord) -> dict[str, Any]:
    doc = asdict(record)
    doc["tier"] = record.tier.value
    return doc


def record_from_dict(doc: dict[str, Any]) -> EvidenceRecord:
    return EvidenceRecord(
        sha256=str(doc.get("sha256", "")),
        trace_id=str(doc.get("trace_id", "")),
        tier=EvidenceTier(doc.get("tier", "discovery")),
        payload=dict(doc.get("payload") or {}),
        timestamp=float(doc.get("timestamp", 0.0)),
        source_query=doc.get("source_query"),
        parent_sha256s=list(doc.get("parent_sha256s") or []),
        do_not_claim=list(doc.get("do_not_claim") or []),
        extra=dict(doc.get("extra") or {}),
    )


def _entry_sha(record_doc: dict[str, Any], prev_entry: str) -> str:
    # No default= coercion: record docs are JSON-validated at write.
    canonical = json.dumps(
        {"record": record_doc, "prev_entry": prev_entry}, sort_keys=True
    ).encode()
    return EvidenceStore.compute_sha256(canonical)


class ChainFileEvidenceStore(InMemoryEvidenceStore):
    """In-memory index over an append-only, hash-chained JSONL ledger.

    Inherits the full query surface (read / list_by_trace / lineage /
    iter_all) from the in-memory store; every *new* record is additionally
    appended to the chain file. Content addresses are computed by the same
    code path as the in-memory store, and redaction is shared from that base
    (see :mod:`yukti.core.evidence.redaction`), so the same records - secret
    bearing or not - produce the same SHAs on either backend, and neither
    backend, durable or in-memory, ever holds a credential.
    """

    def __init__(
        self,
        path: str | Path,
        *,
        redact_secrets: bool = True,
        redact_keys: frozenset[str] = DEFAULT_REDACT_KEYS,
        redact_salt: str = "yukti-evidence",
        max_index: int | None = None,
        bloom_bits: int = 1 << 24,
        region: str | None = None,
        exclusive: bool = False,
    ) -> None:
        super().__init__(
            redact_secrets=redact_secrets,
            redact_keys=redact_keys,
            redact_salt=redact_salt,
            max_records=max_index,
        )
        self.path = Path(path)
        #: sha256 and size of a half-written last line set aside at open, if any
        self.torn_tail: dict[str, Any] | None = None
        self._written = 0  # lines handed to the OS
        self._synced = 0  # of those, lines known to be on disk
        self._syncing: asyncio.Task[None] | None = None
        self._flush_failed = False
        self._closed = False
        self._lock_finalizer: weakref.finalize[[int], ChainFileEvidenceStore] | None = None
        #: the region this chain belongs to (criterion SC7); ``None`` is the
        #: single-region ledger, whose chain starts from the all-zero genesis
        self.region = region
        self._genesis = region_genesis(region) if region is not None else _GENESIS
        self._tip = self._genesis
        # fixed-size membership filter over every address in the file (2 MiB at
        # the default; ~1% false positives at ~1.7M records, rising after that,
        # which costs only extra file scans, never a wrong answer)
        self._bloom_bits = max(8, bloom_bits)
        self._bloom = bytearray(self._bloom_bits // 8 + 1)
        #: exact file scans made on a filter "maybe" (observability for tests)
        self.file_scans = 0
        #: append-only descriptor, opened on the first write and kept open: each
        #: record is still handed to the OS with its own unbuffered write before
        #: ``write`` returns (as when the file was reopened per record), without
        #: an open and a close per record (2026-12-21 profile: under disk load
        #: those cost about a fifth of ingest)
        self._fd: int | None = None
        self._fd_finalizer: weakref.finalize[[int], ChainFileEvidenceStore] | None = None
        if exclusive:
            self._acquire()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._load()

    def _load(self) -> None:
        if self.path.exists():
            self._replay()

    _BLOOM_K = 7

    def _bloom_slots(self, sha: str) -> Iterator[int]:
        # the address is already a uniform hash: slice it into k probes
        for i in range(self._BLOOM_K):
            yield int(sha[i * 8 : i * 8 + 8], 16) % self._bloom_bits

    def _bloom_add(self, sha: str) -> None:
        for s in self._bloom_slots(sha):
            self._bloom[s >> 3] |= 1 << (s & 7)

    def _bloom_maybe(self, sha: str) -> bool:
        return all(self._bloom[s >> 3] & (1 << (s & 7)) for s in self._bloom_slots(sha))

    def _scan_for(self, sha: str) -> EvidenceRecord | None:
        """Exact lookup in the ledger file (used only on a filter "maybe")."""
        self.file_scans += 1
        needle = f'"sha256": "{sha}"'
        with self.path.open() as fh:
            for line in fh:
                if needle not in line:
                    continue
                try:
                    record = record_from_dict(json.loads(line)["record"])
                except (KeyError, ValueError):
                    continue
                if record.sha256 == sha:
                    return record
        return None

    def _in_ledger(self, sha: str) -> bool:
        if sha in self._records:
            return True
        return self._bloom_maybe(sha) and self._scan_for(sha) is not None

    def _open(self) -> int:
        fd = os.open(self.path, os.O_RDWR | os.O_APPEND | os.O_CREAT, 0o644)
        self._fd = fd
        self._fd_finalizer = weakref.finalize(self, os.close, fd)
        return fd

    def _acquire(self) -> None:
        """Become this ledger's only writer (an OS lock, released when the process
        ends however it ends), then set aside a half-written last line.

        A crash or power cut can leave part of one line at the end. That record was
        never confirmed to anyone (see :meth:`sync`), so its bytes are moved to a file
        beside the ledger, never deleted, and the chain continues from the last whole
        line. Anything unreadable earlier in the file still stops the server."""
        self.path.parent.mkdir(parents=True, exist_ok=True)
        # a file of its own, so a ledger with nothing to record is not created
        lock = os.open(self.path.with_name(self.path.name + ".lock"), os.O_RDWR | os.O_CREAT, 0o644)
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            os.close(lock)
            raise LedgerInUseError(
                f"{self.path} is already in use by another server; give every copy its "
                "own ledger file (they share state, never a ledger)"
            ) from exc
        self._lock_finalizer = weakref.finalize(self, os.close, lock)
        if not self.path.exists():
            return
        fd = self._open()
        size = os.fstat(fd).st_size
        if size == 0 or os.pread(fd, 1, size - 1) == b"\n":
            return
        start, tail = size, b""
        while start > 0 and b"\n" not in tail:
            step = min(65_536, start)
            start -= step
            tail = os.pread(fd, step, start) + tail
        cut = tail.rfind(b"\n") + 1
        start, tail = start + cut, tail[cut:]
        try:
            json.loads(tail)["entry_sha256"]
        except (KeyError, TypeError, ValueError):
            digest = hashlib.sha256(tail).hexdigest()
            aside = self.path.with_name(f"{self.path.name}.torn-{int(time.time())}-{digest[:8]}")
            with aside.open("xb") as fh:
                fh.write(tail)
                fh.flush()
                os.fsync(fh.fileno())
            os.ftruncate(fd, start)
            self.torn_tail = {"bytes": len(tail), "sha256": digest, "kept_as": aside.name}
        else:
            os.write(fd, b"\n")  # a whole line that only lost its newline
        os.fsync(fd)

    async def sync(self) -> None:
        """Return once every record written so far is on disk. Callers waiting at the
        same time share one flush, so the cost is per batch, not per record."""
        target = self._written
        while self._synced < target:
            if self._flush_failed:
                raise LedgerFlushError(f"{self.path}: an earlier flush failed")
            if self._syncing is None:
                self._syncing = asyncio.create_task(self._flush())
            await asyncio.shield(self._syncing)

    async def _flush(self) -> None:
        fd, upto = self._fd, self._written
        try:
            if fd is not None:
                await asyncio.to_thread(os.fsync, fd)
            self._synced = upto
        except OSError as exc:
            self._flush_failed = True
            raise LedgerFlushError(f"{self.path}: {exc}") from exc
        finally:
            self._syncing = None

    def _append(self, data: bytes) -> None:
        """Append one whole ledger line with unbuffered writes (O_APPEND, so every
        write lands at the current end of the file even if it grew elsewhere)."""
        if self._flush_failed:
            raise LedgerFlushError(f"{self.path}: an earlier flush failed")
        if self._closed:
            # reopening here would write without the lock
            raise LedgerInUseError(f"{self.path} was closed by this server")
        fd = self._fd if self._fd is not None else self._open()
        view = memoryview(data)
        try:
            while view:
                written = os.write(fd, view)
                view = view[written:]
        except OSError:
            # part of a line may be on the file; another append would corrupt it
            self._flush_failed = True
            raise
        self._written += 1

    def close(self) -> None:
        """Close the append descriptor (reopened on the next write). An exclusive store
        also gives up its lock, so it refuses any later write."""
        if self._lock_finalizer is not None:
            self._closed = True
            self._lock_finalizer()
        self._release_fd()

    def _release_fd(self) -> None:
        if self._fd_finalizer is not None:
            self._fd_finalizer()
        self._fd = None
        self._fd_finalizer = None

    def scan(self) -> Iterator[EvidenceRecord]:
        """Every record in the file, oldest first, one at a time (not the window)."""
        if not self.path.exists():
            return
        with self.path.open() as fh:
            for line in fh:
                if line.strip():
                    yield record_from_dict(json.loads(line)["record"])

    async def read(self, sha256: str) -> EvidenceRecord | None:
        record = self._records.get(sha256)
        if record is None and self._bloom_maybe(sha256):
            record = self._scan_for(sha256)
        return record

    def _replay(self) -> None:
        """Load the existing chain into the in-memory index (no verification -
        use ``verify_chain_file`` for that; a corrupt line here fails loudly).

        The first line must start from this store's genesis: a regional
        store never appends to another region's chain (or to a single-region
        ledger), and the reverse (SC7)."""
        with self.path.open() as fh:
            for line_no, line in enumerate(fh, start=1):
                if not line.strip():
                    continue
                try:
                    entry = json.loads(line)
                    record = record_from_dict(entry["record"])
                    if self._tip == self._genesis and str(entry["prev_entry"]) != self._genesis:
                        raise ValueError(
                            f"chain does not start from the "
                            f"{'region ' + repr(self.region) if self.region else 'single-region'}"
                            " genesis; refusing to append to another region's ledger"
                        )
                    self._tip = str(entry["entry_sha256"])
                except (KeyError, ValueError) as exc:
                    raise ValueError(
                        f"{self.path}:{line_no}: unreadable chain entry ({exc})"
                    ) from exc
                self._records[record.sha256] = record
                self._bloom_add(record.sha256)
                if self.max_records is not None and len(self._records) > self.max_records:
                    self._records.pop(next(iter(self._records)))

    def _canonical(self, value: dict[str, Any], what: str, trace_id: str) -> tuple[Any, str]:
        """``value`` as a reload reproduces it, and its JSON bytes (encoded once).

        A JSON round-trip: what we hash is exactly what a reload reproduces, so
        verification is stable across restarts. No ``default=`` coercion:
        non-JSON content is rejected (content_address enforces the same), never
        silently str-ified into repr-dependent addresses. A :class:`Redacted`
        proof made under this store's settings whose content equals its own
        round-trip is kept as the same object, so it stays a proof and is not
        walked again; anything else is replaced by the round-tripped copy.
        """
        try:
            encoded = dumps_sorted(value)
        except (TypeError, ValueError) as exc:
            raise ValueError(
                "evidence payload/extra must be JSON-serializable "
                f"(trace {trace_id!r}): {exc}"
            ) from exc
        loaded = json.loads(encoded)
        if (
            type(value) is Redacted
            and value.proves(self._redact_keys, self._redact_salt)
            and loaded == value
        ):
            return value, encoded
        return loaded, encoded

    async def write(self, record: EvidenceRecord) -> str:
        """Append a record. Each of its payload and ``extra`` is encoded once:
        those bytes are reused for the content address, the chain entry hash and
        the ledger line (re-encoded only if redaction changed the content)."""
        record.payload, payload_json = self._canonical(record.payload, "payload", record.trace_id)
        record.extra, extra_json = self._canonical(record.extra, "extra", record.trace_id)
        before_payload, before_extra = record.payload, record.extra
        # Redact secrets BEFORE the content address and the chain entry are
        # computed, so no credential is ever hashed into the append-only ledger
        # where it could not be deleted (roadmap Fix 1). Shared with the
        # in-memory base so a record addresses identically on either backend;
        # redacted key paths are recorded under ``extra.redactions``.
        self._apply_redaction(record)
        if record.payload != before_payload:
            payload_json = dumps_sorted(record.payload)
        if record.extra != before_extra:
            extra_json = dumps_sorted(record.extra)
        if not record.sha256:
            record.sha256 = EvidenceStore.compute_sha256(
                identity_json(record, payload_json=payload_json, extra_json=extra_json).encode()
            )
        # exact even when the index is a window: never append a record twice
        is_new = not self._in_ledger(record.sha256)
        sha = await super().write(record)
        if is_new:
            doc_json = record_json(record, payload_json=payload_json, extra_json=extra_json)
            tip = dumps_sorted(self._tip)
            # == _entry_sha(doc, tip) and the json.dumps(..., sort_keys=True) line,
            # assembled from the record bytes encoded above
            entry_sha = EvidenceStore.compute_sha256(
                f'{{"prev_entry": {tip}, "record": {doc_json}}}'.encode()
            )
            line = (
                f'{{"entry_sha256": {dumps_sorted(entry_sha)}, '
                f'"prev_entry": {tip}, "record": {doc_json}}}'
            )
            self._append((line + "\n").encode())
            self._tip = entry_sha
            self._bloom_add(record.sha256)
        return sha


#: The only keys a ledger line carries. A line with any other key is not a ledger
#: line: the entry hash covers ``prev_entry`` and ``record`` only, so an extra key
#: would ride along unverified (0.6.2, outside review). Verifiers reject it.
LEDGER_LINE_KEYS = frozenset({"entry_sha256", "prev_entry", "record"})


def _check_line_keys(entry: object) -> None:
    if not isinstance(entry, dict):
        raise ValueError("a ledger line must be a JSON object")
    extra = set(entry) - LEDGER_LINE_KEYS
    if extra:
        raise ValueError(f"unexpected key(s) {sorted(extra)} beside the hashed record")


def verify_chain_file(path: str | Path, region: str | None = None) -> tuple[int, list[str]]:
    """Walk a chain file and check both integrity properties.

    Returns ``(records_verified, problems)`` - an intact chain returns an
    empty problem list. Each problem names the line and what broke, so a
    corrupt or naively-edited ledger is not just detected but located. (See the
    module docstring for the unkeyed-chain threat-model scope.)

    A regional chain (SC7) must start from its region's genesis: ``region``
    names it, or it is the name of the directory holding the ledger
    (``<root>/<region>/ledger.jsonl``). A single-region ledger starts from the
    all-zero genesis, as every ledger before regions did. A line moved in from
    another region's chain breaks this one.

    A ledger cut into segments (:mod:`yukti.core.evidence.segments`) is walked whole:
    every sealed segment, checked against the spine, then the open one. A segment that
    is on neither this disk nor the configured storage is a problem.
    """
    from yukti.core.evidence.segments import SegmentError, ledger_lines

    path = Path(path)
    problems: list[str] = []
    count = 0
    try:
        prev, _ = genesis_for(path, region)
        for where, line in ledger_lines(path):
            if not line.strip():
                continue
            try:
                entry = json.loads(line)
                _check_line_keys(entry)
                doc = entry["record"]
                claimed_entry = str(entry["entry_sha256"])
                claimed_prev = str(entry["prev_entry"])
            except (KeyError, ValueError) as exc:
                problems.append(f"{where}: unreadable ({exc})")
                prev = ""
                continue
            if claimed_prev != prev:
                problems.append(
                    f"{where}: chain broken - prev_entry does not match "
                    f"the previous line's entry hash (deleted/reordered line?)"
                )
            expected_entry = _entry_sha(doc, claimed_prev)
            if claimed_entry != expected_entry:
                problems.append(f"{where}: entry hash mismatch (edited line?)")
            record = record_from_dict(doc)
            expected_address = EvidenceStore.content_address(record)
            if record.sha256 != expected_address:
                problems.append(f"{where}: record content-address mismatch (edited record?)")
            prev = claimed_entry
            count += 1
    except SegmentError as exc:
        problems.append(str(exc))
    return count, problems


def tip_of(path: str | Path, region: str | None = None) -> str:
    """Recompute the chain tip from the ledger's current bytes.

    Chains on *recomputed* entry hashes, not the stored ``entry_sha256`` values, so
    the returned tip reflects what the file actually contains now: any edit to any
    record changes it. This is the value an out-of-band anchor is checked against,
    which is what makes a full re-stitch detectable - a rebuilt ledger yields a
    different tip, and the signature over the original tip no longer matches. Returns
    the genesis value for an absent or empty ledger, and stops at the last chainable
    line if a later line is unreadable (``verify_chain_file`` reports that defect).
    A regional chain is recomputed from its region's genesis (see
    :func:`verify_chain_file`), so its tip commits to the region name too.
    """
    from yukti.core.evidence.segments import ledger_lines

    path = Path(path)
    prev, _ = genesis_for(path, region)
    for _, line in ledger_lines(path):
        if not line.strip():
            continue
        try:
            entry = json.loads(line)
            _check_line_keys(entry)
            doc = entry["record"]
        except (KeyError, ValueError):
            break
        prev = _entry_sha(doc, prev)
    return prev

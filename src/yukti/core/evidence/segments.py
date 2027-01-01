"""One ledger as many files: sealed segments, and a small spine of hashes.

A single file holding every record forever fails in production three ways: a restart
reads it all, one disk holds the only copy, and its records (which may name people)
cannot be kept apart from the proof that they existed. So the ledger is cut::

    ledger.jsonl                 the open segment: new records go here
    ledger.jsonl.seg-000001      sealed: never written again
    ledger.jsonl.spine           one line per sealed segment: hashes and counts only
    ledger.jsonl.stored          where each segment is held in locked storage

The hash chain does not restart at a cut. A segment's first line points at the last
line of the one before, so the tip still commits to every record ever written, and the
spine alone (no record content) proves the order, size and hash of every segment.

Sealed segments are copied to write-once storage (:mod:`.locked_storage`) in the
background, each with its own line of the spine. At least ``keep`` sealed segments stay on
disk, and as many more as a restart reads back; an older one is removed locally only after
the store confirmed its lock, and is fetched back, and checked against the spine, when it
is needed. What has not been sealed yet exists on this disk only: at most
``max_seconds`` of records, plus any upload still waiting.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import threading
import time
from collections.abc import Callable, Iterator
from contextlib import nullcontext, suppress
from dataclasses import dataclass
from pathlib import Path
from typing import Any, TextIO

from yukti.core.evidence.base import EvidenceRecord
from yukti.core.evidence.chain_file import (
    ChainFileEvidenceStore,
    LedgerFlushError,
    record_from_dict,
)
from yukti.core.evidence.locked_storage import LockedStorage, StorageError

SPINE_KEYS = frozenset({
    "v", "n", "from", "to", "records", "bytes", "sha256", "sealed_at", "prev", "entry",
})


class SegmentError(ValueError):
    """The spine and the segments do not agree."""


def spine_path(ledger: Path) -> Path:
    return ledger.with_name(ledger.name + ".spine")


def segment_path(ledger: Path, n: int) -> Path:
    return ledger.with_name(f"{ledger.name}.seg-{n:06d}")


def object_name(line: dict[str, Any]) -> str:
    return f"seg-{line['n']:06d}-{line['sha256']}.jsonl"


def _spine_entry(line: dict[str, Any]) -> str:
    doc = {k: v for k, v in line.items() if k != "entry"}
    return hashlib.sha256(json.dumps(doc, sort_keys=True).encode()).hexdigest()


def read_spine(ledger: str | Path) -> list[dict[str, Any]]:
    """The checked spine: numbered, linked and internally consistent, or an error. A
    half-written last line (a crash while sealing) is not a segment yet."""
    path = spine_path(Path(ledger))
    if not path.exists():
        return []
    out: list[dict[str, Any]] = []
    raw = path.read_text()
    lines = raw.split("\n")[: None if raw.endswith("\n") else -1]
    for n, text in enumerate((x for x in lines if x), start=1):
        try:
            line = json.loads(text)
            ok = set(line) == SPINE_KEYS and line["entry"] == _spine_entry(line)
        except (TypeError, ValueError) as exc:
            raise SegmentError(f"{path}: line {n} is unreadable ({exc})") from exc
        prev = out[-1] if out else None
        if not ok or line["n"] != n:
            raise SegmentError(f"{path}: line {n} was edited, removed or reordered")
        if prev is not None and (line["prev"], line["from"]) != (prev["entry"], prev["to"]):
            raise SegmentError(f"{path}: line {n} does not follow line {n - 1}")
        out.append(line)
    return out


def segment_lines(
    ledger: str | Path, line: dict[str, Any], storage: LockedStorage | None = None
) -> list[str]:
    """A sealed segment's lines, from this disk or else from locked storage, after
    checking them against the spine: same bytes, same count, same place in the chain."""
    path = segment_path(Path(ledger), line["n"])
    body = _on_disk(path, Path(ledger), line)
    if body is None:
        region = Path(ledger).resolve().parent.name
        storage = storage or LockedStorage.from_env(os.environ.get, region)
        if storage is None:
            raise SegmentError(
                f"{path.name} is not on this disk; set YUKTI_LEDGER_STORAGE to read it from storage"
            )
        try:
            body = storage.get(object_name(line))
        except StorageError as exc:
            raise SegmentError(f"{path.name} is not on this disk, and {exc}") from exc
    if hashlib.sha256(body).hexdigest() != line["sha256"]:
        raise SegmentError(f"{path.name}: content differs from what the spine recorded")
    lines = body.decode().splitlines()
    try:
        ends = json.loads(lines[0])["prev_entry"], json.loads(lines[-1])["entry_sha256"]
    except (IndexError, KeyError, ValueError) as exc:
        raise SegmentError(f"{path.name}: unreadable ({exc})") from exc
    if (*ends, len(lines), len(body)) != (line["from"], line["to"], line["records"], line["bytes"]):
        raise SegmentError(f"{path.name}: the spine describes a different segment")
    return lines


def _on_disk(path: Path, ledger: Path, line: dict[str, Any]) -> bytes | None:
    """A segment on this disk. The spine names it a moment before the file gets its name, and
    for as long as a server that died in between stays down."""
    for name in (path, ledger, path):  # again, if it was renamed between the first two
        with suppress(FileNotFoundError):
            if name == path:
                return path.read_bytes()
            if ledger.stat().st_size == line["bytes"]:
                body = ledger.read_bytes()
                if hashlib.sha256(body).hexdigest() == line["sha256"]:
                    return body
    return None


def ledger_lines(ledger: str | Path) -> Iterator[tuple[str, str]]:
    """Every line of the whole ledger, oldest first, as ``(where, text)``. A ledger that
    was never cut is simply its one file. The server may be writing and cutting it meanwhile:
    what was on it when the reading began is all there, once and in order."""
    path, done = Path(ledger), 0
    while True:
        spine = read_spine(path)
        # the spine line is always written before the file gets this name
        ahead = segment_path(path, len(spine) + 1)
        if ahead.exists() and len(read_spine(path)) == len(spine):
            raise SegmentError(f"{ahead.name} is missing from the spine")
        for line in spine[done:]:
            for i, text in enumerate(segment_lines(path, line), start=1):
                yield f"{segment_path(path, line['n']).name} line {i}", text
        done = len(spine)
        try:
            fh = path.open()
        except FileNotFoundError:
            fh = None
        with fh or nullcontext():
            if len(read_spine(path)) > done:
                continue  # cut since: what the open file held is in a segment now
            if fh is None or (spine and _is_segment(fh, spine[-1])):
                return
            for i, text in enumerate(fh, start=1):
                yield f"line {i}", text
            return


def _is_segment(fh: TextIO, line: dict[str, Any]) -> bool:
    """The open file is the last segment, which has not got its name yet."""
    if os.fstat(fh.fileno()).st_size != line["bytes"]:
        return False
    same = bool(hashlib.sha256(fh.buffer.read(line["bytes"])).hexdigest() == line["sha256"])
    fh.seek(0)
    return same


@dataclass(frozen=True)
class SegmentPolicy:
    max_bytes: int = 64 * 1024 * 1024
    max_seconds: float = 60.0
    keep: int | None = None
    """The fewest sealed segments to keep on this disk; ``None`` keeps all of them."""
    storage: LockedStorage | None = None

    def __post_init__(self) -> None:
        if self.max_bytes < 1 or self.max_seconds <= 0:
            raise ValueError("a segment needs a positive size and age limit")
        if self.keep is not None and (self.keep < 1 or self.storage is None):
            raise ValueError("removing old segments needs locked storage, and keeps at least one")

    @classmethod
    def from_env(
        cls, env: Callable[[str], str | None], region: str | None = None
    ) -> SegmentPolicy | None:
        """On when ``YUKTI_LEDGER_SEGMENT_BYTES`` is set."""
        size = (env("YUKTI_LEDGER_SEGMENT_BYTES") or "").strip()
        storage = LockedStorage.from_env(env, region)
        if not size:
            if storage is not None:
                raise ValueError("YUKTI_LEDGER_STORAGE needs YUKTI_LEDGER_SEGMENT_BYTES")
            return None
        keep = (env("YUKTI_LEDGER_KEEP_SEGMENTS") or "").strip()
        return cls(int(size), float(env("YUKTI_LEDGER_SEGMENT_SECONDS") or 60.0),
                   int(keep) if keep else None, storage)


class SegmentedEvidenceStore(ChainFileEvidenceStore):
    """:class:`ChainFileEvidenceStore` that seals its file and starts a new one.

    A repeat of an identical record is recognised within the open segment and the
    in-memory window, not across all history: finding one older than that would mean
    reading every sealed segment on every write."""

    def __init__(self, path: str | Path, *, policy: SegmentPolicy, **kw: Any) -> None:
        self.policy = policy
        self.spine: list[dict[str, Any]] = []
        self.stored: dict[int, dict[str, Any]] = {}
        self.storage_error: str | None = None
        self._hash = hashlib.sha256()
        self._size = self._lines = 0
        self._opened_at = time.monotonic()
        self._wake = threading.Event()
        self._stop = False
        self._shipper: threading.Thread | None = None
        super().__init__(path, exclusive=True, **kw)
        if policy.storage is not None:
            self._shipper = threading.Thread(target=self._ship, daemon=True, name="ledger-storage")
            self._shipper.start()

    # -- opening ------------------------------------------------------------------------
    def _load(self) -> None:
        self._finish_seal()
        if self.spine and self.spine[0]["from"] != self._genesis:
            raise ValueError(f"{self.path}: the spine belongs to another region's ledger")
        self.stored = self._read_stored()
        if self.spine:
            self._tip = self._genesis = self.spine[-1]["to"]
        # restart reads the recent window, not the history: whole segments, newest first,
        # until the window is full
        want = self.max_records if self.max_records is not None else float("inf")
        want -= self._count_open()
        tail: list[dict[str, Any]] = []
        for line in reversed(self.spine):
            if want <= 0:
                break
            tail.insert(0, line)
            want -= line["records"]
        for line in tail:
            for text in segment_lines(self.path, line, self.policy.storage):
                record = record_from_dict(json.loads(text)["record"])
                self._records[record.sha256] = record
                if self.max_records is not None and len(self._records) > self.max_records:
                    self._records.pop(next(iter(self._records)))
        if self.path.exists():
            self._replay()
            body = self.path.read_bytes()
            self._hash, self._size = hashlib.sha256(body), len(body)
            self._lines = body.count(b"\n")

    def _count_open(self) -> int:
        if not self.path.exists():
            return 0
        with self.path.open("rb") as fh:
            return sum(1 for _ in fh)

    def _finish_seal(self) -> None:
        """Complete a cut that a crash interrupted: the spine line is written first, so
        a segment named there whose file is still the open one only needs its new name."""
        path = spine_path(self.path)
        self.spine = read_spine(self.path)
        if path.exists():
            raw = path.read_bytes()
            whole = raw.rfind(b"\n") + 1
            if whole != len(raw):  # never confirmed, and the segment is still open
                os.truncate(path, whole)
        if not self.spine:
            return
        last = self.spine[-1]
        seg = segment_path(self.path, last["n"])
        if not seg.exists() and self.path.exists():
            body = self.path.read_bytes()
            if hashlib.sha256(body).hexdigest() == last["sha256"]:
                self._release_fd()
                os.rename(self.path, seg)
                self._sync_dir()

    # -- writing ------------------------------------------------------------------------
    def _append(self, data: bytes) -> None:
        if not self._size:
            self._opened_at = time.monotonic()
        super()._append(data)
        self._hash.update(data)
        self._size += len(data)
        self._lines += 1

    async def sync(self) -> None:
        await super().sync()
        self.seal_if_due()

    def seal_if_due(self) -> bool:
        """Cut when the open segment is large or old enough. Called after each flush
        and once a second by the server, so a quiet ledger is sealed too."""
        due = self._size >= self.policy.max_bytes or (
            self._size > 0 and time.monotonic() - self._opened_at >= self.policy.max_seconds
        )
        # a flush in progress holds the file; the next call cuts
        if not due or self._syncing is not None or self._flush_failed or self._closed:
            return False
        self.seal()
        return True

    def seal(self) -> None:
        assert self._fd is not None or self.path.exists()
        fd = self._fd if self._fd is not None else self._open()
        last = self.spine[-1] if self.spine else None
        line: dict[str, Any] = {
            "v": 1, "n": len(self.spine) + 1, "from": self._genesis, "to": self._tip,
            "records": self._lines, "bytes": self._size, "sha256": self._hash.hexdigest(),
            "sealed_at": round(time.time(), 3), "prev": last["entry"] if last else "",
        }
        line["entry"] = _spine_entry(line)
        try:
            os.fsync(fd)
            self._synced = self._written
            self._durable_append(spine_path(self.path), line)
            self._release_fd()
            os.rename(self.path, segment_path(self.path, line["n"]))
            self._sync_dir()
        except OSError as exc:
            self._flush_failed = True
            raise LedgerFlushError(f"{self.path}: could not seal ({exc})") from exc
        self.spine.append(line)
        self._genesis = self._tip
        self._hash, self._size, self._lines = hashlib.sha256(), 0, 0
        self._bloom = bytearray(len(self._bloom))
        self._wake.set()

    def _sync_dir(self) -> None:
        fd = os.open(self.path.parent, os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)

    @staticmethod
    def _durable_append(path: Path, doc: dict[str, Any]) -> None:
        with path.open("ab") as fh:
            fh.write(json.dumps(doc, sort_keys=True).encode() + b"\n")
            fh.flush()
            os.fsync(fh.fileno())

    def _in_ledger(self, sha: str) -> bool:
        return sha in self._records or (self._bloom_maybe(sha) and self._scan_open(sha) is not None)

    # -- reading ------------------------------------------------------------------------
    def _scan_open(self, sha: str) -> EvidenceRecord | None:
        return super()._scan_for(sha) if self.path.exists() else None

    def _scan_for(self, sha: str) -> EvidenceRecord | None:
        """Newest first, over the open segment and then every sealed one."""
        found = self._scan_open(sha)
        needle = f'"sha256": "{sha}"'
        for line in reversed(self.spine):
            if found is not None:
                break
            for text in segment_lines(self.path, line, self.policy.storage):
                if needle in text:
                    record = record_from_dict(json.loads(text)["record"])
                    found = record if record.sha256 == sha else found
        return found

    async def read(self, sha256: str) -> EvidenceRecord | None:
        record = self._records.get(sha256)
        return record if record is not None else await asyncio.to_thread(self._scan_for, sha256)

    def scan(self) -> Iterator[EvidenceRecord]:
        for _, text in ledger_lines(self.path):
            if text.strip():
                yield record_from_dict(json.loads(text)["record"])

    # -- locked storage -----------------------------------------------------------------
    def _stored_path(self) -> Path:
        return self.path.with_name(self.path.name + ".stored")

    def _read_stored(self) -> dict[int, dict[str, Any]]:
        out: dict[int, dict[str, Any]] = {}
        if self._stored_path().exists():
            for text in self._stored_path().read_text().splitlines():
                try:
                    doc = json.loads(text)
                    out[int(doc["n"])] = doc
                except (KeyError, TypeError, ValueError):
                    continue  # a torn line: that segment is simply stored again
        return out

    @property
    def waiting(self) -> int:
        """Sealed segments that locked storage does not hold yet."""
        return sum(line["n"] not in self.stored for line in list(self.spine))

    def _ship(self) -> None:
        delay = 0.0
        while not self._stop:
            self._wake.wait(delay or 5.0)
            self._wake.clear()
            try:
                self.ship_waiting()
                self.storage_error, delay = None, 0.0
            except (OSError, StorageError, SegmentError) as exc:
                self.storage_error = str(exc)
                delay = min(30.0, max(0.5, delay * 2))

    def ship_waiting(self) -> None:
        """Store what is waiting, oldest first; then drop local copies beyond ``keep``."""
        storage = self.policy.storage
        if storage is None:
            return
        for line in list(self.spine):
            if line["n"] in self.stored:
                continue
            body = "\n".join(segment_lines(self.path, line, storage)) + "\n"
            where = storage.put(object_name(line), body.encode())
            # its spine line goes with it: put together in order, the stored lines are the
            # spine, so storage alone can prove order. One line each: the whole spine every
            # time grew with the square of the number of segments and filled the store
            own = json.dumps(line, sort_keys=True) + "\n"
            storage.put(f"spine-{line['n']:06d}-{line['entry']}.jsonl", own.encode())
            doc = {"n": line["n"], **where}
            self._durable_append(self._stored_path(), doc)
            self.stored[line["n"]] = doc
        if self.policy.keep is not None:
            for line in self._not_needed_here(self.policy.keep):
                if line["n"] in self.stored:
                    segment_path(self.path, line["n"]).unlink(missing_ok=True)

    def _not_needed_here(self, keep: int) -> list[dict[str, Any]]:
        """Segments that may leave this disk: older than the last ``keep``, and older than
        what a restart reads back. A copy that had to fetch that from storage could not
        start while storage was away."""
        spine = list(self.spine)
        held, stay = 0, 0
        for line in reversed(spine):
            if stay >= keep and held >= (self.max_records or 0):
                break
            held, stay = held + line["records"], stay + 1
        return spine[: len(spine) - stay]

    def close(self) -> None:
        self._stop = True
        self._wake.set()
        if self._shipper is not None:
            self._shipper.join(5.0)
        super().close()

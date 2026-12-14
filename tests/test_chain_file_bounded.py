"""The durable ledger's in-memory index is bounded; the file is not (criterion SC2).

Before, ChainFileEvidenceStore kept every record in memory forever, and used
that full index to avoid appending a record twice. Now the index is a window
and duplicate detection is exact through a fixed-size bloom filter plus an
exact file scan on a "maybe".
"""

from __future__ import annotations

import asyncio
import gc
import tracemalloc
from pathlib import Path

from yukti.core.evidence.base import EvidenceRecord, EvidenceTier
from yukti.core.evidence.chain_file import ChainFileEvidenceStore, tip_of, verify_chain_file


def _rec(i: int) -> EvidenceRecord:
    return EvidenceRecord(
        sha256="",
        trace_id=f"t{i}",
        tier=EvidenceTier.DISCOVERY,
        payload={"i": i, "note": "x" * 40},
        timestamp=float(i),
    )


def _lines(path: Path) -> int:
    return sum(1 for line in path.read_text().splitlines() if line.strip())


def _write(store: ChainFileEvidenceStore, recs: list[EvidenceRecord]) -> list[str]:
    async def go() -> list[str]:
        return [await store.write(r) for r in recs]

    return asyncio.run(go())


def test_index_is_bounded_and_file_keeps_everything(tmp_path: Path) -> None:
    path = tmp_path / "ledger.jsonl"
    store = ChainFileEvidenceStore(path, max_index=10)
    _write(store, [_rec(i) for i in range(500)])
    assert store.count == 10
    assert _lines(path) == 500
    assert verify_chain_file(path) == (500, [])


def test_evicted_record_is_never_appended_twice(tmp_path: Path) -> None:
    path = tmp_path / "ledger.jsonl"
    store = ChainFileEvidenceStore(path, max_index=10)
    shas = _write(store, [_rec(i) for i in range(100)])
    tip = tip_of(path)
    again = _write(store, [_rec(0), _rec(50)])  # long evicted from the index
    assert again == [shas[0], shas[50]]
    assert _lines(path) == 100 and tip_of(path) == tip


def test_read_falls_back_to_the_file(tmp_path: Path) -> None:
    store = ChainFileEvidenceStore(tmp_path / "ledger.jsonl", max_index=5)
    shas = _write(store, [_rec(i) for i in range(50)])
    rec = asyncio.run(store.read(shas[3]))
    assert rec is not None and rec.payload["i"] == 3
    assert asyncio.run(store.read("f" * 64)) is None


def test_filter_false_positives_never_skip_a_new_record(tmp_path: Path) -> None:
    # an 8-bit filter answers "maybe" for almost everything: every new record
    # must still be found absent by the exact scan and appended
    path = tmp_path / "ledger.jsonl"
    store = ChainFileEvidenceStore(path, max_index=2, bloom_bits=8)
    _write(store, [_rec(i) for i in range(60)])
    assert _lines(path) == 60 and store.file_scans > 0
    assert verify_chain_file(path) == (60, [])


def test_restart_replays_into_a_bounded_index(tmp_path: Path) -> None:
    path = tmp_path / "ledger.jsonl"
    shas = _write(ChainFileEvidenceStore(path), [_rec(i) for i in range(200)])
    reopened = ChainFileEvidenceStore(path, max_index=20)
    assert reopened.count == 20
    _write(reopened, [_rec(7)])  # known from before the restart, not in the window
    assert _lines(path) == 200
    assert asyncio.run(reopened.read(shas[7])) is not None


def test_memory_stops_growing_with_history(tmp_path: Path) -> None:
    """Supporting evidence for SC2 (the runner's figure stays the scoreboard):
    net traced memory after 2,000 further writes stays flat once the window is full."""
    store = ChainFileEvidenceStore(tmp_path / "ledger.jsonl", max_index=100)
    _write(store, [_rec(i) for i in range(1_000)])
    gc.collect()
    tracemalloc.start()
    base = tracemalloc.take_snapshot()
    _write(store, [_rec(i) for i in range(1_000, 3_000)])
    gc.collect()
    grown = sum(s.size_diff for s in tracemalloc.take_snapshot().compare_to(base, "filename"))
    tracemalloc.stop()
    assert grown / 2_000 < 64, f"{grown / 2_000:.1f} bytes per record retained"

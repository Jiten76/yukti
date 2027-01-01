"""One ledger as sealed segments, a spine of hashes, and write-once storage."""

from __future__ import annotations

import asyncio
import itertools
import json
import os
import threading
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from yukti.core.evidence.base import EvidenceRecord, EvidenceTier
from yukti.core.evidence.chain_file import (
    ChainFileEvidenceStore,
    LedgerFlushError,
    tip_of,
    verify_chain_file,
)
from yukti.core.evidence.locked_storage import LockedStorage, StorageError
from yukti.core.evidence.segments import (
    SegmentedEvidenceStore,
    SegmentPolicy,
    ledger_lines,
    read_spine,
    segment_path,
    spine_path,
)


class MemoryStorage(LockedStorage):
    """Stands in for the store; the real one is exercised in the production lab."""

    def __init__(self) -> None:
        super().__init__("http://x", "b", "", "k", "s")
        object.__setattr__(self, "held", {})
        object.__setattr__(self, "down", False)

    def put(self, name: str, body: bytes) -> dict[str, str]:
        if self.down:  # type: ignore[attr-defined]
            raise StorageError("away")
        self.held[name] = body  # type: ignore[attr-defined]
        return {"key": name, "version": "1", "locked_until": "2099-01-01T00:00:00Z"}

    def get(self, name: str) -> bytes:
        if self.down or name not in self.held:  # type: ignore[attr-defined]
            raise StorageError("away")
        return bytes(self.held[name])  # type: ignore[attr-defined]


def _rec(i: int) -> EvidenceRecord:
    return EvidenceRecord("", f"t{i}", EvidenceTier.DISCOVERY, {"i": i, "who": "maria"}, float(i))


def _fill(store: ChainFileEvidenceStore, start: int, n: int) -> None:
    async def go() -> None:
        for i in range(start, start + n):
            await store.write(_rec(i))
            await store.sync()

    asyncio.run(go())


def _open(path: Path, storage: LockedStorage | None = None, **kw: Any) -> SegmentedEvidenceStore:
    policy = SegmentPolicy(max_bytes=2_000, max_seconds=3600, storage=storage, **kw)
    return SegmentedEvidenceStore(path, policy=policy, max_index=20)


@pytest.fixture
def cut(tmp_path: Path) -> Iterator[Path]:
    path = tmp_path / "ledger.jsonl"
    store = _open(path)
    _fill(store, 0, 50)
    store.close()
    assert len(read_spine(path)) > 5
    yield path


def test_cutting_does_not_change_the_chain(tmp_path: Path, cut: Path) -> None:
    whole = tmp_path / "whole.jsonl"
    one = ChainFileEvidenceStore(whole)
    _fill(one, 0, 50)
    assert verify_chain_file(cut) == (50, [])
    assert tip_of(cut) == tip_of(whole)
    assert [t.strip() for _, t in ledger_lines(cut)] == whole.read_text().splitlines()


def test_the_spine_holds_no_record_content(cut: Path) -> None:
    text = spine_path(cut).read_text()
    assert "maria" not in text
    assert "trace" not in text


def test_restart_continues_the_chain_and_reads_only_the_window(cut: Path) -> None:
    for name in (1, 2):  # old segments moved elsewhere: a restart must not need them
        os.rename(segment_path(cut, name), cut.parent / f"moved-{name}")
    store = _open(cut)
    assert len(store._records) == 20
    _fill(store, 50, 30)
    store.close()
    for name in (1, 2):
        os.rename(cut.parent / f"moved-{name}", segment_path(cut, name))
    assert verify_chain_file(cut) == (80, [])


def test_an_old_record_is_still_found(cut: Path) -> None:
    store = _open(cut)
    want = next(r for r in store.scan() if r.payload["i"] == 0)
    assert want.sha256 not in store._records
    found = asyncio.run(store.read(want.sha256))
    assert found is not None
    assert found.payload["i"] == 0
    store.close()


@pytest.mark.parametrize("harm", ["edit", "lose", "swap", "spine_edit", "spine_cut", "spine_drop"])
def test_every_kind_of_tampering_is_found(cut: Path, harm: str) -> None:
    seg, spine = segment_path(cut, 2), spine_path(cut)
    lines = spine.read_text().splitlines(keepends=True)
    if harm == "edit":
        seg.write_text(seg.read_text().replace("maria", "marta"))
    elif harm == "lose":
        os.rename(seg, cut.parent / "gone")
    elif harm == "swap":
        seg.write_bytes(segment_path(cut, 3).read_bytes())
    elif harm == "spine_edit":
        spine.write_text("".join(lines).replace('"records": ', '"records": 1', 1))
    elif harm == "spine_cut":
        spine.write_text("".join(lines[:1] + lines[2:]))
    else:  # the last segment forgotten, its file still there
        spine.write_text("".join(lines[:-1]))
    assert verify_chain_file(cut)[1]


@pytest.mark.parametrize("crash", ["before_rename", "half_spine_line"])
def test_a_crash_while_sealing_loses_nothing(cut: Path, crash: str) -> None:
    sealed = read_spine(cut)
    held = 50
    if crash == "before_rename":  # spine written, file not renamed yet, nothing after it
        cut.unlink(missing_ok=True)
        os.rename(segment_path(cut, len(sealed)), cut)
        held = sum(x["records"] for x in sealed)
    else:
        with spine_path(cut).open("a") as fh:
            fh.write('{"v": 1, "n": ')
    store = _open(cut)
    _fill(store, 100, 5)
    store.close()
    assert verify_chain_file(cut) == (held + 5, [])


def test_only_a_stored_segment_leaves_the_disk(tmp_path: Path, monkeypatch: Any) -> None:
    path, storage = tmp_path / "l.jsonl", MemoryStorage()
    object.__setattr__(storage, "down", True)
    store = _open(path, storage, keep=1)
    _fill(store, 0, 40)
    with pytest.raises(StorageError):
        store.ship_waiting()
    n = len(store.spine)
    assert store.waiting == n
    assert all(segment_path(path, i + 1).exists() for i in range(n))
    object.__setattr__(storage, "down", False)
    store.ship_waiting()
    assert store.waiting == 0
    here = [line for line in store.spine if segment_path(path, line["n"]).exists()]
    assert [line["n"] for line in here] == list(range(n - len(here) + 1, n + 1))
    # the 20 records a restart reads, and not a segment more
    assert sum(line["records"] for line in here[1:]) < 20 <= sum(line["records"] for line in here)
    # the state rebuild reads all history, from storage where it must
    monkeypatch.setattr(LockedStorage, "from_env", classmethod(lambda *a, **k: storage))
    assert len(list(store.scan())) == 40
    store.close()
    assert verify_chain_file(path) == (40, [])
    name = next(k for k in storage.held if k.startswith("seg-000001"))  # type: ignore[attr-defined]
    storage.held[name] = b"{}\n"  # type: ignore[attr-defined]
    assert verify_chain_file(path)[1], "bytes changed in storage are found too"


def test_the_store_grows_with_the_records_not_with_their_square(tmp_path: Path) -> None:
    """Found 2026-12-30: each segment took the whole spine so far with it. In the lab 2,999
    segments with 155 MB of records brought 2,071 MB of spines."""
    path, storage = tmp_path / "l.jsonl", MemoryStorage()
    store = _open(path, storage, keep=1)
    _fill(store, 0, 400)
    store.ship_waiting()
    held: dict[str, bytes] = storage.held  # type: ignore[attr-defined]
    spines = [held[k] for k in sorted(held) if k.startswith("spine-")]
    assert len(spines) == len(store.spine) > 50
    assert max(map(len, spines)) < 2 * min(map(len, spines))
    store.close()
    # storage alone still proves the order: put together, the lines are the spine
    alone = tmp_path / "alone.jsonl"
    spine_path(alone).write_bytes(b"".join(spines))
    assert read_spine(alone) == read_spine(path)


def test_a_restart_does_not_need_the_store(tmp_path: Path) -> None:
    """Found 2026-12-30: with the store away, a copy that was restarted never came back."""
    path, storage = tmp_path / "l.jsonl", MemoryStorage()
    store = _open(path, storage, keep=1)
    _fill(store, 0, 400)
    store.ship_waiting()
    before = list(store._records)
    store.close()
    on_disk = sum(segment_path(path, line["n"]).exists() for line in read_spine(path))
    assert 1 < on_disk < 20, "what a restart reads, and not all of it"
    object.__setattr__(storage, "down", True)
    again = _open(path, storage, keep=1)
    assert list(again._records) == before
    _fill(again, 400, 5)
    again.close()


def test_a_quiet_ledger_is_sealed_by_age(tmp_path: Path) -> None:
    store = SegmentedEvidenceStore(
        tmp_path / "l.jsonl", policy=SegmentPolicy(max_seconds=0.05), max_index=20)
    asyncio.run(store.write(_rec(1)))
    assert not store.seal_if_due()
    time.sleep(0.06)
    assert store.seal_if_due()
    assert not store.seal_if_due(), "an empty segment is never sealed"
    store.close()


def test_settings_that_could_lose_records_are_refused() -> None:
    with pytest.raises(ValueError, match="locked storage"):
        SegmentPolicy(keep=3)
    env = {"YUKTI_LEDGER_STORAGE": "http://m/b"}
    with pytest.raises(ValueError, match="KEY"):
        SegmentPolicy.from_env(env.get)


def test_no_credential_is_printed() -> None:
    assert "hush" not in repr(LockedStorage("http://m", "b", "p", "id", "hush"))


def test_a_running_ledger_can_be_read_at_any_moment(tmp_path: Path) -> None:
    """Found 2026-12-28 by the whole-stack attack (reference-stack, prodlab/whole): records
    were missing from a ledger that was read while the server cut it into segments."""
    path = tmp_path / "l.jsonl"
    written, stop = [0], threading.Event()

    def write() -> None:
        async def run() -> None:
            store = SegmentedEvidenceStore(path, policy=SegmentPolicy(max_bytes=600, max_seconds=3600), max_index=20)
            n = 0
            while not stop.is_set():
                await store.write(_rec(n))
                n += 1
                written[0] = n
                if n % 3 == 0:
                    await store.sync()
            store.close()

        asyncio.run(run())

    writer = threading.Thread(target=write)
    writer.start()
    try:
        end = time.monotonic() + 4
        reads = 0
        while time.monotonic() < end:
            before = written[0]
            entries = [json.loads(text) for _, text in ledger_lines(path)]
            assert len(entries) >= before, "records that were on the ledger are missing"
            for a, b in itertools.pairwise(entries):
                assert b["prev_entry"] == a["entry_sha256"], "a gap, or the same records twice"
            reads += 1
        assert reads > 20 and written[0] > 100
    finally:
        stop.set()
        writer.join()


def test_a_ledger_whose_server_died_while_cutting_can_be_read(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The spine names the segment, and the file does not have its new name yet."""
    path = tmp_path / "l.jsonl"

    async def run() -> None:
        store = SegmentedEvidenceStore(path, policy=SegmentPolicy(max_bytes=600, max_seconds=3600), max_index=20)
        await store.write(_rec(0))
        await store.sync()
        await store.write(_rec(1))

        def die(*a: Any) -> None:
            raise OSError("killed")
        monkeypatch.setattr(os, "rename", die)
        with pytest.raises(LedgerFlushError):
            store.seal()

    asyncio.run(run())
    assert len(list(ledger_lines(path))) == 2


def test_the_first_cut_does_not_hide_where_the_ledger_begins(
    cut: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Asked just before the first cut, the spine is empty; the open file is a later one."""
    from yukti.core.evidence import regional, segments

    real, asked = read_spine, []

    def spine(path: Path) -> list[dict[str, Any]]:
        asked.append(path)
        return [] if len(asked) == 1 else real(path)

    monkeypatch.setattr(segments, "read_spine", spine)
    assert regional._first_prev(cut) == real(cut)[0]["from"]
    assert len(asked) == 2

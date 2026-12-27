"""One ledger as sealed segments, a spine of hashes, and write-once storage."""

from __future__ import annotations

import asyncio
import os
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from yukti.core.evidence.base import EvidenceRecord, EvidenceTier
from yukti.core.evidence.chain_file import ChainFileEvidenceStore, tip_of, verify_chain_file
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
    assert [i + 1 for i in range(n) if segment_path(path, i + 1).exists()] == [n]
    # the state rebuild reads all history, from storage where it must
    monkeypatch.setattr(LockedStorage, "from_env", classmethod(lambda *a, **k: storage))
    assert len(list(store.scan())) == 40
    store.close()
    assert verify_chain_file(path) == (40, [])
    name = next(k for k in storage.held if k.startswith("seg-000001"))  # type: ignore[attr-defined]
    storage.held[name] = b"{}\n"  # type: ignore[attr-defined]
    assert verify_chain_file(path)[1], "bytes changed in storage are found too"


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

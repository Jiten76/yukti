"""The server is killed after it wrote a call down and before it wrote its judgement.

Found 2026-12-28 by tests/generated/late.py: ``yukti replay`` called such a ledger a mismatch,
which is what it says of a ledger that somebody changed."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

import pytest

from tests.production.harness import Node
from yukti.core.evidence.chain_file import ChainFileEvidenceStore
from yukti.serve.replay import replay_ledger


def rewrite(src: Path, dst: Path, leave_out: int) -> None:
    """The same records without one of them, in a chain that verifies."""

    async def run() -> None:
        out = ChainFileEvidenceStore(dst)
        for i, rec in enumerate(ChainFileEvidenceStore(src).scan()):
            if i != leave_out:
                await out.write(rec)
        await out.sync()
        out.close()

    asyncio.run(run())


def decisions(ledger: Path) -> list[int]:
    docs = [json.loads(x)["record"]["payload"] for x in ledger.read_text().splitlines()]
    return [i for i, p in enumerate(docs) if "decision" in p and "policy_context" in p]


@pytest.fixture
def ledger(tmp_path: Path) -> Path:
    n = Node(tmp_path / "a.jsonl", tmp_path / "state.db").start()
    n.declare("agent-0")
    for _ in range(3):
        n.egress(0)
    n.stop()
    return n.ledger


def test_the_last_call_may_be_unfinished_and_is_named(ledger: Path, tmp_path: Path) -> None:
    lines = ledger.read_text().splitlines(keepends=True)
    ledger.write_text("".join(lines[: decisions(ledger)[-1]]))
    report = replay_ledger(ledger)
    assert report.ok and len(report.interrupted) == 1
    # and still after the server is back and has gone on
    n = Node(ledger, tmp_path / "state.db").start()
    n.egress(0)
    n.stop()
    report = replay_ledger(ledger)
    assert report.ok and len(report.interrupted) == 1


def test_a_judgement_that_is_missing_elsewhere_is_a_mismatch(ledger: Path, tmp_path: Path) -> None:
    rewrite(ledger, tmp_path / "less.jsonl", leave_out=decisions(ledger)[1])
    report = replay_ledger(tmp_path / "less.jsonl")
    assert len(report.mismatches) == 1 and not report.interrupted


def test_a_whole_ledger_has_none(ledger: Path) -> None:
    report = replay_ledger(ledger)
    assert report.ok and not report.interrupted

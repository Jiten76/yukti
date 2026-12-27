"""The durable ledger at scale (0.6.6, from the 2026-12-21 reference-stack profile).

1. Restart is bounded: the server applies its evidence window while it loads the
   ledger, not only after. Before 0.6.6 every record was loaded first, so a 455 MB
   ledger needed 1.36 GiB and 59 s to start and could not start at all under a
   512 MiB limit.
2. The window never changes a decision: the same spans, resends included, judged
   with a tiny window and with an unbounded one give the same results and the same
   number of ledger lines.
3. The append descriptor stays open, but every record is on disk (handed to the OS)
   before ``write`` returns, lands at the end of the file even if the file grew
   elsewhere, and the chain still verifies.
"""

from __future__ import annotations

import asyncio
import uuid
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from fastapi.testclient import TestClient

from tests.test_serve_dataflow import _export, _span
from yukti.core.evidence.base import EvidenceRecord, EvidenceTier
from yukti.core.evidence.chain_file import ChainFileEvidenceStore, tip_of, verify_chain_file
from yukti.serve.api import RegionConfig, StateLimits, _regional_evidence, create_app

TIER = EvidenceTier.DISCOVERY
TOKEN = "tok-ledger"
AUTH = {"Authorization": f"Bearer {TOKEN}"}
OPERATORS = {"op-token": "risk-operator"}
OP = {"Authorization": "Bearer op-token"}
ENVELOPE = {
    "agent": "analyst-agent",
    "task": "t",
    "target_allowlist": ["warehouse"],
    "capability_grant": ["query"],
}


def _app(monkeypatch: pytest.MonkeyPatch, ledger: Path, window: int) -> Any:
    monkeypatch.setenv("YUKTI_MODE", "dataflow")
    monkeypatch.setenv("YUKTI_EVIDENCE_PATH", str(ledger))
    return create_app(
        run_simulator=False,
        operator_principals=OPERATORS,
        ingest_principals={TOKEN: "analyst-agent"},
        state_limits=StateLimits(evidence_window=window),
        clock=lambda: 1_797_854_400.0,
    )


def _spans(n: int) -> list[dict[str, Any]]:
    """In-scope reads, out-of-scope targets, labelled data, and exact resends."""
    out: list[dict[str, Any]] = []
    for i in range(n):
        attrs: dict[str, Any] = {
            "gen_ai.agent.name": "analyst-agent",
            "action": "tool_call",
            "capability": "query",
            "target": "warehouse" if i % 4 else "exfil.example.com",
        }
        if i % 7 == 0:
            attrs["data_labels"] = ["pii.customer_records"]
        out.append(_span(f"run-{i // 10}", f"{i:016x}", attrs))
    return out + out[:15]  # resends: judged as duplicates, never appended twice


def _judge_all(monkeypatch: pytest.MonkeyPatch, ledger: Path, window: int) -> list[Any]:
    app = _app(monkeypatch, ledger, window)
    results: list[Any] = []
    with TestClient(app) as c:
        assert c.post("/v1/envelopes", headers=OP, json=ENVELOPE).status_code < 300
        for span in _spans(120):
            r = c.post("/v1/traces", json=_export(span), headers=AUTH)
            assert r.status_code == 200
            results.extend(
                {k: v for k, v in e.items() if k in ("decision", "patterns", "reason", "duplicate")}
                for e in r.json()["results"]
            )
        assert len(app.state.runtime.evidence._records) <= window
    return results


def test_window_never_changes_a_decision(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    small = _judge_all(monkeypatch, tmp_path / "small.jsonl", window=5)
    big = _judge_all(monkeypatch, tmp_path / "big.jsonl", window=1_000_000)
    assert small == big
    assert {r["decision"] for r in small} >= {"ALLOW"}
    assert len(set(map(str, small))) > 1  # not one repeated answer
    lines = [p.read_text().count("\n") for p in (tmp_path / "small.jsonl", tmp_path / "big.jsonl")]
    assert lines[0] == lines[1] > 0
    for p in (tmp_path / "small.jsonl", tmp_path / "big.jsonl"):
        assert verify_chain_file(p)[1] == []


def test_restart_loads_only_the_window(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    ledger = tmp_path / "ledger.jsonl"
    _judge_all(monkeypatch, ledger, window=1_000_000)
    lines_before = ledger.read_text().count("\n")
    assert lines_before > 300
    tip_before = tip_of(ledger)

    app = _app(monkeypatch, ledger, window=25)
    with TestClient(app):
        store = app.state.runtime.evidence
        assert isinstance(store, ChainFileEvidenceStore)
        # bounded from the load itself, before any write trims it
        assert len(store._records) <= 25
        assert store._tip == tip_before
    assert ledger.read_text().count("\n") >= lines_before  # the file is never capped
    assert verify_chain_file(ledger)[1] == []


def test_regional_ledgers_load_bounded(tmp_path: Path) -> None:
    region_dir = tmp_path / "regions"
    config = RegionConfig(principal_regions={}, default="eu", evidence_dir=region_dir)
    first = SimpleNamespace(evidence=None)
    _regional_evidence(first, config, "eu", StateLimits(evidence_window=10_000))
    for i in range(60):
        asyncio.run(first.evidence.write(_record(i)))
    first.evidence.close()  # one writer at a time: the first server has stopped
    second = SimpleNamespace(evidence=None)
    _regional_evidence(second, config, "eu", StateLimits(evidence_window=7))
    assert len(second.evidence._records) <= 7
    assert verify_chain_file(config.ledger("eu"), region="eu")[1] == []


def _record(i: int) -> EvidenceRecord:
    return EvidenceRecord(
        sha256="",
        trace_id=f"t-{i}",
        tier=TIER,
        payload={"i": i, "nonce": uuid.uuid4().hex},
        timestamp=float(i),
    )


def test_append_is_on_disk_before_write_returns(tmp_path: Path) -> None:
    path = tmp_path / "ledger.jsonl"
    store = ChainFileEvidenceStore(path)
    asyncio.run(store.write(_record(1)))
    assert path.read_text().count("\n") == 1  # visible to another reader at once
    asyncio.run(store.write(_record(2)))
    assert path.read_text().count("\n") == 2
    assert verify_chain_file(path)[1] == []


def test_append_lands_at_end_and_survives_reopen(tmp_path: Path) -> None:
    path = tmp_path / "ledger.jsonl"
    store = ChainFileEvidenceStore(path)
    asyncio.run(store.write(_record(1)))
    with path.open("a") as other:  # the file grows elsewhere: O_APPEND still lands last
        other.write("\n")
    asyncio.run(store.write(_record(2)))
    assert path.read_text().splitlines()[-1].startswith('{"entry_sha256"')
    store.close()
    asyncio.run(store.write(_record(3)))  # reopens on the next write
    store.close()
    store.close()  # idempotent
    assert path.read_text().count("entry_sha256") == 3

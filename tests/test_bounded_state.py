"""Bounded state (review criteria SC2, SC9): an endless run must not grow memory
with history, and a looping violation must not flood the human queue.

Every per-span structure the served engine keeps (evidence window, finished
flows, seen span ids, principal read taint, resolved work items) is capped; a PENDING work
item is never evicted, so repeats coalesce into one item instead.
"""

from __future__ import annotations

import asyncio
import uuid
from typing import Any

import pytest
from fastapi.testclient import TestClient

from tests.test_serve_dataflow import _export, _span
from yukti.core.hitl.base import Intervention, InterventionType, Priority
from yukti.core.hitl.in_memory import InMemoryHITLBackend
from yukti.serve.api import StateLimits, create_app

OPERATORS = {"op-token": "risk-operator"}
OPERATOR_HEADERS = {"Authorization": "Bearer op-token"}


TOKEN = "tok-bounded"
AUTH = {"Authorization": f"Bearer {TOKEN}"}
ENVELOPE = {
    "agent": "analyst-agent",
    "task": "t",
    "target_allowlist": ["warehouse"],
    "capability_grant": ["query"],
}
CAP = 1_000
LIMITS = StateLimits(
    evidence_window=CAP,
    terminal_flows=CAP,
    seen_spans=CAP,
    taint_principals=CAP,
    resolved_interventions=CAP,
    pending_per_principal=CAP,
    spans_per_export=600,
)


def _span_for(run: str, target: str = "warehouse", labels: bool = False) -> dict[str, Any]:
    attrs: dict[str, Any] = {
        "gen_ai.agent.name": "analyst-agent",
        "action": "tool_call",
        "target": target,
        "capability": "query",
    }
    if labels:
        attrs["data_labels"] = ["pii.customer_records"]
    return _span(run, uuid.uuid4().hex[:16], attrs)


def test_serve_memory_bounded_under_endless_run(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("YUKTI_MODE", "dataflow")
    monkeypatch.delenv("YUKTI_EVIDENCE_PATH", raising=False)
    app = create_app(
        run_simulator=False,
        operator_principals=OPERATORS,
        ingest_principals={TOKEN: "analyst-agent"},
        state_limits=LIMITS,
    )
    with TestClient(app) as c:
        c.post("/v1/envelopes", headers=OPERATOR_HEADERS, json=ENVELOPE)
        for batch in range(40):  # 20,000 spans; every 4th batch is a fresh run
            run = f"run-{batch // 4}"
            spans = [_span_for(run, labels=(i % 50 == 0)) for i in range(500)]
            r = c.post("/v1/traces", json=_export(*spans), headers=AUTH)
            assert r.status_code == 200
        rt = app.state.runtime
        assert len(rt.evidence._records) <= CAP
        assert len(rt.flows._flows) <= CAP + len(asyncio.run(rt.flows.list_active()))
        assert len(app.state.seen_spans) <= CAP
        assert len(app.state.taint) <= CAP
        assert len(rt.hitl._resolved) <= CAP


def test_durable_ledger_index_is_bounded_file_is_complete(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Any
) -> None:
    from yukti.core.evidence.chain_file import ChainFileEvidenceStore, verify_chain_file

    ledger = tmp_path / "ledger.jsonl"
    monkeypatch.setenv("YUKTI_MODE", "dataflow")
    monkeypatch.setenv("YUKTI_EVIDENCE_PATH", str(ledger))
    small = StateLimits(evidence_window=50, spans_per_export=600)
    app = create_app(
        run_simulator=False,
        operator_principals=OPERATORS,
        ingest_principals={TOKEN: "analyst-agent"},
        state_limits=small,
    )
    with TestClient(app) as c:
        c.post("/v1/envelopes", headers=OPERATOR_HEADERS, json=ENVELOPE)
        for batch in range(4):
            spans = [_span_for(f"run-{batch}") for _ in range(100)]
            assert c.post("/v1/traces", json=_export(*spans), headers=AUTH).status_code == 200
        store = app.state.runtime.evidence
        assert isinstance(store, ChainFileEvidenceStore)
        assert store.count <= 50
    count, problems = verify_chain_file(ledger)
    assert problems == [] and count > 400  # every record is on disk


def test_oversized_export_is_rejected(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("YUKTI_MODE", "dataflow")
    app = create_app(
        run_simulator=False,
        operator_principals=OPERATORS,
        ingest_principals={TOKEN: "analyst-agent"},
        state_limits=LIMITS,
    )
    with TestClient(app) as c:
        spans = [_span_for("big") for _ in range(601)]
        r = c.post("/v1/traces", json=_export(*spans), headers=AUTH)
    assert r.status_code == 413


def test_repeated_gate_coalesces_into_one_work_item(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("YUKTI_MODE", "dataflow")
    app = create_app(run_simulator=False, operator_principals=OPERATORS, ingest_principals={TOKEN: "analyst-agent"})
    with TestClient(app) as c:
        c.post("/v1/envelopes", headers=OPERATOR_HEADERS, json=ENVELOPE)
        spans = [_span_for("loop", target="payroll-db") for _ in range(200)]
        body = c.post("/v1/traces", json=_export(*spans), headers=AUTH).json()
        rt = app.state.runtime
        pending = list(rt.hitl._pending.values())
    assert set(body["decisions"]) <= {"GATE", "DENY"}
    assert len(pending) == 1
    assert pending[0].extra["coalesced_count"] == 200


def _iv(i: int, agent: str, patterns: list[str]) -> Intervention:
    return Intervention(
        intervention_id=f"iv-{i}",
        flow_id=f"f-{i}",
        intervention_type=InterventionType.APPROVAL,
        priority=Priority.HIGH,
        payload={"agent": agent, "decision": "GATE", "patterns": patterns},
        created_at=float(i),
        sla_deadline=float(i) + 3600,
    )


def test_pending_is_never_evicted_and_saturation_is_one_critical_item() -> None:
    hitl = InMemoryHITLBackend(coalesce=True, max_pending_per_principal=5, max_resolved=3)
    for i in range(50):  # 50 distinct patterns for one principal
        asyncio.run(hitl.enqueue(_iv(i, "agent-x", [f"p{i}"])))
    pending = asyncio.run(hitl.list_pending())
    saturated = [p for p in pending if p.payload["patterns"] == ["queue_saturated"]]
    assert len(pending) == 6 and len(saturated) == 1
    assert saturated[0].priority == Priority.CRITICAL
    assert saturated[0].extra["coalesced_count"] == 46  # 45 folded + the item itself
    # a folded id still resolves to the item that holds it
    folded = asyncio.run(hitl.get("iv-40"))
    assert folded is not None and folded.intervention_id == saturated[0].intervention_id
    for p in pending[:5]:
        asyncio.run(hitl.resolve(p.intervention_id, {"ok": True}, "human"))
    assert hitl.resolved_count == 3


def test_coalescing_is_off_by_default_for_library_use() -> None:
    hitl = InMemoryHITLBackend()
    for i in range(3):
        asyncio.run(hitl.enqueue(_iv(i, "a", ["same"])))
    assert hitl.pending_count == 3

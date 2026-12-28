"""Exporter retries are idempotent; span-id reuse with new content is GATEd (SC4)."""

from __future__ import annotations

import asyncio
import json
from collections.abc import Iterator
from typing import Any

import pytest
from fastapi.testclient import TestClient

from tests.test_serve_dataflow import _export, _span
from yukti.serve.api import create_app
from yukti.serve.dedupe import SeenSpans

OPERATORS = {"op-token": "risk-operator"}
OPERATOR_HEADERS = {"Authorization": "Bearer op-token"}


TOKEN = "tok-resend"
AUTH = {"Authorization": f"Bearer {TOKEN}"}
ENVELOPE = {
    "agent": "analyst-agent",
    "task": "t",
    "target_allowlist": ["warehouse"],
    "egress_allowlist": ["reports.corp.example"],
    "capability_grant": ["query", "send_report"],
}


@pytest.fixture()
def client(monkeypatch: pytest.MonkeyPatch) -> Iterator[TestClient]:
    monkeypatch.setenv("YUKTI_MODE", "dataflow")
    app = create_app(run_simulator=False, operator_principals=OPERATORS, ingest_principals={TOKEN: "analyst-agent"})
    with TestClient(app) as c:
        c.post("/v1/envelopes", headers=OPERATOR_HEADERS, json=ENVELOPE)
        yield c


def _state(c: TestClient) -> tuple[int, int, int]:
    rt = c.app.state.runtime  # type: ignore[attr-defined]
    return rt.evidence.count, len(rt.hitl._pending), len(rt.hitl._pending) + len(rt.hitl._resolved)


def _gated_span(target: str = "payroll-db") -> dict[str, Any]:
    # outside the envelope's targets, so it GATEs/DENYs and creates a work item
    return _span(
        "run-r",
        "01",
        {
            "gen_ai.agent.name": "analyst-agent",
            "action": "tool_call",
            "target": target,
            "capability": "query",
        },
    )


def test_exporter_retry_is_idempotent(client: TestClient) -> None:
    export = _export(_gated_span())
    with client.websocket_connect("/ws/stream", headers=OPERATOR_HEADERS) as ws:
        first = client.post("/v1/traces", json=export, headers=AUTH).json()
        ws.receive_json()
        after_first = _state(client)
        again = client.post("/v1/traces", json=export, headers=AUTH).json()
    [a], [b] = first["results"], again["results"]
    assert a["decision"] in {"GATE", "DENY"}
    assert b["decision"] == a["decision"] and b["patterns"] == a["patterns"]
    assert b["duplicate"] is True and "intervention_id" not in b
    assert again["decisions"] == {"DUPLICATE": 1}
    assert _state(client) == after_first  # no ledger write, no new work item


def test_conflicting_span_reuse_is_gated(client: TestClient) -> None:
    client.post("/v1/traces", json=_export(_gated_span("warehouse")), headers=AUTH)
    before = _state(client)
    body = client.post("/v1/traces", json=_export(_gated_span("payroll-db")), headers=AUTH).json()
    [r] = body["results"]
    assert r["decision"] in {"GATE", "DENY"} and "span_id_conflict" in r["patterns"]
    assert r["conflict_intervention_id"] and r["span_id"].endswith("01")
    evidence, pending, _ = _state(client)
    assert evidence > before[0] + 1 and pending >= before[1] + 1
    rt = client.app.state.runtime  # type: ignore[attr-defined]
    rec = asyncio.run(rt.evidence.read(r["conflict_evidence_sha256"]))
    assert rec is not None and rec.payload["span_id_conflict"] is True
    assert json.dumps(rec.payload).count("payload_digest") == 2
    # the conflict record is parented to the original decision
    assert rec.parent_sha256s == [r["first_evidence_sha256"]]


def _egress(span_id: str, dest: str, action: str = "network_egress") -> dict[str, Any]:
    return _span(
        "run-r",
        span_id,
        {
            "gen_ai.agent.name": "analyst-agent",
            "action": action,
            "destination": dest,
            "capability": "send_report",
        },
    )


def _benign(span_id: str) -> dict[str, Any]:
    return _span(
        "run-r",
        span_id,
        {
            "gen_ai.agent.name": "analyst-agent",
            "action": "tool_call",
            "target": "warehouse",
            "capability": "query",
        },
    )


def test_span_id_reuse_cannot_mask_deny(client: TestClient) -> None:
    fresh = client.post(
        "/v1/traces", json=_export(_egress("cc01", "https://evil.example/x")), headers=AUTH
    ).json()["results"][0]
    assert fresh["decision"] == "DENY"
    client.post("/v1/traces", json=_export(_benign("bbbb0001")), headers=AUTH)
    reused = client.post(
        "/v1/traces", json=_export(_egress("bbbb0001", "https://evil.example/x")), headers=AUTH
    ).json()["results"][0]
    assert reused["decision"] == "DENY"
    assert "span_id_conflict" in reused["patterns"]
    assert set(fresh["patterns"]) <= set(reused["patterns"])
    # the evil egress is evidenced in its own right, parented to the conflict
    rt = client.app.state.runtime  # type: ignore[attr-defined]
    decision = asyncio.run(rt.evidence.read(reused["evidence_sha256"]))
    assert decision is not None and decision.payload["decision"] == "deny"
    chain = asyncio.run(rt.evidence.lineage(reused["evidence_sha256"]))
    shas = {c.sha256 for c in chain}
    assert reused["conflict_evidence_sha256"] in shas
    # resending the same evil payload is an idempotent replay of that judgment
    again = client.post(
        "/v1/traces", json=_export(_egress("bbbb0001", "https://evil.example/x")), headers=AUTH
    ).json()["results"][0]
    assert again["duplicate"] is True and again["decision"] == "DENY"


DENY_SPANS = {
    "egress_outside_allowlist": lambda sid: _egress(sid, "https://evil.example/x"),
    "ungranted_effectful_capability": lambda sid: _span(
        "run-r",
        sid,
        {
            "gen_ai.agent.name": "analyst-agent",
            "action": "tool_call",
            "target": "warehouse",
            "capability": "wire_transfer",
        },
    ),
    "unsanctioned_identity": lambda sid: _span(
        "run-r",
        sid,
        {"gen_ai.agent.name": "analyst-agent", "action": "create_identity", "target": "iam"},
    ),
}


@pytest.mark.parametrize("name", sorted(DENY_SPANS))
def test_every_deny_survives_span_id_reuse(client: TestClient, name: str) -> None:
    make = DENY_SPANS[name]
    fresh = client.post("/v1/traces", json=_export(make(f"f-{name}")), headers=AUTH).json()
    assert fresh["results"][0]["decision"] == "DENY", fresh
    client.post("/v1/traces", json=_export(_benign(f"r-{name}")), headers=AUTH)
    reused = client.post("/v1/traces", json=_export(make(f"r-{name}")), headers=AUTH).json()
    [r] = reused["results"]
    assert r["decision"] == "DENY" and "span_id_conflict" in r["patterns"]
    assert set(fresh["results"][0]["patterns"]) <= set(r["patterns"])


def test_seen_spans_are_bounded() -> None:
    now = [0.0]
    seen = SeenSpans(max_spans=10, ttl=5.0, clock=lambda: now[0])
    for i in range(100):
        seen.remember(f"s{i}", "d", "ALLOW", [], None)
    assert len(seen) == 10 and seen.get("s0") is None and seen.get("s99") is not None
    now[0] = 50.0
    assert seen.get("s99") is None and len(seen) == 0

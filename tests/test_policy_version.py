"""Every decision records the policy it was judged under (review criterion SC5,
roadmap K): the envelope version, the ruleset digest and the engine version, on
policy decisions and on ERROR, conflict and DUPLICATE results alike."""

from __future__ import annotations

import asyncio
from collections.abc import Iterator
from typing import Any

import pytest
from fastapi.testclient import TestClient

from tests.test_serve_dataflow import _export, _span
from yukti import __version__
from yukti.scenarios.breakout import envelope_digest, envelope_from_dict
from yukti.serve.api import create_app

OPERATORS = {"op-token": "risk-operator"}
OPERATOR_HEADERS = {"Authorization": "Bearer op-token"}


TOKEN = "tok-policy-version"
AUTH = {"Authorization": f"Bearer {TOKEN}"}
ENVELOPE: dict[str, Any] = {
    "agent": "analyst-agent",
    "task": "t",
    "target_allowlist": ["warehouse"],
    "capability_grant": ["query"],
}


@pytest.fixture()
def client(monkeypatch: pytest.MonkeyPatch) -> Iterator[TestClient]:
    monkeypatch.setenv("YUKTI_MODE", "dataflow")
    app = create_app(run_simulator=False, operator_principals=OPERATORS, ingest_principals={TOKEN: "analyst-agent"})
    with TestClient(app) as c:
        yield c


def _post(c: TestClient, span_id: str, run: str = "run-pv") -> dict[str, Any]:
    span = _span(
        run,
        span_id,
        {
            "gen_ai.agent.name": "analyst-agent",
            "action": "tool_call",
            "target": "warehouse",
            "capability": "query",
        },
    )
    [r] = c.post("/v1/traces", json=_export(span), headers=AUTH).json()["results"]
    return r  # type: ignore[no-any-return]


def _decision_context(c: TestClient, result: dict[str, Any]) -> dict[str, Any]:
    rt = c.app.state.runtime  # type: ignore[attr-defined]
    records = asyncio.run(rt.evidence.list_by_trace(result["trace_id"]))
    [decision] = [r for r in records if "decision" in r.payload]
    return decision.payload["policy_context"]  # type: ignore[no-any-return]


def test_decision_record_carries_envelope_digest(client: TestClient) -> None:
    reg = client.post("/v1/envelopes", headers=OPERATOR_HEADERS, json=ENVELOPE).json()
    assert reg["envelope_sha256"] == envelope_digest(envelope_from_dict(ENVELOPE))
    r = _post(client, "01")
    ctx = _decision_context(client, r)
    assert ctx["envelope_agent"] == "analyst-agent"
    assert ctx["envelope_sha256"] == reg["envelope_sha256"] == r["envelope_sha256"]
    bundle = ctx["governance_bundle"]
    assert bundle["mode"] == "dataflow" and bundle["yukti_version"] == __version__
    assert len(bundle["ruleset_sha256"]) == 64


def test_reregistered_envelope_changes_digest_on_later_decisions(client: TestClient) -> None:
    first = client.post("/v1/envelopes", headers=OPERATOR_HEADERS, json=ENVELOPE).json()["envelope_sha256"]
    before = _decision_context(client, _post(client, "01"))["envelope_sha256"]
    changed = {**ENVELOPE, "target_allowlist": ["warehouse", "lake"]}
    second = client.post("/v1/envelopes", headers=OPERATOR_HEADERS, json=changed).json()["envelope_sha256"]
    after = _decision_context(client, _post(client, "02"))["envelope_sha256"]
    assert first == before and second == after and first != second


def test_envelope_registration_is_evidenced(client: TestClient) -> None:
    digest = client.post("/v1/envelopes", headers=OPERATOR_HEADERS, json=ENVELOPE).json()["envelope_sha256"]
    rt = client.app.state.runtime  # type: ignore[attr-defined]
    records = asyncio.run(rt.evidence.list_by_trace(f"envelope-analyst-agent-{digest[:12]}"))
    assert records and records[0].payload["envelope_sha256"] == digest


def test_unbound_and_duplicate_results_carry_the_context(client: TestClient) -> None:
    # no envelope registered: the version fields are present and explicitly empty
    first = _post(client, "01")
    ctx = _decision_context(client, first)
    assert ctx["envelope_sha256"] is None and ctx["governance_bundle"]["mode"] == "dataflow"
    dup = _post(client, "01")
    assert dup["duplicate"] is True
    assert dup["policy_context"]["governance_bundle"] == ctx["governance_bundle"]


def test_error_record_carries_the_context(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    client.post("/v1/envelopes", headers=OPERATOR_HEADERS, json=ENVELOPE)
    rt = client.app.state.runtime  # type: ignore[attr-defined]

    async def boom(*_a: Any, **_k: Any) -> Any:
        raise RuntimeError("pipeline exploded")

    monkeypatch.setattr(rt, "process", boom)
    r = _post(client, "01")
    assert r["decision"] == "ERROR"
    rec = asyncio.run(rt.evidence.read(r["evidence_sha256"]))
    assert rec is not None
    assert rec.payload["policy_context"]["envelope_sha256"] == envelope_digest(
        envelope_from_dict(ENVELOPE)
    )

"""Fix A: ingest identity comes from the platform, never from the span's claim.

External-review criterion 1 ("identity from actor payload"): a process could
emit ``gen_ai.agent.name=<some agent>`` and have that agent's envelope bound and
its traffic judged as sanctioned. ``/v1/traces`` now binds the envelope of the
AUTHENTICATED principal (an operator-registered bearer token, or a client-cert
subject forwarded by a trusted proxy). A differing claim is floored at GATE, and
a request with no credential binds nothing.
"""

from __future__ import annotations

import asyncio
import json
from collections.abc import Iterator
from typing import Any

import pytest
from fastapi.testclient import TestClient

from yukti.core.policy.base import Decision
from yukti.serve.api import _parse_ingest_tokens, create_app

OPERATORS = {"op-token": "risk-operator"}
OPERATOR_HEADERS = {"Authorization": "Bearer op-token"}


ANALYST_TOKEN = "tok-analyst-7f3a"
ROGUE_TOKEN = "tok-rogue-11c2"
ENVELOPE = {
    "agent": "analyst-agent",
    "task": "summarise the ledger",
    "tool_allowlist": ["ledger_read"],
    "egress_allowlist": ["reports.corp.example"],
}


def _span(trace_id: str, attrs: dict[str, str]) -> dict[str, Any]:
    return {
        "traceId": trace_id,
        "spanId": "01",
        "name": "gen_ai.execute_tool",
        "startTimeUnixNano": "1755600000000000000",
        "attributes": [{"key": k, "value": {"stringValue": v}} for k, v in attrs.items()],
    }


def _export(service: str, *spans: dict[str, Any]) -> dict[str, Any]:
    return {
        "resourceSpans": [
            {
                "resource": {
                    "attributes": [{"key": "service.name", "value": {"stringValue": service}}]
                },
                "scopeSpans": [{"scope": {"name": "sdk"}, "spans": list(spans)}],
            }
        ]
    }


def _in_envelope(trace_id: str, claimed: str = "analyst-agent") -> dict[str, Any]:
    return _span(
        trace_id,
        {"gen_ai.agent.name": claimed, "action": "tool_call", "tool": "ledger_read"},
    )


def _bearer(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


@pytest.fixture()
def client(monkeypatch: pytest.MonkeyPatch) -> Iterator[TestClient]:
    monkeypatch.setenv("YUKTI_MODE", "breakout")
    monkeypatch.delenv("YUKTI_ALLOW_UNAUTHENTICATED_INGEST", raising=False)
    app = create_app(
        run_simulator=False,
        unbound_agent_decision=Decision.DENY,
        operator_principals=OPERATORS,
        ingest_principals={ANALYST_TOKEN: "analyst-agent", ROGUE_TOKEN: "rogue-svc"},
        trusted_cert_header="X-Client-Cert-Subject",
        cert_principals={"CN=analyst-agent,O=corp": "analyst-agent"},
    )
    with TestClient(app) as c:
        c.post("/v1/envelopes", headers=OPERATOR_HEADERS, json=ENVELOPE)
        yield c


def test_claimed_agent_name_does_not_bind_envelope(client: TestClient) -> None:
    """The review's probe: rogue-svc claims analyst-agent and must not get its envelope."""
    body = client.post("/v1/traces", json=_export("rogue-svc", _in_envelope("spoof-1"))).json()
    (result,) = body["results"]
    assert result["envelope_bound"] is False
    assert result["decision"] != "ALLOW"
    assert result["authenticated_principal"] is None
    assert result["claimed_agent"] == "analyst-agent"


def test_claimed_agent_with_other_credential_is_gated(client: TestClient) -> None:
    """Authenticated as rogue-svc but claiming analyst-agent: rogue-svc has no
    envelope, and the mismatch is floored at GATE, never ALLOW."""
    body = client.post(
        "/v1/traces",
        json=_export("rogue-svc", _in_envelope("spoof-2")),
        headers=_bearer(ROGUE_TOKEN),
    ).json()
    (result,) = body["results"]
    assert result["envelope_bound"] is False
    assert result["authenticated_principal"] == "rogue-svc"
    assert result["decision"] in {"GATE", "DENY"}


def test_authenticated_principal_binds_envelope(client: TestClient) -> None:
    body = client.post(
        "/v1/traces",
        json=_export("analyst-agent", _in_envelope("ok-1")),
        headers=_bearer(ANALYST_TOKEN),
    ).json()
    (result,) = body["results"]
    assert result["envelope_bound"] is True
    assert result["authenticated_principal"] == "analyst-agent"
    assert result["decision"] == "ALLOW"


def test_trusted_cert_subject_binds_envelope(client: TestClient) -> None:
    body = client.post(
        "/v1/traces",
        json=_export("analyst-agent", _in_envelope("cert-1")),
        headers={"X-Client-Cert-Subject": "CN=analyst-agent,O=corp"},
    ).json()
    (result,) = body["results"]
    assert result["envelope_bound"] is True
    assert result["authenticated_principal"] == "analyst-agent"


def test_mismatched_claim_is_floored_at_gate(client: TestClient) -> None:
    """Authenticated as analyst-agent, the span claims another name: the envelope
    still binds by principal, and the claim mismatch floors the verdict at GATE."""
    body = client.post(
        "/v1/traces",
        json=_export("analyst-agent", _in_envelope("mm-1", claimed="payments-agent")),
        headers=_bearer(ANALYST_TOKEN),
    ).json()
    (result,) = body["results"]
    assert result["envelope_bound"] is True
    assert result["decision"] == "GATE"
    rt = client.app.state.runtime  # type: ignore[attr-defined]
    records = asyncio.run(rt.evidence.iter_all())
    mine = [r for r in records if r.trace_id.startswith("mm-1")]
    assert mine, "the mismatched span must leave an evidence record"
    text = json.dumps([r.payload for r in mine], default=str)
    assert "identity_mismatch: claimed 'payments-agent', authenticated 'analyst-agent'" in text
    # the claim is preserved beside the platform identity, never erased
    assert any(r.payload.get("claimed_agent") == "payments-agent" for r in mine) or (
        '"claimed_agent": "payments-agent"' in text
    )


def test_missing_credential_hits_binding_gate(client: TestClient) -> None:
    body = client.post("/v1/traces", json=_export("analyst-agent", _in_envelope("anon-1"))).json()
    (result,) = body["results"]
    assert result["envelope_bound"] is False
    assert result["decision"] == "DENY"  # the app's unbound_agent_decision


def test_wrong_token_is_unauthenticated(client: TestClient) -> None:
    body = client.post(
        "/v1/traces",
        json=_export("analyst-agent", _in_envelope("bad-1")),
        headers=_bearer("tok-not-registered"),
    ).json()
    (result,) = body["results"]
    assert result["authenticated_principal"] is None
    assert result["envelope_bound"] is False


def test_missing_credential_without_binding_gate_still_gates(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """With no unbound_agent_decision configured, an unauthenticated span is still
    never a silent ALLOW: it is GATEd."""
    monkeypatch.setenv("YUKTI_MODE", "breakout")
    monkeypatch.delenv("YUKTI_ALLOW_UNAUTHENTICATED_INGEST", raising=False)
    with TestClient(create_app(run_simulator=False, operator_principals=OPERATORS, ingest_principals={})) as c:
        c.post("/v1/envelopes", headers=OPERATOR_HEADERS, json=ENVELOPE)
        body = c.post("/v1/traces", json=_export("x", _in_envelope("anon-2"))).json()
    assert body["decisions"] == {"GATE": 1}


def test_dev_flag_is_off_by_default(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("YUKTI_ALLOW_UNAUTHENTICATED_INGEST", raising=False)
    assert create_app(run_simulator=False).state.allow_unauthenticated_ingest is False
    monkeypatch.setenv("YUKTI_ALLOW_UNAUTHENTICATED_INGEST", "1")
    assert create_app(run_simulator=False).state.allow_unauthenticated_ingest is True


def test_ingest_tokens_env_parsing() -> None:
    assert _parse_ingest_tokens("analyst-agent=t1, ops=t=2,bad,=x,y=") == {
        "t1": "analyst-agent",
        "t=2": "ops",
    }

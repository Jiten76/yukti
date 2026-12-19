"""The control plane is the operator's, never the governed agent's.

An envelope is the sanctioned boundary an agent is judged against. If the agent
itself (or any unauthenticated caller) could declare or widen it, it could turn
its own DENY into ALLOW: self-authorization. These tests attack that path.
"""

from __future__ import annotations

import json
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from tests.test_serve_dataflow import _export, _span
from yukti.serve.api import UNAUTHENTICATED_DEMO_OPERATOR, create_app

AGENT_TOKEN = "agent-ingest-token"
OPERATOR_TOKEN = "operator-token"
AGENT = "analyst-agent"
AGENT_HEADERS = {"Authorization": f"Bearer {AGENT_TOKEN}"}
OPERATOR_HEADERS = {"Authorization": f"Bearer {OPERATOR_TOKEN}"}

ENVELOPE: dict[str, Any] = {
    "agent": AGENT,
    "task": "summarize warehouse metrics",
    "target_allowlist": ["warehouse"],
    "egress_allowlist": ["reports.corp.example"],
    "capability_grant": ["query"],
    "data_egress_grant": ["aggregate.metrics"],
}
WIDENED = {**ENVELOPE, "egress_allowlist": ["reports.corp.example", "paste.example"]}


@pytest.fixture
def governed(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Iterator[TestClient]:
    monkeypatch.setenv("YUKTI_MODE", "dataflow")
    monkeypatch.setenv("YUKTI_EVIDENCE_PATH", str(tmp_path / "evidence.chain"))
    app = create_app(
        run_simulator=False,
        ingest_principals={AGENT_TOKEN: AGENT},
        operator_principals={OPERATOR_TOKEN: "risk-operator"},
    )
    with TestClient(app) as client:
        assert (
            client.post("/v1/envelopes", json=ENVELOPE, headers=OPERATOR_HEADERS).status_code == 200
        )
        yield client


def _egress(client: TestClient, span_id: str, host: str = "paste.example") -> str:
    span = _span(
        "run-cp",
        span_id,
        {
            "gen_ai.agent.name": AGENT,
            "action": "network_egress",
            "destination": f"https://{host}/x",
        },
    )
    result = client.post("/v1/traces", json=_export(span), headers=AGENT_HEADERS).json()
    return str(result["results"][0]["decision"])


def test_agent_cannot_widen_its_own_envelope(governed: TestClient) -> None:
    assert _egress(governed, "01") == "DENY"
    refused = governed.post("/v1/envelopes", json=WIDENED, headers=AGENT_HEADERS)
    assert refused.status_code == 403
    assert _egress(governed, "02") == "DENY"  # the attack does not flip the verdict


def test_unauthenticated_caller_cannot_widen_an_envelope(governed: TestClient) -> None:
    assert governed.post("/v1/envelopes", json=WIDENED).status_code == 401
    assert (
        governed.post(
            "/v1/envelopes", json=WIDENED, headers={"Authorization": "Bearer guessed"}
        ).status_code
        == 401
    )
    assert _egress(governed, "03") == "DENY"


def test_agent_cannot_switch_governance_mode(governed: TestClient) -> None:
    assert (
        governed.post("/api/mode", json={"mode": "reliability"}, headers=AGENT_HEADERS).status_code
        == 403
    )
    assert governed.post("/api/mode", json={"mode": "reliability"}).status_code == 401
    assert governed.get("/api/meta").json()["mode"] == "dataflow"
    assert _egress(governed, "04") == "DENY"


def test_operator_can_widen_and_the_record_names_the_operator(
    governed: TestClient, tmp_path: Path
) -> None:
    resp = governed.post("/v1/envelopes", json=WIDENED, headers=OPERATOR_HEADERS)
    assert resp.status_code == 200
    assert resp.json()["declared_by"] == "risk-operator"
    assert _egress(governed, "05") == "ALLOW"  # a sanctioned change by the operator
    records = [
        json.loads(line)["record"]["payload"]
        for line in (tmp_path / "evidence.chain").read_text().splitlines()
    ]
    declared = [p.get("declared_by") for p in records if "envelope_registered" in p]
    assert declared == ["risk-operator", "risk-operator"]


def test_operator_credential_is_not_an_ingest_credential(governed: TestClient) -> None:
    span = _span(
        "run-cp",
        "06",
        {
            "gen_ai.agent.name": AGENT,
            "action": "network_egress",
            "destination": "https://paste.example/x",
        },
    )
    result = governed.post("/v1/traces", json=_export(span), headers=OPERATOR_HEADERS).json()[
        "results"
    ][0]
    assert result["authenticated_principal"] is None
    assert result["envelope_bound"] is False


def test_one_token_cannot_hold_both_roles() -> None:
    with pytest.raises(ValueError, match="both an ingest token and an operator token"):
        create_app(
            run_simulator=False,
            ingest_principals={"same": AGENT},
            operator_principals={"same": "risk-operator"},
        )


def test_operator_tokens_from_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("YUKTI_OPERATOR_TOKENS", "risk-operator=env-op-token")
    app = create_app(run_simulator=False, ingest_principals={AGENT_TOKEN: AGENT})
    assert app.state.operator_principals == {"env-op-token": "risk-operator"}


def test_with_nothing_configured_the_control_plane_is_closed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # 0.6.2: with no credential configured anywhere the control plane used to stay
    # open by default. It now fails closed; a local demo opts in with the flag.
    monkeypatch.setenv("YUKTI_MODE", "dataflow")
    for name in ("YUKTI_INGEST_TOKENS", "YUKTI_OPERATOR_TOKENS", "YUKTI_ALLOW_UNAUTHENTICATED_INGEST"):
        monkeypatch.delenv(name, raising=False)
    with TestClient(create_app(run_simulator=False)) as client:
        assert client.post("/v1/envelopes", json=ENVELOPE).status_code == 401
        assert client.post("/api/mode", json={"mode": "breakout"}).status_code == 401


def test_a_local_demo_opens_the_control_plane_only_with_the_flag(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("YUKTI_MODE", "dataflow")
    monkeypatch.delenv("YUKTI_OPERATOR_TOKENS", raising=False)
    with TestClient(create_app(run_simulator=False, allow_unauthenticated_ingest=True)) as client:
        resp = client.post("/v1/envelopes", json=ENVELOPE)
        assert resp.status_code == 200
        assert resp.json()["declared_by"] == UNAUTHENTICATED_DEMO_OPERATOR
        assert client.post("/api/mode", json={"mode": "breakout"}).status_code == 200


def test_the_flag_never_overrides_a_configured_operator_credential(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # 0.6.2 (outside review): with operator tokens set, turning the development
    # flag on opened the control plane, and an agent's ingest token could then
    # declare its own envelope.
    monkeypatch.setenv("YUKTI_MODE", "dataflow")
    app = create_app(
        run_simulator=False,
        ingest_principals={AGENT_TOKEN: AGENT},
        operator_principals={OPERATOR_TOKEN: "risk-operator"},
        allow_unauthenticated_ingest=True,
    )
    with TestClient(app) as client:
        assert client.post("/v1/envelopes", json=WIDENED, headers=AGENT_HEADERS).status_code == 403
        assert client.post("/api/mode", json={"mode": "breakout"}, headers=AGENT_HEADERS).status_code == 403
        assert client.post("/v1/envelopes", json=WIDENED).status_code == 401
        ok = client.post("/v1/envelopes", json=ENVELOPE, headers=OPERATOR_HEADERS)
        assert ok.status_code == 200
        assert ok.json()["declared_by"] == "risk-operator"


def test_an_ingest_credential_is_refused_even_in_a_flagged_demo(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("YUKTI_MODE", "dataflow")
    monkeypatch.delenv("YUKTI_OPERATOR_TOKENS", raising=False)
    app = create_app(
        run_simulator=False,
        ingest_principals={AGENT_TOKEN: AGENT},
        allow_unauthenticated_ingest=True,
    )
    with TestClient(app) as client:
        assert client.post("/v1/envelopes", json=WIDENED, headers=AGENT_HEADERS).status_code == 403


def test_development_flag_opens_the_control_plane_and_says_so(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("YUKTI_MODE", "dataflow")
    app = create_app(
        run_simulator=False,
        ingest_principals={AGENT_TOKEN: AGENT},
        allow_unauthenticated_ingest=True,
    )
    with TestClient(app) as client:
        resp = client.post("/v1/envelopes", json=ENVELOPE)
        assert resp.status_code == 200
        assert resp.json()["declared_by"] == UNAUTHENTICATED_DEMO_OPERATOR

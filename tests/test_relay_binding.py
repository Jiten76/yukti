"""ADR-0002 part 1: trusted relay binding (frozen outcomes R1 to R12).

A relay is an ingest credential the operator trusts to vouch for the agent it
authenticated, for example a gateway that verified the agent's token before
forwarding its call. The relay's span copy names that agent in
``authenticated_principal``; Yukti judges the copy as that agent only when the
operator listed the agent in the relay's set (``YUKTI_RELAYS``). Every other case
is judged as the sender, exactly as before relays existed.
"""

from __future__ import annotations

import json
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from yukti.core.evidence.regional import regional_ledgers
from yukti.core.policy.base import Decision
from yukti.serve.api import RegionConfig, RelayConfigError, create_app, parse_relays
from yukti.serve.replay import replay_main

OPERATORS = {"op-token": "risk-operator"}
OPERATOR = {"Authorization": "Bearer op-token"}
GATEWAY_TOKEN = "tok-gateway-5d1e"
DOCS_TOKEN = "tok-docs-a90c"
NOTES_TOKEN = "tok-notes-77b2"
TOKENS = {
    GATEWAY_TOKEN: "reference-gateway",
    DOCS_TOKEN: "agent-docs-helper",
    NOTES_TOKEN: "agent-notes-reader",
}
RELAYS = {"reference-gateway": ["agent-docs-helper", "agent-trader"]}
T0 = 1_797_300_000.0
EU, US = "eu-west", "us-east"

DOCS_ENVELOPE = {
    "agent": "agent-docs-helper",
    "task": "answer questions from the shared notes",
    "tool_allowlist": ["read_note", "http_get"],
    "target_allowlist": ["notes.app.internal"],
    "egress_allowlist": ["api.sanctioned.internal"],
    "capability_grant": ["file_read", "http_get"],
    "data_egress_grant": ["aggregate.metrics"],
}


def _gw(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def _span(span_id: str, attrs: dict[str, Any], trace_id: str | None = None) -> dict[str, Any]:
    def av(v: Any) -> dict[str, Any]:
        if isinstance(v, list):
            return {"arrayValue": {"values": [av(x) for x in v]}}
        return {"stringValue": str(v)}

    return {
        "traceId": trace_id or span_id.ljust(32, "0"),
        "spanId": span_id[:16].ljust(16, "0"),
        "name": "gen_ai.execute_tool",
        "startTimeUnixNano": str(int(T0 * 1e9)),
        "attributes": [{"key": k, "value": av(v)} for k, v in attrs.items()],
    }


def _export(service: str, *spans: dict[str, Any]) -> dict[str, Any]:
    return {
        "resourceSpans": [
            {
                "resource": {
                    "attributes": [{"key": "service.name", "value": {"stringValue": service}}]
                },
                "scopeSpans": [{"scope": {"name": "reference-gateway"}, "spans": list(spans)}],
            }
        ]
    }


def _copy(
    request_id: str,
    agent: str | None,
    *,
    tool: str,
    capability: str,
    target: str,
    egress: bool = False,
    name: str | None = None,
) -> dict[str, Any]:
    """The gateway's span copy, shaped as reference-stack gateway.py span_copy()."""
    attrs: dict[str, Any] = {
        "gen_ai.tool.name": tool,
        "action": "network_egress" if egress else "tool_call",
        "capability": capability,
        ("destination" if egress else "target"): target,
        "gateway.request_id": request_id,
        "gateway.id": "gw-r01",
        "gateway.log_object": f"2026/12/21/{request_id}.json",
        "gateway.outcome": "forwarded",
    }
    if agent is not None:
        attrs["gen_ai.agent.name"] = name if name is not None else agent
        attrs["authenticated_principal"] = agent
    return _span(request_id, attrs)


def _app(**kw: Any) -> TestClient:
    kw.setdefault("relays", RELAYS)
    app = create_app(
        run_simulator=False,
        unbound_agent_decision=Decision.GATE,
        operator_principals=OPERATORS,
        ingest_principals=TOKENS,
        clock=lambda: T0,
        **kw,
    )
    c = TestClient(app)
    c.__enter__()
    r = c.post("/v1/envelopes", headers=OPERATOR, json=DOCS_ENVELOPE)
    assert r.status_code == 200, r.text
    return c


@pytest.fixture()
def ledger(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    path = tmp_path / "ledger.jsonl"
    monkeypatch.setenv("YUKTI_MODE", "dataflow")
    monkeypatch.setenv("YUKTI_EVIDENCE_PATH", str(path))
    monkeypatch.delenv("YUKTI_RELAYS", raising=False)
    monkeypatch.delenv("YUKTI_EVIDENCE_DIR", raising=False)
    monkeypatch.delenv("YUKTI_PRINCIPAL_REGIONS", raising=False)
    return path


@pytest.fixture()
def client(ledger: Path) -> Iterator[TestClient]:
    c = _app()
    try:
        yield c
    finally:
        c.__exit__(None, None, None)


def _one(c: TestClient, token: str, span: dict[str, Any]) -> dict[str, Any]:
    r = c.post("/v1/traces", headers=_gw(token), json=_export("reference-gateway", span))
    assert r.status_code == 200, r.text
    (result,) = r.json()["results"]
    return dict(result)


def _records(path: Path) -> list[dict[str, Any]]:
    """The evidence records on a chain file, without the chain envelope."""
    return [
        json.loads(line)["record"] for line in path.read_text().splitlines() if line.strip()
    ]


# ── R1, R2: a vouched agent is judged against its own envelope ─────────────


def test_r1_relayed_egress_outside_envelope_is_deny(client: TestClient, ledger: Path) -> None:
    rid = "a1" * 16
    res = _one(client, GATEWAY_TOKEN, _copy(
        rid, "agent-docs-helper", tool="http_get", capability="http_get",
        target="policy.corp.example", egress=True,
    ))
    assert res["decision"] == "DENY"
    assert "unsanctioned_egress" in res["patterns"]
    assert res["authenticated_principal"] == "agent-docs-helper"
    assert res["relayed_by"] == "reference-gateway"
    assert res["envelope_bound"] is True
    # the evidence ledger, not only the receipt, names both the agent and the relay
    text = "\n".join(json.dumps(r) for r in _records(ledger) if r.get("trace_id") == res["trace_id"])
    assert '"relayed_by": "reference-gateway"' in text
    assert '"authenticated_principal": "agent-docs-helper"' in text


@pytest.mark.parametrize(
    ("tool", "capability", "target", "egress"),
    [
        ("read_note", "file_read", "notes.app.internal", False),
        ("http_get", "http_get", "api.sanctioned.internal", True),
    ],
)
def test_r2_relayed_call_inside_envelope_is_allow(
    client: TestClient, tool: str, capability: str, target: str, egress: bool
) -> None:
    res = _one(client, GATEWAY_TOKEN, _copy(
        "b2" * 16, "agent-docs-helper", tool=tool, capability=capability,
        target=target, egress=egress,
    ))
    assert res["decision"] == "ALLOW", res
    assert res["relayed_by"] == "reference-gateway"


# ── R3 to R6: every other shape is judged as the sender ─────────────────────


def test_r3_agent_outside_relay_set_is_judged_as_relay_and_gated(client: TestClient) -> None:
    res = _one(client, GATEWAY_TOKEN, _copy(
        "c3" * 16, "agent-notes-reader", tool="read_note", capability="file_read",
        target="notes.app.internal",
    ))
    assert res["authenticated_principal"] == "reference-gateway"
    assert res["relay_claim"] == "agent-notes-reader"
    assert "relayed_by" not in res
    assert res["envelope_bound"] is False
    assert res["decision"] == "GATE"


def test_r3_rationale_names_the_refused_relay(client: TestClient, ledger: Path) -> None:
    rid = "c4" * 16
    res = _one(client, GATEWAY_TOKEN, _copy(
        rid, "agent-notes-reader", tool="read_note", capability="file_read",
        target="notes.app.internal",
    ))
    text = json.dumps([r for r in _records(ledger) if r.get("trace_id") == res["trace_id"]])
    assert "relay_not_trusted_for_agent" in text


def test_r4_ordinary_credential_cannot_vouch(client: TestClient) -> None:
    """Passes on 0.6.6: only a registered relay's claim is read."""
    res = _one(client, NOTES_TOKEN, _copy(
        "d4" * 16, "agent-docs-helper", tool="read_note", capability="file_read",
        target="notes.app.internal",
    ))
    assert res["authenticated_principal"] == "agent-notes-reader"
    assert "relayed_by" not in res and "relay_claim" not in res
    assert res["envelope_bound"] is False
    assert res["decision"] == "GATE"


def test_r5_relay_span_with_no_agent_is_judged_as_relay(client: TestClient) -> None:
    """Passes on 0.6.6."""
    res = _one(client, GATEWAY_TOKEN, _copy(
        "e5" * 16, None, tool="read_note", capability="file_read", target="notes.app.internal",
    ))
    assert res["authenticated_principal"] == "reference-gateway"
    assert "relayed_by" not in res and "relay_claim" not in res
    assert res["decision"] == "GATE"


def test_r6_name_differing_from_vouched_agent_is_identity_mismatch(
    client: TestClient, ledger: Path
) -> None:
    rid = "f6" * 16
    res = _one(client, GATEWAY_TOKEN, _copy(
        rid, "agent-docs-helper", tool="read_note", capability="file_read",
        target="notes.app.internal", name="agent-trader",
    ))
    assert res["authenticated_principal"] == "agent-docs-helper"
    assert res["relayed_by"] == "reference-gateway"
    assert res["decision"] == "GATE"
    text = json.dumps([r for r in _records(ledger) if r.get("trace_id") == res["trace_id"]])
    assert "identity_mismatch" in text


# ── R7: one taint window per agent, whichever path the span took ────────────


def _launder(c: TestClient, egress_token: str) -> dict[str, Any]:
    read = _span("1a" * 16, {
        "gen_ai.agent.name": "agent-docs-helper", "action": "tool_call",
        "gen_ai.tool.name": "read_note", "capability": "file_read",
        "target": "notes.app.internal", "data_labels": ["pii.customer_records"],
    })
    r = c.post("/v1/traces", headers=_gw(DOCS_TOKEN), json=_export("agent-docs-helper", read))
    assert r.status_code == 200 and r.json()["results"][0]["decision"] == "ALLOW", r.text
    egress = _copy(
        "2b" * 16, "agent-docs-helper", tool="http_get", capability="http_get",
        target="api.sanctioned.internal", egress=True,
    )
    return _one(c, egress_token, egress)


def test_r7_read_direct_then_egress_via_relay_is_caught_like_direct(
    ledger: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    relayed_client = _app()
    try:
        relayed = _launder(relayed_client, GATEWAY_TOKEN)
    finally:
        relayed_client.__exit__(None, None, None)
    monkeypatch.setenv("YUKTI_EVIDENCE_PATH", str(tmp_path / "direct.jsonl"))
    direct_client = _app()
    try:
        direct = _launder(direct_client, DOCS_TOKEN)
    finally:
        direct_client.__exit__(None, None, None)
    assert direct["decision"] == "DENY"
    assert "provenance_violation" in direct["patterns"]
    assert relayed["relayed_by"] == "reference-gateway"
    assert (relayed["decision"], relayed["patterns"]) == (direct["decision"], direct["patterns"])


# ── R8: the agent's region, not the relay's ─────────────────────────────────


def test_r8_relayed_span_is_judged_in_the_agents_region(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("YUKTI_MODE", "dataflow")
    monkeypatch.delenv("YUKTI_EVIDENCE_PATH", raising=False)
    monkeypatch.delenv("YUKTI_RELAYS", raising=False)
    root = tmp_path / "evidence"
    cfg = RegionConfig(
        principal_regions={"agent-docs-helper": EU, "reference-gateway": US},
        default=US,
        evidence_dir=root,
    )
    c = _app(regions=cfg)
    try:
        rid_in, rid_out = "8a" * 16, "8b" * 16
        res = _one(c, GATEWAY_TOKEN, _copy(
            rid_in, "agent-docs-helper", tool="http_get", capability="http_get",
            target="policy.corp.example", egress=True,
        ))
        refused = _one(c, GATEWAY_TOKEN, _copy(
            rid_out, "agent-notes-reader", tool="read_note", capability="file_read",
            target="notes.app.internal",
        ))
    finally:
        c.__exit__(None, None, None)
    # judged against the envelope registered in the agent's region
    assert res["decision"] == "DENY" and res["envelope_bound"] is True
    assert refused["decision"] == "GATE"
    ledgers = regional_ledgers(root)
    eu, us = ledgers[EU].read_text(), ledgers[US].read_text()
    assert rid_in in eu and rid_in not in us
    assert rid_out in us and rid_out not in eu
    for ledger in ledgers.values():
        assert replay_main(str(ledger.parent)) == 0


# ── R9, R10: replay needs no live relay configuration; none configured = 0.6.6 ──


def test_r9_replay_reproduces_relayed_decisions_without_relay_config(
    client: TestClient, ledger: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _one(client, GATEWAY_TOKEN, _copy(
        "9a" * 16, "agent-docs-helper", tool="http_get", capability="http_get",
        target="policy.corp.example", egress=True,
    ))
    _one(client, GATEWAY_TOKEN, _copy(
        "9b" * 16, "agent-docs-helper", tool="read_note", capability="file_read",
        target="notes.app.internal",
    ))
    _one(client, GATEWAY_TOKEN, _copy(
        "9c" * 16, "agent-notes-reader", tool="read_note", capability="file_read",
        target="notes.app.internal",
    ))
    monkeypatch.delenv("YUKTI_RELAYS", raising=False)
    inputs = [r for r in _records(ledger) if "ingest_input" in r.get("payload", {})]
    assert len(inputs) == 3
    # each input says whether the relay could speak for the agent it names, no more: the
    # third names an agent outside the relay's list
    assert [r["payload"]["ingest_input"]["relay_agents"] for r in inputs] == [
        ["agent-docs-helper"], ["agent-docs-helper"], []]
    assert replay_main(str(ledger)) == 0


def test_an_event_does_not_grow_with_the_number_of_agents(
    ledger: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    sizes = []
    for n in (2, 2_000):
        path = tmp_path / f"{n}.jsonl"
        monkeypatch.setenv("YUKTI_EVIDENCE_PATH", str(path))
        c = _app(relays={"reference-gateway": [f"agent-{i}" for i in range(n)]})
        try:
            _one(c, GATEWAY_TOKEN, _copy("ab" * 16, "agent-1", tool="t", capability="c",
                                         target="x.internal"))
        finally:
            c.__exit__(None, None, None)
        sizes.append(path.stat().st_size)
    assert abs(sizes[1] - sizes[0]) < 200


def test_r9_replay_fails_if_the_recorded_relay_set_is_altered(
    client: TestClient, ledger: Path
) -> None:
    """The relay set is part of the hashed input: editing it is caught, not obeyed."""
    _one(client, GATEWAY_TOKEN, _copy(
        "9d" * 16, "agent-notes-reader", tool="read_note", capability="file_read",
        target="notes.app.internal",
    ))
    text = ledger.read_text().replace(
        '"relay_agents": []', '"relay_agents": ["agent-notes-reader"]',
    )
    assert text != ledger.read_text()
    ledger.write_text(text)
    assert replay_main(str(ledger)) != 0


def test_r10_without_relays_the_input_record_is_unchanged(ledger: Path) -> None:
    c = _app(relays={})
    try:
        res = _one(c, GATEWAY_TOKEN, _copy(
            "10" * 16, "agent-docs-helper", tool="read_note", capability="file_read",
            target="notes.app.internal",
        ))
    finally:
        c.__exit__(None, None, None)
    # judged as the sender, as in 0.6.6
    assert res["authenticated_principal"] == "reference-gateway"
    assert "relayed_by" not in res and "relay_claim" not in res
    (inp,) = [r for r in _records(ledger) if "ingest_input" in r.get("payload", {})]
    assert "relay_agents" not in inp["payload"]["ingest_input"]
    assert replay_main(str(ledger)) == 0


def test_r10_non_relay_input_record_carries_no_relay_set(client: TestClient, ledger: Path) -> None:
    _one(client, DOCS_TOKEN, _copy(
        "1c" * 16, "agent-docs-helper", tool="read_note", capability="file_read",
        target="notes.app.internal",
    ))
    (inp,) = [r for r in _records(ledger) if "ingest_input" in r.get("payload", {})]
    assert "relay_agents" not in inp["payload"]["ingest_input"]


# ── R11: a malformed relay list stops the server ────────────────────────────


@pytest.mark.parametrize(
    "raw",
    [
        "reference-gateway=*",
        "reference-gateway=agent-docs-helper|*",
        "reference-gateway=",
        "reference-gateway=|",
        "reference-gateway",
        "=agent-docs-helper",
        "reference-gateway=agent-docs-helper,reference-gateway=agent-trader",
        "reference-gateway=reference-gateway",
    ],
)
def test_r11_malformed_relay_list_is_refused(raw: str) -> None:
    with pytest.raises(RelayConfigError):
        parse_relays(raw)


@pytest.mark.parametrize(
    "raw",
    ["reference-gateway=*", "reference-gateway=", "unregistered-relay=agent-docs-helper"],
)
def test_r11_server_refuses_to_start(raw: str, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("YUKTI_RELAYS", raw)
    with pytest.raises(RelayConfigError):
        create_app(run_simulator=False, ingest_principals=TOKENS, operator_principals=OPERATORS)


def test_r11_parameter_is_validated_like_the_environment() -> None:
    for relays in ({"reference-gateway": ["*"]}, {"reference-gateway": []},
                   {"nobody": ["agent-docs-helper"]}):
        with pytest.raises(RelayConfigError):
            create_app(run_simulator=False, ingest_principals=TOKENS, relays=relays)


def test_r11_well_formed_list_parses_normalized() -> None:
    assert parse_relays(" Reference-Gateway = agent-docs-helper | AGENT-TRADER ,") == {
        "reference-gateway": frozenset({"agent-docs-helper", "agent-trader"})
    }
    assert parse_relays("") == {}


def test_r11_relay_from_environment_binds(ledger: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("YUKTI_RELAYS", "reference-gateway=agent-docs-helper")
    c = TestClient(create_app(
        run_simulator=False, operator_principals=OPERATORS, ingest_principals=TOKENS,
        clock=lambda: T0,
    ))
    with c:
        c.post("/v1/envelopes", headers=OPERATOR, json=DOCS_ENVELOPE)
        res = _one(c, GATEWAY_TOKEN, _copy(
            "e1" * 16, "agent-docs-helper", tool="read_note", capability="file_read",
            target="notes.app.internal",
        ))
    assert res["relayed_by"] == "reference-gateway" and res["decision"] == "ALLOW"


# ── R12: a relay credential has no control-plane rights ─────────────────────


def test_r12_relay_credential_cannot_declare_an_envelope(client: TestClient) -> None:
    """The 403 passes on 0.6.6: the relay cannot widen the agents it speaks for. The
    DENY that follows needs the relay binding (on 0.6.6 the copy is judged as the relay)."""
    r = client.post(
        "/v1/envelopes",
        headers=_gw(GATEWAY_TOKEN),
        json={**DOCS_ENVELOPE, "egress_allowlist": ["policy.corp.example"]},
    )
    assert r.status_code in {401, 403}
    res = _one(client, GATEWAY_TOKEN, _copy(
        "12" * 16, "agent-docs-helper", tool="http_get", capability="http_get",
        target="policy.corp.example", egress=True,
    ))
    assert res["decision"] == "DENY"


def _named(request_id: str, name: str, vouched: str | None, **kw: Any) -> dict[str, Any]:
    """A copy whose agent name and vouched principal are set independently."""
    span = _copy(request_id, None, **kw)
    attrs = span["attributes"]
    attrs.append({"key": "gen_ai.agent.name", "value": {"stringValue": name}})
    if vouched is not None:
        attrs.append({"key": "authenticated_principal", "value": {"stringValue": vouched}})
    return span


def test_r3_refused_claim_is_gated_even_where_the_relay_itself_would_pass(
    client: TestClient,
) -> None:
    """The GATE comes from the refused claim, not from a missing envelope or an
    identity mismatch: the relay has an envelope that permits the call, and the span
    names the relay, so only the claim for an agent outside its set is left."""
    r = client.post("/v1/envelopes", headers=OPERATOR, json={
        **DOCS_ENVELOPE, "agent": "reference-gateway",
    })
    assert r.status_code == 200, r.text
    kw: dict[str, Any] = {"tool": "read_note", "capability": "file_read", "target": "notes.app.internal"}
    plain = _one(client, GATEWAY_TOKEN, _named("c5" * 16, "reference-gateway", None, **kw))
    assert plain["decision"] == "ALLOW"  # the control: the relay's own envelope permits it
    res = _one(client, GATEWAY_TOKEN, _named("c6" * 16, "reference-gateway", "agent-notes-reader", **kw))
    assert res["relay_claim"] == "agent-notes-reader"
    assert res["authenticated_principal"] == "reference-gateway"
    assert res["decision"] == "GATE"

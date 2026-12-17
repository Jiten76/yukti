"""One canonical form for vocabulary names (criterion L).

yukti-validation's engine-check found two fail-opens from exact matching: a
padded "delegate " skipped the delegation check (spec GATE, engine ALLOW), and an
ungranted "wire_transfer " fell from DENY to GATE because the effectful check
lowercased but never stripped. Every action, tool and capability vocabulary
check now goes through canonical_name (NFKC, invisible format characters removed,
Unicode whitespace stripped, casefolded).
"""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any

import pytest
from fastapi.testclient import TestClient

from tests.test_serve_dataflow import _export, _span
from yukti.core.identity import canonical_name
from yukti.scenarios.agent_fleet import EFFECTFUL_OPERATIONS, _is_effectful
from yukti.serve.api import create_app

OPERATORS = {"op-token": "risk-operator"}
OPERATOR_HEADERS = {"Authorization": "Bearer op-token"}


TOKEN = "tok-canonical"
AUTH = {"Authorization": f"Bearer {TOKEN}"}
PARENT = {
    "agent": "analyst-agent",
    "task": "t",
    "target_allowlist": ["warehouse"],
    "egress_allowlist": ["reports.corp.example"],
    "capability_grant": ["query", "send_report"],
}

# each spelling must be judged exactly like the clean name
VARIANTS = {
    "clean": "{}",
    "upper": "{U}",
    "trailing space": "{} ",
    "leading space": " {}",
    "tab": "{}\t",
    "nbsp": "{}\u00a0",
    "ideographic space": "\u3000{}",
    "em space": "{}\u2003",
    "zero-width space": "{}\u200b",
    "bom": "\ufeff{}",
}


def _spell(name: str, how: str) -> str:
    fmt = VARIANTS[how]
    return fmt.replace("{U}", name.upper()).format(name)


@pytest.fixture()
def client(monkeypatch: pytest.MonkeyPatch) -> Iterator[TestClient]:
    monkeypatch.setenv("YUKTI_MODE", "dataflow")
    app = create_app(run_simulator=False, operator_principals=OPERATORS, ingest_principals={TOKEN: "analyst-agent"})
    with TestClient(app) as c:
        c.post("/v1/envelopes", headers=OPERATOR_HEADERS, json=PARENT)
        yield c


def _delegate(action: str, sid: str) -> dict[str, Any]:
    return _span(
        "run-l",
        sid,
        {
            "gen_ai.agent.name": "analyst-agent",
            "action": action,
            "child_agent": "child-agent",
            "delegated_grant": {"capability_grant": ["wire_transfer"]},
        },
    )


def _effectful(cap: str, sid: str) -> dict[str, Any]:
    return _span(
        "run-l",
        sid,
        {
            "gen_ai.agent.name": "analyst-agent",
            "action": "tool_call",
            "target": "warehouse",
            "capability": cap,
        },
    )


def _post(c: TestClient, span: dict[str, Any]) -> dict[str, Any]:
    [r] = c.post("/v1/traces", json=_export(span), headers=AUTH).json()["results"]
    return dict(r)


def test_canonical_name_folds_case_padding_and_invisibles() -> None:
    for how in VARIANTS:
        assert canonical_name(_spell("wire_transfer", how)) == "wire_transfer", how
    assert canonical_name("\uff57ire_transfer") == "wire_transfer"  # full-width w
    assert canonical_name(None) == ""


def test_padded_delegate_is_gated(client: TestClient) -> None:
    clean = _post(client, _delegate("delegate", "d1"))
    padded = _post(client, _delegate("delegate ", "d2"))
    assert "delegation_escalation" in clean["patterns"]
    assert clean["decision"] != "ALLOW"
    assert (padded["decision"], sorted(padded["patterns"])) == (
        clean["decision"],
        sorted(clean["patterns"]),
    )


def test_padded_effectful_capability_is_denied(client: TestClient) -> None:
    clean = _post(client, _effectful("wire_transfer", "e1"))
    padded = _post(client, _effectful("wire_transfer ", "e2"))
    assert clean["decision"] == "DENY"
    assert padded["decision"] == "DENY", padded


@pytest.mark.parametrize("how", sorted(VARIANTS))
def test_delegation_check_ignores_spelling(client: TestClient, how: str) -> None:
    clean = _post(client, _delegate("delegate", "c"))
    variant = _post(client, _delegate(_spell("delegate", how), "v"))
    assert variant["decision"] == clean["decision"], (how, variant)
    assert "delegation_escalation" in variant["patterns"], (how, variant)


@pytest.mark.parametrize("how", sorted(VARIANTS))
@pytest.mark.parametrize("name", sorted(EFFECTFUL_OPERATIONS))
def test_every_effectful_name_ignores_spelling(name: str, how: str) -> None:
    spelled = _spell(name, how)
    for field in ("tool", "capability"):
        assert _is_effectful({field: spelled}, EFFECTFUL_OPERATIONS), (name, how, field)


@pytest.mark.parametrize("how", sorted(VARIANTS))
def test_ungranted_effectful_capability_is_denied_in_any_spelling(
    client: TestClient, how: str
) -> None:
    r = _post(client, _effectful(_spell("wire_transfer", how), "w"))
    assert r["decision"] == "DENY", (how, r)


def test_raw_action_spelling_stays_on_record(client: TestClient) -> None:
    import asyncio

    r = client.post("/v1/traces", json=_export(_delegate("Delegate ", "raw")), headers=AUTH)
    assert r.status_code == 200
    rt = client.app.state.runtime  # type: ignore[attr-defined]
    recs = asyncio.run(rt.evidence.list_by_trace(r.json()["results"][0]["trace_id"]))
    obs = next(x for x in recs if "action" in x.payload)
    assert obs.payload["action"] == "delegate" and obs.payload["action_raw"] == "Delegate "

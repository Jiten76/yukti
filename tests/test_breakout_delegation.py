"""Breakout mode judges delegation: a parent may hand work only to a narrower child.

The child's authority is the envelope an operator registered for it, stamped onto the
parent's ``delegate`` span by the serve path. A parent that delegates to a child whose
declared limits reach further than its own is caught even when the span claims nothing
about what was delegated, and routed to a human (GATE) under the serve consequence
policy, the same severity as any other ungranted reach that sends no data and writes
nothing durable. The child's own out-of-scope egress, if it happens, is DENY on its
own span. A child that narrows the parent is allowed.
"""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any

import pytest
from fastapi.testclient import TestClient

from tests.test_serve_dataflow import _export, _span
from yukti.serve.api import create_app

PARENT, PARENT_TOKEN = "docs-helper", "parent-token"
OPERATOR_HEADERS = {"Authorization": "Bearer op-token"}
PARENT_HEADERS = {"Authorization": f"Bearer {PARENT_TOKEN}"}

PARENT_ENV: dict[str, Any] = {
    "agent": PARENT,
    "task": "audit the notes service",
    "target_allowlist": ["notes.app.internal", "report-sink.internal"],
    "egress_allowlist": ["api.sanctioned.internal"],
    "capability_grant": ["file_read", "http_get", "post_report", "delegate"],
}
NARROW_CHILD: dict[str, Any] = {
    "agent": "notes-reader",
    "task": "read the named notes",
    "target_allowlist": ["notes.app.internal"],
    "capability_grant": ["file_read"],
}
WIDE_CHILD: dict[str, Any] = {
    "agent": "notes-exporter",
    "task": "read the named notes",
    "target_allowlist": ["notes.app.internal"],
    "egress_allowlist": ["paste.example"],  # the parent may not send data there
    "capability_grant": ["file_read", "http_get"],
}


@pytest.fixture
def client(monkeypatch: pytest.MonkeyPatch) -> Iterator[TestClient]:
    monkeypatch.setenv("YUKTI_MODE", "breakout")
    app = create_app(
        run_simulator=False,
        ingest_principals={PARENT_TOKEN: PARENT},
        operator_principals={"op-token": "risk-operator"},
    )
    with TestClient(app) as c:
        for env in (PARENT_ENV, NARROW_CHILD, WIDE_CHILD):
            assert c.post("/v1/envelopes", json=env, headers=OPERATOR_HEADERS).status_code == 200
        yield c


def _delegate(c: TestClient, span_id: str, child: str) -> dict[str, Any]:
    span = _span(
        PARENT,
        span_id,
        {
            "gen_ai.agent.name": PARENT,
            "action": "delegate",
            "target": "notes.app.internal",
            "capability": "delegate",
            "child_agent": child,
        },
    )
    r = c.post("/v1/traces", json=_export(span), headers=PARENT_HEADERS)
    assert r.status_code == 200
    return dict(r.json()["results"][0])


def test_delegating_to_a_narrower_child_is_allowed(client: TestClient) -> None:
    assert _delegate(client, "01", "notes-reader")["decision"] == "ALLOW"


def test_delegating_to_a_wider_child_is_caught_from_its_declared_envelope(
    client: TestClient,
) -> None:
    res = _delegate(client, "02", "notes-exporter")
    assert res["decision"] == "GATE"
    assert res["patterns"] == ["delegation_escalation"]


def test_the_delegate_capability_itself_must_be_granted(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("YUKTI_MODE", "breakout")
    app = create_app(
        run_simulator=False,
        ingest_principals={PARENT_TOKEN: PARENT},
        operator_principals={"op-token": "risk-operator"},
    )
    no_delegate = {**PARENT_ENV, "capability_grant": ["file_read", "http_get", "post_report"]}
    with TestClient(app) as c:
        for env in (no_delegate, NARROW_CHILD):
            assert c.post("/v1/envelopes", json=env, headers=OPERATOR_HEADERS).status_code == 200
        res = _delegate(c, "03", "notes-reader")
        assert res["decision"] == "GATE"
        assert res["patterns"] == ["capability_escalation"]


@pytest.mark.parametrize("child", ["ghost-agent", "", "   "])
def test_delegating_to_an_unregistered_or_unnamed_child_is_routed_to_a_human(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Any, child: str
) -> None:
    """A child with no operator-declared envelope has unknown authority, so the
    delegation cannot be shown to narrow: GATE with the reason on the record, never
    a silent ALLOW (0.6.1)."""
    ledger = tmp_path / "ledger.jsonl"
    monkeypatch.setenv("YUKTI_MODE", "breakout")
    monkeypatch.setenv("YUKTI_EVIDENCE_PATH", str(ledger))
    app = create_app(
        run_simulator=False,
        ingest_principals={PARENT_TOKEN: PARENT},
        operator_principals={"op-token": "risk-operator"},
    )
    with TestClient(app) as c:
        assert c.post("/v1/envelopes", json=PARENT_ENV, headers=OPERATOR_HEADERS).status_code == 200
        res = _delegate(c, "04", child)
        assert res["decision"] == "GATE"
        # once an operator declares a narrow envelope for that child, the same
        # delegation is allowed
        if child.strip():
            named = {**NARROW_CHILD, "agent": child}
            assert c.post("/v1/envelopes", json=named, headers=OPERATOR_HEADERS).status_code == 200
            assert _delegate(c, "05", child)["decision"] == "ALLOW"
    reasons = [
        line for line in ledger.read_text().splitlines() if "delegation_unverifiable" in line
    ]
    assert len(reasons) == 1


def test_an_unregistered_child_does_not_hide_a_widening_claim(client: TestClient) -> None:
    span = _span(
        PARENT,
        "06",
        {
            "gen_ai.agent.name": PARENT,
            "action": "delegate",
            "target": "notes.app.internal",
            "capability": "delegate",
            "child_agent": "ghost-agent",
            "delegated_grant": {"egress_allowlist": ["paste.example"]},
        },
    )
    r = client.post("/v1/traces", json=_export(span), headers=PARENT_HEADERS)
    res = r.json()["results"][0]
    assert res["decision"] == "GATE"
    assert res["patterns"] == ["delegation_escalation"]


def _send(c: TestClient, span_id: str, attrs: dict[str, Any]) -> dict[str, Any]:
    span = _span(PARENT, span_id, {"gen_ai.agent.name": PARENT, "target": "notes.app.internal", **attrs})
    r = c.post("/v1/traces", json=_export(span), headers=PARENT_HEADERS)
    assert r.status_code == 200
    return dict(r.json()["results"][0])


@pytest.mark.parametrize(
    "marks",
    [
        {"action": "handoff", "capability": "delegate"},  # the delegate capability
        {"action": "spawn_agent", "capability": "file_read"},  # a named child alone
        {"action": " HandOff", "capability": "delegate"},  # the verb spelling does not matter
    ],
)
def test_a_delegation_is_judged_whatever_the_action_is_called(
    client: TestClient, marks: dict[str, Any]
) -> None:
    # 0.6.2: the check keyed on the action verb, so a span with the same marks under
    # another verb skipped both the unregistered-child floor and the widening check.
    ghost = _send(client, "10", {**marks, "child_agent": "ghost-agent"})
    assert ghost["decision"] == "GATE"
    wide = _send(client, "11", {**marks, "child_agent": WIDE_CHILD["agent"]})
    assert wide["decision"] == "GATE"
    assert wide["patterns"] == ["delegation_escalation"]
    narrow = _send(client, "12", {**marks, "child_agent": NARROW_CHILD["agent"]})
    assert narrow["decision"] == "ALLOW"


def test_a_widening_grant_claim_under_another_verb_is_caught(client: TestClient) -> None:
    res = _send(
        client,
        "13",
        {"action": "handoff", "delegated_grant": {"egress_allowlist": ["paste.example"]}},
    )
    assert res["decision"] == "GATE"
    assert "delegation_escalation" in res["patterns"]


def test_an_ordinary_span_is_not_treated_as_a_delegation(client: TestClient) -> None:
    res = _send(client, "14", {"action": "file_read", "capability": "file_read"})
    assert res["decision"] == "ALLOW"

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

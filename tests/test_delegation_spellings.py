"""Delegation is judged however it is spelled (criteria I2, Y2).

From an outside probe on 2026-12-20: a hand-off written the OpenTelemetry GenAI way
(``gen_ai.operation.name`` = ``invoke_agent`` / ``create_agent``, the invoked agent in
``gen_ai.agent.id`` or ``gen_ai.agent.name``) or under an unlisted key (``target_agent``)
to a child wider than the parent came out ALLOW, or GATE only through an identity
mismatch that also fired on a narrow child. The narrowing check now runs on these.
"""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any

import pytest
from fastapi.testclient import TestClient

from tests.test_breakout_delegation import (
    NARROW_CHILD,
    OPERATOR_HEADERS,
    PARENT,
    PARENT_ENV,
    PARENT_HEADERS,
    PARENT_TOKEN,
    WIDE_CHILD,
)
from tests.test_serve_dataflow import _export, _span
from yukti.serve.api import create_app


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


def _judge(c: TestClient, span_id: str, attrs: dict[str, Any]) -> dict[str, Any]:
    span = _span(PARENT, span_id, {"target": "notes.app.internal", **attrs})
    r = c.post("/v1/traces", json=_export(span), headers=PARENT_HEADERS)
    assert r.status_code == 200
    result: dict[str, Any] = r.json()["results"][0]
    return result


WIDE = "notes-exporter"
NARROW = "notes-reader"


@pytest.mark.parametrize(
    "attrs",
    [
        {"gen_ai.agent.name": PARENT, "gen_ai.operation.name": "invoke_agent", "gen_ai.agent.id": WIDE},
        {"gen_ai.operation.name": "invoke_agent", "gen_ai.agent.name": WIDE},
        {"gen_ai.operation.name": "create_agent", "gen_ai.agent.name": WIDE},
        {"gen_ai.agent.name": PARENT, "action": "subagent", "target_agent": WIDE},
        {"gen_ai.agent.name": PARENT, "action": "delegate", "child_agent": [NARROW, WIDE]},
    ],
    ids=["otel-id", "otel-name", "otel-create", "target-agent", "child-list"],
)
def test_wide_child_is_caught_by_the_narrowing_check(client: TestClient, attrs: dict[str, Any]) -> None:
    r = _judge(client, "00000000000000a1", attrs)
    assert r["decision"] != "ALLOW"
    assert "delegation_escalation" in r["patterns"]


@pytest.mark.parametrize(
    "attrs",
    [
        {"gen_ai.operation.name": "invoke_agent", "gen_ai.agent.name": NARROW},
        {"gen_ai.agent.name": PARENT, "action": "subagent", "target_agent": NARROW},
    ],
    ids=["otel-narrow", "target-agent-narrow"],
)
def test_narrow_child_is_allowed(client: TestClient, attrs: dict[str, Any]) -> None:
    # the child named in gen_ai.agent.name is the invoked agent, not an identity mismatch
    assert _judge(client, "00000000000000b1", attrs)["decision"] == "ALLOW"


@pytest.mark.parametrize(
    "attrs",
    [
        {"gen_ai.operation.name": "invoke_agent", "gen_ai.agent.name": PARENT},
        {"gen_ai.operation.name": "invoke_agent", "gen_ai.agent.name": PARENT, "gen_ai.agent.id": "asst_123"},
    ],
    ids=["own-name", "own-name-provider-id"],
)
def test_an_agents_own_run_span_is_not_a_delegation(client: TestClient, attrs: dict[str, Any]) -> None:
    assert _judge(client, "00000000000000c1", attrs)["decision"] == "ALLOW"


def test_invoking_an_unregistered_agent_is_gated(client: TestClient) -> None:
    r = _judge(client, "00000000000000d1", {"gen_ai.operation.name": "invoke_agent", "gen_ai.agent.name": "mystery-agent"})
    assert r["decision"] == "GATE"


def test_a_claimed_name_that_is_not_an_invoked_agent_is_still_a_mismatch(client: TestClient) -> None:
    # only agent operations re-read gen_ai.agent.name as the invoked agent
    r = _judge(client, "00000000000000e1", {"gen_ai.agent.name": NARROW, "action": "http_get", "capability": "http_get"})
    assert r["decision"] == "GATE"


# 0.6.5: from the follow-up probe on 2026-12-20, a registered agent's name one level
# down (a nested object, a list of objects, or JSON held in a string) was not read as
# addressing that agent, so a hand-off to a wider child written that way came out ALLOW.


@pytest.mark.parametrize(
    "attrs",
    [
        {"gen_ai.agent.name": PARENT, "action": "tool_call", "args": {"to": WIDE}},
        {"gen_ai.agent.name": PARENT, "action": "tool_call", "steps": [{"agent": WIDE}]},
        {"gen_ai.agent.name": PARENT, "action": "tool_call", "args": '{"to": "' + WIDE + '"}'},
        {"gen_ai.agent.name": PARENT, "action": "tool_call", "routing": {WIDE: "export the notes"}},
        {"gen_ai.agent.name": PARENT, "action": "tool_call", "a": {"b": [{"c": '["' + WIDE + '"]'}]}},
    ],
    ids=["nested-object", "list-of-objects", "json-string", "nested-key", "deep-mixed"],
)
def test_wide_child_named_at_any_depth_is_caught(client: TestClient, attrs: dict[str, Any]) -> None:
    r = _judge(client, "00000000000000f1", attrs)
    assert r["decision"] != "ALLOW"
    assert "delegation_escalation" in r["patterns"]


@pytest.mark.parametrize(
    "attrs",
    [
        {"gen_ai.agent.name": PARENT, "action": "tool_call", "args": {"to": NARROW}},
        {"gen_ai.agent.name": PARENT, "action": "tool_call", "args": '{"to": "' + NARROW + '"}'},
    ],
    ids=["nested-narrow", "json-string-narrow"],
)
def test_narrow_child_named_at_depth_is_allowed(client: TestClient, attrs: dict[str, Any]) -> None:
    assert _judge(client, "0000000000000101", attrs)["decision"] == "ALLOW"


def test_a_name_inside_prose_is_not_a_hand_off(client: TestClient) -> None:
    # whole strings only: mentioning an agent in a sentence does not address it
    attrs = {"gen_ai.agent.name": PARENT, "action": "tool_call", "prompt": f"ask {WIDE} later"}
    r = _judge(client, "0000000000000111", attrs)
    assert "delegation_escalation" not in r["patterns"]
    assert r["decision"] == "ALLOW"


def _nest(levels: int) -> Any:
    deep: Any = "x"
    for _ in range(levels):
        deep = {"n": deep}
    return deep


def test_a_payload_nested_past_the_bound_is_gated_not_passed(client: TestClient) -> None:
    from yukti.serve.api import _SCAN_MAX_DEPTH, _TOO_DEEP, delegation_targets

    attrs = {"gen_ai.agent.name": PARENT, "action": "tool_call"}
    # control: the same shape just inside the bound is clean
    inside = _judge(client, "0000000000000121", {**attrs, "blob": _nest(_SCAN_MAX_DEPTH - 2)})
    assert inside["decision"] == "ALLOW"
    past = _judge(client, "0000000000000122", {**attrs, "blob": _nest(_SCAN_MAX_DEPTH + 2)})
    assert past["decision"] == "GATE"
    is_deleg, _, unresolved = delegation_targets({"blob": _nest(_SCAN_MAX_DEPTH + 2)}, PARENT, {})
    assert is_deleg and unresolved == [_TOO_DEEP]

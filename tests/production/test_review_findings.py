"""Ten ways past the leak checks that a review of 2026-12-24 found, each kept shut here.
The gateway's half of them is tested in the reference stack."""

from __future__ import annotations

import json
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import httpx
import pytest

from tests.production.harness import Node, export, open_state
from tests.production.test_human_approval import _post, _sign, _statement, world  # noqa: F401
from yukti.serve import shared_state
from yukti.serve.shared_state import UNFOLLOWED, Doc, SharedState, resource_holder

T = 1_000_000.0
HOUR = 3600.0
RELAY = {"Authorization": "Bearer tok-3"}


@pytest.fixture
def db(tmp_path: Path) -> Iterator[SharedState]:
    state = open_state(tmp_path / "s.db")
    yield state
    state.close()


def _read(db: SharedState, who: str, at: float) -> None:
    db.add_reads("s", [(who, "pii", at, "r")])


def test_a_hand_off_outlives_the_window_when_the_read_is_recent(db: SharedState) -> None:
    db.hand_off("s", "boss", ["helper"], T, T - HOUR)
    _read(db, "helper", T + 3500)
    now = T + 3620
    db._ops = shared_state._PRUNE_EVERY - 1
    db.prune(now, window=HOUR, span_ttl=HOUR)
    assert "pii" in db.inherited("s", "boss", now - HOUR)
    assert "pii" not in db.inherited("s", "boss", T + 3501)  # the read itself does expire


def test_what_was_read_before_the_hand_off_does_not_count(db: SharedState) -> None:
    _read(db, "helper", T - 10)
    db.hand_off("s", "boss", ["helper"], T, T - HOUR)
    assert db.inherited("s", "boss", T - HOUR) == {}


def test_a_file_does_not_forget(db: SharedState) -> None:
    _read(db, "a", T)
    db.pass_on("s", "a", resource_holder("f"), "from agent a", T, T - HOUR)
    later = T + 50 * HOUR
    db._ops = shared_state._PRUNE_EVERY - 1
    db.prune(later, window=HOUR, span_ttl=HOUR)
    db.pass_on("s", resource_holder("f"), "b", "from resource f", later, later - HOUR)
    assert "pii" in db.inherited("s", "b", later - HOUR)
    assert db.reads("s", "a", 0) == {}, "the agent's own old read was dropped"


def test_a_long_chain_and_a_circle_are_followed(db: SharedState) -> None:
    for i in range(30):
        db.hand_off("s", f"c{i}", [f"c{i + 1}"], T + i, T - HOUR)
    db.hand_off("s", "c30", ["c0"], T + 31, T - HOUR)
    mark = db.position(db.mark())
    _read(db, "c30", T + 40)
    assert "pii" in db.inherited("s", "c0", T - HOUR)
    assert "c0" in db.changed_agents("s", mark)


def test_more_agents_than_can_be_followed_is_not_clean(
    db: SharedState, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(shared_state, "_MAX_BELOW", 5)
    db.hand_off("s", "boss", [f"h{i}" for i in range(9)], T, T - HOUR)
    assert UNFOLLOWED in db.inherited("s", "boss", T - HOUR)


def test_a_change_committed_late_is_still_in_the_next_copy(db: SharedState) -> None:
    _read(db, "fast", T)
    mark = db.position(db.mark())
    _read(db, "slow", T - 60)  # received a minute ago, committed only now
    assert mark is not None
    assert db.changed_agents("s", mark) == {"slow"}
    assert db.changed_agents("s", db.position(db.mark()) or 0) == set()


def test_text_that_cannot_be_stored_is_refused_for_good(tmp_path: Path) -> None:
    node = Node(tmp_path / "a.jsonl", tmp_path / "state.db").start()
    assert node.http is not None
    try:
        raw = json.dumps(export("agent-0", action="tool_call", target="x")).replace(
            "gen_ai.execute_tool", "\\ud800")
        for body in (raw.encode(), b"\xff{", b"{"):
            r = node.http.post("/v1/traces", headers={"Authorization": "Bearer tok-0"}, content=body)
            assert r.status_code == 422
    finally:
        node.stop()


def _claim(node: Node, rid: str, request_id: str, headers: dict[str, str] = RELAY,
           agent: str = "agent-0") -> int:
    assert node.http is not None
    return node.http.post("/v1/approvals/claim", headers=headers, json={
        "release_id": rid, "agent": agent, "request_id": request_id}).status_code


def _approve(w: dict[str, Any]) -> str:
    doc = _statement(w)
    r = w["node"].http.post("/v1/approvals", headers={"Authorization": "Bearer op-token"},
                            json={"statement": doc, "signature": _sign(w, doc)})
    assert r.status_code == 200, r.text
    return str(r.json()["release_id"])


def test_a_release_is_used_once_whichever_copy_is_asked(world: dict[str, Any]) -> None:  # noqa: F811
    rid = _approve(world)
    one = world["node"]
    two = Node(world["dir"] / "b.jsonl", world["dir"] / "state.db", **one.env).start()
    try:
        assert _claim(one, rid, "r1", {"Authorization": "Bearer tok-1"}) == 403  # not a relay
        assert _claim(one, rid, "r1", agent="agent-1") == 403  # not an agent it speaks for
        assert sorted([_claim(two, rid, "r1"), _claim(one, rid, "r2")]) == [200, 409]
        feed = one.http.get("/v1/flow-policy", headers=RELAY).json()
        assert feed["agents"]["agent-0"]["releases"] == []
    finally:
        two.stop()
    assert '"human_release_used"' in two.ledger.read_text()


def test_an_approval_cut_short_can_be_sent_again(
    world: dict[str, Any], monkeypatch: pytest.MonkeyPatch  # noqa: F811
) -> None:
    doc = _statement(world)
    sig = _sign(world, doc)
    assert _post(world, doc, sig) == 200
    state = open_state(world["dir"] / "state.db")
    with state.transaction() as c:  # as if it had died between the two writes
        c.execute("DELETE FROM releases")
    state.close()
    assert _post(world, doc, sig) == 200
    assert _post(world, doc, sig) == 409
    feed: httpx.Response = world["node"].http.get("/v1/flow-policy", headers=RELAY)
    assert len(feed.json()["agents"]["agent-0"]["releases"]) == 1


def test_a_queue_full_item_can_be_approved(world: dict[str, Any]) -> None:  # noqa: F811
    state = open_state(world["dir"] / "state.db")
    with state.transaction() as c:
        ((iid, doc),) = c.execute("SELECT id, doc FROM work WHERE state='pending'").fetchall()[:1]
        item = json.loads(doc)
        del item["payload"]["evidence_sha256"]
        c.execute("UPDATE work SET doc=? WHERE id=?", (Doc(json.dumps(item)), iid))
    state.close()
    said = _statement(world, intervention_id=iid, expires_at=int(time.time()) + 200)
    assert _post(world, said, _sign(world, said)) == 200


def test_what_the_gateway_saw_on_the_file_counts_before_the_writers_span(tmp_path: Path) -> None:
    node = Node(tmp_path / "a.jsonl", tmp_path / "state.db").start()
    try:
        node.declare("agent-1", target_allowlist=["scratch"], capability_grant=["query", "send_report"])
        node.span(1, action="tool_call", target="scratch", capability="query",
                  resource="f", access="read", resource_labels=["pii.customer_records"])
        assert node.egress(1)["decision"] == "GATE"
    finally:
        node.stop()


def test_a_call_a_person_decides_on_is_not_blocked_on_top(tmp_path: Path) -> None:
    from tests.test_enforcement_instructions import Clock, FakeGateway, _app, _deny, _send
    env = pytest.MonkeyPatch()
    env.setenv("YUKTI_EVIDENCE_PATH", str(tmp_path / "e.jsonl"))
    env.setenv("YUKTI_MODE", "dataflow")
    c = _app(FakeGateway(201), Clock())

    def send(rid: str, **attrs: str) -> dict[str, Any]:
        span = _deny(rid * 16)
        span["attributes"] += [{"key": k, "value": {"stringValue": v}} for k, v in attrs.items()]
        got = _send(c, span)
        assert got["decision"] == "DENY"
        return got
    try:
        assert "instruction" not in send("a1", **{"gateway.reason": "data_flow_held"})
        shared = c.app.state.shared  # type: ignore[attr-defined]
        agent, now = "agent-docs-helper", c.app.state.clock()  # type: ignore[attr-defined]
        shared.db.add_release(shared.scope, "rel", agent, {}, now + 60, now)
        assert shared.db.claim_release(shared.scope, "rel", agent, "a2" * 16, now)
        assert "instruction" not in send("a2", **{"gateway.release_id": "rel"})
        # the same release named by another call covers nothing
        assert send("a3", **{"gateway.release_id": "rel"})["instruction"] == "issued"
    finally:
        c.__exit__(None, None, None)
        env.undo()

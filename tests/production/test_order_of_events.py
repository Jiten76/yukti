"""Two gateways, and the copies of one of them arrive late: Yukti was away, or the queue
was long. What counts is when each call happened, not when Yukti heard of it.

Found 2026-12-28 by one attack through the whole stack (reference-stack, prodlab/whole): a
leak that had left stayed ALLOW for ever, and an honest send was called a violation."""

from __future__ import annotations

import time
import uuid
from collections.abc import Iterator
from itertools import permutations
from pathlib import Path
from typing import Any

import pytest

from tests.production.harness import OPERATOR, Node, lose_state, open_state
from yukti.serve import order
from yukti.serve.replay import replay_ledger

GATEWAY = {"Authorization": "Bearer gw-token"}
AGENTS = [f"agent-{i}" for i in range(4)]


@pytest.fixture
def pair(tmp_path: Path) -> Iterator[tuple[Node, Node]]:
    env = {"YUKTI_INGEST_TOKENS": "gateway=gw-token,agent-3=tok-3", "YUKTI_RELAYS": "gateway=" + "|".join(AGENTS)}
    nodes = [Node(tmp_path / f"{n}.jsonl", tmp_path / "state.db", **env).start() for n in "ab"]
    for a in AGENTS:
        nodes[0].declare(a, target_allowlist=["files"], capability_grant=["work"])
    yield nodes[0], nodes[1]
    for n in nodes:
        n.stop()
        if n.ledger.exists():
            report = replay_ledger(n.ledger)
            assert report.ok, report.mismatches


def call(who: int, at: float, **attrs: Any) -> dict[str, Any]:
    """The gateway's copy of one call that happened at ``at``."""
    rid, name = uuid.uuid4().hex, f"agent-{who}"
    pairs = {"gen_ai.agent.name": name, "authenticated_principal": name, "capability": "work",
             "gateway.request_id": rid, "gateway.outcome": "forwarded", **attrs}
    return {"traceId": rid, "spanId": rid[:16], "name": "gen_ai.execute_tool",
            "startTimeUnixNano": str(int(at * 1e9)), "attributes": [
                {"key": k, "value": {"arrayValue": {"values": [{"stringValue": x} for x in v]}}
                 if isinstance(v, list) else {"stringValue": str(v)}} for k, v in pairs.items()]}


def read(who: int, at: float, label: str = "pii.customer_records") -> dict[str, Any]:
    return call(who, at, action="tool_call", target="files", data_labels=[label])


def file(who: int, at: float, access: str, name: str = "scratch/f") -> dict[str, Any]:
    return call(who, at, action="tool_call", target="files", resource=name, access=access)


def send(who: int, at: float, **kw: Any) -> dict[str, Any]:
    return call(who, at, action="network_egress", destination="reports.corp.example", **kw)


def hear(n: Node, *spans: dict[str, Any]) -> list[dict[str, Any]]:
    assert n.http is not None
    r = n.http.post("/v1/traces", headers=GATEWAY, json={"resourceSpans": [{"scopeSpans": [{"spans": list(spans)}]}]})
    r.raise_for_status()
    return list(r.json()["results"])


def late(results: list[dict[str, Any]]) -> list[tuple[str, str]]:
    return [(f["span"].split("-")[0], f["decision"]) for r in results for f in r.get("late_findings", ())]


def test_a_read_that_is_heard_of_after_the_leak(pair: tuple[Node, Node]) -> None:
    a, b = pair
    t = time.time() - 60
    leak = send(0, t + 5)
    assert hear(a, leak)[0]["decision"] == "ALLOW", "nothing known against it yet"
    got = hear(b, read(0, t))
    assert late(got) == [(leak["traceId"], "DENY")]
    assert a.http is not None
    items = a.http.get("/api/actions/pending", headers=OPERATOR, params={"limit": 200}).json()["items"]
    assert any(leak["traceId"] in str(i) for i in items), "a person is told"
    assert late(hear(b, read(0, t + 1))) == [], "one leak is reported once"


def test_a_send_before_the_read_is_not_accused(pair: tuple[Node, Node]) -> None:
    a, b = pair
    t = time.time() - 60
    hear(a, read(0, t + 10))
    assert hear(b, send(0, t))[0]["decision"] == "ALLOW"
    assert hear(b, send(0, t + 20))[0]["decision"] == "DENY", "after it, it still is one"


def test_almost_at_once_goes_to_a_person(pair: tuple[Node, Node]) -> None:
    """Two gateways' clocks are never exactly alike."""
    a, b = pair
    t = time.time() - 60
    hear(a, read(0, t + 0.5))
    assert hear(b, send(0, t))[0]["decision"] == "GATE"
    first = send(1, t)
    hear(a, first)
    assert late(hear(b, read(1, t + 0.5))) == [(first["traceId"], "GATE")]


def test_a_doubt_becomes_a_violation_when_the_proof_arrives(pair: tuple[Node, Node]) -> None:
    a, b = pair
    t = time.time() - 60
    leak = send(0, t + 10)
    hear(a, leak)
    assert late(hear(a, read(0, t + 10.5))) == [(leak["traceId"], "GATE")]
    got = hear(b, read(0, t))
    assert late(got) == [(leak["traceId"], "DENY")]
    assert late(hear(b, read(0, t + 1), read(0, t + 10.2))) == [], "and is not repeated"
    # the same when the doubt was there from the start: it had the data through a file
    hear(a, read(1, t), file(1, t + 1, "write"), file(2, t + 2, "read"))
    leak = send(2, t + 10)
    assert hear(a, leak)[0]["decision"] == "GATE"
    assert late(hear(b, read(2, t + 5))) == [(leak["traceId"], "DENY")]


@pytest.mark.parametrize("order", list(permutations(range(4))))
def test_through_a_file_in_any_order_of_arrival(pair: tuple[Node, Node], order: tuple[int, ...]) -> None:
    t = time.time() - 60
    leak = send(1, t + 15)
    spans = [read(0, t), file(0, t + 5, "write"), file(1, t + 10, "read"), leak]
    said: list[str] = []
    for i, n in enumerate(order):
        got = hear(pair[i % 2], spans[n])
        said += [d for s, d in late(got) if s == leak["traceId"]]
        said += [got[0]["decision"]] if n == 3 else []
    assert "GATE" in said, "it reached the sender through a file: a person decides"
    assert hear(pair[0], send(1, t + 20))[0]["decision"] == "GATE", "and so for what it sends later"
    assert hear(pair[0], send(2, t + 20))[0]["decision"] == "ALLOW"


@pytest.mark.parametrize("order", list(permutations(range(4))))
def test_a_file_written_before_the_read_is_clean_in_any_order(pair: tuple[Node, Node], order: tuple[int, ...]) -> None:
    t = time.time() - 60
    spans = [file(0, t, "write"), read(0, t + 5), file(1, t + 10, "read"), send(1, t + 15)]
    for i, n in enumerate(order):
        got = hear(pair[i % 2], spans[n])
        assert late(got) == []
        assert got[0]["decision"] == "ALLOW", n


def test_all_of_it_in_one_batch(pair: tuple[Node, Node]) -> None:
    a, _ = pair
    t = time.time() - 60
    got = hear(a, send(0, t + 30), send(1, t + 15), file(1, t + 10, "read"), file(0, t + 5, "write"), read(0, t), send(2, t))
    assert [r["decision"] for r in got] == ["DENY", "GATE", "ALLOW", "ALLOW", "ALLOW", "ALLOW"]
    assert late(got) == []


def test_what_is_not_a_leak_is_not_reported_late(pair: tuple[Node, Node]) -> None:
    a, b = pair
    t = time.time() - 60
    hear(a, send(0, t + 5), send(1, t + 5, **{"gateway.outcome": "blocked"}))
    assert late(hear(b, read(0, t, "aggregate.metrics"), read(1, t))) == []


def test_a_span_that_came_straight_from_an_agent_keeps_no_time_of_its_own(pair: tuple[Node, Node]) -> None:
    """An agent could write any time on its own report. Only a gateway's counts."""
    a, b = pair
    assert a.http is not None
    t = time.time() - 60
    r = a.http.post("/v1/traces", headers={"Authorization": "Bearer tok-3"}, json={"resourceSpans": [{"scopeSpans": [{"spans": [read(3, t + 30)]}]}]})
    r.raise_for_status()
    assert hear(b, send(3, t))[0]["decision"] == "DENY", "when it read is only its own word"
    hear(b, read(3, t + 40))
    assert hear(b, send(3, t))[0]["decision"] == "DENY", "and a gateway's later time does not hide it"


@pytest.mark.parametrize("lose", [False, True])
def test_a_restart_keeps_the_order(pair: tuple[Node, Node], lose: bool) -> None:
    """From the database, and from the ledger alone when the database is gone."""
    a, _ = pair
    t = time.time() - 60
    leak = send(1, t + 5)
    hear(a, read(0, t + 10), leak, file(2, t + 20, "write"), read(2, t + 30))
    a.kill()
    if lose:
        assert a.state is not None
        lose_state(a.state)
    a.start()
    assert late(hear(a, read(1, t))) == [(leak["traceId"], "DENY")]
    after = hear(a, send(0, t), file(3, t + 40, "read"), send(3, t + 50))
    # with history lost every send goes to a person for a while; none is called a leak
    assert [r["decision"] for r in (after[0], after[2])] == (["GATE", "GATE"] if lose else ["ALLOW", "ALLOW"])


def test_a_crash_before_the_finding_is_written_does_not_lose_it(tmp_path: Path) -> None:
    """The server stops after it followed the data and before the ledger has the finding. The
    gateway sends the call again, perhaps to another copy, and the leak must be found again."""
    db, t = open_state(tmp_path / "state.db"), time.time() - 60
    where = {"now": time.time(), "window": 3600.0, "skew": 1.0}
    leak = order.Move("leak", "agent-1", "send", t + 5, "reports.corp.example")
    chain = [order.Move("p", "agent-0", "put", t + 2, "f"), order.Move("g", "agent-1", "take", t + 3, "f")]
    assert not order.settle(db, "s", [*chain, leak], **where).late
    read = order.Move("r", "agent-0", "read", t, classes=["pii.customer_records"])

    def heard() -> dict[str, list[dict[str, Any]]]:
        db.add_reads("s", [("agent-0", "pii.customer_records", time.time(), "r")], first=t)
        return dict(order.settle(db, "s", [read], **where).late)

    for _ in range(3):
        assert [f["span"] for f in heard()["r"]] == ["leak"]
    order.answer(db, "s", {"leak": {"pii.customer_records": 1}})  # now the ledger has it
    assert heard() == {}
    assert db.query("SELECT COUNT(*) FROM firsts WHERE followed IS NOT NULL")[0][0] == 3
    # the same class again costs no walk through all that happened since: without this the
    # server was three times slower, and slower with every call it kept
    with pytest.MonkeyPatch.context() as mp:
        walked: list[set[str]] = []
        real = order._moves_of
        mp.setattr(order, "_moves_of", lambda d, s, holders, start: walked.append(holders) or real(d, s, holders, start))
        assert heard() == {}
        assert walked == [set()]
    # and an earlier read is followed all the same
    early = order.Move("e", "agent-1", "read", t + 1, classes=["pii.customer_records"])
    db.add_reads("s", [("agent-1", "pii.customer_records", time.time(), "e")], first=t + 1)
    got = order.settle(db, "s", [early], **where).late["e"]
    assert got[0]["classes"]["pii.customer_records"][:2] == [1, True], "it had read it itself"
    db.close()

"""Spans of one request are looked up and committed together. Each is still judged as if it
had come alone, in its order, and by whoever its credential belongs to at that moment."""

from __future__ import annotations

import json
import random
import time
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from tests.production.harness import POSTGRES, export, open_state, postgres_url
from yukti.serve import shared_state
from yukti.serve.api import create_app
from yukti.serve.shared_state import (
    UNFOLLOWED,
    SharedSessions,
    SharedState,
    StateUnavailable,
    one_request,
    resource_holder,
)

HOUR = 3600.0
READ = {"action": "tool_call", "target": "files", "data_labels": ["pii.x"]}
SEND = {"action": "network_egress", "destination": "r.example"}
WRITE = {"action": "tool_call", "target": "files", "resource": "f", "access": "write"}
OPEN = {"action": "tool_call", "target": "files", "resource": "f", "access": "read"}


@pytest.fixture
def copies(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Callable[[], TestClient]]:
    if POSTGRES:
        monkeypatch.setenv("YUKTI_STATE_URL", postgres_url(tmp_path / "s"))
    else:
        monkeypatch.setenv("YUKTI_STATE_PATH", str(tmp_path / "s"))
    monkeypatch.setenv("YUKTI_MODE", "dataflow")
    made: list[TestClient] = []

    def make() -> TestClient:
        monkeypatch.setenv("YUKTI_EVIDENCE_PATH", str(tmp_path / f"l{len(made)}.jsonl"))
        made.append(TestClient(create_app(
            run_simulator=False, ingest_principals={"gw": "gw"}, operator_principals={"o": "op"},
            relays={"gw": ["a", "b", "c", "7"]})))
        made[-1].__enter__()
        if len(made) == 1:
            for who in "abc":
                made[0].post("/v1/envelopes", headers={"Authorization": "Bearer o"}, json={
                    "agent": who, "task": "t", "target_allowlist": ["files"],
                    "egress_allowlist": ["r.example"], "capability_grant": ["work"],
                }).raise_for_status()
        return made[-1]

    yield make
    for client in made:
        client.__exit__(None, None, None)


def _span(who: str, attrs: dict[str, Any], **ids: str) -> dict[str, Any]:
    return export(who, authenticated_principal=who, capability="work", **attrs, **ids)


def _post(client: TestClient, *spans: dict[str, Any], token: str = "gw") -> Any:
    body = {"resourceSpans": [r for s in spans for r in s["resourceSpans"]]}
    return client.post("/v1/traces", headers={"Authorization": f"Bearer {token}"}, json=body)


def _said(client: TestClient, *spans: dict[str, Any]) -> list[str]:
    r = _post(client, *spans)
    assert r.status_code == 200, r.text
    return [x["decision"] for x in r.json()["results"]]


def test_order_within_a_request_counts(copies: Callable[[], TestClient]) -> None:
    c = copies()
    assert _said(c, _span("a", SEND), _span("a", READ), _span("a", SEND)) == ["ALLOW", "ALLOW", "DENY"]
    # through a file: only who opened it after it was written holds what is in it
    assert _said(c, _span("b", OPEN), _span("b", SEND), _span("a", WRITE), _span("c", OPEN),
                 _span("b", SEND), _span("c", SEND)) == ["ALLOW", "ALLOW", "ALLOW", "ALLOW", "ALLOW", "GATE"]
    # and all of it is there for the next request, at another copy
    assert _said(copies(), _span("a", SEND), _span("b", SEND), _span("c", SEND)) == \
        ["DENY", "ALLOW", "GATE"]


def test_work_handed_on_within_a_request_counts(copies: Callable[[], TestClient]) -> None:
    c = copies()
    hand = {"action": "tool_call", "target": "files", "child_agent": "b"}
    assert _said(c, _span("a", hand), _span("a", SEND), _span("b", READ), _span("a", SEND))[1::2] \
        == ["ALLOW", "GATE"]


def test_the_same_span_twice_in_one_request(copies: Callable[[], TestClient]) -> None:
    c = copies()
    ids = {"span_id": "1" * 16, "trace": "2" * 32}
    r = _post(c, _span("a", SEND, **ids), _span("a", SEND, **ids), _span("a", READ, **ids)).json()
    first, again, other = r["results"]
    assert r["decisions"] == {"ALLOW": 1, "DUPLICATE": 1, "GATE": 1}
    assert again["duplicate"] and again["decision"] == first["decision"]
    assert other["first_evidence_sha256"] == again["evidence_sha256"]


def test_a_large_export_is_judged_in_order(
    copies: Callable[[], TestClient], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("yukti.serve.api.SPANS_TOGETHER", 3)
    assert _said(copies(), *(_span("a", READ if n == 4 else SEND) for n in range(11))) == \
        ["ALLOW"] * 5 + ["DENY"] * 6


def test_a_credential_counts_as_it_is_now(copies: Callable[[], TestClient]) -> None:
    """Whose it was when last seen is only used to know what to look up."""
    from yukti.serve.api import token_sha256

    one, two = copies(), copies()
    op = {"Authorization": "Bearer o"}
    doc = {"token_sha256": token_sha256("t"), "principal": "a"}
    one.post("/v1/credentials", headers=op, json=doc).raise_for_status()

    def who(c: TestClient) -> Any:
        return _post(c, export("a", capability="work", **SEND), token="t").json()["results"][0]

    for c in (two, one, two):
        assert (who(c)["authenticated_principal"], who(c)["decision"]) == ("a", "ALLOW")
    one.post("/v1/credentials/revoke", headers=op, json=doc).raise_for_status()
    for c in (two, one):
        assert (who(c)["authenticated_principal"], who(c)["decision"]) == (None, "GATE")
    feed = {"Authorization": "Bearer gw"}
    assert two.get("/v1/flow-policy", headers=feed).status_code == 200
    one.post("/v1/credentials/revoke", headers=op, json={"token_sha256": token_sha256("gw")}
             ).raise_for_status()
    assert two.get("/v1/flow-policy", headers=feed).status_code == 403


def test_nothing_is_recorded_if_the_reads_cannot_be_stored(
    copies: Callable[[], TestClient], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    c = copies()
    before = (tmp_path / "l0.jsonl").read_text().count("input-")

    def broken(*_: Any) -> None:
        raise StateUnavailable("no")

    with monkeypatch.context() as m:
        m.setattr(SharedState, "_write", broken)
        assert _post(c, _span("a", SEND), _span("a", READ)).status_code == 503
    assert (tmp_path / "l0.jsonl").read_text().count("input-") == before
    assert _said(c, _span("a", READ), _span("a", SEND)) == ["ALLOW", "DENY"]


@pytest.fixture
def db(tmp_path: Path) -> Iterator[SharedState]:
    state = open_state(tmp_path / "g")
    yield state
    state.close()


@pytest.mark.parametrize("limit", [2000, 3], ids=["whole", "cut short"])
def test_what_reaches_an_agent_is_the_same_however_it_is_looked_up(
    db: SharedState, monkeypatch: pytest.MonkeyPatch, limit: int
) -> None:
    """Against the rule written out plainly, on random hand-offs with circles."""
    monkeypatch.setattr(shared_state, "_MAX_BELOW", limit)
    t, rnd = time.time() - 1000, random.Random(5)
    for world in range(8):
        # few hand-offs among many agents: all together are too many to look up at once,
        # while each has few below it
        scope, agents = f"w{world}", [f"n{i}" for i in range(10 if world % 2 else 40)]
        hands: dict[tuple[str, str], float] = {}
        reads: dict[tuple[str, str], float] = {}
        for _ in range(rnd.choice([4, 9, 14] if world % 2 else [16, 24])):
            pair, at = (rnd.choice(agents), rnd.choice(agents)), t + rnd.randrange(900)
            hands[pair] = min(at, hands.get(pair, at))
            db._write(scope, [], [(*pair, at, at)])
        for _ in range(len(agents)):
            key, at = (rnd.choice(agents), rnd.choice("xyz")), t + rnd.randrange(900)
            reads[key] = max(at, reads.get(key, at))
            db._write(scope, [(*key, 1, at, "r")], [])

        def reaches(top: str) -> tuple[dict[str, float], int]:
            since = {top: float("-inf")}
            for _ in agents:  # noqa: B023
                for (up, down), at in hands.items():  # noqa: B023
                    if up in since and max(at, since[up]) < since.get(down, float("inf")):
                        since[down] = max(at, since[up])
            got: dict[str, float] = {}
            for (who, cls), at in reads.items():  # noqa: B023
                if who != top and who in since and at >= since[who]:
                    got[cls] = max(at, got.get(cls, at))
            return got, len(since)

        many = db.held_by(scope, agents, t, 0.0)
        for who in agents:
            want, below = reaches(who)
            for got in ({c: at for c, (at, _) in db.inherited(scope, who, 0.0).items()},
                        many[who]["inherited"]):
                if below > limit:
                    assert UNFOLLOWED in got
                else:
                    assert json.dumps(got, sort_keys=True) == json.dumps(want, sort_keys=True)


def test_sessions_of_two_copies_are_one(db: SharedState) -> None:
    now = [1000.0]
    one, two = (SharedSessions(db, "s", idle=100, max_age=300, clock=lambda: now[0])
                for _ in range(2))
    found = []
    for step in range(12):
        now[0] = 1000.0 + step * 50
        with one_request():
            here = one if step % 2 else two
            found.append(bool(here.observe("a")))
            here.recorded("a")
    assert found.index(True) == 7 and sum(found) == 1
    # both look before either writes, and the one with the later time writes first
    now[0] = 1590.0
    with one_request():
        one.observe("a")
        now[0] = 1600.0
        with one_request():
            two.observe("a")
    assert db.query("SELECT started, last FROM sessions") == [(1000.0, 1600.0)]


def test_an_unmarked_file_is_not_an_agent(db: SharedState) -> None:
    now = time.time()
    with one_request():
        db.look_up("s", since=now - HOUR, names=["a"], resources=[resource_holder("f")], spans=[],
                   spans_since=0.0, sessions=[], credential=None)
        db.add_reads("s", [("a", "c", now, "r")])
        db.pass_on("s", "a", resource_holder("f"), "from agent a", now, now - HOUR)
        assert set(db.inherited("s", resource_holder("f"), float("-inf"))) == {"c"}
        assert db.query("SELECT 1 FROM reads") == [], "kept until the spans are prepared"
        db.store("s")
    assert db.changed_agents("s", 0) == {"a"}


# -- what a second reader of this change found --------------------------------------------


class _Fires:
    """Runs something once, at the moment the first span of a request is prepared."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch, what: Callable[[], Any]) -> None:
        from yukti.serve import api

        real, self.done = api.read_labels, False

        def hook(obs: Any) -> Any:
            if not self.done:
                self.done = True
                what()
            return real(obs)

        monkeypatch.setattr(api, "read_labels", hook)


@pytest.mark.parametrize("way,then", [
    (WRITE, OPEN),
    ({"action": "tool_call", "target": "files", "child_agent": "c"}, None),
], ids=["file", "hand-off"])
def test_a_read_confirmed_meanwhile_still_marks_what_is_passed_on(
    copies: Callable[[], TestClient], monkeypatch: pytest.MonkeyPatch,
    way: dict[str, Any], then: dict[str, Any] | None,
) -> None:
    """The mark is made once and never corrected, so it may not rest on an old look-up."""
    one, two = copies(), copies()
    fires = _Fires(monkeypatch, lambda: _said(two, _span("a", READ)))
    _said(one, _span("b", SEND), _span("a", way))
    assert fires.done
    if then:
        _said(two, _span("c", then))
    assert _said(two, _span("c", SEND)) == ["GATE"]


def test_two_copies_pass_on_and_read_at_once_without_a_deadlock(tmp_path: Path) -> None:
    from concurrent.futures import ThreadPoolExecutor

    states = [open_state(tmp_path / "s") for _ in range(4)]
    names, now = [f"a{i}" for i in range(8)], time.time()

    def work(i: int) -> None:
        rnd = random.Random(i)
        for _ in range(25):
            with one_request():
                states[i].look_up("s", since=now - HOUR, names=names, resources=[], spans=[],
                                  spans_since=0.0, sessions=[], credential=None)
                for _ in range(4):
                    giver, taker = rnd.sample(names, 2)
                    states[i].add_reads("s", [(giver, rnd.choice("xyz"), time.time(), "r")])
                    states[i].pass_on("s", giver, taker, "how", time.time(), now - HOUR)
                    states[i].hand_off("s", taker, [giver], time.time(), now - HOUR)
                states[i].store("s")

    with ThreadPoolExecutor(4) as pool:
        list(pool.map(work, range(4)))
    for state in states:
        state.close()


@pytest.mark.parametrize("child", [
    {"child_agent": {"intValue": "7"}},
    {"gen_ai.agent.id": {"intValue": "7"}, "action": "invoke_agent"},
    {"to": "[" * 31 + '"7"' + "]" * 31},
], ids=["number", "invoked by number", "nested deep"])
@pytest.mark.parametrize("met", [True, False], ids=["met", "never met"])
def test_an_agent_is_found_however_it_is_named(
    copies: Callable[[], TestClient], child: dict[str, Any], met: bool
) -> None:
    c = copies()
    c.post("/v1/envelopes", headers={"Authorization": "Bearer o"}, json={
        "agent": "7", "task": "t", "target_allowlist": ["files"],
        "egress_allowlist": ["r.example"], "capability_grant": ["work"]}).raise_for_status()
    _said(c, _span("a", READ))
    assert _said(c, _span("7", SEND)) == ["ALLOW"], "before it is given work"
    span = _span("a", {"action": "tool_call", "target": "files",
                       **{k: v for k, v in child.items() if isinstance(v, str)}})
    attrs = span["resourceSpans"][0]["scopeSpans"][0]["spans"][0]["attributes"]
    attrs += [{"key": k, "value": v} for k, v in child.items() if isinstance(v, dict)]
    _said(c if met else copies(), span)
    assert _said(c, _span("7", SEND)) == ["GATE"]


@pytest.mark.parametrize("slow", ["dashboard", "slack", "integration"])
@pytest.mark.parametrize("meanwhile", ["read", "envelope"])
def test_a_slow_listener_lets_nothing_in_between(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, meanwhile: str, slow: str
) -> None:
    """Between looking up and answering, no other request of this copy may be answered."""
    import asyncio

    import httpx

    from yukti.integrations.slack import SlackIntegration
    from yukti.serve.replay import replay_main

    if slow == "slack":
        monkeypatch.setenv("YUKTI_SLACK_WEBHOOK", "https://slack.example/hook")
    monkeypatch.setenv(*(("YUKTI_STATE_URL", postgres_url(tmp_path / "s")) if POSTGRES
                         else ("YUKTI_STATE_PATH", str(tmp_path / "s"))))
    monkeypatch.setenv("YUKTI_MODE", "dataflow")
    monkeypatch.setenv("YUKTI_EVIDENCE_PATH", str(tmp_path / "l.jsonl"))
    app = create_app(run_simulator=False, ingest_principals={"gw": "gw"},
                     operator_principals={"o": "op"}, relays={"gw": ["a", "b"]})

    async def main() -> list[str]:
        async with app.router.lifespan_context(app), httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://t") as c:
            async def declare(who: str, host: str) -> None:
                (await c.post("/v1/envelopes", headers={"Authorization": "Bearer o"}, json={
                    "agent": who, "task": "t", "target_allowlist": ["files"],
                    "egress_allowlist": [host], "capability_grant": ["work"]})).raise_for_status()

            async def post(*spans: dict[str, Any]) -> list[str]:
                r = await c.post("/v1/traces", headers={"Authorization": "Bearer gw"}, json={
                    "resourceSpans": [x for s in spans for x in s["resourceSpans"]]})
                return [x["decision"] for x in r.json()["results"]]

            await declare("a", "r.example")
            await declare("b", "r.example")
            waiting, go = asyncio.Event(), asyncio.Event()

            async def wait_once(*_: Any, **__: Any) -> None:
                if not waiting.is_set():
                    waiting.set()
                    await go.wait()

            monkeypatch.setattr(SlackIntegration, "notify", wait_once)
            if slow == "integration":  # one that is told in the middle of judging
                app.state.runtime.integrations.append(type("Pager", (), {
                    "name": "pager", "capabilities": {"notify"}, "notify": wait_once})())
            if slow == "dashboard":
                app.state.hub._clients.add(type("Dashboard", (), {"send_json": wait_once})())
            batch = asyncio.create_task(post(_span("b", READ), _span("a", SEND)))
            await waiting.wait()
            app.state.hub._clients.clear()
            other = asyncio.create_task(
                post(_span("a", READ)) if meanwhile == "read" else declare("a", "other.example"))
            await asyncio.wait({other}, timeout=0.5)
            assert other.done() == (slow != "integration"), "nobody waits for a message"
            go.set()
            await other
            return await batch

    assert asyncio.run(main()) == ["ALLOW", "ALLOW"]
    assert replay_main(str(tmp_path / "l.jsonl")) == 0


def test_a_session_finding_survives_a_failed_commit(
    copies: Callable[[], TestClient], monkeypatch: pytest.MonkeyPatch
) -> None:
    c = copies()
    monkeypatch.setattr(c.app.state.sessions, "max_age", 0.2)  # type: ignore[attr-defined]
    _said(c, _span("a", SEND))
    time.sleep(0.3)
    late = _span("a", READ)

    def broken(*_: Any, **__: Any) -> None:
        raise StateUnavailable("no")

    with monkeypatch.context() as m:
        m.setattr(SharedState, "_write", broken)
        assert _post(c, late).status_code == 503
    for spans, found in (((late,), [True]), ((_span("a", SEND), _span("a", SEND)), [False] * 2)):
        assert ["session_age_exceeded" in x for x in _post(c, *spans).json()["results"]] == found


def test_the_feed_answers_only_a_known_caller_and_any_mark(
    copies: Callable[[], TestClient], monkeypatch: pytest.MonkeyPatch
) -> None:
    c = copies()
    for since in ("9" * 20, "9" * 900, "0", "1"):
        r = c.get("/v1/flow-policy", params={"since": since}, headers={"Authorization": "Bearer gw"})
        assert r.status_code == 200, since
    polled = []
    real = SharedState.poll
    monkeypatch.setattr(SharedState, "poll", lambda *a: polled.append(1) or real(*a))
    r = c.get("/v1/flow-policy", params={"since": "9" * 20}, headers={"Authorization": "Bearer x"})
    assert r.status_code == 403 and not polled


def test_a_busy_agent_does_not_stop_the_copy(db: SharedState) -> None:
    """Following hand-offs must find each by its agent, never by reading all of them."""
    now = time.time()
    hub = [("hub", f"h{i}", now, now) for i in range(1500)]
    db._write("s", [("k9", "c", 1, now + 1, "r")],
              [*hub, *((f"h{i}", f"k{i}", now, now) for i in range(400)),
               *((f"x{i}", f"y{i}", now, now) for i in range(4000))])
    start = time.monotonic()
    assert "c" in db.inherited("s", "hub", now - HOUR)
    assert "hub" in db.changed_agents("s", 0)
    assert time.monotonic() - start < 1.0

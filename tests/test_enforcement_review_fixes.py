"""Regression tests for the independent review of ADR-0002 stage 4 (2026-12-22) and the
envelope-restore gap the reference stack's YK-2 check found the same day.

Each test is the reviewer's reproduction turned into an assertion of the correct
behaviour: R1 a block that ended before taking effect still settles; R2 a lift is sent
when the send's answer was lost; R3 a listing that is not XML is a problem, not an
exception; R4 a call is not reported twice after leaving the bounded done set; R5 a
slow instruction does not hold up one issued later; R6 and R7 a settled id is answered
409, not 404; R8 envelopes survive a restart.
"""

from __future__ import annotations

import asyncio
import contextlib
import time
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient

import yukti.serve.gateway_log as gl
from tests.test_enforcement_instructions import (
    TARGETS,
    Clock,
    FakeGateway,
    FakeLog,
    _deny,
    _keyed,
    _send,
    _step,
)
from tests.test_enforcement_instructions import ledger as ledger
from tests.test_relay_binding import DOCS_ENVELOPE, OPERATOR, OPERATORS, RELAYS, T0, TOKENS
from yukti.core.policy.base import Decision
from yukti.serve.api import create_app
from yukti.serve.enforcement import (
    INSTRUCTION_KEY,
    SETTLED_KEY,
    AckError,
    Enforcer,
    InstructionTarget,
    Outbox,
    build_instruction,
    principal_segment,
    rfc3339,
    target_id,
)
from yukti.serve.replay import replay_main


class Rec:
    def __init__(self) -> None:
        self.records: list[dict[str, Any]] = []

    async def __call__(self, region: Any, trace_id: str, payload: dict[str, Any],
                       parents: list[str], route: str | None) -> str:
        self.records.append(payload)
        return f"sha{len(self.records)}"

    def bodies(self, key: str) -> list[dict[str, Any]]:
        return [p[key] for p in self.records if key in p]


def _enforcer(clock: Any, *, sender: Any = None, readers: Any = None, listers: Any = None,
              lift_sender: Any = None, relays: tuple[str, ...] = ("gw",)) -> tuple[Enforcer, Rec]:
    rec = Rec()

    async def ok(url: str, token: str, body: dict[str, Any]) -> int | None:
        return 201

    async def lift_ok(url: str, token: str, body: dict[str, Any]) -> int | None:
        return 200

    e = Enforcer(targets={r: InstructionTarget(r, f"http://{r}", "t") for r in relays},
                 outbox=Outbox(None), clock=clock, record=rec, sender=sender or ok,
                 ack_timeout=60, log_readers=readers or {}, log_listers=listers or {},
                 lift_sender=lift_sender or lift_ok, block_seconds=900)
    return e, rec


def _instr(n: int, at: float, principal: str = "agent-a", target: str = "api.example",
           block: int = 900) -> dict[str, Any]:
    out = build_instruction(
        decision_sha=f"{n:x}".ljust(64, "0"),
        payload={"span_id": f"{n:016x}", "target": target, "gateway.log_object": f"trig-{n}"},
        principal=principal, at=at, patterns=["x"], block_seconds=block)
    assert out is not None
    return out


def _ack_body(iid: str, at: float, log_object: str) -> dict[str, Any]:
    return {"v": "0.3", "instruction_id": iid, "gateway_id": "gw-a",
            "applied_at": rfc3339(at), "log_object": log_object}


class StepClock:
    def __init__(self, t: float = T0) -> None:
        self.t = t

    def __call__(self) -> float:
        return self.t


def test_r1_block_that_never_took_effect_still_settles() -> None:
    """The gateway was unreachable for the whole block and a later call was queued:
    the block settles, counting the call as not checked, instead of staying forever."""
    c = StepClock()

    async def down(url: str, token: str, body: dict[str, Any]) -> int | None:
        return None

    e, rec = _enforcer(c, sender=down)
    i = _instr(1, c.t, block=120)

    async def run() -> None:
        e.issue(i, "gw", None, "tr", "isha", c.t)
        c.t += 10
        e.observe_call("agent-a", "api.example", "later-call-1", "tr2")
        for _ in range(10):
            c.t += 60
            await e.step()

    asyncio.run(run())
    (settled,) = rec.bodies(SETTLED_KEY)
    assert settled["ended"] == "expired"
    assert settled["calls_not_checked"] == 1 and settled["calls_checked"] == 0
    assert i["instruction_id"] not in e.outbox.by_id
    # the missing acknowledgement is its own record, routed to a human
    assert any("waited_seconds" in b for b in rec.bodies("enforcement_unconfirmed"))


def test_r2_lift_is_sent_when_the_send_answer_was_lost() -> None:
    c = StepClock()
    lifts: list[dict[str, Any]] = []

    async def lost(url: str, token: str, body: dict[str, Any]) -> int | None:
        return None  # applied at the gateway, the answer timed out

    async def lift_sender(url: str, token: str, body: dict[str, Any]) -> int | None:
        lifts.append(body)
        return 200

    e, rec = _enforcer(c, sender=lost, lift_sender=lift_sender)
    i = _instr(1, c.t)
    iid = i["instruction_id"]

    async def run() -> None:
        e.issue(i, "gw", None, "tr", "isha", c.t)
        await e.step()
        c.t += 1
        await e.acknowledge("gw", _ack_body(iid, c.t, "trig-1"))
        c.t += 5
        await e.lift("ops", {"instruction_id": iid, "reason": "false positive"})
        for _ in range(20):
            c.t += 30
            await e.step()

    asyncio.run(run())
    assert [b["instruction_id"] for b in lifts] == [iid]
    assert [b["outcome"] for b in rec.bodies("enforcement_lift_delivery")] == ["delivered"]
    assert [b["ended"] for b in rec.bodies(SETTLED_KEY)] == ["lifted"]


def test_r2_lift_that_cannot_reach_the_gateway_is_routed_at_expiry() -> None:
    c = StepClock()

    async def down(url: str, token: str, body: dict[str, Any]) -> int | None:
        return None

    e, rec = _enforcer(c, sender=down, lift_sender=down)
    i = _instr(1, c.t, block=120)
    iid = i["instruction_id"]

    async def run() -> None:
        e.issue(i, "gw", None, "tr", "isha", c.t)
        await e.step()
        await e.lift("ops", {"instruction_id": iid, "reason": "r"})
        for _ in range(8):
            c.t += 30
            await e.step()

    asyncio.run(run())
    (delivery,) = rec.bodies("enforcement_lift_delivery")
    assert delivery["outcome"] == "not_delivered_before_expiry"
    assert [b["ended"] for b in rec.bodies(SETTLED_KEY)] == ["lifted"]


def _patch_store(monkeypatch: pytest.MonkeyPatch, listing: bytes, line: bytes) -> None:
    real = httpx.AsyncClient

    class Patched(real):  # type: ignore[misc,valid-type]
        def __init__(self, *a: Any, **k: Any) -> None:
            def handler(req: httpx.Request) -> httpx.Response:
                if "list-type" in str(req.url):
                    return httpx.Response(200, content=listing)
                return httpx.Response(200, content=line)
            k["transport"] = httpx.MockTransport(handler)
            super().__init__(*a, **k)

    monkeypatch.setattr(gl.httpx, "AsyncClient", Patched)


def test_r3_listing_that_is_not_xml_is_a_problem_and_checks_go_on(monkeypatch: pytest.MonkeyPatch) -> None:
    c = StepClock()
    line = (b'{"v":"0.3","ts":"' + rfc3339(T0 + 5).encode() + b'","principal":"agent-a",'
            b'"target":"api.example","outcome":"forwarded","request_id":"x","upstream_status":200}\n')
    _patch_store(monkeypatch, b"<html>Service busy", line)
    r = gl.S3LogReader("http://s3", "gateway-logs", "ak", "sk")
    keys, prefixes, problem = asyncio.run(r.list_keys("", "/"))
    assert (keys, prefixes) == ([], []) and problem is not None and "not readable" in problem

    e, rec = _enforcer(c, readers={"gw": r}, listers={"gw": r.list_keys})
    i = _instr(1, c.t)
    iid = i["instruction_id"]

    async def run() -> None:
        e.issue(i, "gw", None, "tr", "isha", c.t)
        await e.step()
        await e.acknowledge("gw", _ack_body(iid, c.t, "trig-1"))
        c.t += 5
        e.observe_call("agent-a", "api.example", "gw-a/later.jsonl", "t2")
        for _ in range(3):
            c.t += 60
            await e.step()

    asyncio.run(run())
    # the queued call was checked while the block was live, despite the broken listing
    assert [b["log_object"] for b in rec.bodies("enforcement_bypassed")] == ["gw-a/later.jsonl"]
    assert e.outbox.by_id[iid].list_next > c.t - 60  # retried on the interval, not every pass


def _many_keys(n: int) -> list[str]:
    seg, tid = principal_segment("agent-a"), target_id("api.example")
    return [f"gw-a/{seg}/{tid}/2025-12-06/05/{k:06d}.jsonl" for k in range(n)]


@pytest.mark.parametrize("store_filters", [True, False])
def test_r4_a_call_is_reported_once_however_often_it_is_listed(store_filters: bool) -> None:
    """4200 calls on one pair, one of them forwarded. With a store that honours
    modified_after (S3) the next listing asks only for new objects; with one that
    returns everything, the reported set still stops a second bypass record."""
    c = StepClock(1_765_000_000.0)
    t0 = c.t
    keys = _many_keys(4200)
    iid = ""

    async def lister(prefix: str, delim: str | None, since: float | None = None) -> tuple[list[str], list[str], str | None]:
        if prefix == "" and delim == "/":
            return [], ["gw-a/"], None
        written = t0 + 3
        if store_filters and since is not None and written < since:
            return [], [], None
        return [k for k in keys if k.startswith(prefix)], [], None

    async def reader(key: str) -> tuple[dict[str, Any] | None, str | None]:
        base = {"v": "0.3", "ts": rfc3339(t0 + 3), "principal": "agent-a", "target": "api.example",
                "request_id": "0000000000000001xxxx"}
        if key == keys[0]:
            return {**base, "outcome": "forwarded", "upstream_status": 200}, None
        return {**base, "outcome": "blocked", "gateway_reason": "yukti_instruction", "instruction_id": iid}, None

    e, rec = _enforcer(c, readers={"gw": reader}, listers={"gw": lister})
    i = _instr(1, c.t)
    iid = i["instruction_id"]
    i["log_object"] = "trig"

    async def run() -> None:
        e.issue(i, "gw", None, "tr", "isha", c.t)
        await e.step()
        await e.acknowledge("gw", _ack_body(iid, c.t, "trig"))
        for _ in range(500):  # a pass every 2 s for the whole 900 s block, then the final listing
            c.t += 2
            await e.step()

    asyncio.run(run())
    assert [b["log_object"] for b in rec.bodies("enforcement_bypassed")] == [keys[0]]


def test_r5_slow_instruction_does_not_hold_up_one_issued_later() -> None:
    """The later instruction is delivered while the earlier one's log read is still open.

    The read is held until that delivery happens, so this checks order, not speed."""

    async def run() -> None:
        reading, release, delivered = asyncio.Event(), asyncio.Event(), asyncio.Event()
        later: list[str] = []

        async def sender(url: str, token: str, body: dict[str, Any]) -> int | None:
            if body["instruction_id"] in later:
                delivered.set()
            return 201

        async def held_reader(key: str) -> tuple[dict[str, Any] | None, str | None]:
            reading.set()
            await release.wait()
            return None, "slow store"

        e, _ = _enforcer(time.time, sender=sender, readers={"gw": held_reader},
                         relays=("gw", "gw2"))
        a = _instr(1, time.time())
        e.issue(a, "gw", None, "tr", "s", time.time())
        await e.step()
        await e.acknowledge("gw", _ack_body(a["instruction_id"], time.time(), "trig-1"))
        for n in range(8):
            e.observe_call("agent-a", "api.example", f"later-{n}", "t")
        task = asyncio.create_task(e.run(interval=0.05))
        try:
            await asyncio.wait_for(reading.wait(), 10)
            b = _instr(2, time.time(), principal="agent-b", target="other.example")
            later.append(b["instruction_id"])
            e.issue(b, "gw2", None, "tr", "s", time.time())
            # times out only if the held read is blocking the later delivery
            await asyncio.wait_for(delivered.wait(), 10)
        finally:
            release.set()
            task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await task

    asyncio.run(run())


def test_r6_lift_of_a_settled_block_after_recovery_is_409() -> None:
    c = StepClock()
    e, _ = _enforcer(c)
    i = _instr(1, c.t)
    iid = i["instruction_id"]
    records = [
        SimpleNamespace(payload={INSTRUCTION_KEY: i, "relay": "gw"}, timestamp=c.t, trace_id="t", sha256="s1"),
        SimpleNamespace(payload={SETTLED_KEY: {"instruction_id": iid, "ended": "expired"}},
                        timestamp=c.t + 1000, trace_id="t", sha256="s2"),
    ]
    assert e.recover(records, None) == 0

    async def lift() -> int:
        try:
            await e.lift("ops", {"instruction_id": iid, "reason": "r"})
        except AckError as exc:
            return exc.status
        return 200

    assert asyncio.run(lift()) == 409


def test_r7_ack_of_a_settled_block_is_409() -> None:
    c = StepClock()

    async def down(url: str, token: str, body: dict[str, Any]) -> int | None:
        return None

    e, rec = _enforcer(c, sender=down)
    i = _instr(1, c.t, block=60)
    iid = i["instruction_id"]

    async def run() -> int:
        e.issue(i, "gw", None, "tr", "isha", c.t)
        for _ in range(4):
            c.t += 60
            await e.step()
        assert rec.bodies(SETTLED_KEY)
        try:
            await e.acknowledge("gw", _ack_body(iid, c.t, "trig-1"))
        except AckError as exc:
            return exc.status
        return 200

    assert asyncio.run(run()) == 409


def _server(gw: FakeGateway, clock: Clock, register: bool) -> TestClient:
    app = create_app(run_simulator=False, unbound_agent_decision=Decision.GATE,
                     operator_principals=OPERATORS, ingest_principals=TOKENS, clock=clock,
                     relays=RELAYS, instruction_targets=TARGETS, instruction_sender=gw,
                     enforcement_loop=False, gateway_log_readers={"reference-gateway": FakeLog()},
                     block_seconds=120)
    c = TestClient(app)
    c.__enter__()
    if register:
        assert c.post("/v1/envelopes", headers=OPERATOR, json=DOCS_ENVELOPE).status_code == 200
    return c


def test_r8_envelopes_survive_a_restart_and_replay(ledger: Path, tmp_path: Path) -> None:
    """Found by the stack's YK-2: after a restart every agent was unbound, so a call
    that should be denied was held at GATE and no block was issued."""
    outbox = tmp_path / "outbox.jsonl"
    first = Clock()
    c = _server(FakeGateway(201), first, register=True)
    try:
        before = _send(c, _deny("8a" * 16))
        _step(c)
    finally:
        c.__exit__(None, None, None)
    later = Clock()
    later.t = T0 + 600  # the first block (120 s) has ended
    c2 = _server(FakeGateway(201), later, register=False)
    try:
        after = _send(c2, _deny("8b" * 16))
    finally:
        c2.__exit__(None, None, None)
    assert before["decision"] == after["decision"] == "DENY"
    assert after["instruction_id"] and after["instruction_id"] != before["instruction_id"]
    envs = [r["payload"] for r in _keyed(ledger, "envelope_registered")]
    assert len(envs) == 2 and "restored_from" not in envs[0] and envs[1]["restored_from"]
    assert replay_main(str(ledger)) == 0
    del outbox


def test_r3_parse_listing_turns_non_xml_into_value_error() -> None:
    with pytest.raises(ValueError, match="not XML"):
        gl.parse_listing(b"<html>Service busy")
    with pytest.raises(ValueError, match="not XML"):
        gl.parse_listing(b"<ListBucketResult><Contents><Key>cut")


def test_r3_a_lister_that_raises_does_not_stop_the_checks() -> None:
    c = StepClock()

    async def broken(prefix: str, delim: str | None, since: float | None = None) -> tuple[list[str], list[str], str | None]:
        if prefix == "" and delim == "/":
            return [], ["gw-a/"], None  # the root listing works; the pair's listing raises
        raise RuntimeError("store client bug")

    async def reader(key: str) -> tuple[dict[str, Any] | None, str | None]:
        return {"v": "0.3", "ts": rfc3339(T0 + 5), "principal": "agent-a", "target": "api.example",
                "outcome": "forwarded", "request_id": "x", "upstream_status": 200}, None

    e, rec = _enforcer(c, readers={"gw": reader}, listers={"gw": broken})
    i = _instr(1, c.t)
    iid = i["instruction_id"]

    async def run() -> None:
        e.issue(i, "gw", None, "tr", "isha", c.t)
        await e.step()
        await e.acknowledge("gw", _ack_body(iid, c.t, "trig-1"))
        c.t += 5
        e.observe_call("agent-a", "api.example", "gw-a/later.jsonl", "t2")
        c.t += 60
        await e.step()

    asyncio.run(run())
    assert [b["log_object"] for b in rec.bodies("enforcement_bypassed")] == ["gw-a/later.jsonl"]
    assert e.outbox.by_id[iid].list_next > c.t  # the failed listing is retried on the interval


def test_r4_next_listing_asks_only_for_objects_since_the_last_one() -> None:
    from yukti.serve.enforcement import LIST_INTERVAL_SECONDS, LIST_OVERLAP_SECONDS

    c = StepClock()
    asks: list[float | None] = []

    async def lister(prefix: str, delim: str | None, since: float | None = None) -> tuple[list[str], list[str], str | None]:
        if prefix == "" and delim == "/":
            return [], ["gw-a/"], None
        asks.append(since)
        return [], [], None

    e, _ = _enforcer(c, listers={"gw": lister})
    i = _instr(1, c.t)

    async def run() -> list[float]:
        e.issue(i, "gw", None, "tr", "isha", c.t)
        times = []
        for _ in range(2):
            times.append(c.t)
            await e.step()
            c.t += LIST_INTERVAL_SECONDS + 1
        return times

    first, _second = asyncio.run(run())
    assert asks[0] is None
    assert asks[1] == first - LIST_OVERLAP_SECONDS


def test_r5_the_running_loop_still_settles_expired_and_lifted_blocks() -> None:
    """Found by the stack's YK-1 and YK-2 after the R5 change: in the running loop each
    pass started its tasks before the settle check, so every block looked busy and
    none ever settled. Drives ``run()`` itself, not single passes."""
    c = StepClock()

    async def reader(key: str) -> tuple[dict[str, Any] | None, str | None]:
        n = int(key.split("-")[1])
        return {"v": "0.3", "ts": rfc3339(T0), "principal": "agent-a", "target": f"t{n}.example",
                "outcome": "forwarded", "request_id": f"{n:016x}", "upstream_status": 200}, None

    e, rec = _enforcer(c, readers={"gw": reader})
    expiring = _instr(1, c.t, target="t1.example", block=120)
    lifted = _instr(2, c.t, target="t2.example", block=900)

    async def run() -> None:
        for i in (expiring, lifted):
            e.issue(i, "gw", None, "tr", "isha", c.t)
        task = asyncio.create_task(e.run(interval=0.005))
        await asyncio.sleep(0.1)
        for i in (expiring, lifted):
            await e.acknowledge("gw", _ack_body(i["instruction_id"], c.t, i["log_object"]))
        await asyncio.sleep(0.1)
        await e.lift("ops", {"instruction_id": lifted["instruction_id"], "reason": "r"})
        c.t += 200  # past the first block's expiry
        for _ in range(200):
            if len(rec.bodies(SETTLED_KEY)) == 2:
                break
            await asyncio.sleep(0.02)
        task.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await task

    asyncio.run(run())
    ended = {b["instruction_id"]: b["ended"] for b in rec.bodies(SETTLED_KEY)}
    assert ended == {expiring["instruction_id"]: "expired", lifted["instruction_id"]: "lifted"}
    assert e.outbox.by_id == {}

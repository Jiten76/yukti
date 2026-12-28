"""ADR-0002 stage 4: closing the open limits before 0.7.0 (X1 to X12).

- X1. An instruction carries ``expires_at`` = ``issued_at`` + block length; replay
  reproduces it without a clock.
- X2. A later call after ``expires_at``: no bypass, no check.
- X3. A DENY on the pair after expiry: a new instruction. Before expiry: none.
- X4. A block length below 60 s or above 86,400 s, or not a number: refused at start.
- X6. An operator lifts a block: recorded, delivered to the gateway, later calls not
  checked. Relay or agent credential: 403. Unknown: 404. Expired or lifted: 409.
- X8. One gateway that never answers does not delay delivery to another (measured).
- X9. The outbox is lost and Yukti restarts: a queued later call is still checked.
- X10. A forwarded call on a blocked pair whose copy never reached Yukti is found by
  listing the gateway's log and recorded as ``enforcement_bypassed``.
- X11. The same call copied and listed is checked once.
- X12. An expired instruction leaves the outbox once settled, and is not re-issued.

X5 and X7 (the gateway honours ``expires_at`` and the lift) are gateway tests, in
``reference-stack/gateway/test_units.py``.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from tests.test_enforcement_instructions import (
    Clock,
    FakeGateway,
    FakeLog,
    _ack,
    _app,
    _deny,
    _keyed,
    _send,
    _step,
)
from tests.test_enforcement_log_check import AFTER, BEFORE, _later, key
from tests.test_enforcement_log_check import ledger as ledger
from tests.test_relay_binding import DOCS_TOKEN, GATEWAY_TOKEN, T0
from yukti.serve.enforcement import (
    LIST_GRACE_SECONDS,
    EnforcementConfigError,
    rfc3339,
    target_id,
)
from yukti.serve.replay import replay_main

BLOCK = 120
OPERATOR = {"Authorization": "Bearer op-token"}
PAIR = f"agent-docs-helper/{target_id('policy.corp.example')}"


def _gkey(rid: str, hour: str = "2026-12-15/02") -> str:
    """A log object name in the gateway-interface v0.3 layout."""
    return f"gw-r01-a/{PAIR}/{hour}/{rid}.jsonl"


class ListedLog(FakeLog):
    """FakeLog plus a bucket listing: ``listed`` are the object names under the pair."""

    def __init__(self, listed: list[str] | None = None, **lines: dict[str, Any] | None) -> None:
        super().__init__(**lines)
        self.listed = list(listed or [])
        self.listings: list[tuple[str, str | None]] = []

    async def list_keys(self, prefix: str, delimiter: str | None,
                        modified_after: float | None = None) -> tuple[list[str], list[str], str | None]:
        self.listings.append((prefix, delimiter))
        if prefix == "" and delimiter == "/":
            return [], ["smoke/", *sorted({k.split("/", 1)[0] + "/" for k in self.listed})], None
        return [k for k in self.listed if k.startswith(prefix)], [], None


class FakeLift:
    def __init__(self, *statuses: int | None) -> None:
        self.statuses = list(statuses) or [200]
        self.calls: list[dict[str, Any]] = []

    async def __call__(self, url: str, token: str, body: dict[str, Any]) -> int | None:
        self.calls.append(dict(body))
        return self.statuses.pop(0) if len(self.statuses) > 1 else self.statuses[0]


def _world(log: FakeLog, clock: Clock | None = None, gw: FakeGateway | None = None,
           **kw: Any) -> TestClient:
    kw.setdefault("block_seconds", BLOCK)
    readers = {"reference-gateway": log}
    return _app(gw or FakeGateway(201), clock or Clock(), gateway_log_readers=readers, **kw)


def _instructed(c: TestClient, rid: str) -> str:
    iid = str(_send(c, _deny(rid))["instruction_id"])
    _step(c)
    assert _ack(c, iid, key(rid)).json()["recorded"] is True
    _step(c)
    return iid


# X1 ─────────────────────────────────────────────────────────────────────────


def test_x1_instruction_carries_expires_at_and_replays(ledger: Path) -> None:
    gw = FakeGateway(201)
    c = _world(FakeLog(), gw=gw)
    try:
        _send(c, _deny("a1" * 16))
        _step(c)
    finally:
        c.__exit__(None, None, None)
    (instr,) = [r["payload"]["enforcement_instruction"] for r in _keyed(ledger, "enforcement_instruction")]
    assert instr["issued_at"] == rfc3339(T0)
    assert instr["expires_at"] == rfc3339(T0 + BLOCK)
    assert gw.calls[0][2]["expires_at"] == instr["expires_at"]
    inputs = [r["payload"]["ingest_input"] for r in _keyed(ledger, "ingest_input")]
    assert [d.get("relay_block_seconds") for d in inputs] == [BLOCK]
    assert replay_main(str(ledger)) == 0


def test_x1_replay_fails_when_the_block_length_is_edited(ledger: Path) -> None:
    c = _world(FakeLog())
    try:
        _send(c, _deny("a2" * 16))
    finally:
        c.__exit__(None, None, None)
    out = []
    for line in ledger.read_text().splitlines():
        entry = json.loads(line)
        instr = entry["record"]["payload"].get("enforcement_instruction")
        if instr:
            instr["expires_at"] = rfc3339(T0 + BLOCK + 1)
        out.append(json.dumps(entry))
    ledger.write_text("\n".join(out) + "\n")
    assert replay_main(str(ledger)) == 1


# X2, X3 ─────────────────────────────────────────────────────────────────────


def test_x2_call_after_expiry_is_not_a_bypass(ledger: Path) -> None:
    trig, late = "b1" * 16, "b2" * 16
    after_end = rfc3339(T0 + BLOCK + 5)
    log = FakeLog(**{key(late): FakeLog.line(late, ts=after_end)})
    clock = Clock()
    c = _world(log, clock=clock)
    try:
        _instructed(c, trig)
        clock.t = T0 + BLOCK + 6
        _later(c, late, outcome="forwarded")
        _step(c)
    finally:
        c.__exit__(None, None, None)
    assert _keyed(ledger, "enforcement_bypassed") == []
    checked = [r for r in _keyed(ledger, "enforcement_verified")
               if r["payload"]["enforcement_verified"].get("trigger_log_object") == key(late)]
    assert checked == []


def test_x2_call_inside_the_window_is_still_a_bypass(ledger: Path) -> None:
    trig, late = "b3" * 16, "b4" * 16
    log = FakeLog(**{key(late): FakeLog.line(late, ts=rfc3339(T0 + BLOCK - 5))})
    clock = Clock()
    c = _world(log, clock=clock)
    try:
        _instructed(c, trig)
        clock.t = T0 + BLOCK + 6
        res = _later(c, late, outcome="forwarded")
        _step(c)
        _step(c)
    finally:
        c.__exit__(None, None, None)
    # the copy arrived after the block ended and its DENY issued a new block; the call
    # was made during the first block, so the first block judges it, once
    assert res["instruction"] == "issued"
    assert len(_keyed(ledger, "enforcement_bypassed")) == 1
    later_checks = [r for r in _keyed(ledger, "enforcement_verified")
                    if r["payload"]["enforcement_verified"].get("trigger_log_object") == key(late)]
    assert later_checks == []


def test_x2_late_copy_is_judged_by_the_block_it_was_made_in(ledger: Path) -> None:
    trig, newer, late = "b7" * 16, "b8" * 16, "b9" * 16
    log = FakeLog(**{key(late): FakeLog.line(late, ts=rfc3339(T0 + BLOCK - 5))})
    clock = Clock()
    c = _world(log, clock=clock)
    try:
        first = _instructed(c, trig)
        clock.t = T0 + BLOCK + 6
        second = _send(c, _deny(newer))  # the block ended; a new DENY issues a new block
        copy = _later(c, late, outcome="forwarded")  # made during the first block
        _step(c)
        _step(c)
    finally:
        c.__exit__(None, None, None)
    assert second["instruction"] == "issued" and copy["instruction"] == "standing"
    (bypass,) = _keyed(ledger, "enforcement_bypassed")
    assert bypass["payload"]["enforcement_bypassed"]["instruction_id"] == first
    assert [r for r in _keyed(ledger, "enforcement_verified")
            if r["payload"]["enforcement_verified"].get("trigger_log_object") == key(late)] == []


def test_x2_copy_long_after_the_block_is_not_queued(ledger: Path) -> None:
    trig, late = "b5" * 16, "b6" * 16
    log = ListedLog()
    clock = Clock()
    c = _world(log, clock=clock)
    try:
        iid = _instructed(c, trig)
        clock.t = T0 + BLOCK + 300  # past the final listing
        c.app.state.enforcer.observe_call(  # type: ignore[attr-defined]
            "agent-docs-helper", "policy.corp.example", key(late), "t")
        p = c.app.state.enforcer.outbox.by_id.get(iid)  # type: ignore[attr-defined]
        assert p is None or key(late) not in p.followups
    finally:
        c.__exit__(None, None, None)


def test_x3_deny_after_expiry_issues_a_new_instruction(ledger: Path) -> None:
    clock = Clock()
    c = _world(FakeLog(), clock=clock)
    try:
        first = _send(c, _deny("c1" * 16))
        clock.t = T0 + BLOCK - 1
        inside = _send(c, _deny("c2" * 16))
        clock.t = T0 + BLOCK
        after = _send(c, _deny("c3" * 16))
    finally:
        c.__exit__(None, None, None)
    assert first["instruction"] == "issued"
    assert inside["instruction"] == "standing" and inside["instruction_id"] == first["instruction_id"]
    assert after["instruction"] == "issued" and after["instruction_id"] != first["instruction_id"]
    assert len(_keyed(ledger, "enforcement_instruction")) == 2
    assert replay_main(str(ledger)) == 0


# X4 ─────────────────────────────────────────────────────────────────────────


@pytest.mark.parametrize("raw", ["59", "86401", "15m", "-1"])
def test_x4_bad_block_length_refuses_to_start(ledger: Path, monkeypatch: pytest.MonkeyPatch,
                                               raw: str) -> None:
    monkeypatch.setenv("YUKTI_BLOCK_SECONDS", raw)
    with pytest.raises(EnforcementConfigError):
        _app(FakeGateway(201), Clock())


@pytest.mark.parametrize("raw", ["0", "257", "many"])
def test_x4_bad_concurrency_refuses_to_start(ledger: Path, monkeypatch: pytest.MonkeyPatch,
                                              raw: str) -> None:
    monkeypatch.setenv("YUKTI_ENFORCEMENT_CONCURRENCY", raw)
    with pytest.raises(EnforcementConfigError):
        _app(FakeGateway(201), Clock())


def test_x4_bounds_are_accepted(ledger: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    for raw in ("60", "86400"):
        monkeypatch.setenv("YUKTI_BLOCK_SECONDS", raw)
        c = _app(FakeGateway(201), Clock())
        try:
            assert c.app.state.enforcer.block_seconds == int(raw)  # type: ignore[attr-defined]
        finally:
            c.__exit__(None, None, None)


# X6 ─────────────────────────────────────────────────────────────────────────


def test_x6_operator_lift_is_recorded_delivered_and_ends_checks(ledger: Path) -> None:
    trig, late = "d1" * 16, "d2" * 16
    lift = FakeLift(200)
    log = FakeLog(**{key(late): FakeLog.line(late, ts=rfc3339(T0 + 30))})
    clock = Clock()
    c = _world(log, clock=clock, lift_sender=lift)
    try:
        iid = _instructed(c, trig)
        clock.t = T0 + 20
        r = c.post("/v1/enforcement/lifts", headers=OPERATOR,
                   json={"instruction_id": iid, "reason": "false positive: policy host is approved"})
        assert r.status_code == 200, r.text
        assert r.json()["lifted_at"] == rfc3339(T0 + 20)
        _step(c)
        clock.t = T0 + 31
        # after a lift the pair has no standing block: the next DENY issues a new one
        fresh = _later(c, late, outcome="forwarded")
        _step(c)
        again = c.post("/v1/enforcement/lifts", headers=OPERATOR,
                       json={"instruction_id": iid, "reason": "twice"})
    finally:
        c.__exit__(None, None, None)
    assert again.status_code == 409
    assert lift.calls == [{"v": "0.3", "instruction_id": iid,
                           "reason": "false positive: policy host is approved"}]
    (rec,) = _keyed(ledger, "enforcement_lifted")
    body = rec["payload"]["enforcement_lifted"]
    assert body["lifted_by"] == "risk-operator" and body["instruction_id"] == iid
    (delivery,) = _keyed(ledger, "enforcement_lift_delivery")
    assert delivery["payload"]["enforcement_lift_delivery"]["outcome"] == "delivered"
    assert _keyed(ledger, "enforcement_bypassed") == []
    assert fresh["instruction"] == "issued" and fresh["instruction_id"] != iid


def test_x6_lift_needs_an_operator_and_a_live_block(ledger: Path) -> None:
    clock = Clock()
    c = _world(FakeLog(), clock=clock, lift_sender=FakeLift(200))
    try:
        iid = str(_send(c, _deny("e1" * 16))["instruction_id"])
        body = {"instruction_id": iid, "reason": "r"}
        relay = c.post("/v1/enforcement/lifts", headers={"Authorization": f"Bearer {GATEWAY_TOKEN}"},
                       json=body)
        agent = c.post("/v1/enforcement/lifts", headers={"Authorization": f"Bearer {DOCS_TOKEN}"},
                       json=body)
        anon = c.post("/v1/enforcement/lifts", json=body)
        unknown = c.post("/v1/enforcement/lifts", headers=OPERATOR,
                         json={"instruction_id": "yk-" + "0" * 32, "reason": "r"})
        no_reason = c.post("/v1/enforcement/lifts", headers=OPERATOR, json={"instruction_id": iid})
        clock.t = T0 + BLOCK
        expired = c.post("/v1/enforcement/lifts", headers=OPERATOR, json=body)
    finally:
        c.__exit__(None, None, None)
    assert (relay.status_code, agent.status_code, anon.status_code) == (403, 403, 401)
    assert (unknown.status_code, no_reason.status_code, expired.status_code) == (404, 400, 409)
    assert _keyed(ledger, "enforcement_lifted") == []


def test_x6_second_lift_of_a_live_lift_is_refused(ledger: Path) -> None:
    c = _world(ListedLog(), lift_sender=FakeLift(None))  # the lift is not yet delivered
    try:
        iid = _instructed(c, "e4" * 16)
        body = {"instruction_id": iid, "reason": "r"}
        first = c.post("/v1/enforcement/lifts", headers=OPERATOR, json=body)
        second = c.post("/v1/enforcement/lifts", headers=OPERATOR, json=body)
    finally:
        c.__exit__(None, None, None)
    assert (first.status_code, second.status_code) == (200, 409)
    assert len(_keyed(ledger, "enforcement_lifted")) == 1


def test_x6_lifted_block_is_not_flagged_for_a_missing_ack(ledger: Path) -> None:
    clock = Clock()
    c = _world(FakeLog(), clock=clock, lift_sender=FakeLift(200))
    try:
        iid = str(_send(c, _deny("e5" * 16))["instruction_id"])
        _step(c)  # delivered, never acknowledged
        c.post("/v1/enforcement/lifts", headers=OPERATOR, json={"instruction_id": iid, "reason": "r"})
        clock.t = T0 + 61  # past the 60 s acknowledgement timeout
        _step(c)
    finally:
        c.__exit__(None, None, None)
    assert [r for r in _keyed(ledger, "enforcement_unconfirmed")
            if "waited_seconds" in r["payload"]["enforcement_unconfirmed"]] == []


def test_x6_lift_after_an_unanswered_send_is_still_sent(ledger: Path) -> None:
    """A send whose answer was lost may have reached the gateway, so a lift is sent;
    the instruction itself is never sent again after the lift."""
    gw, lift = FakeGateway(None), FakeLift(200)  # the answer to the send is lost
    c = _world(FakeLog(), gw=gw, lift_sender=lift)
    try:
        iid = str(_send(c, _deny("e2" * 16))["instruction_id"])
        _step(c)
        r = c.post("/v1/enforcement/lifts", headers=OPERATOR, json={"instruction_id": iid, "reason": "r"})
        gw.statuses = [201]
        c.app.state.enforcer.outbox.by_id[iid].next_try = 0  # type: ignore[attr-defined]
        _step(c)
    finally:
        c.__exit__(None, None, None)
    assert r.status_code == 200
    assert len(gw.calls) == 1  # the one unanswered attempt before the lift; none after
    assert [b["instruction_id"] for b in lift.calls] == [iid]


def test_x6_lift_before_any_send_sends_nothing(ledger: Path) -> None:
    gw, lift = FakeGateway(201), FakeLift(200)
    c = _world(FakeLog(), gw=gw, lift_sender=lift)
    try:
        iid = str(_send(c, _deny("e4" * 16))["instruction_id"])
        r = c.post("/v1/enforcement/lifts", headers=OPERATOR, json={"instruction_id": iid, "reason": "r"})
        _step(c)
        _step(c)
    finally:
        c.__exit__(None, None, None)
    assert r.status_code == 200
    assert gw.calls == [] and lift.calls == []


def test_x6_refused_lift_goes_to_a_human(ledger: Path) -> None:
    c = _world(FakeLog(), lift_sender=FakeLift(404))
    try:
        iid = _instructed(c, "e3" * 16)
        c.post("/v1/enforcement/lifts", headers=OPERATOR, json={"instruction_id": iid, "reason": "r"})
        _step(c)
        pending = json.dumps(c.get("/api/actions/pending", headers=OPERATOR).json())
    finally:
        c.__exit__(None, None, None)
    (delivery,) = _keyed(ledger, "enforcement_lift_delivery")
    assert delivery["payload"]["enforcement_lift_delivery"]["outcome"] == "lift_refused"
    assert "refused the lift" in pending


# X8 ─────────────────────────────────────────────────────────────────────────


class HeldForOne:
    """Delivers at once, except one instruction, whose gateway does not answer until
    another instruction has been delivered (or 10 seconds pass)."""

    def __init__(self) -> None:
        self.held: str | None = None
        self.events: list[tuple[str, str]] = []
        self.other_delivered = asyncio.Event()

    async def __call__(self, url: str, token: str, instruction: dict[str, Any]) -> int | None:
        iid = str(instruction["instruction_id"])
        self.events.append(("sent", iid))
        if iid == self.held:
            with contextlib.suppress(TimeoutError):
                await asyncio.wait_for(self.other_delivered.wait(), 10)
        else:
            self.other_delivered.set()
        self.events.append(("answered", iid))
        return 201


def test_x8_a_gateway_that_does_not_answer_does_not_delay_others(ledger: Path) -> None:
    sender = HeldForOne()
    c = _app(sender, Clock(), gateway_log_readers={"reference-gateway": FakeLog()},  # type: ignore[arg-type]
             block_seconds=BLOCK)
    try:
        held = str(_send(c, _deny("f1" * 16, host="slow.corp.example"))["instruction_id"])
        other = str(_send(c, _deny("f2" * 16, host="fast.corp.example"))["instruction_id"])
        sender.held = held
        _step(c)
    finally:
        c.__exit__(None, None, None)
    # the other instruction is sent and answered while the first is still waiting
    assert sender.events == [
        ("sent", held), ("sent", other), ("answered", other), ("answered", held),
    ]


# X9 ─────────────────────────────────────────────────────────────────────────


def test_x9_queued_later_call_survives_a_lost_outbox(ledger: Path, tmp_path: Path) -> None:
    trig, late = "g1" * 16, "g2" * 16
    outbox = tmp_path / "outbox.jsonl"
    log = FakeLog(**{key(late): FakeLog.line(late, ts=AFTER)})
    c = _world(log, outbox_path=outbox)
    try:
        _instructed(c, trig)
        _later(c, late, outcome="forwarded")  # queued, not yet checked
    finally:
        c.__exit__(None, None, None)
    assert _keyed(ledger, "enforcement_bypassed") == []
    outbox.write_text("")  # the outbox is lost; the ledger is not
    later = Clock()
    later.t += 10
    c2 = _world(log, clock=later, outbox_path=outbox)
    try:
        _step(c2)
    finally:
        c2.__exit__(None, None, None)
    assert len(_keyed(ledger, "enforcement_bypassed")) == 1


# X10, X11 ───────────────────────────────────────────────────────────────────


def test_x10_uncopied_forwarded_call_is_found_in_the_log(ledger: Path) -> None:
    trig, ghost, early = "h1" * 16, "h2" * 16, "h3" * 16
    log = ListedLog(
        listed=[_gkey(ghost), _gkey(early)],
        **{_gkey(ghost): FakeLog.line(ghost, ts=AFTER),
           _gkey(early): FakeLog.line(early, ts=BEFORE)},
    )
    c = _world(log)
    try:
        _instructed(c, trig)
        _step(c)
    finally:
        c.__exit__(None, None, None)
    (bypass,) = _keyed(ledger, "enforcement_bypassed")
    assert bypass["payload"]["enforcement_bypassed"]["log_object"] == _gkey(ghost)
    # a call made earlier in the same hour, before the block, is not ours to judge
    for k in ("enforcement_verified", "enforcement_unconfirmed"):
        assert all(r["payload"][k].get("trigger_log_object", r["payload"][k].get("log_object"))
                   != _gkey(early) for r in _keyed(ledger, k))
    assert ("gw-r01-a/" + PAIR + "/2026-12-15/02/", None) in log.listings
    assert not [p for p, _ in log.listings if p.startswith("smoke/")]  # not a gateway folder


def test_x10_listing_skips_another_agents_call_under_the_pair(ledger: Path) -> None:
    trig, other = "h4" * 16, "h5" * 16
    log = ListedLog(listed=[_gkey(other)],
                    **{_gkey(other): FakeLog.line(other, ts=AFTER, principal="agent-trader")})
    c = _world(log)
    try:
        _instructed(c, trig)
    finally:
        c.__exit__(None, None, None)
    assert _keyed(ledger, "enforcement_bypassed") == []
    assert _keyed(ledger, "enforcement_unconfirmed") == []


def test_x10_final_listing_after_the_block_ends(ledger: Path) -> None:
    trig, ghost = "h6" * 16, "h7" * 16
    log = ListedLog(**{_gkey(ghost): FakeLog.line(ghost, ts=rfc3339(T0 + BLOCK - 1))})
    clock = Clock()
    c = _world(log, clock=clock)
    try:
        _instructed(c, trig)
        log.listed.append(_gkey(ghost))  # written late in the block, after the last listing
        clock.t = T0 + BLOCK + LIST_GRACE_SECONDS
        _step(c)
    finally:
        c.__exit__(None, None, None)
    assert len(_keyed(ledger, "enforcement_bypassed")) == 1


def test_x11_copied_and_listed_call_is_checked_once(ledger: Path) -> None:
    trig, late = "i1" * 16, "i2" * 16
    log = ListedLog(listed=[_gkey(late)], **{_gkey(late): FakeLog.line(late, ts=AFTER)})
    c = _world(log)
    try:
        _instructed(c, trig)  # the listing queues it
        span_copy = _later
        # the copy names the same log object the listing found
        from tests.test_relay_binding import _copy
        span = _copy(late, "agent-docs-helper", tool="http_get", capability="http_get",
                     target="policy.corp.example", egress=True)
        for a in span["attributes"]:
            if a["key"] == "gateway.log_object":
                a["value"]["stringValue"] = _gkey(late)
        _send(c, span)
        _step(c)
        _step(c)
        del span_copy
    finally:
        c.__exit__(None, None, None)
    assert len(_keyed(ledger, "enforcement_bypassed")) == 1
    assert log.reads.count(_gkey(late)) == 1


# X12 ────────────────────────────────────────────────────────────────────────


def test_x12_expired_instruction_is_settled_and_leaves_the_outbox(ledger: Path, tmp_path: Path) -> None:
    outbox = tmp_path / "outbox.jsonl"
    gw = FakeGateway(201)
    clock = Clock()
    log = ListedLog()
    c = _world(log, clock=clock, gw=gw, outbox_path=outbox)
    try:
        iid = _instructed(c, "j1" * 16)
        clock.t = T0 + BLOCK + LIST_GRACE_SECONDS
        _step(c)
        assert iid not in c.app.state.enforcer.outbox.by_id  # type: ignore[attr-defined]
    finally:
        c.__exit__(None, None, None)
    (settled,) = _keyed(ledger, "enforcement_settled")
    assert settled["payload"]["enforcement_settled"]["ended"] == "expired"
    lines = [json.loads(x) for x in outbox.read_text().splitlines()]
    assert {"event": "retired", "instruction_id": iid} in lines
    assert not [x for x in lines if x["event"] == "snapshot"
                and x["pending"]["instruction"]["instruction_id"] == iid]
    # a restart reads the settled record and does not re-issue it
    outbox.write_text("")
    c2 = _world(log, clock=clock, gw=gw, outbox_path=outbox)
    try:
        assert iid not in c2.app.state.enforcer.outbox.by_id  # type: ignore[attr-defined]
        _step(c2)
    finally:
        c2.__exit__(None, None, None)
    assert len(gw.calls) == 1


def test_x12_live_block_is_not_settled(ledger: Path) -> None:
    clock = Clock()
    c = _world(ListedLog(), clock=clock)
    try:
        iid = _instructed(c, "j2" * 16)
        clock.t = T0 + BLOCK - 1
        _step(c)
        assert iid in c.app.state.enforcer.outbox.by_id  # type: ignore[attr-defined]
    finally:
        c.__exit__(None, None, None)
    assert _keyed(ledger, "enforcement_settled") == []


# the S3 listing (stage 4e) ──────────────────────────────────────────────────


def _listing(keys: list[str], prefixes: list[str], token: str | None) -> bytes:
    ns = "http://s3.amazonaws.com/doc/2006-03-01/"
    parts = [f'<?xml version="1.0" encoding="UTF-8"?><ListBucketResult xmlns="{ns}">',
             "<Name>gateway-logs</Name><Prefix>p</Prefix>"]
    parts += [f"<Contents><Key>{k}</Key><Size>10</Size></Contents>" for k in keys]
    parts += [f"<CommonPrefixes><Prefix>{p}</Prefix></CommonPrefixes>" for p in prefixes]
    parts.append(f"<IsTruncated>{'true' if token else 'false'}</IsTruncated>")
    if token:
        parts.append(f"<NextContinuationToken>{token}</NextContinuationToken>")
    parts.append("</ListBucketResult>")
    return "".join(parts).encode()


def test_s3_listing_follows_pages_and_reads_prefixes() -> None:
    import threading
    import urllib.parse
    from http.server import BaseHTTPRequestHandler, HTTPServer

    from yukti.serve.gateway_log import S3LogReader

    seen: list[tuple[dict[str, list[str]], str]] = []
    pair = "gw-r01-a/agent-docs-helper/0123456789abcdef/2026-12-15/02/"

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            url = urllib.parse.urlsplit(self.path)
            q = urllib.parse.parse_qs(url.query)
            seen.append((q, self.headers.get("Authorization", "")))
            if url.path != "/gateway-logs" or q.get("list-type") != ["2"]:
                body, status = b"<Error/>", 400
            elif q.get("delimiter") == ["/"]:
                body, status = _listing([], ["gw-r01-a/", "gw-r01-b/"], None), 200
            elif q.get("prefix") == ["bad"]:
                body, status = b'<!DOCTYPE x [<!ENTITY a "b">]><x/>', 200
            elif "continuation-token" not in q:
                body, status = _listing([pair + "a.jsonl"], [], "t/1+2="), 200
            else:
                assert q["continuation-token"] == ["t/1+2="]
                body, status = _listing([pair + "b.jsonl"], [], None), 200
            self.send_response(status)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a: Any) -> None:
            return

    server = HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        r = S3LogReader(f"http://127.0.0.1:{server.server_address[1]}", "gateway-logs",
                        "reader", "reader-secret")
        roots = asyncio.run(r.list_keys("", "/"))
        keys = asyncio.run(r.list_keys(pair, None))
        doctype = asyncio.run(r.list_keys("bad", None))
        rejected = asyncio.run(r.list_keys("gw-r01-a/../x/", None))
    finally:
        server.shutdown()
        server.server_close()
    assert roots == ([], ["gw-r01-a/", "gw-r01-b/"], None)
    assert keys == ([pair + "a.jsonl", pair + "b.jsonl"], [], None)
    assert doctype[0] == [] and "document type" in str(doctype[2])
    assert rejected == ([], [], "list prefix rejected")
    assert len(seen) == 4  # the rejected prefix never left Yukti
    assert all(a.startswith("AWS4-HMAC-SHA256 Credential=reader/") for _, a in seen)


def test_s3_listing_reports_an_unreachable_store() -> None:
    from yukti.serve.gateway_log import S3LogReader

    r = S3LogReader("http://127.0.0.1:9", "gateway-logs", "reader", "reader-secret", timeout=0.5)
    keys, prefixes, problem = asyncio.run(r.list_keys("gw-r01-a/", None))
    assert (keys, prefixes) == ([], []) and problem and "unreachable" in problem

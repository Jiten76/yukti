"""ADR-0002: defects found by the pre-release review of the enforcement loop.

Each test is a sequence the review showed going wrong before the fix:

- H1. A gateway's late ``applied_at`` could move the in-force time and hide a bypass.
- H2. A recovered instruction lost its delivery and ack times, so its later calls were
  never judged, and its trigger was checked twice.
- H3. A refused instruction counted as standing, so the pair was never contained again.
- H4. A restart forgot the standing instruction and issued a second one.
- H5. A resent copy of a later call was checked again (a second bypass record).
- H6. One failing instruction stopped the whole enforcement pass.
- H7. A full check queue dropped later calls with only a log line.
- H8. The outbox file grew for the life of the deployment.
- H9. Replay ignored an edited reason, time or span id in an instruction.
- H10. A relay named in mixed case was skipped by startup recovery.
- H11. An agent's own span could carry ``relayed_by`` into the observation record.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from tests.test_enforcement_instructions import (
    APPLIED,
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
from tests.test_enforcement_log_check import AFTER, _later, key
from tests.test_enforcement_log_check import ledger as ledger
from tests.test_relay_binding import DOCS_TOKEN, _copy
from yukti.serve import enforcement
from yukti.serve.replay import replay_main


def _world(log: FakeLog, clock: Clock | None = None, gw: FakeGateway | None = None,
           **kw: Any) -> TestClient:
    return _app(gw or FakeGateway(201), clock or Clock(),
                gateway_log_readers={"reference-gateway": log}, **kw)


def _pending(c: TestClient) -> list[dict[str, Any]]:
    return list(c.get("/api/actions/pending").json()["items"])


# H1 ─────────────────────────────────────────────────────────────────────────


def test_h1_late_applied_at_cannot_hide_a_bypass(ledger: Path) -> None:
    trig, late = "a1" * 16, "a2" * 16
    c = _world(FakeLog(**{key(late): FakeLog.line(late, ts=AFTER)}))
    try:
        iid = str(_send(c, _deny(trig))["instruction_id"])
        _step(c)
        r = c.post("/v1/enforcement/acks", headers={"Authorization": "Bearer tok-gateway-5d1e"},
                   json={"v": "0.2.2", "instruction_id": iid, "gateway_id": "gw-r01-a",
                         "applied_at": "2099-01-01T00:00:00Z", "log_object": key(trig)})
        assert r.status_code == 200, r.text
        _later(c, late, outcome="forwarded")
        _step(c)
        reasons = json.dumps(_pending(c))
    finally:
        c.__exit__(None, None, None)
    assert len(_keyed(ledger, "enforcement_bypassed")) == 1
    (ack,) = _keyed(ledger, "enforcement_ack")
    assert ack["payload"]["enforcement_ack"]["applied_after_delivery_seconds"] > 0
    assert "applied_at is later than Yukti's delivery" in reasons


def test_h1_applied_at_must_be_a_time(ledger: Path) -> None:
    c = _world(FakeLog())
    try:
        iid = str(_send(c, _deny("a3" * 16))["instruction_id"])
        _step(c)
        r = c.post("/v1/enforcement/acks", headers={"Authorization": "Bearer tok-gateway-5d1e"},
                   json={"v": "0.2.2", "instruction_id": iid, "gateway_id": "gw-r01-a",
                         "applied_at": "soon", "log_object": key("a3" * 16)})
    finally:
        c.__exit__(None, None, None)
    assert r.status_code == 400


# H2 ─────────────────────────────────────────────────────────────────────────


def test_h2_recovered_instruction_keeps_its_times_and_checks(ledger: Path, tmp_path: Path) -> None:
    trig, late = "b1" * 16, "b2" * 16
    outbox = tmp_path / "outbox.jsonl"
    log = FakeLog(**{key(late): FakeLog.line(late, ts=AFTER)})
    c = _world(log, outbox_path=outbox)
    try:
        iid = str(_send(c, _deny(trig))["instruction_id"])
        _step(c)
        _ack(c, iid, key(trig))
        _step(c)
    finally:
        c.__exit__(None, None, None)
    outbox.write_text("")  # the outbox is lost; the ledger is not
    later = Clock()
    later.t += 10
    c2 = _world(log, clock=later, outbox_path=outbox)
    try:
        p = c2.app.state.enforcer.outbox.by_id[iid]  # type: ignore[attr-defined]
        assert p.delivered_at and p.applied_at == APPLIED and p.verified
        _later(c2, late, outcome="forwarded")
        _step(c2)
    finally:
        c2.__exit__(None, None, None)
    assert len(_keyed(ledger, "enforcement_bypassed")) == 1
    assert len(_keyed(ledger, "enforcement_verified")) == 1  # the trigger, once


# H3 ─────────────────────────────────────────────────────────────────────────


def test_h3_refused_instruction_does_not_stand(ledger: Path) -> None:
    gw = FakeGateway(401, 201)
    c = _world(FakeLog(), gw=gw)
    try:
        first = _send(c, _deny("c1" * 16))
        _step(c)  # refused: wrong instruction credential
        second = _send(c, _deny("c2" * 16))
        _step(c)
    finally:
        c.__exit__(None, None, None)
    assert first["instruction"] == "issued" and second["instruction"] == "issued"
    assert first["instruction_id"] != second["instruction_id"]
    assert [call[2]["instruction_id"] for call in gw.calls] == [
        first["instruction_id"], second["instruction_id"]]


# H4 ─────────────────────────────────────────────────────────────────────────


def test_h4_restart_keeps_one_standing_instruction_per_pair(ledger: Path, tmp_path: Path) -> None:
    outbox = tmp_path / "outbox.jsonl"
    gw = FakeGateway(201)
    c = _world(FakeLog(), gw=gw, outbox_path=outbox)
    try:
        first = _send(c, _deny("d1" * 16))
        _step(c)
    finally:
        c.__exit__(None, None, None)
    c2 = _world(FakeLog(), gw=gw, outbox_path=outbox)
    try:
        again = _send(c2, _deny("d2" * 16))
        _step(c2)
    finally:
        c2.__exit__(None, None, None)
    assert again["instruction"] == "standing"
    assert again["instruction_id"] == first["instruction_id"]
    assert len(gw.calls) == 1
    assert len(_keyed(ledger, "enforcement_instruction")) == 1
    assert replay_main(str(ledger)) == 0


def test_h4_replay_reads_the_recorded_standing_fact(ledger: Path) -> None:
    c = _world(FakeLog())
    try:
        _send(c, _deny("d3" * 16))
        _send(c, _deny("d4" * 16))
    finally:
        c.__exit__(None, None, None)
    facts = [json.loads(line)["record"]["payload"].get("ingest_input", {}).get("relay_standing", "absent")
             for line in ledger.read_text().splitlines()]
    facts = [f for f in facts if f != "absent"]
    assert facts[0] is None and facts[1] and facts[1].startswith("yk-")
    assert replay_main(str(ledger)) == 0


# H5, H6 ─────────────────────────────────────────────────────────────────────


def test_h5_resent_later_call_is_checked_once(ledger: Path) -> None:
    trig, late = "e1" * 16, "e2" * 16
    clock = Clock()
    c = _world(FakeLog(**{key(late): FakeLog.line(late, ts=AFTER)}), clock=clock)
    try:
        iid = str(_send(c, _deny(trig))["instruction_id"])
        _step(c)
        _ack(c, iid, key(trig))
        _later(c, late, outcome="forwarded")
        _step(c)
        _later(c, late, outcome="forwarded")  # the exporter resends the same copy
        _step(c)
        # resent after the duplicate window: judged again as a new input
        clock.t += 3600
        c.app.state.seen_spans = type(c.app.state.seen_spans)(max_spans=10, ttl=1)  # type: ignore[attr-defined]
        again = _later(c, late, outcome="forwarded")
        assert not again.get("duplicate")
        _step(c)
    finally:
        c.__exit__(None, None, None)
    assert len(_keyed(ledger, "enforcement_bypassed")) == 1


def test_h6_one_failing_instruction_does_not_stop_the_others(ledger: Path) -> None:
    class Flaky(FakeLog):
        async def __call__(self, log_object: str) -> tuple[dict[str, Any] | None, str | None]:
            if log_object.startswith("2026/12/21/f1"):
                raise RuntimeError("boom")
            return await super().__call__(log_object)

    other = "f2" * 16
    c = _world(Flaky(**{key(other): FakeLog.line(other, target="other.corp.example")}))
    try:
        a = str(_send(c, _deny("f1" * 16))["instruction_id"])
        b = str(_send(c, _deny("f2" * 16, host="other.corp.example"))["instruction_id"])
        _step(c)
        _ack(c, a, key("f1" * 16))
        _ack(c, b, key("f2" * 16))
        _step(c)
    finally:
        c.__exit__(None, None, None)
    verified = [r["payload"]["enforcement_verified"]["instruction_id"]
                for r in _keyed(ledger, "enforcement_verified")]
    assert verified == [b]


# H7, H8 ─────────────────────────────────────────────────────────────────────


def test_h7_full_queue_is_recorded_not_dropped(ledger: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(enforcement, "MAX_FOLLOWUPS_PER_INSTRUCTION", 1)
    c = _world(FakeLog(**{key(k): None for k in ("g2" * 16, "g3" * 16)}))
    try:
        _send(c, _deny("g1" * 16))
        _later(c, "g2" * 16, outcome="forwarded")
        _later(c, "g3" * 16, outcome="forwarded")  # no room: not checked
        _later(c, "g4" * 16, outcome="forwarded")
        _step(c)
        _step(c)
    finally:
        c.__exit__(None, None, None)
    reasons = [r["payload"]["enforcement_unconfirmed"]["reason"]
               for r in _keyed(ledger, "enforcement_unconfirmed")]
    assert sum("queue was full" in r for r in reasons) == 1


def test_h8_outbox_is_compacted_at_startup(ledger: Path, tmp_path: Path) -> None:
    outbox = tmp_path / "outbox.jsonl"
    c = _world(FakeLog(), outbox_path=outbox)
    try:
        iid = str(_send(c, _deny("h1" * 16))["instruction_id"])
        _step(c)
        _ack(c, iid, key("h1" * 16))
        _step(c)
    finally:
        c.__exit__(None, None, None)
    assert len(outbox.read_text().splitlines()) > 1
    c2 = _world(FakeLog(), outbox_path=outbox)
    try:
        p = c2.app.state.enforcer.outbox.by_id[iid]  # type: ignore[attr-defined]
        assert p.acked and p.verified and p.applied_at == APPLIED
    finally:
        c2.__exit__(None, None, None)
    lines = outbox.read_text().splitlines()
    assert len(lines) == 1 and json.loads(lines[0])["event"] == "snapshot"


# H9 ─────────────────────────────────────────────────────────────────────────


@pytest.mark.parametrize(("field", "value"), [
    ("reason", "yukti DENY: edited"), ("issued_at", "2026-12-15T03:00:00.000000Z"),
    ("span_id", "ffffffffffffffff"),
])
def test_h9_replay_catches_any_edited_instruction_field(ledger: Path, field: str, value: str) -> None:
    c = _world(FakeLog())
    try:
        _send(c, _deny("i1" * 16))
    finally:
        c.__exit__(None, None, None)
    out = []
    for line in ledger.read_text().splitlines():
        entry = json.loads(line)
        instr = entry["record"]["payload"].get("enforcement_instruction")
        if instr:
            instr[field] = value
        out.append(json.dumps(entry))
    ledger.write_text("\n".join(out) + "\n")
    assert replay_main(str(ledger)) == 1


# H10, H11 ───────────────────────────────────────────────────────────────────


def test_h10_relay_named_in_mixed_case_is_recovered(ledger: Path, tmp_path: Path) -> None:
    tokens = {"tok-gateway-5d1e": "Reference-Gateway", DOCS_TOKEN: "agent-docs-helper"}
    outbox = tmp_path / "outbox.jsonl"
    gw = FakeGateway(None)
    c = _app(gw, Clock(), ingest_principals=tokens, outbox_path=outbox,
             gateway_log_readers={"reference-gateway": FakeLog()})
    try:
        iid = str(_send(c, _deny("j1" * 16))["instruction_id"])
    finally:
        c.__exit__(None, None, None)
    (rec,) = _keyed(ledger, "enforcement_instruction")
    assert rec["payload"]["relay"] == "reference-gateway"
    outbox.write_text("")
    up = FakeGateway(201)
    c2 = _app(up, Clock(), ingest_principals=tokens, outbox_path=outbox,
              gateway_log_readers={"reference-gateway": FakeLog()})
    try:
        _step(c2)
    finally:
        c2.__exit__(None, None, None)
    assert [call[2]["instruction_id"] for call in up.calls] == [iid]


def test_h11_direct_span_cannot_claim_to_be_relayed(ledger: Path) -> None:
    c = _world(FakeLog())
    try:
        span = _copy("k1" * 16, "agent-docs-helper", tool="read_note", capability="file_read",
                     target="notes.app.internal")
        span["attributes"].append({"key": "relayed_by", "value": {"stringValue": "reference-gateway"}})
        res = _send(c, span, token=DOCS_TOKEN)
    finally:
        c.__exit__(None, None, None)
    assert "relayed_by" not in res
    # the agent's raw span is kept as sent (the ingest input); every judged record
    # carries the binding's answer instead: not relayed
    for line in ledger.read_text().splitlines():
        payload = json.loads(line)["record"]["payload"]
        if "ingest_input" in payload:
            continue
        assert '"relayed_by": "reference-gateway"' not in json.dumps(payload), payload


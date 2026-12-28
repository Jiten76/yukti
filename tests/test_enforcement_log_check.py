"""ADR-0002 part 3: checking an instruction against the gateway's own log (V1 to V3).

The acknowledgement is the gateway's word; its log line is its record, written to a
compliance-locked bucket under an identity the agent cannot assume. Yukti reads the
triggering call's line after the acknowledgement (V1), reads the line of every later
call on the same agent and target (V2), and records ``enforcement_unconfirmed`` when a
line cannot be read (V3).
"""

from __future__ import annotations

import asyncio
import json
import re
import threading
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from tests.test_enforcement_instructions import (
    APPLIED,
    OPERATOR,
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
from tests.test_relay_binding import TOKENS, _copy
from yukti.serve.api import create_app
from yukti.serve.enforcement import MAX_READ_ATTEMPTS, InstructionTarget
from yukti.serve.gateway_log import (
    GatewayLogConfigError,
    S3LogReader,
    parse_line,
    parse_log_readers,
)
from yukti.serve.replay import replay_main

# T0 is 2026-12-15T02:00:00Z: Yukti delivers at T0, the gateway applies at T0+1
DELIVERED = "2026-12-15T02:00:00.000000Z"
AFTER = "2026-12-15T02:00:05.000000Z"
BEFORE = "2026-12-15T01:59:59.500000Z"


def key(rid: str) -> str:
    return f"2026/12/21/{rid}.json"


@pytest.fixture()
def ledger(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    path = tmp_path / "ledger.jsonl"
    monkeypatch.setenv("YUKTI_MODE", "dataflow")
    monkeypatch.setenv("YUKTI_EVIDENCE_PATH", str(path))
    for name in ("YUKTI_RELAYS", "YUKTI_INSTRUCTION_TARGETS", "YUKTI_EVIDENCE_DIR",
                 "YUKTI_GATEWAY_LOGS", "YUKTI_PRINCIPAL_REGIONS", "YUKTI_OUTBOX_PATH",
                 "YUKTI_ACK_TIMEOUT_SECONDS",
                 "YUKTI_BLOCK_SECONDS", "YUKTI_ENFORCEMENT_CONCURRENCY"):
        monkeypatch.delenv(name, raising=False)
    return path


def _world(log: FakeLog, clock: Clock | None = None, **kw: Any) -> TestClient:
    return _app(FakeGateway(201), clock or Clock(),
                gateway_log_readers={"reference-gateway": log}, **kw)


def _instructed(c: TestClient, rid: str) -> str:
    """GW-02's shape: DENY, instruction delivered, acknowledged, trigger checked."""
    iid = str(_send(c, _deny(rid))["instruction_id"])
    _step(c)
    assert _ack(c, iid, key(rid)).json()["recorded"] is True
    _step(c)
    return iid


def _pending(c: TestClient) -> str:
    return json.dumps(c.get("/api/actions/pending", headers=OPERATOR).json())


@pytest.fixture()
def log() -> FakeLog:
    return FakeLog()


@pytest.fixture()
def world(ledger: Path, log: FakeLog) -> Iterator[TestClient]:
    c = _world(log)
    try:
        yield c
    finally:
        c.__exit__(None, None, None)


# ── V1: what happened to the triggering call ────────────────────────────────


def test_v1_completed_trigger_is_completed_before_enforcement(
    world: TestClient, log: FakeLog, ledger: Path
) -> None:
    rid = "c1" * 16
    iid = _instructed(world, rid)
    assert log.reads == [key(rid)]
    (rec,) = _keyed(ledger, "enforcement_verified")
    body = rec["payload"]["enforcement_verified"]
    assert body["instruction_id"] == iid
    assert body["trigger"] == "completed_before_enforcement"
    assert body["trigger_upstream_status"] == 200
    assert body["applied_at"] == APPLIED
    assert "blocked" not in json.dumps(body)
    assert _keyed(ledger, "enforcement_unconfirmed") == []


def test_v1_trigger_is_read_only_after_the_ack(world: TestClient, log: FakeLog) -> None:
    rid = "c2" * 16
    iid = _send(world, _deny(rid))["instruction_id"]
    _step(world)
    _step(world)
    assert log.reads == []  # delivered, not acknowledged: nothing to verify yet
    _ack(world, iid, key(rid))
    _step(world)
    _step(world)
    assert log.reads == [key(rid)]


@pytest.mark.parametrize(
    ("line", "trigger"),
    [
        ({"outcome": "blocked", "gateway_reason": "egress_denied", "upstream_status": None,
          "completed_at": None}, "blocked_by_gateway"),
        ({"outcome": "forwarded", "upstream_status": None, "completed_at": None},
         "forwarded_before_enforcement"),
    ],
)
def test_v1_trigger_outcome_comes_from_the_log_line(
    ledger: Path, line: dict[str, Any], trigger: str
) -> None:
    rid = "c3" * 16
    c = _world(FakeLog(**{key(rid): FakeLog.line(rid, **line)}))
    try:
        _instructed(c, rid)
    finally:
        c.__exit__(None, None, None)
    (rec,) = _keyed(ledger, "enforcement_verified")
    assert rec["payload"]["enforcement_verified"]["trigger"] == trigger


@pytest.mark.parametrize(
    "change",
    [{"principal": "agent-trader"}, {"target": "other.example"}, {"request_id": "ff" * 16}],
)
def test_v1_a_line_that_is_not_the_trigger_is_unconfirmed(ledger: Path, change: dict[str, Any]) -> None:
    rid = "c4" * 16
    c = _world(FakeLog(**{key(rid): {**FakeLog.line(rid), **change}}))
    try:
        _instructed(c, rid)
        assert "could not confirm the instruction" in _pending(c)
    finally:
        c.__exit__(None, None, None)
    assert _keyed(ledger, "enforcement_verified") == []
    (unc,) = _keyed(ledger, "enforcement_unconfirmed")
    assert "could not be checked" in unc["payload"]["enforcement_unconfirmed"]["reason"]


# ── V2: later calls on the same agent and target ────────────────────────────


def _later(c: TestClient, rid: str, outcome: str = "blocked") -> dict[str, Any]:
    span = _copy(rid, "agent-docs-helper", tool="http_get", capability="http_get",
                 target="policy.corp.example", egress=True)
    attrs = {a["key"]: a for a in span["attributes"]}
    attrs["gateway.outcome"]["value"]["stringValue"] = outcome
    return _send(c, span)


def test_v2_later_call_forwarded_after_applied_is_bypassed(ledger: Path) -> None:
    trig, late = "d1" * 16, "d2" * 16
    log = FakeLog(**{key(late): FakeLog.line(late, ts=AFTER)})
    c = _world(log)
    try:
        iid = _instructed(c, trig)
        # the copy says blocked; the gateway's own log says it went out
        _later(c, late, outcome="blocked")
        _step(c)
        items = c.get("/api/actions/pending", headers=OPERATOR).json()["items"]
        (esc,) = [i for i in items if "enforcement bypassed" in json.dumps(i)]
        assert str(esc.get("priority", "")).lower() in {"high", "priority.high"}, esc
    finally:
        c.__exit__(None, None, None)
    (rec,) = _keyed(ledger, "enforcement_bypassed")
    body = rec["payload"]["enforcement_bypassed"]
    assert body == {
        "instruction_id": iid, "log_object": key(late), "call_ts": AFTER, "applied_at": DELIVERED,
        "upstream_status": 200, "completed_at": "2026-12-15T00:39:59.200000Z",
    }


def test_v2_later_call_held_by_the_instruction_is_recorded_once(ledger: Path) -> None:
    trig, l1, l2 = "d3" * 16, "d4" * 16, "d5" * 16
    blocked = {"outcome": "blocked", "gateway_reason": "yukti_instruction", "ts": AFTER,
               "upstream_status": None, "completed_at": None}
    log = FakeLog()
    c = _world(log)
    try:
        iid = _instructed(c, trig)
        log.lines[key(l1)] = FakeLog.line(l1, instruction_id=iid, **blocked)
        log.lines[key(l2)] = FakeLog.line(l2, instruction_id=iid, **blocked)
        _later(c, l1)
        _later(c, l2)
        _step(c)
    finally:
        c.__exit__(None, None, None)
    assert {key(l1), key(l2)} <= set(log.reads)
    (held,) = _keyed(ledger, "enforcement_held")
    assert held["payload"]["enforcement_held"]["log_object"] == key(l1)
    assert _keyed(ledger, "enforcement_bypassed") == []


def test_v2_later_call_before_applied_is_not_a_bypass(ledger: Path) -> None:
    trig, late = "d6" * 16, "d7" * 16
    c = _world(FakeLog(**{key(late): FakeLog.line(late, ts=BEFORE)}))
    try:
        _instructed(c, trig)
        _later(c, late, outcome="forwarded")
        _step(c)
    finally:
        c.__exit__(None, None, None)
    assert _keyed(ledger, "enforcement_bypassed") == []
    recs = [r["payload"]["enforcement_verified"] for r in _keyed(ledger, "enforcement_verified")]
    assert [r["trigger_log_object"] for r in recs] == [key(trig), key(late)]
    assert recs[1]["trigger"] == "completed_before_enforcement"


def test_v2_copy_before_delivery_is_checked_once_delivered(ledger: Path) -> None:
    """The gateway applies an instruction from its 201 (section 3), so a later call is
    judged from delivery, without waiting for the ack."""
    trig, late = "d8" * 16, "d9" * 16
    log = FakeLog(**{key(late): FakeLog.line(late, ts=AFTER)})
    down = FakeGateway(None, 201)
    clock = Clock()
    c = _app(down, clock, gateway_log_readers={"reference-gateway": log})
    try:
        _send(c, _deny(trig))
        _later(c, late, outcome="forwarded")
        _step(c)  # gateway unreachable: not delivered, so nothing to judge against yet
        assert key(late) not in log.reads
        clock.t += 2
        _step(c)  # delivered (no ack yet): the later call is now checked
    finally:
        c.__exit__(None, None, None)
    assert key(late) in log.reads
    assert len(_keyed(ledger, "enforcement_bypassed")) == 1


def test_v2_other_pairs_and_the_trigger_itself_are_not_followed(ledger: Path) -> None:
    trig = "da" * 16
    log = FakeLog()
    c = _world(log)
    try:
        _instructed(c, trig)
        _send(c, _deny(trig))  # the trigger resent
        _send(c, _deny("db" * 16, host="elsewhere.example"))  # another target
        _send(c, _copy("dc" * 16, "agent-docs-helper", tool="read_note", capability="file_read",
                       target="notes.app.internal"))
        _step(c)
    finally:
        c.__exit__(None, None, None)
    assert key("dc" * 16) not in log.reads
    assert log.reads.count(key(trig)) == 1


def test_v2_queued_check_survives_a_restart(ledger: Path, tmp_path: Path) -> None:
    trig, late = "dd" * 16, "de" * 16
    outbox = tmp_path / "outbox.jsonl"
    down = FakeLog(**{key(late): None})
    c = _world(down, outbox_path=outbox)
    try:
        _instructed(c, trig)
        _later(c, late, outcome="forwarded")
        _step(c)  # unreadable: one attempt, retried later
    finally:
        c.__exit__(None, None, None)
    up = FakeLog(**{key(late): FakeLog.line(late, ts=AFTER)})
    later = Clock()
    later.t += 10
    c2 = _world(up, clock=later, outbox_path=outbox)
    try:
        _step(c2)
    finally:
        c2.__exit__(None, None, None)
    assert up.reads == [key(late)]
    assert len(_keyed(ledger, "enforcement_bypassed")) == 1
    assert len(_keyed(ledger, "enforcement_verified")) == 1  # the trigger, checked once


# ── V3: a line that cannot be read ──────────────────────────────────────────


def test_v3_unreadable_trigger_is_retried_then_unconfirmed(ledger: Path) -> None:
    rid = "e1" * 16
    log = FakeLog(**{key(rid): None})
    clock = Clock()
    c = _world(log, clock=clock)
    try:
        _instructed(c, rid)
        for _ in range(10):
            clock.t += 61
            _step(c)
        assert "could not confirm the instruction" in _pending(c)
    finally:
        c.__exit__(None, None, None)
    assert log.reads.count(key(rid)) == MAX_READ_ATTEMPTS
    (unc,) = _keyed(ledger, "enforcement_unconfirmed")
    assert "HTTP 404" in unc["payload"]["enforcement_unconfirmed"]["reason"]
    assert _keyed(ledger, "enforcement_verified") == []


def test_v3_unreadable_trigger_recovers_if_the_line_appears(ledger: Path) -> None:
    rid = "e2" * 16
    log = FakeLog(**{key(rid): None})
    clock = Clock()
    c = _world(log, clock=clock)
    try:
        _instructed(c, rid)
        del log.lines[key(rid)]  # the line becomes readable
        clock.t += 2
        _step(c)
    finally:
        c.__exit__(None, None, None)
    assert len(_keyed(ledger, "enforcement_verified")) == 1
    assert _keyed(ledger, "enforcement_unconfirmed") == []


def test_v3_unreadable_later_call_is_unconfirmed(ledger: Path) -> None:
    trig, late = "e3" * 16, "e4" * 16
    clock = Clock()
    c = _world(FakeLog(**{key(late): None}), clock=clock)
    try:
        _instructed(c, trig)
        _later(c, late, outcome="forwarded")
        for _ in range(10):
            clock.t += 61
            _step(c)
    finally:
        c.__exit__(None, None, None)
    (unc,) = _keyed(ledger, "enforcement_unconfirmed")
    assert "later call" in unc["payload"]["enforcement_unconfirmed"]["reason"]
    assert _keyed(ledger, "enforcement_bypassed") == []


# ── replay, configuration, the real S3 reader ───────────────────────────────


def test_replay_carries_log_check_records(ledger: Path) -> None:
    trig, late = "f1" * 16, "f2" * 16
    c = _world(FakeLog(**{key(late): FakeLog.line(late, ts=AFTER)}))
    try:
        _instructed(c, trig)
        _later(c, late, outcome="forwarded")
        _step(c)
    finally:
        c.__exit__(None, None, None)
    assert _keyed(ledger, "enforcement_verified") and _keyed(ledger, "enforcement_bypassed")
    assert replay_main(str(ledger)) == 0


def test_instruction_target_without_log_reader_is_refused() -> None:
    targets = {"reference-gateway": InstructionTarget("reference-gateway", "http://gateway:8090", "t")}
    with pytest.raises(GatewayLogConfigError):
        create_app(run_simulator=False, ingest_principals=TOKENS,
                   relays={"reference-gateway": ["agent-docs-helper"]},
                   instruction_targets=targets, gateway_log_readers={})


def test_log_reader_configuration() -> None:
    env = {"YUKTI_GATEWAY_LOG_ACCESS_KEY_REFERENCE_GATEWAY": "reader",
           "YUKTI_GATEWAY_LOG_SECRET_KEY_REFERENCE_GATEWAY": "reader-secret"}
    readers = parse_log_readers("reference-gateway=http://minio:9000/gateway-logs", env,
                                {"reference-gateway"})
    r = readers["reference-gateway"]
    assert isinstance(r, S3LogReader) and r.bucket == "gateway-logs" and r.region == "us-east-1"
    assert "reader-secret" not in repr(r)
    for raw, e, relays in (
        ("reference-gateway=http://minio:9000", env, {"reference-gateway"}),
        ("reference-gateway=http://minio:9000/gateway-logs", {}, {"reference-gateway"}),
        ("reference-gateway=http://minio:9000/gateway-logs", env, set()),
        ("reference-gateway=minio/gateway-logs", env, {"reference-gateway"}),
    ):
        with pytest.raises(GatewayLogConfigError):
            parse_log_readers(raw, e, relays)


def test_parse_line_rules() -> None:
    assert parse_line(b'{"a": 1}\n') == ({"a": 1}, None)
    assert parse_line(b'{"a": 1}\n{"b": 2}\n')[1] == "log object holds 2 lines, expected 1"
    assert parse_line(b"not json\n")[1] == "log line is not JSON"
    assert parse_line(b"[1]\n")[1] == "log line is not an object"
    assert parse_line(b"x" * 70_000)[1] == "log object is too large to be one line"


def test_s3_reader_signs_and_reads_one_line() -> None:
    seen: list[tuple[str, dict[str, str]]] = []
    bodies = {"/gateway-logs/gw-r01-a/2026-12-21/00/" + "ab" * 16 + ".jsonl":
              (200, b'{"request_id": "' + b"ab" * 16 + b'"}\n')}

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            seen.append((self.path, {k.lower(): v for k, v in self.headers.items()}))
            status, body = bodies.get(self.path, (404, b"<Error/>"))
            self.send_response(status)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a: Any) -> None:
            return

    server = HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        reader = S3LogReader(f"http://127.0.0.1:{server.server_address[1]}", "gateway-logs",
                             "reader", "reader-secret")
        good = asyncio.run(reader("gw-r01-a/2026-12-21/00/" + "ab" * 16 + ".jsonl"))
        missing = asyncio.run(reader("gw-r01-a/2026-12-21/00/" + "cd" * 16 + ".jsonl"))
        traversal = asyncio.run(reader("../other-bucket/x.jsonl"))
        inner = asyncio.run(reader("gw-r01-a/../../other-bucket/x.jsonl"))
    finally:
        server.shutdown()
        server.server_close()
    assert good == ({"request_id": "ab" * 16}, None)
    assert missing == (None, "log store answered HTTP 404")
    assert traversal == (None, "log object name rejected")
    assert inner == (None, "log object name rejected")
    assert len(seen) == 2  # the rejected name never left Yukti
    auth = seen[0][1]["authorization"]
    assert re.fullmatch(
        r"AWS4-HMAC-SHA256 Credential=reader/\d{8}/us-east-1/s3/aws4_request, "
        r"SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature=[0-9a-f]{64}", auth
    ), auth
    assert "reader-secret" not in json.dumps(seen)


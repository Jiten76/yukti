"""ADR-0002 part 2: enforcement instructions and acknowledgements (frozen outcomes E1 to E10).

A DENY on a span a trusted relay (the gateway) vouched for sends that gateway one
instruction to contain the agent, in the shape of gateway-interface section 3. The
instruction is on the ledger before it is sent, is sent off the ingest path, survives a
restart, and is acknowledged once by the relay it was sent to.
"""

from __future__ import annotations

import asyncio
import json
import threading
import time
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from tests.test_relay_binding import (
    DOCS_ENVELOPE,
    DOCS_TOKEN,
    GATEWAY_TOKEN,
    OPERATOR,
    OPERATORS,
    RELAYS,
    T0,
    TOKENS,
    _copy,
    _export,
    _gw,
    _records,
)
from yukti.core.policy.base import Decision
from yukti.serve.api import RelayConfigError, create_app
from yukti.serve.enforcement import (
    EnforcementConfigError,
    Enforcer,
    InstructionTarget,
    Outbox,
    http_sender,
    parse_instruction_targets,
    rfc3339,
    token_env_name,
)
from yukti.serve.replay import replay_main

GW_URL = "http://gateway:8090"
GW_INSTRUCTION_TOKEN = "tok-yukti-to-gateway-31f0"
TARGETS = {"reference-gateway": InstructionTarget("reference-gateway", GW_URL, GW_INSTRUCTION_TOKEN)}
# gateway-interface v0.3: expires_at added (ADR-0002 stage 4a)
FIELDS = ("v", "instruction_id", "span_id", "principal", "target", "issued_at", "expires_at", "reason")


#: one second after T0 (2026-12-15T02:00:00Z): the gateway applies an instruction
#: Yukti delivered at T0
APPLIED = "2026-12-15T02:00:01.000000Z"


class Clock:
    def __init__(self) -> None:
        self.t = T0

    def __call__(self) -> float:
        return self.t


class FakeGateway:
    """Stands in for POST /v1/instructions: answers from a script, records every call."""

    def __init__(self, *statuses: int | None) -> None:
        self.statuses = list(statuses) or [201]
        self.calls: list[tuple[str, str, dict[str, Any]]] = []

    async def __call__(self, url: str, token: str, instruction: dict[str, Any]) -> int | None:
        self.calls.append((url, token, json.loads(json.dumps(instruction))))
        return self.statuses.pop(0) if len(self.statuses) > 1 else self.statuses[0]


class FakeLog:
    """Stands in for the gateway's log bucket. By default a log object
    ``2026/12/21/<request id>.json`` reads as a completed call by agent-docs-helper to
    policy.corp.example; ``lines`` overrides any key, ``None`` makes it unreadable."""

    def __init__(self, **lines: dict[str, Any] | None) -> None:
        self.lines: dict[str, dict[str, Any] | None] = dict(lines)
        self.reads: list[str] = []

    @staticmethod
    def line(rid: str, **kw: Any) -> dict[str, Any]:
        return {
            "v": "0.2.2", "ts": "2026-12-15T00:39:59.000000Z", "request_id": rid,
            "gateway_id": "gw-r01-a", "principal": "agent-docs-helper", "tool": "http_get",
            "target": "policy.corp.example", "outcome": "forwarded", "gateway_reason": None,
            "instruction_id": None, "upstream_status": 200,
            "completed_at": "2026-12-15T00:39:59.200000Z", **kw,
        }

    async def __call__(self, log_object: str) -> tuple[dict[str, Any] | None, str | None]:
        self.reads.append(log_object)
        if log_object in self.lines:
            line = self.lines[log_object]
            return (line, None) if line is not None else (None, "log store answered HTTP 404")
        rid = log_object.rsplit("/", 1)[-1].split(".")[0]
        return self.line(rid), None


@pytest.fixture()
def ledger(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    path = tmp_path / "ledger.jsonl"
    monkeypatch.setenv("YUKTI_MODE", "dataflow")
    monkeypatch.setenv("YUKTI_EVIDENCE_PATH", str(path))
    for name in ("YUKTI_RELAYS", "YUKTI_INSTRUCTION_TARGETS", "YUKTI_EVIDENCE_DIR", "YUKTI_GATEWAY_LOGS",
                 "YUKTI_PRINCIPAL_REGIONS", "YUKTI_OUTBOX_PATH", "YUKTI_ACK_TIMEOUT_SECONDS",
                 "YUKTI_BLOCK_SECONDS", "YUKTI_ENFORCEMENT_CONCURRENCY"):
        monkeypatch.delenv(name, raising=False)
    return path


def _app(gateway: FakeGateway, clock: Clock, loop: bool = False, **kw: Any) -> TestClient:
    app = create_app(
        run_simulator=False,
        unbound_agent_decision=Decision.GATE,
        operator_principals=OPERATORS,
        ingest_principals=kw.pop("ingest_principals", TOKENS),
        clock=clock,
        relays=RELAYS,
        instruction_targets=kw.pop("instruction_targets", TARGETS),
        instruction_sender=gateway,
        enforcement_loop=loop,
        gateway_log_readers=kw.pop("gateway_log_readers", {"reference-gateway": FakeLog()}),
        **kw,
    )
    c = TestClient(app)
    c.__enter__()
    assert c.post("/v1/envelopes", headers=OPERATOR, json=DOCS_ENVELOPE).status_code == 200
    return c


def _step(c: TestClient) -> None:
    assert c.portal is not None
    c.portal.call(c.app.state.enforcer.step)  # type: ignore[attr-defined]


def _send(c: TestClient, span: dict[str, Any], token: str = GATEWAY_TOKEN) -> dict[str, Any]:
    r = c.post("/v1/traces", headers=_gw(token), json=_export("reference-gateway", span))
    assert r.status_code == 200, r.text
    (res,) = r.json()["results"]
    return dict(res)


def _deny(rid: str = "a1" * 16, host: str = "Policy.Corp.Example") -> dict[str, Any]:
    return _copy(rid, "agent-docs-helper", tool="http_get", capability="http_get",
                 target=host, egress=True)


def _ack(c: TestClient, iid: str, log_object: str | None, token: str = GATEWAY_TOKEN) -> Any:
    return c.post("/v1/enforcement/acks", headers=_gw(token), json={
        "v": "0.2.2", "instruction_id": iid, "gateway_id": "gw-r01-a",
        "applied_at": APPLIED, "log_object": log_object,
    })


def _keyed(ledger: Path, key: str) -> list[dict[str, Any]]:
    return [r for r in _records(ledger) if key in r["payload"]]


@pytest.fixture()
def world(ledger: Path) -> Iterator[tuple[TestClient, FakeGateway, Clock]]:
    gw, clock = FakeGateway(201), Clock()
    c = _app(gw, clock)
    try:
        yield c, gw, clock
    finally:
        c.__exit__(None, None, None)


# ── E1: one instruction, every field per section 3 ──────────────────────────


def test_e1_deny_on_relayed_span_sends_exactly_one_instruction(
    world: tuple[TestClient, FakeGateway, Clock], ledger: Path
) -> None:
    c, gw, _ = world
    rid = "a1" * 16
    res = _send(c, _deny(rid))
    assert res["decision"] == "DENY" and res["instruction"] == "issued"
    assert gw.calls == []  # nothing is sent on the ingest path
    _step(c)
    _step(c)
    assert len(gw.calls) == 1
    url, token, instr = gw.calls[0]
    assert (url, token) == (GW_URL, GW_INSTRUCTION_TOKEN)
    assert set(instr) == {*FIELDS, "log_object"}
    assert all(isinstance(instr[f], str) and instr[f] for f in FIELDS)
    assert instr["v"] == "0.3"
    assert instr["instruction_id"] == res["instruction_id"]
    assert instr["principal"] == "agent-docs-helper"
    assert instr["target"] == "policy.corp.example"
    assert instr["span_id"] == rid[:16]
    assert instr["log_object"] == f"2026/12/21/{rid}.json"
    assert instr["issued_at"] == rfc3339(T0)  # the server receive clock
    assert instr["expires_at"] == rfc3339(T0 + 900)  # the default block length
    assert "unsanctioned_egress" in instr["reason"]
    # on the ledger before it was sent, then its delivery
    recs = _records(ledger)
    i_instr = next(i for i, r in enumerate(recs) if "enforcement_instruction" in r["payload"])
    i_deliv = next(i for i, r in enumerate(recs) if "enforcement_delivery" in r["payload"])
    assert i_instr < i_deliv
    assert recs[i_instr]["payload"]["enforcement_instruction"] == instr
    assert recs[i_deliv]["payload"]["enforcement_delivery"]["outcome"] == "delivered"
    # the instruction id is derived from the decision record's hash
    decision_sha = recs[i_instr]["parent_sha256s"][0]
    assert instr["instruction_id"] == f"yk-{decision_sha[:32]}"


# ── E2, E3: nothing else sends ──────────────────────────────────────────────


@pytest.mark.parametrize(
    ("span", "decision"),
    [
        (_copy("b2" * 16, "agent-docs-helper", tool="read_note", capability="file_read",
               target="notes.app.internal"), "ALLOW"),
        (_copy("b3" * 16, "agent-docs-helper", tool="read_note", capability="file_read",
               target="notes.app.internal", name="agent-trader"), "GATE"),
        (_copy("b4" * 16, "agent-notes-reader", tool="http_get", capability="http_get",
               target="policy.corp.example", egress=True), "GATE"),
    ],
)
def test_e2_allow_or_gate_sends_nothing(
    world: tuple[TestClient, FakeGateway, Clock], ledger: Path, span: dict[str, Any], decision: str
) -> None:
    c, gw, _ = world
    res = _send(c, span)
    assert res["decision"] == decision
    assert "instruction_id" not in res
    _step(c)
    assert gw.calls == [] and _keyed(ledger, "enforcement_instruction") == []


def test_e3_deny_on_agents_own_span_sends_nothing(
    world: tuple[TestClient, FakeGateway, Clock], ledger: Path
) -> None:
    c, gw, _ = world
    res = _send(c, _deny("e3" * 16), token=DOCS_TOKEN)
    assert res["decision"] == "DENY" and "relayed_by" not in res
    assert "instruction_id" not in res
    _step(c)
    assert gw.calls == [] and _keyed(ledger, "enforcement_instruction") == []


def test_e3_relay_without_instruction_target_sends_nothing(ledger: Path) -> None:
    gw, clock = FakeGateway(201), Clock()
    c = TestClient(create_app(
        run_simulator=False, operator_principals=OPERATORS, ingest_principals=TOKENS,
        clock=clock, relays=RELAYS, instruction_sender=gw,
    ))
    with c:
        c.post("/v1/envelopes", headers=OPERATOR, json=DOCS_ENVELOPE)
        res = _send(c, _deny("e4" * 16))
        assert c.app.state.enforcer is None  # type: ignore[attr-defined]
    assert res["decision"] == "DENY" and "instruction_id" not in res
    assert gw.calls == [] and _keyed(ledger, "enforcement_instruction") == []


# ── E4: a resend or a repeat names the same instruction ─────────────────────


def test_e4_resent_span_issues_no_second_instruction(
    world: tuple[TestClient, FakeGateway, Clock], ledger: Path
) -> None:
    c, gw, _ = world
    first = _send(c, _deny("d4" * 16))
    again = _send(c, _deny("d4" * 16))
    assert again["duplicate"] is True
    assert again["instruction_id"] == first["instruction_id"]
    # a new DENY on the same agent and target, such as the copy of the call the
    # gateway then blocked, names the standing instruction
    later = _send(c, _deny("d5" * 16))
    assert later["decision"] == "DENY" and later["instruction"] == "standing"
    assert later["instruction_id"] == first["instruction_id"]
    _step(c)
    _step(c)
    assert len(gw.calls) == 1
    assert len(_keyed(ledger, "enforcement_instruction")) == 1


# ── E5: off the ingest path, retried, and kept across a restart ─────────────


def test_e5_unreachable_gateway_does_not_delay_ingest(ledger: Path, tmp_path: Path,
                                                      monkeypatch: pytest.MonkeyPatch) -> None:
    class Hanging(FakeGateway):
        async def __call__(self, url: str, token: str, instruction: dict[str, Any]) -> int | None:
            self.calls.append((url, token, instruction))
            await asyncio.sleep(30)
            return None

    def timed(gw: FakeGateway, tag: str) -> tuple[float, int]:
        monkeypatch.setenv("YUKTI_EVIDENCE_PATH", str(tmp_path / f"{tag}.jsonl"))
        c = _app(gw, Clock(), loop=True, outbox_path=tmp_path / f"{tag}.outbox.jsonl")
        try:
            first = _send(c, _deny("50" * 16))  # warm the path
            deadline = time.monotonic() + 5
            while not gw.calls and time.monotonic() < deadline:
                time.sleep(0.02)  # the delivery loop is now busy with the gateway
            assert gw.calls
            spans = [_deny(f"{i:02x}" * 16, host=f"h{i}.example") for i in range(1, 21)]
            t = time.perf_counter()
            for s in spans:
                assert _send(c, s)["decision"] == "DENY"
            elapsed = time.perf_counter() - t
            # an acknowledgement is not held up by a send in flight either
            t = time.perf_counter()
            ack = _ack(c, first["instruction_id"], f"2026/12/21/{'50' * 16}.json")
            assert ack.status_code == 200 and time.perf_counter() - t < 1.0
            return elapsed, len(gw.calls)
        finally:
            c.__exit__(None, None, None)

    reachable, _ = timed(FakeGateway(201), "reachable")
    hanging, calls = timed(Hanging(), "hanging")
    assert calls == 1  # still stuck on the first send, and ingest went on regardless
    assert hanging < reachable * 3 + 0.5, (hanging, reachable)


def test_e5_delivered_once_the_gateway_returns(
    ledger: Path, tmp_path: Path
) -> None:
    gw, clock = FakeGateway(None, 503, 201), Clock()
    c = _app(gw, clock)
    try:
        _send(c, _deny("5a" * 16))
        _step(c)  # network error
        _step(c)  # inside the backoff: not tried
        assert len(gw.calls) == 1
        clock.t += 1.5
        _step(c)  # 503
        assert len(gw.calls) == 2
        clock.t += 1.0
        _step(c)  # inside the doubled backoff
        assert len(gw.calls) == 2
        clock.t += 1.5
        _step(c)
        _step(c)
        assert len(gw.calls) == 3
        (deliv,) = _keyed(ledger, "enforcement_delivery")
        assert deliv["payload"]["enforcement_delivery"]["outcome"] == "delivered"
    finally:
        c.__exit__(None, None, None)


def test_e5_pending_instruction_survives_a_restart(ledger: Path, tmp_path: Path) -> None:
    outbox = tmp_path / "outbox.jsonl"
    down, clock = FakeGateway(None), Clock()
    c = _app(down, clock, outbox_path=outbox)
    try:
        iid = _send(c, _deny("5b" * 16))["instruction_id"]
        _step(c)
    finally:
        c.__exit__(None, None, None)
    assert len(down.calls) == 1
    up = FakeGateway(201)
    later = Clock()
    later.t = T0 + 5  # past the backoff the first server saved with the attempt
    c2 = _app(up, later, outbox_path=outbox)
    try:
        _step(c2)
        _step(c2)
    finally:
        c2.__exit__(None, None, None)
    assert [call[2]["instruction_id"] for call in up.calls] == [iid]
    assert len(_keyed(ledger, "enforcement_instruction")) == 1
    assert len(_keyed(ledger, "enforcement_delivery")) == 1


def test_e5_outbox_defaults_beside_the_ledger(ledger: Path) -> None:
    gw = FakeGateway(None)
    c = _app(gw, Clock())
    try:
        _send(c, _deny("5c" * 16))
    finally:
        c.__exit__(None, None, None)
    outbox = ledger.with_name("ledger.enforcement-outbox.jsonl")
    assert outbox.exists() and '"event": "issued"' in outbox.read_text()


def test_e5_real_http_sender_posts_section_3_shape() -> None:
    seen: list[tuple[str, str | None, dict[str, Any]]] = []

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            n = int(self.headers["Content-Length"])
            seen.append((self.path, self.headers.get("Authorization"), json.loads(self.rfile.read(n))))
            self.send_response(201)
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"{}")

        def log_message(self, *a: Any) -> None:
            return

    server = HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        url = f"http://127.0.0.1:{server.server_address[1]}"
        status = asyncio.run(http_sender(url, "tok-x", {"instruction_id": "yk-1"}))
    finally:
        server.shutdown()
        server.server_close()
    assert status == 201
    assert seen == [("/v1/instructions", "Bearer tok-x", {"instruction_id": "yk-1"})]
    # nothing listening: a network failure, retried later, never an exception
    assert asyncio.run(http_sender("http://127.0.0.1:9", "tok-x", {})) is None


# ── E6: a refusal is recorded once and not retried ──────────────────────────


def test_e6_refused_instruction_is_recorded_and_not_retried(ledger: Path) -> None:
    gw, clock = FakeGateway(400), Clock()
    c = _app(gw, clock)
    try:
        _send(c, _deny("e6" * 16))
        for _ in range(3):
            _step(c)
            clock.t += 120
        assert len(gw.calls) == 1
        (deliv,) = _keyed(ledger, "enforcement_delivery")
        assert deliv["payload"]["enforcement_delivery"] == {
            "instruction_id": gw.calls[0][2]["instruction_id"],
            "outcome": "instruction_refused", "status": 400,
        }
        # a refusal is not a missing acknowledgement
        assert _keyed(ledger, "enforcement_unconfirmed") == []
        pending = json.dumps(c.get("/api/actions/pending").json())
        assert "refused the instruction" in pending
    finally:
        c.__exit__(None, None, None)


# ── E7, E8: acknowledgements ────────────────────────────────────────────────


def test_e7_first_ack_recorded_repeat_is_duplicate(
    world: tuple[TestClient, FakeGateway, Clock], ledger: Path
) -> None:
    c, _, _ = world
    rid = "e7" * 16
    iid = _send(c, _deny(rid))["instruction_id"]
    _step(c)
    first = _ack(c, iid, f"2026/12/21/{rid}.json")
    assert first.status_code == 200 and first.json()["recorded"] is True
    again = _ack(c, iid, f"2026/12/21/{rid}.json")
    assert again.status_code == 200 and again.json() == {
        "instruction_id": iid, "recorded": False, "duplicate": True,
    }
    (ack,) = _keyed(ledger, "enforcement_ack")
    assert ack["payload"]["enforcement_ack"]["gateway_id"] == "gw-r01-a"
    (instr_rec,) = _keyed(ledger, "enforcement_instruction")
    assert ack["sha256"] == first.json()["evidence_sha256"]
    assert ack["parent_sha256s"] == [instr_rec["sha256"]]


def test_e8_ack_rules(world: tuple[TestClient, FakeGateway, Clock], ledger: Path) -> None:
    c, _, _ = world
    rid = "e8" * 16
    iid = _send(c, _deny(rid))["instruction_id"]
    _step(c)
    assert _ack(c, iid, f"2026/12/21/{rid}.json", token=DOCS_TOKEN).status_code == 403
    assert c.post("/v1/enforcement/acks", json={"instruction_id": iid}).status_code == 401
    assert _ack(c, "yk-" + "0" * 32, None).status_code == 404
    bad = _ack(c, iid, "2026/12/21/" + "f" * 32 + ".json")
    assert bad.status_code == 409
    assert _ack(c, iid, "2026/12/21/" + "f" * 32 + ".json").status_code == 409
    (conflict,) = _keyed(ledger, "enforcement_ack_conflict")  # recorded once
    assert conflict["payload"]["enforcement_ack_conflict"]["issued_log_object"] == f"2026/12/21/{rid}.json"
    assert _keyed(ledger, "enforcement_ack") == []
    malformed = c.post("/v1/enforcement/acks", headers=_gw(GATEWAY_TOKEN),
                       json={"instruction_id": iid, "v": "0.2"})
    assert malformed.status_code == 400
    # the right ack is still accepted afterwards
    assert _ack(c, iid, f"2026/12/21/{rid}.json").json()["recorded"] is True


# ── E9: no acknowledgement in time ──────────────────────────────────────────


def test_e9_no_ack_within_timeout_is_unconfirmed(ledger: Path) -> None:
    gw, clock = FakeGateway(201), Clock()
    c = _app(gw, clock, ack_timeout=60.0)
    try:
        rid = "e9" * 16
        iid = _send(c, _deny(rid))["instruction_id"]
        _step(c)
        clock.t += 59
        _step(c)
        assert _keyed(ledger, "enforcement_unconfirmed") == []
        clock.t += 1
        _step(c)
        _step(c)
        (unc,) = _keyed(ledger, "enforcement_unconfirmed")
        assert unc["payload"]["enforcement_unconfirmed"]["instruction_id"] == iid
        assert unc["payload"]["enforcement_unconfirmed"]["delivered"] is True
        # a late acknowledgement is still recorded, beside the unconfirmed record
        assert _ack(c, iid, f"2026/12/21/{rid}.json").json()["recorded"] is True
    finally:
        c.__exit__(None, None, None)


def test_e9_acked_in_time_is_never_unconfirmed(ledger: Path) -> None:
    gw, clock = FakeGateway(201), Clock()
    c = _app(gw, clock, ack_timeout=60.0)
    try:
        rid = "e9" * 15 + "aa"
        iid = _send(c, _deny(rid))["instruction_id"]
        _step(c)
        assert _ack(c, iid, f"2026/12/21/{rid}.json").json()["recorded"] is True
        clock.t += 600
        _step(c)
        assert _keyed(ledger, "enforcement_unconfirmed") == []
    finally:
        c.__exit__(None, None, None)


# ── E10: replay sends nothing and reproduces the instruction records ────────


def test_e10_replay_reproduces_instructions_and_sends_nothing(ledger: Path) -> None:
    gw, clock = FakeGateway(201), Clock()
    c = _app(gw, clock)
    try:
        rid = "ea" * 16
        iid = _send(c, _deny(rid))["instruction_id"]
        _send(c, _deny("eb" * 16))  # standing
        _send(c, _copy("ec" * 16, "agent-docs-helper", tool="read_note", capability="file_read",
                       target="notes.app.internal"))
        _step(c)
        _ack(c, iid, f"2026/12/21/{rid}.json")
        clock.t += 120
        _step(c)
    finally:
        c.__exit__(None, None, None)
    sent = len(gw.calls)
    assert replay_main(str(ledger)) == 0
    assert len(gw.calls) == sent == 1


def test_e10_replay_catches_an_edited_instruction(ledger: Path) -> None:
    gw = FakeGateway(201)
    c = _app(gw, Clock())
    try:
        _send(c, _deny("ed" * 16))
    finally:
        c.__exit__(None, None, None)
    lines = ledger.read_text().splitlines()
    out = []
    for line in lines:
        entry = json.loads(line)
        instr = entry["record"]["payload"].get("enforcement_instruction")
        if instr:
            instr["target"] = "other.example"
        out.append(json.dumps(entry))
    ledger.write_text("\n".join(out) + "\n")
    assert replay_main(str(ledger)) == 1


# ── configuration ───────────────────────────────────────────────────────────


def test_instruction_targets_parse_and_validate() -> None:
    relays = {"reference-gateway": frozenset({"agent-docs-helper"})}
    env = {token_env_name("reference-gateway"): "tok"}
    assert token_env_name("reference-gateway") == "YUKTI_INSTRUCTION_TOKEN_REFERENCE_GATEWAY"
    parsed = parse_instruction_targets("reference-gateway=http://gateway:8090/", env, relays)
    assert parsed["reference-gateway"].url == "http://gateway:8090"
    assert "tok" not in repr(parsed)
    for raw, e in (
        ("other=http://gateway:8090", env),
        ("reference-gateway=http://gateway:8090", {}),
        ("reference-gateway=gateway:8090", env),
        ("reference-gateway=http://a:1,reference-gateway=http://b:2", env),
    ):
        with pytest.raises(EnforcementConfigError):
            parse_instruction_targets(raw, e, relays)


def test_server_refuses_targets_without_relay(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("YUKTI_RELAYS", raising=False)
    monkeypatch.setenv("YUKTI_INSTRUCTION_TARGETS", "reference-gateway=http://gateway:8090")
    monkeypatch.setenv("YUKTI_INSTRUCTION_TOKEN_REFERENCE_GATEWAY", "tok")
    with pytest.raises(EnforcementConfigError):
        create_app(run_simulator=False, ingest_principals=TOKENS)
    with pytest.raises(RelayConfigError):
        create_app(run_simulator=False, ingest_principals=TOKENS, relays={},
                   instruction_targets=TARGETS)


def test_targets_from_environment(ledger: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("YUKTI_RELAYS", "reference-gateway=agent-docs-helper")
    monkeypatch.setenv("YUKTI_INSTRUCTION_TARGETS", "reference-gateway=http://gateway:8090")
    monkeypatch.setenv("YUKTI_INSTRUCTION_TOKEN_REFERENCE_GATEWAY", "tok-env")
    monkeypatch.setenv("YUKTI_ACK_TIMEOUT_SECONDS", "15")
    monkeypatch.setenv("YUKTI_GATEWAY_LOGS", "reference-gateway=http://minio:9000/gateway-logs")
    monkeypatch.setenv("YUKTI_GATEWAY_LOG_ACCESS_KEY_REFERENCE_GATEWAY", "reader")
    monkeypatch.setenv("YUKTI_GATEWAY_LOG_SECRET_KEY_REFERENCE_GATEWAY", "reader-secret")
    app = create_app(run_simulator=False, ingest_principals=TOKENS, operator_principals=OPERATORS)
    enforcer = app.state.enforcer
    assert enforcer is not None and enforcer.ack_timeout == 15.0
    assert enforcer.targets["reference-gateway"].token == "tok-env"


def test_instruction_and_delivery_are_recorded_in_the_agents_region(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from yukti.core.evidence.regional import regional_ledgers
    from yukti.serve.api import RegionConfig

    monkeypatch.setenv("YUKTI_MODE", "dataflow")
    monkeypatch.delenv("YUKTI_EVIDENCE_PATH", raising=False)
    root = tmp_path / "evidence"
    cfg = RegionConfig(principal_regions={"agent-docs-helper": "eu-west"}, default="us-east",
                       evidence_dir=root)
    gw, clock = FakeGateway(201), Clock()
    c = _app(gw, clock, regions=cfg, outbox_path=tmp_path / "outbox.jsonl")
    try:
        rid = "ee" * 16
        iid = _send(c, _deny(rid))["instruction_id"]
        _step(c)
        assert _ack(c, iid, f"2026/12/21/{rid}.json").json()["recorded"] is True
    finally:
        c.__exit__(None, None, None)
    ledgers = regional_ledgers(root)
    eu = ledgers["eu-west"].read_text()
    us = ledgers["us-east"].read_text() if "us-east" in ledgers else ""
    for key in ("enforcement_instruction", "enforcement_delivery", "enforcement_ack"):
        assert key in eu and key not in us
    for ledger in ledgers.values():
        assert replay_main(str(ledger.parent)) == 0


def test_e5_instruction_on_ledger_but_not_in_outbox_is_recovered(
    ledger: Path, tmp_path: Path
) -> None:
    """A crash after the ledger write and before the outbox write loses nothing."""
    outbox = tmp_path / "outbox.jsonl"
    down = FakeGateway(None)
    c = _app(down, Clock(), outbox_path=outbox)
    try:
        iid = _send(c, _deny("5d" * 16))["instruction_id"]
    finally:
        c.__exit__(None, None, None)
    outbox.write_text("")  # the outbox event never reached the disk
    up, clock = FakeGateway(201), Clock()
    c2 = _app(up, clock, outbox_path=outbox)
    try:
        _step(c2)
        assert [call[2]["instruction_id"] for call in up.calls] == [iid]
        assert iid in outbox.read_text()  # back in the outbox (compacted to a snapshot)
    finally:
        c2.__exit__(None, None, None)


def test_e5_recovery_does_not_resend_or_reflag_an_acked_instruction(
    ledger: Path, tmp_path: Path
) -> None:
    outbox = tmp_path / "outbox.jsonl"
    gw, clock = FakeGateway(201), Clock()
    c = _app(gw, clock, outbox_path=outbox)
    try:
        rid = "5e" * 16
        iid = _send(c, _deny(rid))["instruction_id"]
        _step(c)
        assert _ack(c, iid, f"2026/12/21/{rid}.json").json()["recorded"] is True
    finally:
        c.__exit__(None, None, None)
    outbox.write_text("")
    again, later = FakeGateway(201), Clock()
    later.t = T0 + 600
    c2 = _app(again, later, outbox_path=outbox)
    try:
        _step(c2)
        assert again.calls == []
        assert _keyed(ledger, "enforcement_unconfirmed") == []
        assert _ack(c2, iid, f"2026/12/21/{rid}.json").json()["duplicate"] is True
    finally:
        c2.__exit__(None, None, None)


def test_e3_relay_judged_as_itself_is_never_told_to_block(ledger: Path) -> None:
    """A DENY on a span the relay sent for itself (no agent vouched) instructs no one:
    the gateway is never told to block its own calls."""
    gw = FakeGateway(201)
    c = _app(gw, Clock())
    try:
        r = c.post("/v1/envelopes", headers=OPERATOR, json={
            "agent": "reference-gateway", "task": "health checks", "tool_allowlist": ["http_get"],
            "target_allowlist": [], "egress_allowlist": ["api.sanctioned.internal"],
            "capability_grant": ["http_get"],
        })
        assert r.status_code == 200, r.text
        span = _copy("b9" * 16, None, tool="http_get", capability="http_get",
                     target="policy.corp.example", egress=True)
        span["attributes"].append({"key": "gen_ai.agent.name", "value": {"stringValue": "reference-gateway"}})
        res = _send(c, span)
        _step(c)
    finally:
        c.__exit__(None, None, None)
    assert res["authenticated_principal"] == "reference-gateway"
    assert res["decision"] == "DENY"
    assert "instruction_id" not in res
    assert gw.calls == []
    assert _keyed(ledger, "enforcement_instruction") == []


def test_e4_issuing_a_known_instruction_again_keeps_its_state(tmp_path: Path) -> None:
    """Enforcer.issue is idempotent by id: a second issue (as recovery may make) never
    resets a delivered and acknowledged instruction back to pending."""
    async def record(*a: Any) -> str:
        return "0" * 64

    outbox = Outbox(tmp_path / "o.jsonl")
    enf = Enforcer(targets=TARGETS, outbox=outbox, clock=lambda: 0.0, record=record)
    instr = {"instruction_id": "yk-" + "1" * 32, "principal": "agent-docs-helper",
             "target": "policy.corp.example", "log_object": "k", "issued_at": "t", "span_id": "s"}
    enf.issue(instr, "reference-gateway", None, "t1", "a" * 64, 0.0)
    outbox.append({"event": "delivered", "instruction_id": instr["instruction_id"], "status": 201})
    outbox.append({"event": "acked", "instruction_id": instr["instruction_id"], "applied_at": "x"})
    enf.issue(instr, "reference-gateway", None, "t1", "a" * 64, 0.0)
    p = Outbox(tmp_path / "o.jsonl").by_id[instr["instruction_id"]]
    assert p.delivered and p.acked
    assert [e["event"] for e in map(json.loads, (tmp_path / "o.jsonl").read_text().splitlines())] == [
        "issued", "delivered", "acked"]

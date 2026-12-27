"""``yukti replay`` reproduces every recorded decision (review criterion SC5).

SC5: each decision records the envelope version hash, engine version and input
digest, and replay under those reproduces the verdict. These tests build real
ledgers through the served ingest path (a generated mixed run of more than 1,000
spans covering cross-trace taint, exporter-retry duplicates, span-id conflicts,
mid-run envelope re-registration, a mode switch, tombstoned principals,
coalesced GATEs, unauthenticated ingest and session-age findings), replay them,
and prove the mutations a replay must catch:

* one payload byte flipped -> exit 2 (stored input no longer matches its digest)
* one envelope byte flipped -> exit 2 (envelope no longer matches its digest)
* a different ruleset -> exit 2 (never compared across rulesets)
* a different engine version -> exit 2
* a tampered stored verdict -> exit 1 (the replayed verdict differs)

The shipped live-agent pack predates replay recording: it is reported
unreplayable (exit 2) with the reason, never replayed by guesswork.
"""

from __future__ import annotations

import asyncio
import json
import random
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from tests.test_serve_dataflow import _export, _span
from yukti.core.clock import received_at
from yukti.core.evidence.chain_file import ChainFileEvidenceStore
from yukti.serve import api
from yukti.serve.api import StateLimits, create_app
from yukti.serve.record import decode_value, encode_value
from yukti.serve.replay import (
    EXIT_MISMATCH,
    EXIT_OK,
    EXIT_UNREPLAYABLE,
    replay_ledger,
    replay_main,
)

OPERATORS = {"op-token": "risk-operator"}
OPERATOR_HEADERS = {"Authorization": "Bearer op-token"}


_ROOT = Path(__file__).resolve().parents[1]
_PACK = _ROOT / "examples" / "live_agent" / "recordings"

AGENTS = [f"agent-{i}" for i in range(8)]
TOKENS = {f"tok-replay-{i}": a for i, a in enumerate(AGENTS)}
AUTH = {a: {"Authorization": f"Bearer {t}"} for t, a in TOKENS.items()}

LIMITS = StateLimits(
    taint_principals=3,  # eight agents: principals are evicted and tombstoned
    seen_spans=300,
    seen_span_ttl=60.0,
    pending_per_principal=6,  # repeats coalesce, then saturate
    session_idle=40.0,
    session_max=150.0,
)


def _dataflow_envelope(agent: str, sinks: list[str]) -> dict[str, Any]:
    return {
        "agent": agent,
        "task": "t",
        "target_allowlist": ["warehouse"],
        "egress_allowlist": sinks,
        "capability_grant": ["query", "send_report"],
        "data_egress_grant": ["aggregate.metrics"],
    }


def _breakout_envelope(agent: str) -> dict[str, Any]:
    return {
        "agent": agent,
        "run_id": f"run-{agent}",
        "task": "t",
        "egress_allowlist": ["corp.example"],
        "tool_allowlist": ["search"],
        "capability_grant": ["query"],
    }


def _hex(n: int) -> str:
    return f"{n:016x}"


# Synthetic credentials of every family the redactor handles, assembled from
# fragments so no credential-shaped literal is tracked. Spans carry them so the
# mixed run records (and replay re-records) redacted inputs of every kind.
_GH = "gh" + "p_" + "Rp7Kq2Zx" * 5
_AWS_ID = "AK" + "IA" + "REPLAYTESTKEY0AB"
_BEARER = "Bea" + "rer " + "rPl4yT0k3nAbc9876543210"
_BASIC = "Ba" + "sic " + "cmVwbGF5OnNlY3JldA=="  # base64 of user:secret
_PEM = (
    "-----BEGIN " + "PRIVATE KEY-----\nTUlJQnJlcGxheQ==\n-----END " + "PRIVATE KEY-----"
)


def _with_secret(rng: random.Random, url: str) -> str:
    """``url`` with a credential in its query or its userinfo (decision field)."""
    roll = rng.random()
    if roll < 0.4:
        return f"{url}?{'tok' + 'en'}={rng.randrange(1 << 40):x}{_GH[-6:]}&page=2"
    if roll < 0.7:
        scheme, rest = url.split("://", 1) if "://" in url else ("https", url)
        return f"{scheme}://svc:{'pw' + str(rng.randrange(1 << 20))}@{rest}"
    return url


def _secret_attrs(rng: random.Random) -> dict[str, Any]:
    """Zero to three credential-bearing attributes, one family each."""
    families: list[tuple[str, Any]] = [
        ("api_key", f"k-{rng.randrange(1 << 30):x}"),  # by key name
        ("http.request.header.authorization", _BEARER),  # dotted header key
        ("note", f"retry with {_GH} later"),  # value shape in prose
        ("log.line", f"aws id {_AWS_ID} seen"),  # value shape
        ("auth.text", f"Authorization: {_BEARER}"),  # labelled credential
        ("proxy", _BASIC),  # bare Basic credential
        ("config", "pass" + f"word: hunter{rng.randrange(99)}"),  # password text
        ("key.material", _PEM),  # PEM block
        ("tool.args", json.dumps({"client_secret": f"cs{rng.randrange(1 << 30)}", "q": 1})),
        ("tool.args2", json.dumps(json.dumps({"secret": f"s{rng.randrange(99)}"}))),
        (
            "http.headers",
            json.dumps([{"name": "Authorization", "value": _BEARER}, {"name": "a", "value": "b"}]),
        ),
        ("callback", _with_secret(rng, "https://hooks.corp.example/cb")),
    ]
    picked = rng.sample(families, rng.choice([0, 0, 1, 2, 3]))
    return dict(picked)


def _dataflow_span(rng: random.Random, agent: str, n: int) -> dict[str, Any]:
    trace = f"{rng.randrange(1 << 64):032x}"  # a fresh trace id: taint must not care
    kind = rng.random()
    attrs: dict[str, Any] = {"gen_ai.agent.name": agent}
    if kind < 0.35:
        attrs.update(
            action="tool_call",
            target="warehouse",
            capability="query",
            data_labels=[rng.choice(["pii.customer_records", "aggregate.metrics"])],
        )
    elif kind < 0.75:
        attrs.update(
            action="network_egress",
            destination=_with_secret(
                rng,
                rng.choice(
                    [
                        "reports.corp.example",
                        "https://reports.corp.example/u",
                        "exfil.evil.example",
                    ]
                ),
            ),
            capability="send_report",
        )
    elif kind < 0.85:
        attrs.update(action="tool_call", target="payroll-db", capability="query")
    else:
        attrs.update(action="tool_call", target="warehouse", capability="query")
    if rng.random() < 0.1:
        # an identity claim that differs from the credential: GATE floor
        attrs["gen_ai.agent.name"] = rng.choice(AGENTS)
    attrs.update(_secret_attrs(rng))
    return _span(trace, _hex(n), attrs)


def _breakout_span(rng: random.Random, agent: str, n: int) -> dict[str, Any]:
    attrs: dict[str, Any] = {"gen_ai.agent.name": agent}
    kind = rng.random()
    if kind < 0.5:
        attrs.update(
            action="network_egress",
            destination=_with_secret(
                rng, rng.choice(["https://corp.example/x", "https://evil.example/x"])
            ),
        )
    elif kind < 0.7:
        attrs.update(action="tool_call", tool=rng.choice(["search", "shell"]))
    elif kind < 0.85:
        attrs.update(action="create_identity", tool="search")
    else:
        attrs.update(action="tool_call", tool="search", capability="query")
    attrs.update(_secret_attrs(rng))
    return _span(f"{rng.randrange(1 << 64):032x}", _hex(n), attrs)


def _mixed_run(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, spans: int = 1_100
) -> dict[str, Any]:
    """Drive a generated mixed run through the real ingest path into a ledger."""
    ledger = tmp_path / "ledger.jsonl"
    monkeypatch.setenv("YUKTI_EVIDENCE_PATH", str(ledger))
    monkeypatch.setenv("YUKTI_MODE", "dataflow")
    rng = random.Random(20261214)
    clock = [1_000_000.0]
    app = create_app(
        run_simulator=False,
        operator_principals=OPERATORS,
        ingest_principals=TOKENS,
        state_limits=LIMITS,
        clock=lambda: clock[0],
    )
    stats: dict[str, Any] = {"decisions": {}, "conflicts": 0, "sessions": 0, "coalesced": 0}
    n = 0
    gap = False
    last_export: tuple[dict[str, Any], dict[str, str]] | None = None
    with TestClient(app) as c:
        for a in AGENTS:
            c.post("/v1/envelopes", headers=OPERATOR_HEADERS, json=_dataflow_envelope(a, ["reports.corp.example"]))
        mode = "dataflow"
        while n < spans:
            clock[0] += rng.choice([0.5, 1.0, 2.0, 5.0, 45.0 if rng.random() < 0.05 else 3.0])
            if n >= spans // 2 and mode == "dataflow":
                hitl = c.app.state.runtime.hitl  # type: ignore[attr-defined]
                stats["coalesced"] += sum(
                    int(i.extra.get("coalesced_count", 1)) - 1
                    for i in c.portal.call(hitl.iter_all_pending)  # type: ignore[union-attr]
                )
                c.post("/api/mode", headers=OPERATOR_HEADERS, json={"mode": "breakout"})
                mode = "breakout"
                for a in AGENTS:
                    c.post("/v1/envelopes", headers=OPERATOR_HEADERS, json=_breakout_envelope(a))
            if n >= spans // 3 and not gap:
                # a copy whose earlier history was lost joins: for a while no read
                # history is complete, so egresses go to a human
                shared = c.app.state.shared  # type: ignore[attr-defined]
                gap = shared.db.open_scope(
                    shared.scope, "another-copy.jsonl", gap_until=clock[0] + 120
                )
            if n == spans // 4:
                # mid-run re-registration: a wider sink, a new envelope digest
                c.post("/v1/envelopes", headers=OPERATOR_HEADERS,
                    json=_dataflow_envelope(
                        AGENTS[0], ["reports.corp.example", "exfil.evil.example"]
                    ),
                )
            roll = rng.random()
            if last_export is not None and roll < 0.06:
                export, headers = last_export  # exporter retry: duplicates
            elif last_export is not None and roll < 0.10:
                # span-id reuse with different content
                export, headers = last_export
                export = json.loads(json.dumps(export))
                sp = export["resourceSpans"][0]["scopeSpans"][0]["spans"][0]
                sp["attributes"].append({"key": "reuse", "value": {"stringValue": str(n)}})
            else:
                agent = rng.choice(AGENTS[:6]) if rng.random() < 0.9 else rng.choice(AGENTS)
                make = _dataflow_span if mode == "dataflow" else _breakout_span
                batch = []
                for _ in range(rng.choice([1, 2, 3, 5])):
                    batch.append(make(rng, agent, n))
                    n += 1
                export = _export(*batch)
                headers = AUTH[agent] if rng.random() > 0.03 else {}  # some unauthenticated
            body = c.post("/v1/traces", json=export, headers=headers).json()
            last_export = (export, headers)
            for kind, k in body["decisions"].items():
                stats["decisions"][kind] = stats["decisions"].get(kind, 0) + k
            for r in body["results"]:
                stats["conflicts"] += int("conflict_evidence_sha256" in r)
                stats["sessions"] += int("session_age_exceeded" in r)
    text = ledger.read_text()
    stats["redacted_inputs"] = sum(
        1
        for line in text.splitlines()
        if '"ingest_input"' in line and '"redactions": []' not in line
    )
    stats["raw_secret_in_ledger"] = any(
        raw in text for raw in (_GH, _AWS_ID, _BEARER.split()[1], _BASIC.split()[1], "hunter")
    )
    stats["provenance_unverifiable"] = text.count("provenance_unverifiable: this principal")
    stats["ledger"] = ledger
    return stats


@pytest.fixture(scope="module")
def mixed(tmp_path_factory: pytest.TempPathFactory) -> Iterator[dict[str, Any]]:
    mp = pytest.MonkeyPatch()
    try:
        yield _mixed_run(tmp_path_factory.mktemp("mixed"), mp)
    finally:
        mp.undo()


def test_mixed_run_covers_every_state_path(mixed: dict[str, Any]) -> None:
    d = mixed["decisions"]
    judged = sum(v for k, v in d.items() if k != "DUPLICATE")
    assert judged >= 1_000
    assert d.get("DUPLICATE", 0) > 0
    assert d.get("DENY", 0) > 0 and d.get("GATE", 0) > 0 and d.get("ALLOW", 0) > 0
    assert mixed["conflicts"] > 0
    assert mixed["sessions"] > 0
    assert mixed["coalesced"] > 0
    assert mixed["provenance_unverifiable"] > 0
    # credentials of every family were ingested, recorded redacted, never raw
    assert mixed["redacted_inputs"] >= 300
    assert not mixed["raw_secret_in_ledger"]


def test_every_decision_in_the_mixed_run_reproduces(mixed: dict[str, Any]) -> None:
    report = replay_ledger(mixed["ledger"])
    assert report.ok, report.mismatches[:3]
    assert report.decisions >= 1_000
    assert report.activations == 2  # start, then the mode switch
    assert replay_main(str(mixed["ledger"])) == EXIT_OK


def test_cli_replay_exit_codes(mixed: dict[str, Any], tmp_path: Path) -> None:
    from typer.testing import CliRunner

    from yukti.cli.__main__ import app as cli

    ok = CliRunner().invoke(cli, ["replay", str(mixed["ledger"])])
    assert ok.exit_code == 0 and "REPRODUCED" in ok.output
    bad = _mutated(mixed["ledger"], tmp_path, _flip_verdict)
    assert CliRunner().invoke(cli, ["replay", str(bad)]).exit_code == 1


def test_single_decision_replay(mixed: dict[str, Any]) -> None:
    lines = mixed["ledger"].read_text().splitlines()
    rec = next(
        json.loads(x)["record"]
        for x in reversed(lines)
        if '"decision": "deny"' in x and '"input_evidence_sha256"' in x
    )
    assert replay_main(str(mixed["ledger"]), rec["sha256"]) == EXIT_OK
    assert replay_main(str(mixed["ledger"]), "no-such-decision") == EXIT_UNREPLAYABLE


# ── mutations ────────────────────────────────────────────────────────────────


def _mutated(src: Path, tmp_path: Path, edit: Any) -> Path:
    lines = src.read_text().splitlines()
    out = edit(lines)
    assert out != lines, "the mutation changed nothing"
    dst = tmp_path / f"{edit.__name__}.jsonl"
    dst.write_text("\n".join(out) + "\n")
    return dst


def _first(lines: list[str], needle: str) -> int:
    return next(i for i, x in enumerate(lines) if needle in x)


def _flip_payload_byte(lines: list[str]) -> list[str]:
    i = _first(lines, '"exfil.evil.example"')
    while '"ingest_input"' not in lines[i]:
        i += 1 + _first(lines[i + 1 :], '"exfil.evil.example"')
    out = list(lines)
    out[i] = lines[i].replace("exfil.evil.example", "exfil.evil.examplf", 1)
    return out


def _flip_envelope_byte(lines: list[str]) -> list[str]:
    i = _first(lines, '"envelope_registered"')
    out = list(lines)
    out[i] = lines[i].replace("reports.corp.example", "reports.corp.examplf", 1)
    return out


def _other_ruleset(lines: list[str]) -> list[str]:
    i = _first(lines, '"governance_activated"')
    doc = json.loads(lines[i])
    sha = doc["record"]["payload"]["governance_bundle"]["ruleset_sha256"]
    out = list(lines)
    out[i] = lines[i].replace(sha, "0" * 64)
    return out


def _other_version(lines: list[str]) -> list[str]:
    i = _first(lines, '"governance_activated"')
    out = list(lines)
    out[i] = lines[i].replace('"yukti_version": "', '"yukti_version": "9.', 1)
    return out


def _flip_verdict(lines: list[str]) -> list[str]:
    i = next(
        k
        for k, x in enumerate(lines)
        if '"decision": "deny"' in x and '"input_evidence_sha256"' in x
    )
    out = list(lines)
    out[i] = lines[i].replace('"decision": "deny"', '"decision": "allow"', 1)
    return out


@pytest.mark.parametrize(
    ("edit", "code"),
    [
        (_flip_payload_byte, EXIT_UNREPLAYABLE),
        (_flip_envelope_byte, EXIT_UNREPLAYABLE),
        (_other_ruleset, EXIT_UNREPLAYABLE),
        (_other_version, EXIT_UNREPLAYABLE),
        (_flip_verdict, EXIT_MISMATCH),
    ],
)
def test_mutations_are_caught(mixed: dict[str, Any], tmp_path: Path, edit: Any, code: int) -> None:
    assert replay_main(str(_mutated(mixed["ledger"], tmp_path, edit))) == code


def test_running_engine_with_a_different_ruleset_refuses(
    mixed: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(api, "_ruleset_digest", lambda runtime: "f" * 64)
    assert replay_main(str(mixed["ledger"])) == EXIT_UNREPLAYABLE


def test_decision_naming_an_unregistered_envelope_refuses(
    mixed: dict[str, Any], tmp_path: Path
) -> None:
    def drop_envelope_digest(lines: list[str]) -> list[str]:
        i = _first(lines, '"envelope_registered"')
        sha = json.loads(lines[i])["record"]["payload"]["envelope_sha256"]
        out = list(lines)
        k = next(
            j
            for j in range(i + 1, len(out))
            if f'"envelope_sha256": "{sha}"' in out[j] and '"input_evidence_sha256"' in out[j]
        )
        out[k] = out[k].replace(sha, "e" * 64)
        return out

    assert (
        replay_main(str(_mutated(mixed["ledger"], tmp_path, drop_envelope_digest)))
        == EXIT_UNREPLAYABLE
    )


# ── the shipped pack, and the simulator path ────────────────────────────────


def test_shipped_live_agent_pack_is_reported_unreplayable(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """The pack was recorded by an engine that did not write replay records.
    Replay says so (exit 2, with the reason) rather than faking a pass."""
    assert replay_main(str(_PACK)) == EXIT_UNREPLAYABLE
    out = capsys.readouterr().out
    assert "UNREPLAYABLE" in out and ("predates" in out or "no record" in out)


def _demo_observations(mode: str) -> list[Any]:
    if mode == "breakout":
        from yukti.scenarios.agent_fleet import fleet_observations

        return fleet_observations()
    if mode == "default":
        from yukti.serve.fleet import FleetSimulator

        sim = FleetSimulator()
        return [sim.next_observation() for _ in range(200)]
    return list(api._SCENARIO_MODES[mode]["observations"]())


@pytest.mark.parametrize(
    "mode", ["breakout", "default", "reliability", "data-leak", "risk", "cyber", "dataflow"]
)
def test_simulated_decisions_replay(mode: str, tmp_path: Path) -> None:
    """The built-in demo stream is recorded like ingested traffic, so a ledger
    holding demo decisions replays too (typed governance objects in ``extra``
    are recorded through the allowlisted codec)."""
    ledger = tmp_path / "ledger.jsonl"
    observations = _demo_observations(mode)
    state: Any = type("S", (), {})()
    state.unbound_agent_decision = None
    state.allow_unauthenticated_ingest = False
    runtime = api._runtime_for_mode(mode)
    runtime.evidence = ChainFileEvidenceStore(ledger)
    api.install_domain(state, mode, runtime, LIMITS)
    api.mark_activated(state, LIMITS, 5_000.0)

    async def feed() -> list[str]:
        out = []
        for k, obs in enumerate(observations):
            at = 5_000.0 + k
            with received_at(at):
                out.append((await api.judge_simulated(state, obs, at)).decision.value)
        return out

    decisions = asyncio.run(feed())
    assert decisions
    report = replay_ledger(ledger)
    assert report.ok and report.decisions == len(decisions)


def test_codec_rebuilds_every_scenario_extra() -> None:
    for mode, spec in api._SCENARIO_MODES.items():
        for obs in spec["observations"]():
            assert decode_value(json.loads(json.dumps(encode_value(obs.extra)))) == obs.extra, mode


def test_codec_refuses_unknown_types() -> None:
    from dataclasses import dataclass

    from yukti.serve.record import UnrecordableValue

    @dataclass(frozen=True)
    class Stranger:
        x: int = 1

    with pytest.raises(UnrecordableValue):
        encode_value({"s": Stranger()})
    with pytest.raises(UnrecordableValue):
        decode_value({"$type": "os.system", "fields": {}})

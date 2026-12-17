"""SC7: regional evidence.

"One chain per region, each anchored at least hourly, plus a daily
cross-region root; no record leaves its region."

Covered here, end to end through the served engine:

* the region comes from operator configuration of the authenticated
  principal, never from the span (a span claiming another region, or another
  agent's name, does not move its record);
* each region writes its own chain, bound to its region genesis; no byte of
  one region's records appears in another region's ledger;
* each regional chain verifies and replays on its own, and a line moved
  from one region's chain into another's breaks it;
* decisions are the same as a single-region server's for the same traffic;
* the daily root commits to region tips only, re-derives, and catches a
  rebuilt region chain;
* the anchor-due check reports a region with a record unanchored past the
  hour, an anchor that is not on its chain, and a missing daily root, and is
  satisfied by the real signing flow (``scripts/anchor-tip.sh``);
* a single-region ledger still starts from the all-zero genesis, so every
  ledger written before this verifies unchanged.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from tests.test_serve_dataflow import _export, _span
from yukti.core.evidence.anchor import allowed_signer_line, ssh_keygen_available
from yukti.core.evidence.chain_file import ChainFileEvidenceStore, tip_of, verify_chain_file
from yukti.core.evidence.regional import (
    RegionError,
    anchor_due,
    anchor_target,
    build_daily_root,
    check_region,
    parse_principal_regions,
    region_genesis,
    regional_ledgers,
    verify_daily_root,
    write_daily_root,
)
from yukti.serve.api import RegionConfig, create_app
from yukti.serve.replay import replay_main

#: The envelope is the operator's to declare; agents' ingest tokens are refused there.
OPERATORS = {"op-token": "risk-operator"}
OPERATOR_HEADERS = {"Authorization": "Bearer op-token"}


REPO = Path(__file__).resolve().parents[1]
EU, US = "eu-west", "us-east"
TOKENS = {"tok-eu": "eu-agent", "tok-us": "us-agent", "tok-ap": "ap-agent"}
T0 = 1_797_300_000.0  # 2026-12-15T00:40Z; the receive clock
_KEY = "sk-" + "proj-" + "Zz9Yy8Xx7Ww6Vv5Uu4" + "Tt3Ss2Rr1Qq0Pp9Oo8"


class _Clock:
    def __init__(self, t: float) -> None:
        self.t = t

    def __call__(self) -> float:
        return self.t


def _envelope(agent: str) -> dict[str, Any]:
    return {
        "agent": agent,
        "task": "t",
        "target_allowlist": ["warehouse"],
        "egress_allowlist": ["reports.corp.example"],
        "capability_grant": ["query", "send_report"],
        "data_egress_grant": ["aggregate.metrics"],
    }


def _spans(tag: str, n: int, agent: str, start: float = T0) -> list[dict[str, Any]]:
    out = []
    for i in range(n):
        attrs: dict[str, Any] = {"gen_ai.agent.name": agent}
        if i % 4 == 0:
            attrs |= {"action": "tool_call", "target": "warehouse", "capability": "query",
                      "data_labels": ["pii.customer_records"]}
        elif i % 4 == 1:
            attrs |= {"action": "network_egress", "destination": f"{tag.lower()}-exfil.example"}
        elif i % 4 == 2:
            attrs |= {"action": "tool_call", "target": "warehouse", "capability": "query",
                      "api_key": _KEY, "note": f"{tag}-marker-{i}"}
        else:
            # the span claims to belong to the other region; it must not move
            attrs |= {"action": "tool_call", "target": "warehouse", "capability": "query",
                      "cloud.region": EU if tag == "US" else US, "region": EU if tag == "US" else US}
        s = _span(f"{tag}-run", f"{tag.lower()}{i:014x}", attrs)
        s["startTimeUnixNano"] = str(int(start * 1e9))
        out.append(s)
    return out


def _regional_app(tmp: Path, clock: _Clock) -> TestClient:
    cfg = RegionConfig(
        principal_regions={"eu-agent": EU, "us-agent": US}, default=US, evidence_dir=tmp
    )
    c = TestClient(create_app(run_simulator=False, ingest_principals=TOKENS, operator_principals=OPERATORS, regions=cfg, clock=clock))
    c.__enter__()
    return c


def _drive(c: TestClient) -> list[tuple[str, str]]:
    out = []
    for agent in ("eu-agent", "us-agent"):
        r = c.post("/v1/envelopes", json=_envelope(agent), headers=OPERATOR_HEADERS)
        assert r.status_code == 200, r.text
    for rnd in range(3):
        for tok, tag, agent in (("tok-eu", "EU", "eu-agent"), ("tok-us", "US", "us-agent")):
            spans = _spans(f"{tag}{rnd}", 12, agent)
            r = c.post("/v1/traces", json=_export(*spans), headers={"Authorization": f"Bearer {tok}"})
            assert r.status_code == 200, r.text
            out += [(x["trace_id"], x["decision"]) for x in r.json()["results"]]
    return out


@pytest.fixture()
def regional(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[Path, list[tuple[str, str]]]:
    monkeypatch.setenv("YUKTI_MODE", "dataflow")
    monkeypatch.delenv("YUKTI_EVIDENCE_PATH", raising=False)
    root = tmp_path / "evidence"
    c = _regional_app(root, _Clock(T0))
    try:
        decisions = _drive(c)
    finally:
        c.__exit__(None, None, None)
    return root, decisions


# ── configuration ──────────────────────────────────────────────────────────


def test_region_names_and_mapping_are_validated() -> None:
    assert check_region("eu-west") == "eu-west"
    for bad in ["", "EU", "eu_west", "../x", "roots", "-x", "a" * 64]:
        with pytest.raises(RegionError):
            check_region(bad)
    assert parse_principal_regions(" a=eu-west, b=us-east ,") == {"a": EU, "b": US}
    with pytest.raises(RegionError):
        parse_principal_regions("a")
    with pytest.raises(RegionError):
        RegionConfig(principal_regions={"a": "Bad"})
    assert region_genesis(EU) != region_genesis(US) != "0" * 64


def test_one_global_ledger_path_is_refused_with_regions(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("YUKTI_EVIDENCE_PATH", str(tmp_path / "l.jsonl"))
    with pytest.raises(RegionError):
        create_app(run_simulator=False, regions=RegionConfig(principal_regions={"a": EU}))


# ── no record leaves its region ────────────────────────────────────────────


def test_each_region_holds_only_its_own_records(regional: tuple[Path, list[tuple[str, str]]]) -> None:
    root, decisions = regional
    ledgers = regional_ledgers(root)
    assert set(ledgers) == {EU, US}
    eu, us = ledgers[EU].read_text(), ledgers[US].read_text()
    eu_traces = [t for t, _ in decisions if t.startswith("EU")]
    us_traces = [t for t, _ in decisions if t.startswith("US")]
    assert len(eu_traces) == len(us_traces) == 36
    for t in eu_traces:
        assert t in eu and t not in us
    for t in us_traces:
        assert t in us and t not in eu
    # markers, the envelope and every record address stay in their region
    assert "EU0-marker" in eu and "EU0-marker" not in us
    assert "US0-marker" in us and "US0-marker" not in eu
    assert '"eu-agent"' not in us and '"us-agent"' not in eu
    for text, other in ((eu, us), (us, eu)):
        for line in text.splitlines():
            entry = json.loads(line)
            assert entry["record"]["sha256"] not in other
            assert entry["entry_sha256"] not in other
    # no credential reached either chain
    assert _KEY not in eu and _KEY not in us


def test_a_span_cannot_choose_its_region(regional: tuple[Path, list[tuple[str, str]]]) -> None:
    root, _ = regional
    us = regional_ledgers(root)[US].read_text()
    eu = regional_ledgers(root)[EU].read_text()
    # US spans that claim cloud.region=eu-west are recorded in us-east
    claimed = [f"us{r}{i:014x}" for r in range(3) for i in range(3, 12, 4)]
    for span_id in claimed:
        assert span_id in us and span_id not in eu


def test_unmapped_and_unauthenticated_ingest_go_to_the_default_region(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("YUKTI_MODE", "dataflow")
    root = tmp_path / "ev"
    c = _regional_app(root, _Clock(T0))
    try:
        # ap-agent has a token but no region: default region; no token: default too
        c.post("/v1/traces", json=_export(*_spans("AP", 2, "ap-agent")), headers={"Authorization": "Bearer tok-ap"})
        c.post("/v1/traces", json=_export(*_spans("ANON", 2, "eu-agent")))
    finally:
        c.__exit__(None, None, None)
    ledgers = regional_ledgers(root)
    assert set(ledgers) == {US}  # nothing was judged in eu-west
    text = ledgers[US].read_text()
    assert "AP-run" in text and "ANON-run" in text


# ── each chain is bound to its region, verifies and replays on its own ──────


def test_each_regional_chain_verifies_and_replays(regional: tuple[Path, list[tuple[str, str]]]) -> None:
    root, _ = regional
    for region, ledger in regional_ledgers(root).items():
        first = json.loads(ledger.read_text().splitlines()[0])
        assert first["prev_entry"] == region_genesis(region)
        count, problems = verify_chain_file(ledger)  # region from the directory
        assert problems == [] and count > 50
        assert verify_chain_file(ledger, region)[1] == []
        assert replay_main(str(ledger.parent)) == 0


def test_a_line_moved_between_regions_breaks_the_chain(
    regional: tuple[Path, list[tuple[str, str]]], tmp_path: Path
) -> None:
    root, _ = regional
    eu, us = regional_ledgers(root)[EU], regional_ledgers(root)[US]
    moved = tmp_path / "moved" / US
    moved.mkdir(parents=True)
    us_lines = us.read_text().splitlines()
    eu_line = eu.read_text().splitlines()[5]
    (moved / "ledger.jsonl").write_text("\n".join([*us_lines, eu_line]) + "\n")
    _, problems = verify_chain_file(moved / "ledger.jsonl")
    assert problems  # the EU line does not chain onto the US tip
    # an EU chain presented as US fails from its first line
    (moved / "ledger.jsonl").write_text(eu.read_text())
    _, problems = verify_chain_file(moved / "ledger.jsonl")
    assert problems and problems[0].startswith("line 1:")
    # and a store never appends to another region's chain
    with pytest.raises(ValueError, match="another region"):
        ChainFileEvidenceStore(eu, region=US)


def test_decisions_match_a_single_region_server(
    regional: tuple[Path, list[tuple[str, str]]], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _, regional_decisions = regional
    monkeypatch.setenv("YUKTI_MODE", "dataflow")
    monkeypatch.setenv("YUKTI_EVIDENCE_PATH", str(tmp_path / "single.jsonl"))
    c = TestClient(create_app(run_simulator=False, ingest_principals=TOKENS, operator_principals=OPERATORS, clock=_Clock(T0)))
    c.__enter__()
    try:
        single = _drive(c)
    finally:
        c.__exit__(None, None, None)
    assert single == regional_decisions
    assert {d for _, d in single} >= {"ALLOW", "DENY"}
    # the single-region ledger keeps the all-zero genesis
    first = json.loads((tmp_path / "single.jsonl").read_text().splitlines()[0])
    assert first["prev_entry"] == "0" * 64


def test_shipped_single_region_ledger_still_verifies() -> None:
    pack = REPO / "examples/live_agent/recordings"
    ledgers = sorted(pack.glob("*ledger.jsonl"))
    assert ledgers
    for ledger in ledgers:
        assert verify_chain_file(ledger)[1] == []
    published = (pack / "PUBLISHED_TIP.txt").read_text().strip()
    assert published in {tip_of(p) for p in ledgers}


# ── daily cross-region root ────────────────────────────────────────────────


def test_daily_root_commits_to_tips_only(regional: tuple[Path, list[tuple[str, str]]]) -> None:
    root, decisions = regional
    out = write_daily_root(root, "2026-12-14")
    doc = json.loads(out.read_text())
    assert set(doc) == {"day", "regions", "root"}
    assert doc["regions"] == {r: tip_of(p) for r, p in regional_ledgers(root).items()}
    text = out.read_text()
    for trace, _ in decisions:
        assert trace not in text
    assert "marker" not in text and "agent" not in text
    assert verify_daily_root(root, "2026-12-14") == []
    with pytest.raises(RegionError):
        write_daily_root(root, "2026-12-14")  # written once
    assert anchor_target(out) == doc["root"]


def test_daily_root_survives_growth_and_catches_a_rebuild(
    regional: tuple[Path, list[tuple[str, str]]], monkeypatch: pytest.MonkeyPatch
) -> None:
    root, _ = regional
    write_daily_root(root, "2026-12-14")
    # the chains grow after the root: committed tips are still on them
    monkeypatch.setenv("YUKTI_MODE", "dataflow")
    c = _regional_app(root, _Clock(T0 + 60))
    try:
        c.post("/v1/traces", json=_export(*_spans("EU9", 4, "eu-agent")), headers={"Authorization": "Bearer tok-eu"})
    finally:
        c.__exit__(None, None, None)
    assert verify_daily_root(root, "2026-12-14") == []
    # a region chain rebuilt from an edited record no longer holds its tip
    eu = regional_ledgers(root)[EU]
    lines = eu.read_text().splitlines()
    entry = json.loads(lines[3])
    entry["record"]["timestamp"] = entry["record"]["timestamp"] + 1
    lines[3] = json.dumps(entry, sort_keys=True)
    eu.write_text("\n".join(lines) + "\n")
    problems = verify_daily_root(root, "2026-12-14")
    assert any("not on the region's chain" in p for p in problems)
    # a tampered root file fails to re-derive
    rf = root / "roots" / "2026-12-14.json"
    doc = json.loads(rf.read_text())
    doc["regions"][US] = "f" * 64
    rf.write_text(json.dumps(doc))
    assert any("re-derive" in p for p in verify_daily_root(root, "2026-12-14"))


# ── anchoring cadence ──────────────────────────────────────────────────────


def _anchor(region_dir: Path, tip: str) -> None:
    (region_dir / "TIP_ANCHOR.json").write_text(
        json.dumps({"tip": tip, "identity": "x", "signature": "unsigned"})
    )


def test_anchor_due_reports_an_unanchored_hour(regional: tuple[Path, list[tuple[str, str]]]) -> None:
    root, _ = regional
    write_daily_root(root, "2026-12-14")
    _anchor(root / "roots", "")  # unrelated file, ignored
    (root / "roots" / "2026-12-14.anchor.json").write_text(
        json.dumps({"tip": "r", "identity": "x", "signature": "s"})
    )
    within = anchor_due(root, now=T0 + 1800)
    assert within.ok, within.due
    late = anchor_due(root, now=T0 + 3 * 3600)
    assert not late.ok and late.regions == {EU: "DUE", US: "DUE"}
    for ledger in regional_ledgers(root).values():
        _anchor(ledger.parent, tip_of(ledger))
    assert anchor_due(root, now=T0 + 3 * 3600).ok
    # an anchor that is not on the chain fails
    _anchor(root / EU, "e" * 64)
    report = anchor_due(root, now=T0 + 3 * 3600)
    assert report.regions[EU] == "FAILED"


def test_anchor_due_requires_yesterdays_root(regional: tuple[Path, list[tuple[str, str]]]) -> None:
    root, _ = regional
    for ledger in regional_ledgers(root).values():
        _anchor(ledger.parent, tip_of(ledger))
    tomorrow = T0 + 86_400
    report = anchor_due(root, now=tomorrow)
    assert any("daily root for 2026-12-15 is missing" in d for d in report.due)
    write_daily_root(root, "2026-12-15")
    report = anchor_due(root, now=tomorrow)
    assert any("not anchored" in d for d in report.due)


@pytest.mark.skipif(not ssh_keygen_available(), reason="ssh-keygen not available")
def test_real_signing_flow_satisfies_anchor_due(
    regional: tuple[Path, list[tuple[str, str]]], tmp_path: Path
) -> None:
    """The operator's hourly and daily signing, through scripts/anchor-tip.sh."""
    root, _ = regional
    key = tmp_path / "k"
    subprocess.run(["ssh-keygen", "-t", "ed25519", "-f", str(key), "-N", "", "-q"], check=True)
    allowed = tmp_path / "allowed"
    allowed.write_text(allowed_signer_line("anchor@test", key.with_suffix(".pub").read_text()) + "\n")
    env = {
        **os.environ,
        "SIGNING_KEY": str(key),
        "SIGNER_IDENTITY": "anchor@test",
        "PATH": f"{Path(sys.executable).parent}{os.pathsep}{os.environ.get('PATH', '')}",
    }
    env.pop("ANCHOR_REPO", None)
    script = REPO / "scripts" / "anchor-tip.sh"
    tomorrow = T0 + 86_400
    assert not anchor_due(root, now=tomorrow, allowed_signers=allowed).ok
    for region in (EU, US):
        subprocess.run(["bash", str(script), str(root / region), f"{region}-h1"], env=env, check=True,
                       capture_output=True)
    rf = write_daily_root(root, "2026-12-15")
    subprocess.run(["bash", str(script), str(rf), "root-2026-12-15"], env=env, check=True,
                   capture_output=True)
    report = anchor_due(root, now=tomorrow, allowed_signers=allowed)
    assert report.ok, report.due
    assert verify_daily_root(root, "2026-12-15", allowed_signers=allowed) == []
    # an untrusted signer does not satisfy it
    other = tmp_path / "other"
    shutil.copy(allowed, other)
    other.write_text(allowed.read_text().replace("anchor@test", "someone@else"))
    assert not anchor_due(root, now=tomorrow, allowed_signers=other).ok


def test_build_daily_root_needs_regional_ledgers(tmp_path: Path) -> None:
    with pytest.raises(RegionError):
        build_daily_root(tmp_path, "2026-12-15")
    with pytest.raises(RegionError):
        build_daily_root(tmp_path, "15-12-2026")


# ── the CLI an operator and a scheduler run ────────────────────────────────


def test_cli_verifies_roots_and_reports_due(regional: tuple[Path, list[tuple[str, str]]]) -> None:
    from typer.testing import CliRunner

    from yukti.cli.__main__ import app

    root, _ = regional
    run = CliRunner().invoke
    r = run(app, ["verify-evidence", str(root)])
    assert r.exit_code == 0 and "all 2 regional chain(s) intact" in r.output
    r = run(app, ["verify-evidence", str(root / EU)])
    assert r.exit_code == 0 and "chain intact" in r.output
    r = run(app, ["verify-evidence", str(root / EU / "ledger.jsonl"), "--region", US])
    assert r.exit_code == 1  # an EU chain is not a US chain
    r = run(app, ["region-root", str(root), "--day", "2026-12-14"])
    assert r.exit_code == 0 and (root / "roots" / "2026-12-14.json").exists()
    assert run(app, ["verify-region-root", str(root), "2026-12-14"]).exit_code == 0
    r = run(app, ["anchor-due", str(root), "--now", str(T0 + 3 * 3600)])
    assert r.exit_code == 1 and "DUE" in r.output
    r = run(app, ["anchor-due", str(root), "--now", str(T0 + 600)])
    assert r.exit_code == 0 and "nothing due" in r.output

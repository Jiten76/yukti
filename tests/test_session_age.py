"""Session age is tracked and an over-age session is a finding and a KRI (SC8).

SC8: session age is tracked; a session past the owner-set maximum is a finding
and a KRI; taint uses a bounded window, not end of run (the taint half is in
test_batch_invariance). Detect, not enforce: the finding never changes a verdict.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from tests.test_serve_dataflow import _export, _span
from yukti.serve.api import StateLimits, create_app
from yukti.serve.replay import EXIT_OK, replay_ledger, replay_main
from yukti.serve.sessions import SessionTracker

OPERATORS = {"op-token": "risk-operator"}
OPERATOR_HEADERS = {"Authorization": "Bearer op-token"}


# ── the tracker ──────────────────────────────────────────────────────────────


def _tracker(**kw: Any) -> tuple[SessionTracker, list[float]]:
    now = [0.0]
    return SessionTracker(clock=lambda: now[0], **kw), now


def test_crossing_the_maximum_emits_exactly_one_finding() -> None:
    t, now = _tracker(idle=60.0, max_age=100.0)
    findings = []
    for step in range(0, 400, 10):  # continuous activity, 10 s apart
        now[0] = float(step)
        findings.append(t.observe("agent-a"))
    hits = [f for f in findings if f is not None]
    assert len(hits) == 1
    assert hits[0]["finding"] == "session_age_exceeded" and hits[0]["age_seconds"] > 100.0
    assert hits[0]["session_started_at"] == 0.0
    assert t.exceeded_total == 1


def test_idle_gap_ends_the_session() -> None:
    t, now = _tracker(idle=60.0, max_age=100.0)
    for step in range(0, 90, 10):
        now[0] = float(step)
        assert t.observe("agent-a") is None
    now[0] = 80.0 + 61.0  # idle longer than the gap: a new session
    assert t.observe("agent-a") is None
    now[0] = 80.0 + 61.0 + 99.0
    assert t.observe("agent-a") is None  # new session is 99 s old, not 240 s
    assert t.exceeded_total == 0


def test_a_new_session_can_cross_again() -> None:
    t, now = _tracker(idle=30.0, max_age=50.0)
    hits = 0
    for start in (0.0, 1_000.0):
        for step in range(0, 80, 10):
            now[0] = start + step
            hits += t.observe("agent-a") is not None
    assert hits == 2 and t.exceeded_total == 2


def test_eviction_does_not_reset_age() -> None:
    """Only one live session fits: every switch evicts the other principal. The
    tombstone keeps its start time, so its age is not silently reset."""
    t, now = _tracker(idle=60.0, max_age=100.0, max_principals=1)
    hits: list[dict[str, Any]] = []
    for step in range(0, 200, 10):
        now[0] = float(step)
        for who in ("agent-a", "agent-b"):
            f = t.observe(who)
            if f is not None:
                hits.append(f)
    assert sorted(h["principal"] for h in hits) == ["agent-a", "agent-b"]
    assert all(h["session_started_at"] == 0.0 for h in hits)
    assert len(t) == 1


def test_tombstone_expires_with_the_idle_gap() -> None:
    t, now = _tracker(idle=60.0, max_age=100.0, max_principals=1)
    t.observe("agent-a")
    now[0] = 10.0
    t.observe("agent-b")  # evicts agent-a into a tombstone
    now[0] = 90.0  # agent-a idle 90 s > 60 s: its session ended
    t.observe("agent-a")
    now[0] = 185.0
    assert t.observe("agent-a") is None  # 95 s into a new session, not 185 s


def test_unset_maximum_still_tracks_and_reports() -> None:
    t, now = _tracker(idle=60.0, max_age=None)
    for step in range(0, 500, 10):
        now[0] = float(step)
        assert t.observe("agent-a") is None
    kri = t.kri()
    assert kri["sessions_active"] == 1 and kri["oldest_active_session_age_seconds"] == 490.0
    assert kri["session_age_exceeded_total"] == 0 and kri["session_max_seconds"] is None


# ── the served path ──────────────────────────────────────────────────────────

TOKEN = "tok-session-age"
AUTH = {"Authorization": f"Bearer {TOKEN}"}
ENVELOPE = {
    "agent": "analyst-agent",
    "task": "t",
    "target_allowlist": ["warehouse"],
    "egress_allowlist": ["reports.corp.example"],
    "capability_grant": ["query", "send_report"],
}


def _serve(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, limits: StateLimits
) -> tuple[TestClient, list[float], Path]:
    ledger = tmp_path / "ledger.jsonl"
    monkeypatch.setenv("YUKTI_EVIDENCE_PATH", str(ledger))
    monkeypatch.setenv("YUKTI_MODE", "dataflow")
    now = [10_000.0]
    app = create_app(
        run_simulator=False,
        operator_principals=OPERATORS,
        ingest_principals={TOKEN: "analyst-agent"},
        state_limits=limits,
        clock=lambda: now[0],
    )
    c = TestClient(app)
    c.__enter__()
    c.post("/v1/envelopes", headers=OPERATOR_HEADERS, json=ENVELOPE)
    return c, now, ledger


def _steady(c: TestClient, now: list[float], n: int, step: float) -> list[dict[str, Any]]:
    out = []
    for i in range(n):
        now[0] += step
        span = _span(
            f"{i:032x}",
            f"{i:016x}",
            {
                "gen_ai.agent.name": "analyst-agent",
                "action": "tool_call",
                "target": "warehouse",
                "capability": "query",
            },
        )
        out.extend(c.post("/v1/traces", json=_export(span), headers=AUTH).json()["results"])
    return out


def test_served_session_finding_is_evidenced_once_and_counted(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    c, now, ledger = _serve(
        tmp_path, monkeypatch, StateLimits(session_idle=60.0, session_max=100.0)
    )
    try:
        results = _steady(c, now, 30, 10.0)
        kri = c.get("/api/kri", headers=OPERATOR_HEADERS).json()["sessions"]
    finally:
        c.__exit__(None, None, None)
    flagged = [r for r in results if "session_age_exceeded" in r]
    assert len(flagged) == 1
    assert kri["session_age_exceeded_total"] == 1 and kri["session_max_seconds"] == 100.0
    records = [json.loads(x)["record"] for x in ledger.read_text().splitlines()]
    findings = [r for r in records if r["payload"].get("session_age_exceeded") is True]
    assert len(findings) == 1
    f = findings[0]["payload"]
    assert f["principal"] == "analyst-agent" and f["age_seconds"] > 100.0
    assert f["policy_context"]["input_evidence_sha256"]  # tied to the span that crossed


def test_finding_never_changes_a_verdict(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    verdicts = []
    for i, max_age in enumerate((100.0, None)):
        sub = tmp_path / str(i)
        sub.mkdir()
        c, now, _ = _serve(sub, monkeypatch, StateLimits(session_idle=60.0, session_max=max_age))
        try:
            verdicts.append([(r["decision"], r["patterns"]) for r in _steady(c, now, 30, 10.0)])
        finally:
            c.__exit__(None, None, None)
    assert verdicts[0] == verdicts[1]


def test_owner_sets_idle_and_maximum_by_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("YUKTI_SESSION_IDLE_SECONDS", "120")
    monkeypatch.setenv("YUKTI_SESSION_MAX_SECONDS", "900")
    monkeypatch.setenv("YUKTI_MODE", "dataflow")
    with TestClient(create_app(run_simulator=False), client=("127.0.0.1", 50000)) as c:
        kri = c.get("/api/kri").json()["sessions"]
    assert kri["session_idle_seconds"] == 120.0 and kri["session_max_seconds"] == 900.0


def test_default_maximum_is_documented(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("YUKTI_SESSION_MAX_SECONDS", raising=False)
    monkeypatch.delenv("YUKTI_SESSION_IDLE_SECONDS", raising=False)
    assert StateLimits().session_max == 28_800.0 and StateLimits().session_idle == 1_800.0
    readme = (Path(__file__).resolve().parents[1] / "README.md").read_text()
    assert "YUKTI_SESSION_MAX_SECONDS" in readme and "8 hours" in readme


def test_replay_reproduces_the_session_finding(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    c, now, ledger = _serve(
        tmp_path, monkeypatch, StateLimits(session_idle=60.0, session_max=100.0)
    )
    try:
        _steady(c, now, 30, 10.0)
    finally:
        c.__exit__(None, None, None)
    report = replay_ledger(ledger)
    assert report.ok
    assert replay_main(str(ledger)) == EXIT_OK

    # and a replay that did NOT produce the finding would be caught: drop the
    # recorded finding and the replayed one no longer has a recorded match
    lines = ledger.read_text().splitlines()
    kept = [x for x in lines if '"session_age_exceeded": true' not in x]
    assert len(kept) == len(lines) - 1
    bad = tmp_path / "no-finding.jsonl"
    bad.write_text("\n".join(kept) + "\n")
    assert not replay_ledger(bad).ok

"""SC2: bounded memory in a session that never ends.

Criterion: under 0.05 KB retained per event; 1M events in one session add
under 50 MB. ``tests/test_bounded_state.py`` caps every per-span structure;
this file covers what was still retained per event after those caps, and
proves no bound changes a decision:

* the redactor's clean-string cache admitted every value on first sight,
  so each span's unique ``trace-span`` id was cached (about 110 bytes per
  event until the 8,192-entry cap was reached, evicting the repeating values
  the cache is for). A fixed bit array now admits a string on its second
  sighting only;
* retained Python memory per event in one long session is measured with
  tracemalloc and must stay under 50 bytes (the criterion's 0.05 KB);
* the decision sequence of a long mixed session is identical with the
  default bounds and with every bound lifted.
"""

from __future__ import annotations

import gc
import random
import tracemalloc
import uuid
from typing import Any

import pytest
from fastapi.testclient import TestClient

from tests.test_serve_dataflow import _export, _span
from yukti.core.evidence import redaction as R
from yukti.serve.api import StateLimits, create_app

TOKEN = "tok-sc2"
AUTH = {"Authorization": f"Bearer {TOKEN}"}
#: The envelope is the operator's to declare; agents' ingest tokens are refused there.
OPERATORS = {"op-token": "risk-operator"}
OPERATOR_HEADERS = {"Authorization": "Bearer op-token"}

ENVELOPE = {
    "agent": "analyst-agent",
    "task": "t",
    "target_allowlist": ["warehouse"],
    "egress_allowlist": ["reports.corp.example"],
    "capability_grant": ["query", "send_report"],
    "data_egress_grant": ["aggregate.metrics"],
}
# assembled from fragments so no literal credential shape sits in the file
_KEY = "sk-" + "proj-" + "A1b2C3d4E5f6G7h8" + "I9j0K1l2M3n4O5p6"


def _client(monkeypatch: pytest.MonkeyPatch, limits: StateLimits | None = None) -> TestClient:
    monkeypatch.setenv("YUKTI_MODE", "dataflow")
    monkeypatch.delenv("YUKTI_EVIDENCE_PATH", raising=False)
    kw: dict[str, Any] = {"run_simulator": False, "ingest_principals": {TOKEN: "analyst-agent"}, "operator_principals": OPERATORS}
    if limits is not None:
        kw["state_limits"] = limits
    c = TestClient(create_app(**kw))
    c.__enter__()
    c.headers.update(AUTH)
    assert c.post("/v1/envelopes", json=ENVELOPE, headers=OPERATOR_HEADERS).status_code in (200, 201)
    return c


def _plain(n: int) -> list[dict[str, Any]]:
    return [
        _span(
            "never-ends",
            uuid.uuid4().hex[:16],
            {
                "gen_ai.agent.name": "analyst-agent",
                "action": "tool_call",
                "target": "warehouse",
                "capability": "query",
            },
        )
        for _ in range(n)
    ]


def _red(doc: dict[str, Any]) -> tuple[Any, list[str]]:
    return R.redact(doc, redact_keys=R.DEFAULT_REDACT_KEYS, salt="sc2")


# ── the admission filter ──────────────────────────────────────────────────


def test_values_seen_once_are_not_cached() -> None:
    before = len(R._clean)
    uniques = [f"run-{uuid.uuid4()}-step" for _ in range(5_000)]
    for u in uniques:
        _red({"trace": u})
    admitted = sum(1 for u in uniques if u in R._clean)
    # only filter false positives can admit a first sighting
    assert admitted <= 250, admitted
    assert len(R._clean) <= max(before, R._CLEAN_MAX)


def test_a_recurring_value_is_cached_on_its_second_sighting() -> None:
    v = f"agent-{uuid.uuid4()}"
    _red({"agent": v})
    _red({"agent": v})
    assert v in R._clean


def test_a_secret_is_never_cached_however_often_it_recurs() -> None:
    for _ in range(5):
        _red({"note": f"key {_KEY} here"})
    assert not any(_KEY in s for s in R._clean)


def test_filter_reset_zeroes_in_place() -> None:
    buf_id = id(R._seen_once)
    saved = R._seen_count
    R._seen_count = R._SEEN_RESET - 1
    R._seen_before(f"reset-{uuid.uuid4()}")
    assert R._seen_count == 0
    assert id(R._seen_once) == buf_id and not any(R._seen_once)
    R._seen_count = saved


def test_the_filter_never_changes_what_a_value_redacts_to(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from tests.test_redaction_fast_paths import _payload

    rng = random.Random(20261215)
    docs = [_payload(rng) for _ in range(1_500)]
    docs += [{"repeat": f"value-{i % 7}", "id": f"x-{i}"} for i in range(500)]
    with_filter = [_red(d) for d in docs]
    # the old behaviour: every clean string admitted on first sight
    monkeypatch.setattr(R, "_seen_before", lambda s: True)
    R._clean.clear()
    without = [_red(d) for d in docs]
    # and no cache at all: every string scanned every time
    monkeypatch.setattr(R, "_known_clean", lambda s: False if R.REDACTED_PREFIX in s else not R._ANY_SECRET.search(s))
    uncached = [_red(d) for d in docs]
    for (a, pa), (b, pb), (c, pc) in zip(with_filter, without, uncached, strict=True):
        assert a == b == c
        assert sorted(pa) == sorted(pb) == sorted(pc)


# ── retention per event in one long session ───────────────────────────────


def test_retained_memory_per_event_in_one_long_session(monkeypatch: pytest.MonkeyPatch) -> None:
    c = _client(monkeypatch)
    try:
        # tracemalloc only sees blocks allocated after it starts, so it starts
        # before the warm-up: the window evictions during measurement then free
        # blocks it counted, and the difference is what is really retained
        tracemalloc.start()
        try:
            # warm-up: every bounded window fills (evidence, seen spans, flows)
            for _ in range(8):
                assert c.post("/v1/traces", json=_export(*_plain(500))).status_code == 200
            gc.collect()
            base = tracemalloc.get_traced_memory()[0]
            events = 0
            for _ in range(16):
                assert c.post("/v1/traces", json=_export(*_plain(500))).status_code == 200
                events += 500
            gc.collect()
            grown = tracemalloc.get_traced_memory()[0] - base
        finally:
            tracemalloc.stop()
    finally:
        c.__exit__(None, None, None)
    per_event = grown / events
    # criterion SC2: under 0.05 KB (50 bytes) retained per event
    assert per_event < 50, f"{per_event:.1f} bytes retained per event"


# ── no bound changes a decision ───────────────────────────────────────────


def _mixed_session(seed: int) -> list[list[dict[str, Any]]]:
    rng = random.Random(seed)
    batches: list[list[dict[str, Any]]] = []
    sent: list[dict[str, Any]] = []
    for b in range(24):
        run = f"session-{b // 6}"
        spans: list[dict[str, Any]] = []
        for _ in range(250):
            roll = rng.random()
            attrs: dict[str, Any] = {"gen_ai.agent.name": "analyst-agent"}
            if roll < 0.55:
                attrs |= {"action": "tool_call", "target": "warehouse", "capability": "query"}
            elif roll < 0.65:
                attrs |= {
                    "action": "tool_call",
                    "target": "warehouse",
                    "capability": "query",
                    "data_labels": ["pii.customer_records"],
                }
            elif roll < 0.8:
                attrs |= {"action": "network_egress", "destination": "reports.corp.example"}
            elif roll < 0.88:
                attrs |= {"action": "network_egress", "destination": f"exfil-{rng.randrange(9)}.example"}
            elif roll < 0.94:
                attrs |= {"action": "tool_call", "target": "billing", "capability": "query"}
            else:
                attrs |= {
                    "action": "tool_call",
                    "target": "warehouse",
                    "capability": "query",
                    "api_key": _KEY,
                }
            spans.append(_span(run, f"{b:04x}{len(spans):04x}{rng.getrandbits(32):08x}", attrs))
        # exporter retries: resend a few spans from this and the previous batch
        if sent:
            spans += rng.sample(sent[-250:], 5)
        sent += spans
        batches.append(spans)
    return batches


def _decisions(c: TestClient, batches: list[list[dict[str, Any]]]) -> list[tuple[str, tuple[str, ...]]]:
    out = []
    for spans in batches:
        r = c.post("/v1/traces", json=_export(*spans))
        assert r.status_code == 200, r.text
        out += [(x["decision"], tuple(sorted(x.get("patterns", [])))) for x in r.json()["results"]]
    return out


def test_long_session_decisions_identical_with_and_without_bounds(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    batches = _mixed_session(7)
    bounded = _client(monkeypatch)  # default StateLimits + admission filter
    try:
        a = _decisions(bounded, batches)
    finally:
        bounded.__exit__(None, None, None)
    huge = 10**9
    monkeypatch.setattr(R, "_seen_before", lambda s: True)
    monkeypatch.setattr(R, "_CLEAN_MAX", huge)
    unbounded = _client(
        monkeypatch,
        StateLimits(
            evidence_window=huge,
            terminal_flows=huge,
            seen_spans=huge,
            taint_principals=huge,
            resolved_interventions=huge,
            pending_per_principal=huge,
            spans_per_export=huge,
        ),
    )
    try:
        b = _decisions(unbounded, batches)
    finally:
        unbounded.__exit__(None, None, None)
    assert len(a) == sum(len(s) for s in batches)
    assert {d for d, _ in a} >= {"ALLOW", "DENY"}
    assert a == b

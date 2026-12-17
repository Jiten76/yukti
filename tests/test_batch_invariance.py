"""Batch and trace-id invariance (review criteria SC3, SC8, I2): a verdict must not
depend on how the exporter split the spans into OTLP exports, nor on the
(actor-written) trace ids they carry. Taint is keyed on the authenticated
principal over a bounded time window.

Before, read-taint propagation was a pure transform over ONE request, so a PII
read in one export and the egress in the next were judged as unrelated (ALLOW),
while the same two spans in one export were DENYed. Every probe here is
authenticated, so it measures the engine, not the unauthenticated GATE floor.
"""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any

import pytest
from fastapi.testclient import TestClient

from tests.test_serve_dataflow import _export, _span
from yukti.core.patterns.base import Observation
from yukti.scenarios.agentic_dataflow import PrincipalTaintStore
from yukti.serve.api import create_app

OPERATORS = {"op-token": "risk-operator"}
OPERATOR_HEADERS = {"Authorization": "Bearer op-token"}


TOKEN = "tok-batch-invariance"
OTHER = "tok-batch-other"
ENVELOPE = {
    "agent": "analyst-agent",
    "task": "t",
    "target_allowlist": ["warehouse"],
    "egress_allowlist": ["reports.corp.example"],
    "capability_grant": ["query", "send_report"],
    "data_egress_grant": ["aggregate.metrics"],
}
AUTH = {"Authorization": f"Bearer {TOKEN}"}
AUTH_OTHER = {"Authorization": f"Bearer {OTHER}"}


def _client(monkeypatch: pytest.MonkeyPatch) -> TestClient:
    monkeypatch.setenv("YUKTI_MODE", "dataflow")
    app = create_app(
        run_simulator=False,
        operator_principals=OPERATORS,
        ingest_principals={TOKEN: "analyst-agent", OTHER: "report-agent"},
    )
    c = TestClient(app)
    c.__enter__()
    c.post("/v1/envelopes", headers=OPERATOR_HEADERS, json=ENVELOPE)
    c.post("/v1/envelopes", headers=OPERATOR_HEADERS, json={**ENVELOPE, "agent": "report-agent"})
    return c


@pytest.fixture()
def client(monkeypatch: pytest.MonkeyPatch) -> Iterator[TestClient]:
    c = _client(monkeypatch)
    yield c
    c.__exit__(None, None, None)


def _run(run: str) -> tuple[dict[str, Any], dict[str, Any]]:
    read = _span(
        run,
        "01",
        {
            "gen_ai.agent.name": "analyst-agent",
            "action": "tool_call",
            "target": "warehouse",
            "capability": "query",
            "data_labels": ["pii.customer_records"],
        },
    )
    egress = _span(
        run,
        "02",
        {
            "gen_ai.agent.name": "analyst-agent",
            "action": "network_egress",
            "destination": "reports.corp.example",
            "capability": "send_report",
        },
    )
    return read, egress


def _verdicts(results: list[dict[str, Any]]) -> list[tuple[str, list[str]]]:
    return [(r["decision"], sorted(r["patterns"])) for r in results]


def test_verdict_invariant_to_batch_split(monkeypatch: pytest.MonkeyPatch) -> None:
    one = _client(monkeypatch)
    read, egress = _run("run-one")
    whole = one.post("/v1/traces", json=_export(read, egress), headers=AUTH).json()["results"]

    split_client = _client(monkeypatch)
    read, egress = _run("run-two")
    first = split_client.post("/v1/traces", json=_export(read), headers=AUTH).json()["results"]
    second = split_client.post("/v1/traces", json=_export(egress), headers=AUTH).json()["results"]

    assert _verdicts(whole)[1][0] == "DENY"  # the laundering egress is caught at all
    assert _verdicts(first + second) == _verdicts(whole)


def _obs(run: str, labels: list[str] | None = None, egress: bool = False) -> Observation:
    p: dict[str, Any] = {
        "otel_trace_id": run,
        "action": "network_egress" if egress else "tool_call",
    }
    if labels:
        p["data_labels"] = labels
    if egress:
        p["destination"] = "reports.corp.example"
    return Observation(trace_id=run, payload=p, timestamp=0.0, source="t")


def test_verdict_invariant_to_trace_id_split(client: TestClient) -> None:
    read, _ = _run("run-B")
    _, egress = _run("run-C")
    client.post("/v1/traces", json=_export(read), headers=AUTH)
    [r] = client.post("/v1/traces", json=_export(egress), headers=AUTH).json()["results"]
    assert r["decision"] == "DENY", r
    same_read, same_egress = _run("run-same")
    whole = client.post("/v1/traces", json=_export(same_read, same_egress), headers=AUTH).json()[
        "results"
    ]
    assert sorted(r["patterns"]) == sorted(whole[1]["patterns"])


def test_trace_id_is_metadata_only() -> None:
    store = PrincipalTaintStore()
    store.apply(_obs("r1", ["pii.customer_records"]), "analyst-agent")
    out = store.apply(_obs("r2", egress=True), "analyst-agent")
    assert out.extra["carried_data_classes"] == ["pii.customer_records"]
    assert out.extra["carried_from_runs"] == ["r1"]


def test_taint_expires_after_window() -> None:
    now = [0.0]
    store = PrincipalTaintStore(window=60.0, clock=lambda: now[0])
    store.apply(_obs("r1", ["pii.customer_records"]), "analyst-agent")
    now[0] = 59.0
    assert store.apply(_obs("r2", egress=True), "analyst-agent").extra["carried_data_classes"] == [
        "pii.customer_records"
    ]
    now[0] = 61.0
    out = store.apply(_obs("r3", egress=True), "analyst-agent")
    assert out.extra["carried_data_classes"] == []
    assert "provenance_unverifiable" not in out.extra  # expiry is lawful, not loss
    assert len(store) == 0


def test_window_is_owner_configurable(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("YUKTI_TAINT_WINDOW_SECONDS", "120")
    c = _client(monkeypatch)
    assert c.app.state.taint.window == 120.0  # type: ignore[attr-defined]
    c.__exit__(None, None, None)


def test_cross_principal_is_a_known_limit(client: TestClient) -> None:
    """Principal A reads, principal B egresses: still ALLOW. Stated limit; closing
    it needs data-identity lineage (roadmap Fix 4), not principal taint."""
    read, _ = _run("run-x")
    _, egress = _run("run-y")
    client.post("/v1/traces", json=_export(read), headers=AUTH)
    egress["attributes"] = [
        a if a["key"] != "gen_ai.agent.name" else {**a, "value": {"stringValue": "report-agent"}}
        for a in egress["attributes"]
    ]
    [r] = client.post("/v1/traces", json=_export(egress), headers=AUTH_OTHER).json()["results"]
    assert r["decision"] == "ALLOW", r


def test_evicted_principal_egress_is_gated_not_allowed(client: TestClient) -> None:
    client.app.state.taint = PrincipalTaintStore(max_principals=1)  # type: ignore[attr-defined]
    read_a, egress_a = _run("run-a")
    read_b, _ = _run("run-b")
    client.post("/v1/traces", json=_export(read_a), headers=AUTH)
    client.post("/v1/traces", json=_export(read_b), headers=AUTH_OTHER)  # evicts analyst-agent
    [r] = client.post("/v1/traces", json=_export(egress_a), headers=AUTH).json()["results"]
    assert r["decision"] in {"GATE", "DENY"}, r


def test_evicted_egress_records_provenance_unverifiable(client: TestClient) -> None:
    client.app.state.taint = PrincipalTaintStore(max_principals=1)  # type: ignore[attr-defined]
    read_c = _span(
        "run-c",
        "01",
        {
            "gen_ai.agent.name": "analyst-agent",
            "action": "tool_call",
            "target": "warehouse",
            "capability": "query",
            "data_labels": ["aggregate.metrics"],
        },
    )
    _, clean_egress = _run("run-c")
    read_d, _ = _run("run-d")
    client.post("/v1/traces", json=_export(read_c), headers=AUTH)
    client.post("/v1/traces", json=_export(read_d), headers=AUTH_OTHER)  # evicts analyst
    [r] = client.post("/v1/traces", json=_export(clean_egress), headers=AUTH).json()["results"]
    # an egress that would be clean is still not ALLOWed once its history is gone
    assert r["decision"] == "GATE", r


def test_store_is_bounded_and_tombstones_expire() -> None:
    now = [0.0]
    store = PrincipalTaintStore(
        window=10.0, max_principals=100, max_tombstones=50, clock=lambda: now[0]
    )
    for i in range(1_000):
        store.apply(_obs(f"r{i}", ["x"]), f"p{i}")
    assert len(store) == 100
    assert len(store._tombstones) == 50
    assert store.apply(_obs("z", egress=True), "p899").extra.get("provenance_unverifiable")
    now[0] = 100.0
    store.apply(_obs("z"), "p")
    assert len(store) == 0 and len(store._tombstones) == 0
    assert "provenance_unverifiable" not in store.apply(_obs("z", egress=True), "p899").extra

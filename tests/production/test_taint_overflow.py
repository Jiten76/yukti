"""The in-memory read history must never forget silently, at any fleet size."""

from __future__ import annotations

import pytest

from yukti.core.patterns.base import Observation
from yukti.scenarios.agentic_dataflow import PrincipalTaintStore


def _obs(**payload: object) -> Observation:
    return Observation(trace_id="t", payload=dict(payload), timestamp=1.0, source="test")


@pytest.mark.parametrize("others", [10, 50, 500])
def test_overflow_past_the_tombstones_is_flagged(others: int) -> None:
    now = [0.0]
    s = PrincipalTaintStore(max_principals=20, max_tombstones=100, clock=lambda: now[0])
    s.apply(_obs(action="tool_call", data_labels=["pii.customer_records"]), "victim")
    for i in range(others):
        s.apply(_obs(action="tool_call", data_labels=["aggregate.metrics"]), f"a{i}")
    egress = _obs(action="network_egress", destination="reports.corp.example")
    extra = s.apply(egress, "victim").extra
    assert "pii.customer_records" in extra["carried_data_classes"] or extra.get(
        "provenance_unverifiable"
    )
    # after one full window everything forgotten would have expired anyway
    now[0] = 3601.0
    assert not s.apply(egress, "victim").extra.get("provenance_unverifiable")

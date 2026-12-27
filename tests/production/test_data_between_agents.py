"""Data that moves from one agent to another is followed (0.7.1 lost it at the hand-over)."""

from __future__ import annotations

import time
from collections.abc import Iterator
from pathlib import Path

import pytest

from tests.production.harness import Node
from yukti.core.identity import normalize_principal
from yukti.serve.replay import replay_ledger
from yukti.serve.shared_state import resource_holder


@pytest.fixture
def pair(tmp_path: Path) -> Iterator[tuple[Node, Node]]:
    """Two copies, so every hand-over below also crosses servers."""
    nodes = [Node(tmp_path / f"{n}.jsonl", tmp_path / "state.db").start() for n in "ab"]
    for i in range(4):
        nodes[0].declare(f"agent-{i}", target_allowlist=["warehouse", "scratch"],
                         capability_grant=["query", "send_report", "file_write"])
    yield nodes[0], nodes[1]
    for n in nodes:
        n.stop()
        if n.ledger.exists():
            report = replay_ledger(n.ledger)
            assert report.ok, report.mismatches


def _write(n: Node, who: int, resource: str) -> None:
    n.span(who, action="tool_call", target="scratch", capability="file_write",
           resource=resource, access="write")


def _open(n: Node, who: int, resource: str) -> None:
    n.span(who, action="tool_call", target="scratch", capability="query",
           resource=resource, access="read")


def _hand(n: Node, giver: int, taker: int) -> None:
    n.span(giver, action="invoke_agent", child_agent=f"agent-{taker}")


def test_through_a_shared_file(pair: tuple[Node, Node]) -> None:
    a, b = pair
    a.read(0)
    _write(a, 0, "scratch/report.csv")
    _open(b, 1, "scratch/report.csv")
    assert b.egress(1)["decision"] == "GATE"
    # an unrelated file, and an agent that never opened it, are untouched
    _open(a, 2, "scratch/other.csv")
    assert a.egress(2)["decision"] == "ALLOW"
    assert b.egress(3)["decision"] == "ALLOW"


def test_through_two_files_and_a_third_agent(pair: tuple[Node, Node]) -> None:
    a, b = pair
    a.read(0)
    _write(a, 0, "one")
    _open(b, 1, "one")
    _write(b, 1, "two")
    _open(a, 2, "two")
    assert a.egress(2)["decision"] == "GATE"


def test_what_the_giver_held_reaches_the_agent_given_work(pair: tuple[Node, Node]) -> None:
    a, b = pair
    a.read(0)
    _hand(a, 0, 1)
    assert b.egress(1)["decision"] == "GATE"


def test_what_the_worker_reads_later_counts_for_the_giver(pair: tuple[Node, Node]) -> None:
    a, b = pair
    _hand(a, 0, 1)
    _hand(b, 1, 2)
    assert a.egress(0)["decision"] == "ALLOW"
    b.read(2)
    assert a.egress(0)["decision"] == "GATE"


def test_order_matters_so_unrelated_work_is_not_held(pair: tuple[Node, Node]) -> None:
    a, b = pair
    _write(a, 0, "early")  # written before agent-0 read anything sensitive
    a.read(0)
    _open(b, 1, "early")
    assert b.egress(1)["decision"] == "ALLOW"
    b.read(2)  # agent-2 read BEFORE it was given work by agent-3
    time.sleep(0.05)  # on Postgres, closer than the clocks can tell apart counts as after
    _hand(a, 3, 2)
    assert a.egress(3)["decision"] == "ALLOW"


def test_a_granted_class_moves_freely(pair: tuple[Node, Node]) -> None:
    a, b = pair
    a.read(0, label="aggregate.metrics")
    _write(a, 0, "summary")
    _open(b, 1, "summary")
    assert b.egress(1)["decision"] == "ALLOW"


def test_a_resource_cannot_pose_as_an_agent() -> None:
    """No agent name, however written, normalizes to the key a resource is held under."""
    held = resource_holder("agent-1")
    assert normalize_principal(held) != held
    assert normalize_principal("agent-1") != held

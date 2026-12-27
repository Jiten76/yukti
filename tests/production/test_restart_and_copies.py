"""What must hold when Yukti restarts, is killed, or runs as several copies.

Measured on 0.7.1 (2026-12-24): a sensitive read followed by an egress was DENY in one
process and ALLOW after a restart or when the two calls reached different copies."""

from __future__ import annotations

import time
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest

from tests.production.harness import Node, export, held_state, lose_state, open_state
from yukti.core.evidence.chain_file import verify_chain_file
from yukti.serve.replay import replay_ledger

Make = Callable[..., Node]


@pytest.fixture
def node(tmp_path: Path) -> Iterator[Make]:
    made: list[Node] = []

    def make(name: str = "a", **kw: Any) -> Node:
        kw.setdefault("state", tmp_path / "state.db")
        n = Node(tmp_path / f"{name}.jsonl", **kw)
        made.append(n)
        return n

    yield make
    for n in made:
        n.kill()


@pytest.mark.parametrize("how", ["stop", "kill"])
def test_read_then_restart_then_egress_is_denied(node: Make, how: str) -> None:
    n = node().start()
    n.declare("agent-0")
    assert n.read(0)["decision"] == "ALLOW"
    getattr(n, how)()
    n.start()
    assert n.egress(0)["decision"] == "DENY"


def test_restart_is_safe_with_no_state_setting(node: Make) -> None:
    """A durable ledger alone must be enough: safety cannot depend on a second setting."""
    n = node(state=None).start()
    n.declare("agent-0")
    n.read(0)
    n.kill()
    n.start()
    assert n.egress(0)["decision"] == "DENY"


def test_read_on_one_copy_egress_on_another_is_denied(node: Make) -> None:
    a, b = node("a").start(), node("b").start()
    a.declare("agent-0")
    a.read(0)
    out = b.egress(0)
    assert out["envelope_bound"] is True, "an envelope declared on one copy binds on all"
    assert out["decision"] == "DENY"
    # and the other way round, for an envelope the second copy declares
    b.declare("agent-1")
    b.read(1)
    assert a.egress(1)["decision"] == "DENY"


def test_permitted_work_still_passes_across_copies_and_restarts(node: Make) -> None:
    a, b = node("a").start(), node("b").start()
    a.declare("agent-0")
    a.read(0, label="aggregate.metrics")
    assert b.egress(0)["decision"] == "ALLOW"
    a.kill()
    a.start()
    assert a.egress(0)["decision"] == "ALLOW"


def test_every_copy_keeps_a_ledger_that_verifies_and_replays(node: Make) -> None:
    a, b = node("a").start(), node("b").start()
    a.declare("agent-0")
    for _ in range(3):
        a.read(0)
        b.egress(0)
        b.read(0, label="aggregate.metrics")
        a.egress(0)
    a.kill()
    a.start()
    a.egress(0)
    a.stop()
    b.stop()
    for n in (a, b):
        count, problems = verify_chain_file(n.ledger)
        assert count and not problems
        report = replay_ledger(n.ledger)
        assert report.ok, report.mismatches
        assert report.decisions


def test_a_second_writer_on_one_ledger_is_refused(node: Make) -> None:
    a = node("a").start()
    with pytest.raises(RuntimeError, match="already in use"):
        node("a").start()
    a.declare("agent-0")
    a.read(0)
    a.stop()
    assert verify_chain_file(a.ledger)[1] == []


def test_envelopes_survive_a_restart_on_a_busy_ledger(node: Make) -> None:
    """More records than the in-memory window (2,048) stand between declare and restart."""
    n = node(agents=2).start()
    n.declare("agent-0")
    n.declare("agent-1")
    for _ in range(720):
        n.read(1, label="aggregate.metrics")
    n.stop()
    n.start()
    out = n.egress(0)
    assert out["envelope_bound"] is True
    assert out["decision"] == "ALLOW"


def test_the_human_queue_survives_a_kill_and_is_shared(node: Make) -> None:
    a = node("a").start()
    a.declare("agent-0")
    a.read(0)
    assert a.egress(0)["decision"] == "DENY"
    before = a.pending()
    assert before >= 1
    b = node("b").start()
    assert b.pending() == before
    a.kill()
    a.start()
    assert a.pending() == before


def test_a_retry_after_a_restart_is_a_duplicate_not_a_new_decision(node: Make) -> None:
    n = node().start()
    n.declare("agent-0")
    first = n.read(0, span_id="00000000000000aa", trace="ab" * 16)
    n.kill()
    n.start()
    again = n.read(0, span_id="00000000000000aa", trace="ab" * 16)
    assert again.get("duplicate") is True
    assert again["decision"] == first["decision"]


def test_lost_state_beside_a_live_ledger_fails_closed(node: Make, tmp_path: Path) -> None:
    """The state file is gone but the ledger is not: read history is unknown, so an
    egress goes to a human instead of passing."""
    n = node().start()
    n.declare("agent-0")
    n.read(0)
    n.stop()
    lose_state(tmp_path / "state.db")
    n.start()
    out = n.egress(0)
    assert out["envelope_bound"] is True, "envelopes come back from the ledger"
    assert out["decision"] in {"GATE", "DENY"}


def test_a_half_written_last_line_does_not_stop_the_server(node: Make) -> None:
    """A power cut can tear the last ledger line. The server starts, keeps the torn
    bytes beside the ledger, says so on the ledger, and the chain still verifies."""
    n = node().start()
    n.declare("agent-0")
    n.read(0)
    n.kill()
    torn = b'{"entry_sha256": "ab", "prev_en'
    with n.ledger.open("ab") as fh:
        fh.write(torn)
    n.start()
    assert n.egress(0)["decision"] == "DENY"
    n.stop()
    aside = list(n.ledger.parent.glob("a.jsonl.torn-*"))
    assert [p.read_bytes() for p in aside] == [torn]
    assert "ledger_tail_set_aside" in n.ledger.read_text()
    assert verify_chain_file(n.ledger)[1] == []
    assert replay_ledger(n.ledger).ok


def test_damage_inside_the_ledger_still_stops_the_server(node: Make) -> None:
    n = node().start()
    n.declare("agent-0")
    n.read(0)
    n.stop()
    lines = n.ledger.read_bytes().splitlines(keepends=True)
    n.ledger.write_bytes(b"".join([lines[0], lines[1][:40] + b"\n", *lines[2:]]))
    with pytest.raises(RuntimeError, match="unreadable chain entry"):
        n.start()


def test_a_replay_catches_a_ledger_whose_recorded_history_hides_a_read(node: Make) -> None:
    """The input record says what the shared state answered. If that answer leaves out
    a read made earlier on this same ledger, the replay refuses it."""
    import json

    from yukti.core.evidence.chain_file import _entry_sha, record_from_dict
    from yukti.core.evidence.in_memory import InMemoryEvidenceStore
    from yukti.serve.record import canonical_sha256
    from yukti.serve.replay import Unreplayable

    n = node().start()
    n.declare("agent-0")
    n.read(0)
    n.egress(0)
    n.stop()
    # re-forge the whole chain with the read left out of the egress's recorded history
    prev, out, moved = "0" * 64, [], {}
    for line in n.ledger.read_text().splitlines():
        rec = json.loads(line)["record"]
        for old, new in moved.items():
            rec = json.loads(json.dumps(rec).replace(old, new))
        doc = rec["payload"].get("ingest_input")
        if doc and doc["state_read"]["reads"]:
            doc["state_read"]["reads"] = {}
            old_input, old_sha = rec["payload"]["input_sha256"], rec["sha256"]
            rec["payload"]["input_sha256"] = canonical_sha256(doc)
            rec["sha256"] = InMemoryEvidenceStore.content_address(record_from_dict(rec))
            moved = {old_input: rec["payload"]["input_sha256"], old_sha: rec["sha256"]}
        sha = _entry_sha(rec, prev)
        out.append(json.dumps({"entry_sha256": sha, "prev_entry": prev, "record": rec},
                              sort_keys=True))
        prev = sha
    assert moved, "the forged field was found"
    n.ledger.write_text("\n".join(out) + "\n")
    with pytest.raises(Unreplayable, match="omits"):
        replay_ledger(n.ledger)


def test_a_credential_is_added_and_revoked_on_every_copy_without_a_restart(node: Make) -> None:
    import hashlib

    from tests.production.harness import OPERATOR

    a, b = node("a").start(), node("b").start()
    a.declare("late-agent")
    token = "late-agent-test-token"
    digest = hashlib.sha256(token.encode()).hexdigest()

    def send(n: Node, tok: str) -> dict[str, Any]:
        body = export("late-agent", action="tool_call", target="warehouse", capability="query")
        assert n.http is not None
        r = n.http.post("/v1/traces", json=body, headers={"Authorization": f"Bearer {tok}"})
        return dict(r.json()["results"][0])

    def change(n: Node, path: str, headers: dict[str, str] = OPERATOR, **doc: str) -> int:
        assert n.http is not None
        return n.http.post(path, headers=headers, json=doc).status_code

    assert send(b, token)["authenticated_principal"] is None
    add = {"principal": "late-agent", "token_sha256": digest}
    assert change(a, "/v1/credentials", {"Authorization": "Bearer tok-0"}, **add) == 403
    assert change(a, "/v1/credentials", **add) == 200
    out = send(b, token)
    assert (out["authenticated_principal"], out["decision"]) == ("late-agent", "ALLOW")
    assert change(b, "/v1/credentials/revoke", token_sha256=digest) == 200
    refused = send(a, token)
    assert refused["authenticated_principal"] is None and refused["decision"] == "GATE"
    # a revoked token cannot be brought back, and a token the server started with can go
    assert change(a, "/v1/credentials", **add) == 409
    started_with = hashlib.sha256(b"tok-1").hexdigest()
    assert change(a, "/v1/credentials/revoke", token_sha256=started_with) == 200
    a.declare("agent-1")
    assert b.read(1)["authenticated_principal"] is None
    # neither the token nor its full hash is on a ledger
    text = a.ledger.read_text() + b.ledger.read_text()
    assert token not in text and digest not in text


def test_an_unusable_state_store_refuses_instead_of_guessing(node: Make, tmp_path: Path) -> None:
    n = node().start()
    n.declare("agent-0")
    n.read(0)
    assert n.http is not None
    with held_state(tmp_path / "state.db"):
        r = n.http.post("/v1/traces", headers={"Authorization": "Bearer tok-0"}, json=export(
            "agent-0", action="tool_call", target="warehouse", capability="query",
            data_labels=["pii.customer_records"]))
        assert r.status_code == 503 and r.headers["retry-after"]
    assert n.egress(0)["decision"] == "DENY"
    n.stop()
    assert replay_ledger(n.ledger).ok


def test_a_server_with_a_cut_ledger_survives_kills(tmp_path: Path) -> None:
    """Small segments, hard kills, and a lost state database rebuilt from every segment."""
    state = tmp_path / "s.db"
    node = Node(tmp_path / "ledger.jsonl", state, YUKTI_LEDGER_SEGMENT_BYTES="6000").start()
    node.declare("agent-0")
    node.read(0)
    for _ in range(3):
        for _ in range(8):
            node.span(1, action="tool_call", target="warehouse", capability="query")
        node.kill()
        node.start()
    assert node.egress(0)["decision"] == "DENY"
    node.kill()
    for f in tmp_path.glob("s.db*"):
        f.rename(f.with_name("lost-" + f.name))
    node.start()
    assert node.egress(0)["decision"] == "DENY", "the envelope and the read are in old segments"
    node.stop()
    assert len(list(tmp_path.glob("ledger.jsonl.seg-*"))) > 5
    assert verify_chain_file(node.ledger)[1] == []
    assert replay_ledger(node.ledger).ok


def test_the_gateways_copy_comes_in_pages_and_changes_come_alone(tmp_path: Path) -> None:
    names = [f"bot-{i:02d}" for i in range(25)]
    node = Node(tmp_path / "a.jsonl", tmp_path / "state.db",
                YUKTI_RELAYS="agent-3=" + "|".join([*names, "agent-0"])).start()
    assert node.http is not None
    head = {"Authorization": "Bearer tok-3"}

    def pages(since: str) -> tuple[list[dict[str, Any]], dict[str, Any]]:
        got: list[dict[str, Any]] = []
        after: str | None = ""
        assert node.http is not None
        while after is not None:
            r = node.http.get("/v1/flow-policy", headers=head,
                              params={"since": since, "after": after, "limit": 10})
            r.raise_for_status()
            got.append(r.json())
            after = got[-1]["next"]
        return got, {a: d for p in got for a, d in p["agents"].items()}
    try:
        for n in names:
            node.declare(n)
        got, seen = pages("0")
        assert len(got) == 3 and sorted(seen) == names
        whole = node.http.get("/v1/flow-policy", headers=head).json()
        assert whole["agents"] == seen and whole["next"] is None
        mark = whole["as_of"]
        assert pages(mark)[1] == {}
        node.declare("bot-07", egress_allowlist=["other.example"])
        node.declare("agent-1")  # not one this relay may vouch for
        _, changed = pages(mark)
        assert list(changed) == ["bot-07"]
        assert changed["bot-07"]["hosts"][0]["host"] == "other.example"
        # a mark from another, longer-lived database: everything again, never nothing
        assert pages("999999")[1].keys() == seen.keys()
    finally:
        node.stop()


def test_a_rebuild_brings_back_files_and_hand_offs_however_old(tmp_path: Path) -> None:
    """The hold after lost state ends after one window. What a file holds does not, and a
    hand-off counts for many: both must come back from the ledger."""
    from yukti.core.evidence.chain_file import ChainFileEvidenceStore
    from yukti.serve.api import _rebuild_from_ledger
    from yukti.serve.shared_state import resource_holder

    n = Node(tmp_path / "a.jsonl", tmp_path / "state.db").start()
    for i in range(4):
        n.declare(f"agent-{i}")
    n.read(0)
    n.span(0, action="tool_call", target="warehouse", capability="query", resource="s3://f",
           access="write")
    n.span(1, action="tool_call", target="warehouse", capability="query", child_agent="agent-2",
           operation="invoke_agent")
    handed = n.http.get("/readyz").status_code if n.http else 0
    n.stop()
    assert handed == 200
    before, after = open_state(tmp_path / "state.db"), open_state(tmp_path / "new.db")
    late = time.time() + 10 * 3600
    _rebuild_from_ledger(after, "-/dataflow", "dataflow",
                         ChainFileEvidenceStore(n.ledger).scan(), late - 3600, late)
    file = resource_holder("s3://f")
    assert set(before.inherited("-/dataflow", file, 0)) == {"pii.customer_records"}
    assert set(after.inherited("-/dataflow", file, 0)) == {"pii.customer_records"}
    assert before.all_handoffs("-/dataflow"), "the test hands work over"
    assert [h[:2] for h in after.all_handoffs("-/dataflow")] == [
        h[:2] for h in before.all_handoffs("-/dataflow")]
    assert after.reads("-/dataflow", "agent-0", late - 3600) == {}, "an old read does not count again"
    before.close()
    after.close()

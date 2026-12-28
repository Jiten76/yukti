"""A held call is released only by a person's signature over that exact call."""

from __future__ import annotations

import subprocess
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from tests.production.harness import OPERATOR, Node
from yukti.core.evidence.chain_file import verify_chain_file
from yukti.serve.approvals import NAMESPACE, canonical_statement
from yukti.serve.replay import replay_ledger

ARGS = "ab" * 32


@pytest.fixture
def world(tmp_path: Path) -> Iterator[dict[str, Any]]:
    signers = tmp_path / "allowed_signers"
    lines = []
    for who in ("maria", "stranger", "agent-1"):
        key = tmp_path / who
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", who, "-f", str(key)],
                       check=True)
        if who != "stranger":
            lines.append(f"{who} " + " ".join((tmp_path / f"{who}.pub").read_text().split()[:2]))
    signers.write_text("\n".join(lines) + "\n")
    node = Node(tmp_path / "a.jsonl", tmp_path / "state.db", YUKTI_APPROVERS_FILE=str(signers),
                YUKTI_APPROVERS_ALLOW_SOFTWARE_KEYS="1",
                YUKTI_RELAYS="agent-3=agent-0").start()
    node.declare("agent-0")
    node.read(0)
    assert node.egress(0)["decision"] == "DENY"
    assert node.http is not None
    item = node.http.get("/api/actions/pending", headers=OPERATOR).json()["items"][0]
    yield {"node": node, "dir": tmp_path, "item": item["intervention_id"], "signers": signers}
    node.stop()


def _statement(w: dict[str, Any], **over: Any) -> dict[str, Any]:
    return {"v": 1, "decision": "approve", "intervention_id": w["item"], "agent": "agent-0",
            "tool": "http_get", "target": "reports.corp.example", "args_sha256": ARGS,
            "expires_at": int(time.time()) + 300, "approver": "maria", **over}


def _sign(w: dict[str, Any], doc: dict[str, Any], key: str = "maria",
          namespace: str = NAMESPACE) -> str:
    f = w["dir"] / "to-sign"
    f.write_bytes(canonical_statement(doc))
    (w["dir"] / "to-sign.sig").unlink(missing_ok=True)
    subprocess.run(["ssh-keygen", "-q", "-Y", "sign", "-f", str(w["dir"] / key), "-n", namespace,
                    str(f)], check=True, capture_output=True)
    return (w["dir"] / "to-sign.sig").read_text()


def _post(w: dict[str, Any], doc: dict[str, Any], sig: str,
          headers: dict[str, str] = OPERATOR) -> int:
    r = w["node"].http.post("/v1/approvals", headers=headers,
                            json={"statement": doc, "signature": sig})
    return int(r.status_code)


def _releases(w: dict[str, Any]) -> list[Any]:
    r = w["node"].http.get("/v1/flow-policy", headers={"Authorization": "Bearer tok-3"})
    return list(r.json()["agents"]["agent-0"]["releases"])


def test_a_signed_approval_releases_one_call_once(world: dict[str, Any]) -> None:
    doc = _statement(world)
    sig = _sign(world, doc)
    open_items = world["node"].pending()
    assert _post(world, doc, sig) == 200
    (rel,) = _releases(world)
    assert (rel["target"], rel["args_sha256"]) == ("reports.corp.example", ARGS)
    assert world["node"].pending() == open_items - 1
    assert _post(world, doc, sig) == 409, "the same approval cannot be used again"
    world["node"].stop()
    assert verify_chain_file(world["node"].ledger)[1] == []
    assert replay_ledger(world["node"].ledger).ok
    assert '"human_approval"' in world["node"].ledger.read_text()


def test_a_rejection_closes_the_item_and_releases_nothing(world: dict[str, Any]) -> None:
    doc = _statement(world, decision="reject")
    assert _post(world, doc, _sign(world, doc)) == 200
    assert _releases(world) == []


@pytest.mark.parametrize("field,value", [
    ("target", "paste.evil.example"), ("args_sha256", "cd" * 32), ("tool", "other"),
    ("agent", "agent-2"), ("expires_at", int(time.time()) + 600), ("decision", "approve "),
])
def test_changing_anything_after_signing_is_refused(
    world: dict[str, Any], field: str, value: Any
) -> None:
    doc = _statement(world)
    sig = _sign(world, doc)
    assert _post(world, {**doc, field: value}, sig) in (403, 422)
    assert _releases(world) == []


def test_who_may_approve(world: dict[str, Any]) -> None:
    doc = _statement(world)
    # a key nobody registered, and a signature made for another purpose
    assert _post(world, doc, _sign(world, doc, key="stranger")) == 403
    assert _post(world, doc, _sign(world, doc, namespace="yukti-evidence-tip")) == 403
    # two agents cannot approve each other, even with a registered key
    colluding = _statement(world, approver="agent-1")
    assert _post(world, colluding, _sign(world, colluding, key="agent-1")) == 403
    # an agent's own credential cannot even submit one
    assert _post(world, doc, _sign(world, doc), {"Authorization": "Bearer tok-1"}) == 403
    # and an approval cannot be open-ended
    late = _statement(world, expires_at=int(time.time()) + 86_400)
    assert _post(world, late, _sign(world, late)) == 422
    assert _releases(world) == []


def test_a_key_kept_in_a_file_is_refused_by_default(world: dict[str, Any]) -> None:
    w, node = world, world["node"]
    node.stop()
    del node.env["YUKTI_APPROVERS_ALLOW_SOFTWARE_KEYS"]
    node.start()
    doc = _statement(w)
    assert _post(w, doc, _sign(w, doc)) == 403
    assert _releases(w) == []

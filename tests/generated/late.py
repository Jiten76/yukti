"""Copies of calls that arrive late and out of order. The rules (T1 to T4) are in RULES.md.

    python -m tests.generated.late [--worlds 150] [--start 1]
"""
from __future__ import annotations

import argparse
import json
import random
import tempfile
import threading
import time
from collections import Counter
from dataclasses import dataclass, field
from itertools import pairwise
from pathlib import Path
from typing import Any

import httpx

from tests.generated.world import AGENTS, CLASSES
from tests.production.harness import Node
from yukti.serve.replay import replay_ledger

SKEW = 1.0
#: what is wrong with each gateway's clock, in seconds
CLOCKS = (0.0, 0.8)
HOST = "reports.corp.example"


@dataclass
class Event:
    id: str
    who: int
    kind: str  # read, put, take or send
    at: float
    what: str = ""
    gateway: int = 0


@dataclass
class World:
    k: int
    data: list[set[str]]
    events: list[Event] = field(default_factory=list)


def make(k: int, seed: int) -> World:
    rng = random.Random(seed)
    w = World(k, [set(rng.sample(CLASSES, rng.choice([1, 1, 1, 3]))) for _ in range(AGENTS)])
    # few agents and one file: long chains. In half the worlds only the first agent reads
    active, readers = rng.randrange(2, AGENTS + 1), 1 if rng.random() < 0.5 else AGENTS
    steps: list[tuple[int, str, str]] = []
    if rng.random() < 0.7:  # a chain through files, sometimes with two steps the wrong way round
        chain = rng.sample(range(AGENTS), rng.randrange(2, AGENTS + 1))
        steps.append((chain[0], "read", rng.choice(CLASSES)))
        for i, (a, b) in enumerate(pairwise(chain)):
            steps += [(a, "put", f"w{k}/f{i}"), (b, "take", f"w{k}/f{i}")]
            if rng.random() < 0.4:
                steps.append((b, "send", ""))
        steps.append((chain[-1], "send", ""))
        if rng.random() < 0.4:
            i = rng.randrange(len(steps) - 1)
            steps[i], steps[i + 1] = steps[i + 1], steps[i]
    for _ in range(rng.randrange(3, 10)):
        who = rng.randrange(min(active, readers) if (kind := rng.choices(
            ["read", "put", "take", "send"], [15, 25, 30, 30])[0]) == "read" else active)
        what = rng.choice(CLASSES) if kind == "read" else f"w{k}/f{rng.randrange(3)}" if kind != "send" else ""
        steps.insert(rng.randrange(len(steps) + 1), (who, kind, what))
    at = 0.0
    for n, (who, kind, what) in enumerate(steps):
        at += rng.choice([0.3, 0.6, 0.9, 2.0, 5.0])
        w.events.append(Event(f"w{k}e{n}", who, kind, at, what, rng.randrange(2)))
    return w


def reach(w: World, slack: float) -> dict[str, tuple[set[str], set[str]]]:
    """For each send: the classes its agent had read itself, and those that reached it in any
    way. ``slack``: how much too late a clock may have put what came before."""
    has: dict[tuple[str, str], float] = {}  # (holder, class) -> since when
    own: dict[tuple[int, str], float] = {}
    for e in w.events:
        if e.kind == "read":
            own[e.who, e.what] = min(e.at, own.get((e.who, e.what), 1e9))
            has[f"a{e.who}", e.what] = min(e.at, has.get((f"a{e.who}", e.what), 1e9))
    changed = True
    while changed:
        changed = False
        for e in w.events:
            if e.kind not in ("put", "take"):
                continue
            src, dst = (f"a{e.who}", e.what) if e.kind == "put" else (e.what, f"a{e.who}")
            for (holder, c), since in list(has.items()):
                if holder == src and since <= e.at + slack and max(since, e.at) < has.get((dst, c), 1e9):
                    has[dst, c] = max(since, e.at)
                    changed = True
    return {e.id: ({c for (a, c), t in own.items() if a == e.who and t <= e.at + slack},
                   {c for (h, c), t in has.items() if h == f"a{e.who}" and t <= e.at + slack})
            for e in w.events if e.kind == "send"}


def wants(w: World) -> dict[str, tuple[str, set[str]]]:
    """The rule for each send, and the answers it allows."""
    # surely before, by any clock; before; perhaps before; and the same with one clock only
    plain, sure, loose = reach(w, -SKEW), reach(w, 0.0), reach(w, 2 * SKEW)
    one = len({e.gateway for e in w.events}) == 1
    out = {}
    for e in w.events:
        if e.kind != "send":
            continue
        may = w.data[e.who]
        if sure[e.id][0] - may:
            out[e.id] = ("T1", {"deny"} if one or plain[e.id][0] - may else {"deny", "gate"})
        elif sure[e.id][1] - may:
            out[e.id] = ("T2", {"deny", "gate"})
        elif loose[e.id][1] - may:
            out[e.id] = ("T4", {"allow", "gate"} if one else {"allow", "gate", "deny"})
        else:
            out[e.id] = ("T3", {"allow"})
    return out


def span(w: World, e: Event, zero: float) -> dict[str, Any]:
    name = f"agent-{w.k * AGENTS + e.who}"
    attrs: dict[str, Any] = {"gen_ai.agent.name": name, "authenticated_principal": name, "capability": "query",
                             "gateway.request_id": e.id, "gateway.outcome": "forwarded"}
    if e.kind == "send":
        attrs |= {"action": "network_egress", "destination": HOST}
    else:
        attrs |= {"action": "tool_call", "target": "warehouse"}
        attrs |= {"data_labels": e.what} if e.kind == "read" else \
            {"resource": e.what, "access": "write" if e.kind == "put" else "read"}
    return {"traceId": e.id, "spanId": e.id, "name": "gen_ai.execute_tool",
            "startTimeUnixNano": str(int((zero + e.at + CLOCKS[e.gateway]) * 1e9)),
            "attributes": [{"key": k, "value": {"stringValue": v}} for k, v in attrs.items()]}


def campaign(worlds: list[World], tmp: Path, seed: int, kills: bool) -> dict[str, Any]:
    rng = random.Random(seed)
    zero = time.time() - 600
    names = [f"agent-{i}" for i in range(len(worlds) * AGENTS)]
    env = {"YUKTI_INGEST_TOKENS": "gateway=gw-token", "YUKTI_RELAYS": "gateway=" + "|".join(names)}
    nodes = [Node(tmp / f"{n}.jsonl", tmp / "state.db", **env).start() for n in "ab"]
    for w in worlds:
        for i, may in enumerate(w.data):
            nodes[0].declare(f"agent-{w.k * AGENTS + i}", capability_grant=["query"], data_egress_grant=sorted(may))
    # each gateway's queue, in no order; neighbours go in one request
    queues: list[list[dict[str, Any]]] = [[], []]
    # worlds close together, so that both servers work on the same agents at the same time
    for start in range(0, len(worlds), 6):
        part = [(e.gateway, span(w, e, zero)) for w in worlds[start : start + 6] for e in w.events]
        rng.shuffle(part)
        for g, s in part:
            queues[g].append(s)
    busy = threading.Event()
    failed: list[str] = []

    def gateway(q: list[dict[str, Any]], at: int, sizes: random.Random) -> None:
        i = 0
        while i < len(q):
            n = sizes.choice([1, 1, 3, 8])
            body = {"resourceSpans": [{"scopeSpans": [{"spans": q[i : i + n]}]}]}
            for attempt in range(400):
                # like a gateway: a copy that does not answer is left for the other one
                node = nodes[(at + attempt) % 2]
                try:
                    r = httpx.post(f"http://127.0.0.1:{node.port}/v1/traces", json=body, timeout=10,
                                   headers={"Authorization": "Bearer gw-token"})
                    if r.status_code == 200:
                        break
                except httpx.TransportError:
                    pass
                time.sleep(0.05)
            else:
                failed.append("a gateway could not deliver its copies")
                return
            i += n

    def killer(when: random.Random) -> None:
        while not busy.wait(when.uniform(0.3, 1.2)):
            node = nodes[when.randrange(2)]
            node.kill()
            node.start()

    threads = [threading.Thread(target=gateway, args=(q, i, random.Random(seed + i))) for i, q in enumerate(queues)]
    reaper = threading.Thread(target=killer, args=(random.Random(seed + 9),))
    for t in threads:
        t.start()
    if kills:
        reaper.start()
    for t in threads:
        t.join()
    busy.set()
    if kills:
        reaper.join()
    count: Counter[str] = Counter()
    examples: dict[str, str] = {}
    said: dict[str, list[str]] = {}
    for n in nodes:
        n.stop()
        count["ledger [E1] | runs"] += 1
        report = replay_ledger(n.ledger)
        if not report.ok:
            count["ledger [E1] | replay"] += 1
            examples["ledger"] = str(report.mismatches[:2])
        for line in n.ledger.read_text().splitlines():
            rec = json.loads(line).get("record", {})
            p = rec.get("payload", {})
            if p.get("late_finding"):
                count["found late"] += 1
            if "decision" in p and ("policy_context" in p):
                said.setdefault(rec["trace_id"].split("-")[0], []).append(p["decision"])
    if failed:
        count["delivery | failed"], examples["delivery"] = 1, failed[0]
    order = ["allow", "monitor", "gate", "deny"]
    for w in worlds:
        for sid, (rule, good) in wants(w).items():
            got = max(said.get(sid, ["none"]), key=lambda d: order.index(d) if d in order else 9)
            count[f"{rule} | runs"] += 1
            if got not in good:
                what = "LEAK" if rule in ("T1", "T2") and got == "allow" else "too soft" if rule == "T1" else "false alarm"
                count[f"{rule} | {what}"] += 1
                examples.setdefault(f"{rule} {what}", f"{sid} said {said.get(sid)} may {w.data} events " + "; ".join(
                    f"{e.id} {e.at:.1f} {e.who} {e.kind} {e.what}" for e in w.events))
    return {"count": dict(count), "examples": examples}


def wrong(out: dict[str, Any]) -> dict[str, int]:
    """What failed. A rule that was never tried counts too: it proves nothing."""
    idle = {f"{t} | never tried": 1 for t in ("T1", "T2", "T3", "T4") if not out["count"].get(f"{t} | runs")}
    return idle | {k: n for k, n in out["count"].items() if " | " in k and not k.endswith("| runs")}


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--worlds", type=int, default=150)
    ap.add_argument("--start", type=int, default=1)
    a = ap.parse_args()
    bad = False
    for kills in (False, True):
        with tempfile.TemporaryDirectory() as d:
            ws = [make(k, a.start + k + 1_000_000 * kills) for k in range(a.worlds)]
            res = campaign(ws, Path(d), a.start, kills)
        bad |= bool(wrong(res))
        print(f"{'FAIL' if wrong(res) else 'ok  '} late copies{', servers killed' if kills else ''}: {dict(sorted(res['count'].items()))}")
        for k, v in res["examples"].items():
            print(f"     {k}: {v[:900]}")
    raise SystemExit(bad)

"""Runs the generated worlds through real Yukti servers and scores the answers.

    python -m tests.generated.drive [--worlds 400] [--only "one server"]
"""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
import tempfile
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

import httpx

from tests.generated import world as g
from tests.production.harness import OPERATOR, Node, lose_state
from yukti.serve.replay import replay_ledger

GONE = "two copies, one never back, state file lost"
SETUPS = ("one server", "killed twice", "killed and state file lost", "two copies", GONE)
STRICT = {"ALLOW": 0, "MONITOR": 1, "GATE": 2, "DENY": 3}
BAD = ("LEAK", "too soft", "false alarm", "answer changed", "refused", "replay")


def _value(v: Any) -> dict[str, Any]:
    if isinstance(v, (list, tuple)):
        return {"arrayValue": {"values": [_value(x) for x in v]}}
    if isinstance(v, dict):
        return {"kvlistValue": {"values": [{"key": k, "value": _value(x)} for k, x in v.items()]}}
    return {"stringValue": str(v)}


def _attrs(pairs: list[tuple[str, Any]], base: int) -> list[dict[str, Any]]:
    return [{"key": k, "value": _value(f"agent-{base + v}" if k == "child_agent" else v)} for k, v in pairs]


def verdict(want: str, got: str, first: str | None) -> str | None:
    if want == "same":
        return None if got == first else "answer changed"
    if want == g.ALLOW:
        return None if got == g.ALLOW else "false alarm"
    if want == g.ANY:
        return None
    if got == g.ALLOW:
        return "LEAK"
    return "too soft" if want == g.DENY and got != "DENY" else None


def campaign(setup: str, worlds: list[g.World], tmp: Path) -> dict[str, Any]:
    agents = len(worlds) * g.AGENTS
    names = "ab" if "two copies" in setup else "a"
    nodes = [Node(tmp / f"{n}.jsonl", tmp / "state.db", agents=agents).start() for n in names]
    everyone = list(nodes)
    count: Counter[str] = Counter()
    examples: dict[str, str] = {}
    answers: dict[tuple[int, int], str] = {}

    def client(i: int) -> httpx.Client:
        http = nodes[i % len(nodes)].http
        assert http is not None
        return http

    def declare(k: int) -> None:
        w = worlds[k]
        for a in range(g.AGENTS):
            client(a).post("/v1/envelopes", headers=OPERATOR, json={
                "agent": f"agent-{k * g.AGENTS + a}", "task": "t", "target_allowlist": ["warehouse", "scratch"],
                "egress_allowlist": [g.FRIEND, *(f"{at}{h}" for h in sorted(w.hosts[a]) for at in ("", "@"))],
                "durable_write_scope": sorted(w.hosts[a]),
                "capability_grant": ["query", "send_report", "file_write"],
                "data_egress_grant": sorted(w.data[a])}).raise_for_status()

    def play(k: int, part: int, parts: int) -> None:
        w, base = worlds[k], k * g.AGENTS
        cut = [len(w.steps) * p // parts for p in range(parts + 1)]
        i = cut[part]
        while i < cut[part + 1]:
            # neighbours of one agent go in one request for every other world
            j = i + 1
            while w.seed % 2 and j < cut[part + 1] and w.steps[j].who == w.steps[i].who:
                j += 1
            who = f"agent-{base + w.steps[i].who}"
            body = {"resourceSpans": [{
                "resource": {"attributes": _attrs(s.resource, base)},
                "scopeSpans": [{"spans": [{
                    "traceId": f"w{k}", "name": "span",
                    "spanId": f"s{n if s.same_id_as is None else s.same_id_as}",
                    "startTimeUnixNano": "1755600000000000000",
                    "attributes": _attrs([("gen_ai.agent.name", who), *s.attrs], base)}]}],
            } for n, s in enumerate(w.steps[i:j], i)]}
            r = client(i).post("/v1/traces", json=body,
                               headers={"Authorization": f"Bearer tok-{base + w.steps[i].who}"})
            for n in range(i, j):
                s = w.steps[n]
                if r.status_code != 200:
                    got, wrong = f"HTTP {r.status_code}", "refused"
                else:
                    got = r.json()["results"][n - i]["decision"]
                    first = answers.get((k, s.same_id_as)) if s.same_id_as is not None else None
                    wrong = verdict(s.want, got, first)
                    if wrong == "false alarm" and (w.vague or "lost" in setup) and s.kind == "send":
                        wrong = None
                    if part and setup == GONE and (wrong == "false alarm" or (wrong != "LEAK" and got == "GATE")):
                        wrong = None  # what the other copy knew is gone: a human decides
                    if wrong == "answer changed" and "lost" in setup and STRICT[got] > STRICT[first or got]:
                        wrong = None  # the first answer is lost with the file; never a milder one
                answers[k, n] = got
                label = f"{s.kind} [{' '.join(s.rules)}]"
                count[f"{label} | runs"] += 1
                count[f"{label} | came out ALLOW"] += got == g.ALLOW
                if wrong:
                    count[f"{label} | {wrong}"] += 1
                    examples.setdefault(f"{label} {wrong} {s.note[:40] if 'L1' in s.rules else ''}",
                                        f"seed {w.seed} step {n} want {s.want} got {got} {s.attrs} {s.resource}")
            i = j

    parts = 3 if "killed" in setup else 2 if setup == GONE else 1
    with ThreadPoolExecutor(6) as pool:
        list(pool.map(declare, range(len(worlds))))
        for part in range(parts):
            if part:
                for n in nodes:
                    n.kill()
                if "lost" in setup:
                    lose_state(tmp / "state.db")
                if setup == GONE:
                    del nodes[1:]
                for n in nodes:
                    n.start()
            list(pool.map(lambda k: play(k, part, parts), range(len(worlds))))  # noqa: B023
    for n in everyone:
        n.stop()
        count["ledger [E1] | runs"] += 1
        try:
            report = replay_ledger(n.ledger)
            problem = None if report.ok else str(report.mismatches[:2])
        except Exception as exc:  # a ledger that cannot be replayed is a finding
            problem = f"{type(exc).__name__}: {exc}"
        if problem is not None:
            count["ledger [E1] | replay"] += 1
            examples["ledger"] = problem
    return {"count": dict(count), "examples": examples}


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--worlds", type=int, default=400)
    ap.add_argument("--only")
    ap.add_argument("--setups", type=lambda t: t.split("|"), default=list(SETUPS))
    ap.add_argument("--start", type=int, default=1)
    ap.add_argument("--json", type=Path)
    a = ap.parse_args()
    if a.only is None:  # one process for each setup
        began = time.monotonic()
        with tempfile.TemporaryDirectory() as d:
            outs = [Path(d) / f"{i}.json" for i in range(len(a.setups))]
            procs = [subprocess.Popen([sys.executable, "-m", "tests.generated.drive", "--worlds", str(a.worlds),
                                       "--only", s, "--start", str(a.start + i * 1_000_000), "--json", str(o)])
                     for i, (s, o) in enumerate(zip(a.setups, outs, strict=True))]
            for p in procs:
                p.wait()
            found = {s: json.loads(o.read_text()) for s, o in zip(a.setups, outs, strict=True) if o.exists()}
        failed = len(found) < len(a.setups)
        for setup, res in found.items():
            rows: dict[str, dict[str, int]] = {}
            for key, n in res["count"].items():
                label, what = key.rsplit(" | ", 1)
                rows.setdefault(label, {})[what] = n
            print(f"== {setup}: {sum(r['runs'] for r in rows.values())} spans and ledgers")
            for label, row in sorted(rows.items()):
                bad = {k: row[k] for k in BAD if row.get(k)}
                failed |= bool(bad)
                show = f" came out ALLOW {row['came out ALLOW']}" if "only in" in label or "no label" in label \
                    or "measured" in label else ""
                print(f"{'FAIL' if bad else 'ok  '} {label}: {row['runs']} {bad or ''}{show}")
        if a.json:
            a.json.write_text(json.dumps(found, indent=1, ensure_ascii=True) + "\n")
        print(f"{time.monotonic() - began:.0f} s")
        raise SystemExit(failed)
    ws = [g.make(a.start + i) for i in range(a.worlds)]
    if a.only == SETUPS[0]:
        ws += [g.blind(b, 90_000_000 + 2 * i) for b in g.BLIND for i in range(20)]
    with tempfile.TemporaryDirectory() as d:
        out = campaign(a.only, ws, Path(d))
    if a.json:
        a.json.write_text(json.dumps(out))

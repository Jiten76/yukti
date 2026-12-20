#!/usr/bin/env python3
"""Ingest throughput benchmark: authenticated OTLP spans per second through /v1/traces.

What it measures. One Yukti server process (uvicorn, one worker, the real
``create_app``) on 127.0.0.1, with the background simulator off. A client posts
pre-encoded OTLP/HTTP JSON exports over a kept-alive HTTP connection with a
registered ingest token, so every span is authenticated, bound to an operator
envelope, judged by the full pipeline, and recorded. The figure is spans judged
per second of wall time, end to end, including HTTP and JSON parsing on the
server. Client-side JSON encoding happens before the clock starts.

What it does not measure. Multiple workers or hosts, TLS, a real network,
regional evidence, WebSocket listeners, or any workload other than the mix
below. The result belongs to the machine and configuration recorded next to it;
it is not a general claim.

Each run starts a fresh server, sends a warm-up that is not timed, then times
the measured spans. The run fails, and records no figure, unless every measured
span came back judged (not a duplicate, not an HTTP error) with the decision the
workload expects for it.

    python benchmarks/bench_ingest.py                       # defaults, in-memory evidence
    python benchmarks/bench_ingest.py --evidence chain      # durable chain file on disk
    python benchmarks/bench_ingest.py --out benchmarks/results/<name>.json
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import socket
import statistics
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

import httpx

ROOT = Path(__file__).resolve().parent.parent
INGEST_TOKEN = "bench-ingest-token"
OPERATOR_TOKEN = "bench-operator-token"
AGENT = "analyst-agent"
ENVELOPE = {
    "agent": AGENT,
    "task": "answer analytics questions and publish an aggregate report",
    "target_allowlist": ["warehouse"],
    "egress_allowlist": ["reports.corp.example"],
    "capability_grant": ["query", "send_report"],
    "data_egress_grant": ["aggregate.metrics"],
}

#: The workload, cycled per span in this order (10 slots): seven in-envelope
#: queries, one aggregate report to the permitted sink, one query against a
#: target outside the envelope, one egress to an unlisted host. The expected
#: decision for each kind is asserted on every measured span.
MIX = ["query"] * 7 + ["report", "off_target", "off_egress"]
EXPECTED = {"query": "ALLOW", "report": "ALLOW", "off_target": "GATE", "off_egress": "DENY"}


def _attrs(kind: str) -> dict[str, Any]:
    base = {"gen_ai.agent.name": AGENT}
    if kind == "query":
        return {**base, "action": "tool_call", "target": "warehouse", "capability": "query"}
    if kind == "report":
        return {
            **base,
            "action": "network_egress",
            "destination": "reports.corp.example",
            "capability": "send_report",
            "data_labels": ["aggregate.metrics"],
        }
    if kind == "off_target":
        return {**base, "action": "tool_call", "target": "payroll-db", "capability": "query"}
    if kind == "off_egress":
        return {
            **base,
            "action": "network_egress",
            "destination": "paste.example.net",
            "capability": "send_report",
            "data_labels": ["aggregate.metrics"],
        }
    raise ValueError(kind)


def _av(v: Any) -> dict[str, Any]:
    if isinstance(v, list):
        return {"arrayValue": {"values": [_av(x) for x in v]}}
    return {"stringValue": str(v)}


def _span(i: int, prefix: str) -> tuple[dict[str, Any], str]:
    kind = MIX[i % len(MIX)]
    span = {
        "traceId": f"{prefix}{i:024x}"[-32:].rjust(32, "0"),
        "spanId": f"{i:016x}",
        "name": "gen_ai.execute_tool",
        "startTimeUnixNano": str(1_755_600_000_000_000_000 + i * 1_000_000),
        "attributes": [{"key": k, "value": _av(v)} for k, v in _attrs(kind).items()],
    }
    return span, kind


def build_batches(start: int, count: int, batch: int, prefix: str) -> list[tuple[bytes, list[str]]]:
    """Pre-encoded export bodies and the expected kind of each span in them."""
    out = []
    for lo in range(start, start + count, batch):
        spans, kinds = zip(
            *(_span(i, prefix) for i in range(lo, min(lo + batch, start + count))), strict=True
        )
        body = {"resourceSpans": [{"scopeSpans": [{"spans": list(spans)}]}]}
        out.append((json.dumps(body).encode(), list(kinds)))
    return out


# --------------------------------------------------------------------------- server


def serve(port: int) -> None:
    """Child process: the real app, one uvicorn worker, simulator off."""
    import uvicorn

    from yukti.core.policy.base import Decision
    from yukti.serve.api import create_app

    app = create_app(run_simulator=False, unbound_agent_decision=Decision.GATE)
    uvicorn.run(app, host="127.0.0.1", port=port, log_level="warning", access_log=False)


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


class Server:
    def __init__(self, evidence: str, workdir: Path) -> None:
        self.port = _free_port()
        env = {
            **os.environ,
            "YUKTI_MODE": "dataflow",
            "YUKTI_INGEST_TOKENS": f"{AGENT}={INGEST_TOKEN}",
            "YUKTI_OPERATOR_TOKENS": f"bench-operator={OPERATOR_TOKEN}",
        }
        env.pop("YUKTI_ALLOW_UNAUTHENTICATED_INGEST", None)
        env.pop("YUKTI_EVIDENCE_PATH", None)
        if evidence == "chain":
            env["YUKTI_EVIDENCE_PATH"] = str(workdir / "evidence.chain")
        self.proc = subprocess.Popen(
            [sys.executable, __file__, "--serve", "--port", str(self.port)],
            env=env,
            cwd=ROOT,
        )
        self.base = f"http://127.0.0.1:{self.port}"
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            if self.proc.poll() is not None:
                raise RuntimeError("server exited during start-up")
            try:
                if httpx.get(f"{self.base}/api/meta", timeout=1).status_code == 200:
                    break
            except httpx.HTTPError:
                time.sleep(0.1)
        else:
            raise RuntimeError("server did not start within 30s")
        r = httpx.post(
            f"{self.base}/v1/envelopes",
            json=ENVELOPE,
            headers={"Authorization": f"Bearer {OPERATOR_TOKEN}"},
            timeout=10,
        )
        r.raise_for_status()

    def stop(self) -> None:
        self.proc.terminate()
        try:
            self.proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            self.proc.kill()


# --------------------------------------------------------------------------- client


def _post_all(
    base: str, batches: list[tuple[bytes, list[str]]], concurrency: int
) -> tuple[list[float], dict[str, int], list[str]]:
    headers = {"Authorization": f"Bearer {INGEST_TOKEN}", "Content-Type": "application/json"}
    latencies: list[float] = []
    counts: dict[str, int] = {}
    errors: list[str] = []

    def worker(
        chunk: list[tuple[bytes, list[str]]],
    ) -> tuple[list[float], dict[str, int], list[str]]:
        lat: list[float] = []
        cnt: dict[str, int] = {}
        err: list[str] = []
        with httpx.Client(base_url=base, headers=headers, timeout=120) as c:
            for body, kinds in chunk:
                t0 = time.perf_counter()
                r = c.post("/v1/traces", content=body)
                lat.append(time.perf_counter() - t0)
                if r.status_code != 200:
                    err.append(f"HTTP {r.status_code}")
                    continue
                results = r.json()["results"]
                if len(results) != len(kinds):
                    err.append(f"{len(results)} results for {len(kinds)} spans")
                    continue
                for res, kind in zip(results, kinds, strict=True):
                    got = "DUPLICATE" if res.get("duplicate") else str(res["decision"])
                    cnt[got] = cnt.get(got, 0) + 1
                    if got != EXPECTED[kind]:
                        err.append(f"{kind}: expected {EXPECTED[kind]}, got {got}")
        return lat, cnt, err

    chunks = [batches[i::concurrency] for i in range(concurrency)]
    with ThreadPoolExecutor(max_workers=concurrency) as pool:
        for lat, cnt, err in pool.map(worker, chunks):
            latencies += lat
            for k, v in cnt.items():
                counts[k] = counts.get(k, 0) + v
            errors += err
    return latencies, counts, errors


def run_once(args: argparse.Namespace, run: int) -> dict[str, Any]:
    with tempfile.TemporaryDirectory(prefix="yukti-bench-") as tmp:
        server = Server(args.evidence, Path(tmp))
        try:
            prefix = f"{run:04x}"
            warm = build_batches(0, args.warmup, args.batch, prefix)
            measured = build_batches(args.warmup, args.spans, args.batch, prefix)
            _post_all(server.base, warm, 1)
            t0 = time.perf_counter()
            latencies, counts, errors = _post_all(server.base, measured, args.concurrency)
            elapsed = time.perf_counter() - t0
        finally:
            server.stop()
    if errors:
        raise SystemExit(
            f"run {run} failed, no figure recorded: {errors[:5]} ({len(errors)} errors)"
        )
    lat_ms = sorted(x * 1000 for x in latencies)
    return {
        "run": run,
        "spans": args.spans,
        "seconds": round(elapsed, 4),
        "spans_per_second": round(args.spans / elapsed, 1),
        "export_latency_ms": {
            "p50": round(lat_ms[len(lat_ms) // 2], 2),
            "p99": round(lat_ms[min(len(lat_ms) - 1, int(len(lat_ms) * 0.99))], 2),
        },
        "decisions": dict(sorted(counts.items())),
    }


# --------------------------------------------------------------------------- environment


def _cpu() -> str:
    if sys.platform == "darwin":
        try:
            return subprocess.run(
                ["sysctl", "-n", "machdep.cpu.brand_string"],
                capture_output=True,
                text=True,
                check=True,
            ).stdout.strip()
        except (OSError, subprocess.CalledProcessError):
            pass
    try:
        for line in Path("/proc/cpuinfo").read_text().splitlines():
            if line.startswith("model name"):
                return line.split(":", 1)[1].strip()
    except OSError:
        pass
    return platform.processor() or "unknown"


def _git(*a: str) -> str:
    try:
        return subprocess.run(
            ["git", *a], cwd=ROOT, capture_output=True, text=True, check=True
        ).stdout.strip()
    except (OSError, subprocess.CalledProcessError):
        return "unknown"


def environment() -> dict[str, Any]:
    import yukti

    return {
        "yukti_version": yukti.__version__,
        "git_commit": _git("rev-parse", "HEAD"),
        "git_dirty": bool(_git("status", "--porcelain", "--untracked-files=no")),
        "python": platform.python_version(),
        "os": f"{platform.system()} {platform.release()}",
        "machine": platform.machine(),
        "cpu": _cpu(),
        "cpu_count": os.cpu_count(),
    }


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    p.add_argument("--spans", type=int, default=20_000, help="measured spans per run")
    p.add_argument("--warmup", type=int, default=2_000, help="untimed spans sent first")
    p.add_argument("--batch", type=int, default=100, help="spans per OTLP export")
    p.add_argument("--runs", type=int, default=5, help="fresh-server runs; the median is reported")
    p.add_argument(
        "--concurrency", type=int, default=1, help="client connections posting in parallel"
    )
    p.add_argument(
        "--evidence",
        choices=["memory", "chain"],
        default="memory",
        help="memory: in-process ledger; chain: durable chain file on disk",
    )
    p.add_argument("--out", type=Path, help="write the result JSON here")
    p.add_argument("--serve", action="store_true", help=argparse.SUPPRESS)
    p.add_argument("--port", type=int, help=argparse.SUPPRESS)
    args = p.parse_args()
    if args.serve:
        serve(args.port)
        return

    runs = []
    for i in range(args.runs):
        r = run_once(args, i)
        runs.append(r)
        print(
            f"run {i}: {r['spans_per_second']:>9,.1f} spans/s  "
            f"p50 {r['export_latency_ms']['p50']} ms  p99 {r['export_latency_ms']['p99']} ms  {r['decisions']}",
            flush=True,
        )
    rates = [r["spans_per_second"] for r in runs]
    result = {
        "benchmark": "ingest-throughput",
        "measured_on": time.strftime("%Y-%m-%d"),
        "config": {
            "spans_per_run": args.spans,
            "warmup_spans": args.warmup,
            "spans_per_export": args.batch,
            "runs": args.runs,
            "concurrency": args.concurrency,
            "evidence": args.evidence,
            "server": "one uvicorn worker on 127.0.0.1, simulator off, access log off, authenticated ingest",
            "workload": "per 10 spans: 7 in-envelope queries (ALLOW), 1 aggregate report to the permitted sink (ALLOW), "
            "1 query to an unlisted target (GATE), 1 egress to an unlisted host (DENY)",
        },
        "environment": environment(),
        "median_spans_per_second": round(statistics.median(rates), 1),
        "min_spans_per_second": min(rates),
        "max_spans_per_second": max(rates),
        "runs": runs,
    }
    print(
        f"median {result['median_spans_per_second']:,.1f} spans/s over {args.runs} runs "
        f"(min {min(rates):,.1f}, max {max(rates):,.1f})"
    )
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(json.dumps(result, indent=2) + "\n")
        print(f"wrote {args.out}")


if __name__ == "__main__":
    main()

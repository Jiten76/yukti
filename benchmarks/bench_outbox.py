#!/usr/bin/env python3
"""Cost of the enforcement outbox write on the ingest path (ADR-0002 stage 4f).

What it measures. ``Outbox.append`` as the server calls it on ``/v1/traces``: one
JSON event appended to the outbox file and fsynced before the span is answered. It
runs only for a DENY on a relayed span (the instruction) and for a later call on a
blocked agent and target (its queued check). The figure is the latency of one append,
in milliseconds, on the disk the outbox file is on.

What it does not measure. The rest of the ingest path, other disks or file systems,
or a disk under other load. The result belongs to the machine recorded next to it.

    python benchmarks/bench_outbox.py
    python benchmarks/bench_outbox.py --dir /path/on/the/ledger/disk --out benchmarks/results/outbox/<name>.json
"""

from __future__ import annotations

import argparse
import json
import platform
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from yukti.serve.enforcement import Outbox  # noqa: E402


def _instruction(i: int) -> dict[str, object]:
    return {
        "v": "0.3", "instruction_id": f"yk-{i:032x}", "span_id": f"{i:016x}",
        "principal": "agent-docs-helper", "target": f"host-{i}.corp.example",
        "issued_at": "2026-12-22T00:00:00.000000Z", "expires_at": "2026-12-22T00:15:00.000000Z",
        "reason": "yukti DENY: unsanctioned_egress",
        "log_object": f"gw-r01-a/agent-docs-helper/0123456789abcdef/2026-12-22/00/{i:032x}.jsonl",
    }


def run(directory: Path, n: int) -> list[float]:
    path = directory / "bench.enforcement-outbox.jsonl"
    if path.exists():
        raise SystemExit(f"{path} exists; choose an empty directory")
    outbox = Outbox(path)
    for i in range(20):  # warm-up, not timed
        outbox.append({"event": "issued", "instruction": _instruction(10_000_000 + i),
                       "relay": "reference-gateway", "region": None, "trace_id": "t",
                       "instruction_sha": "0" * 64, "issued_epoch": 0.0})
    out: list[float] = []
    for i in range(n):
        ev = {"event": "issued", "instruction": _instruction(i), "relay": "reference-gateway",
              "region": None, "trace_id": "t", "instruction_sha": "0" * 64, "issued_epoch": 0.0}
        t = time.perf_counter()
        outbox.append(ev)
        out.append((time.perf_counter() - t) * 1000.0)
    return out


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--dir", type=Path, default=None, help="directory on the disk to measure")
    ap.add_argument("--n", type=int, default=2000)
    ap.add_argument("--out", type=Path, default=None)
    ap.add_argument("--commit", default=None, help="the Yukti commit measured, when git is absent")
    ap.add_argument("--where", default=None, help="what disk and runtime the directory is on")
    a = ap.parse_args()
    with tempfile.TemporaryDirectory(dir=a.dir) as tmp:
        ms = sorted(run(Path(tmp), a.n))
    pct = lambda q: ms[min(len(ms) - 1, int(q * len(ms)))]  # noqa: E731
    commit = a.commit
    if commit is None:
        try:
            commit = subprocess.run(["git", "-C", str(ROOT), "rev-parse", "--short", "HEAD"],
                                    capture_output=True, text=True).stdout.strip() or "unknown"
        except OSError:  # no git, e.g. inside a container image
            commit = "unknown"
    doc = {
        "benchmark": "enforcement outbox append (fsync) latency",
        "measured_on": time.strftime("%Y-%m-%d"),
        "commit": commit,
        "environment": {"platform": platform.platform(), "machine": platform.machine(),
                        "python": platform.python_version()},
        "where": a.where or "a temporary directory on the local disk",
        "appends": a.n,
        "note": (
            "macOS: os.fsync does not flush the drive's own cache (that needs F_FULLFSYNC), "
            "so this is not the cost of a full flush on this machine"
            if sys.platform == "darwin" else "os.fsync after each append"
        ),
        "ms": {"p50": round(pct(0.50), 3), "p90": round(pct(0.90), 3), "p99": round(pct(0.99), 3),
               "max": round(ms[-1], 3), "mean": round(statistics.fmean(ms), 3)},
    }
    print(json.dumps(doc, indent=2))
    if a.out:
        a.out.write_text(json.dumps(doc, indent=2) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

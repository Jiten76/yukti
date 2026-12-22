"""The outbox fsync benchmark (ADR-0002 stage 4f) runs, and committed results agree."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
RESULTS = sorted((ROOT / "benchmarks" / "results" / "outbox").glob("*.json"))


def test_benchmark_runs(tmp_path: Path) -> None:
    out = tmp_path / "r.json"
    r = subprocess.run([sys.executable, str(ROOT / "benchmarks" / "bench_outbox.py"), "--n", "50",
                        "--dir", str(tmp_path), "--out", str(out)], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    doc = json.loads(out.read_text())
    assert doc["appends"] == 50
    ms = doc["ms"]
    assert 0 < ms["p50"] <= ms["p90"] <= ms["p99"] <= ms["max"]


@pytest.mark.parametrize("path", RESULTS, ids=[p.name for p in RESULTS])
def test_committed_result_is_consistent(path: Path) -> None:
    doc = json.loads(path.read_text())
    ms = doc["ms"]
    assert doc["appends"] >= 1000
    assert 0 < ms["p50"] <= ms["p90"] <= ms["p99"] <= ms["max"]
    assert doc["note"]  # says what the figure is and is not
    assert path.name.startswith(doc["measured_on"])

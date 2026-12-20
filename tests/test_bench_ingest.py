"""The ingest benchmark runs, checks every verdict, and any published figure comes
from a committed result file.

The project withdrew earlier throughput figures because they were one-off local
measurements. These tests keep the replacement honest: the benchmark must refuse to
record a figure when a verdict is wrong, every committed result must be internally
consistent, and docs/benchmark.md may quote only medians that a committed result
file holds.
"""

from __future__ import annotations

import json
import re
import statistics
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
BENCH = ROOT / "benchmarks" / "bench_ingest.py"
RESULTS = sorted((ROOT / "benchmarks" / "results").glob("*.json"))
DOC = ROOT / "docs" / "benchmark.md"
SPLIT = {"ALLOW": 0.8, "GATE": 0.1, "DENY": 0.1}


@pytest.mark.parametrize("evidence", ["memory", "chain"])
def test_benchmark_runs_and_every_verdict_is_checked(tmp_path: Path, evidence: str) -> None:
    out = tmp_path / "r.json"
    proc = subprocess.run(
        [sys.executable, str(BENCH), "--spans", "200", "--warmup", "20", "--runs", "1",
         "--evidence", evidence, "--out", str(out)],
        capture_output=True, text=True, timeout=120, cwd=ROOT,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    r = json.loads(out.read_text())
    assert r["runs"][0]["decisions"] == {"ALLOW": 160, "DENY": 20, "GATE": 20}
    assert r["config"]["evidence"] == evidence


def test_a_wrong_verdict_records_no_figure(tmp_path: Path) -> None:
    # Expect ALLOW for the off-target query: the engine GATEs it, so the run must fail.
    patched = tmp_path / "bench.py"
    src = BENCH.read_text().replace('"off_target": "GATE"', '"off_target": "ALLOW"')
    src = src.replace("ROOT = Path(__file__).resolve().parent.parent", f"ROOT = Path({str(ROOT)!r})")
    patched.write_text(src)
    out = tmp_path / "r.json"
    proc = subprocess.run(
        [sys.executable, str(patched), "--spans", "100", "--warmup", "10", "--runs", "1", "--out", str(out)],
        capture_output=True, text=True, timeout=120, cwd=ROOT,
    )
    assert proc.returncode != 0
    assert "no figure recorded" in proc.stdout + proc.stderr
    assert not out.exists()


@pytest.mark.parametrize("path", RESULTS, ids=[p.name for p in RESULTS])
def test_committed_result_is_consistent(path: Path) -> None:
    r = json.loads(path.read_text())
    rates = [run["spans_per_second"] for run in r["runs"]]
    assert len(rates) == r["config"]["runs"] >= 5
    assert r["median_spans_per_second"] == round(statistics.median(rates), 1)
    assert r["environment"]["git_dirty"] is False
    for run in r["runs"]:
        assert run["spans"] == r["config"]["spans_per_run"]
        assert run["decisions"] == {k: int(run["spans"] * v) for k, v in sorted(SPLIT.items())}


def test_doc_quotes_only_committed_medians() -> None:
    assert RESULTS, "no committed benchmark results"
    medians = {f"{json.loads(p.read_text())['median_spans_per_second']:,.0f}" for p in RESULTS}
    text = DOC.read_text()
    quoted = set(re.findall(r"\b(\d{1,3}(?:,\d{3})+|\d{3,})\s+spans/s", text))
    assert quoted, "docs/benchmark.md quotes no figure"
    assert quoted <= medians, f"figures not in a committed result: {quoted - medians}"
    for p in RESULTS:
        assert p.name in text, f"{p.name} is not cited in docs/benchmark.md"


def test_doc_names_the_hash_of_the_script_that_ran() -> None:
    import hashlib

    digest = hashlib.sha256(BENCH.read_bytes()).hexdigest()
    assert digest in DOC.read_text(), "docs/benchmark.md must name the sha256 of the benchmark script"

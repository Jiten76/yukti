"""The README number gate counts the same run on a tag build as in a checkout.

On a tag build CI sets GITHUB_REF / GITHUB_REF_NAME, which turns the skipped
tag == __version__ test into a pass, so the gate counted one more pass and one
fewer skip than the README states and failed every tag build (v0.2.8 to
v0.4.1). The gate now runs the suite without those variables. These checks are
cheap: they never run the suite.
"""

from __future__ import annotations

import importlib.util
import subprocess
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "check-readme-numbers.py"
TAG_ENV = {"GITHUB_REF": "refs/tags/v9.9.9", "GITHUB_REF_NAME": "v9.9.9"}


def _gate() -> ModuleType:
    spec = importlib.util.spec_from_file_location("check_readme_numbers", SCRIPT)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_suite_env_strips_the_tag_build_vars_and_keeps_the_rest() -> None:
    gate = _gate()
    plain = {"PATH": "/bin", "HOME": "/h", "GITHUB_SHA": "abc"}
    assert gate.suite_env({**plain, **TAG_ENV}) == plain
    assert gate.suite_env(plain) == plain


def test_run_suite_counts_the_same_with_or_without_a_tag_env(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    gate = _gate()
    seen: list[dict[str, str]] = []

    def fake_run(*args: Any, **kwargs: Any) -> subprocess.CompletedProcess[str]:
        env = kwargs["env"]
        seen.append(env)
        # what the suite reports: the tag test passes only under a tag env
        tagged = any(v in env for v in TAG_ENV)
        line = "739 passed in 1.0s" if tagged else "738 passed, 1 skipped in 1.0s"
        return subprocess.CompletedProcess(args, 0, line, "")

    monkeypatch.setattr(gate.subprocess, "run", fake_run)
    for var in TAG_ENV:
        monkeypatch.delenv(var, raising=False)
    plain = gate.run_suite()
    for var, value in TAG_ENV.items():
        monkeypatch.setenv(var, value)
    tagged = gate.run_suite()
    assert tagged == plain and plain["skipped"] == 1
    assert all(not set(TAG_ENV) & set(env) for env in seen)


def test_a_failing_suite_is_reported_by_test_name(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # CI on 2026-12-23: the gate said "1 failed" and not which, and it was intermittent.
    (tmp_path / "test_x.py").write_text(
        "def test_fine():\n    pass\n\ndef test_flaky():\n    assert 16 == 1\n"
    )
    gate = _gate()
    monkeypatch.setattr(gate, "TESTS", tmp_path)
    monkeypatch.setattr(gate, "ROOT", tmp_path)
    with pytest.raises(SystemExit) as stop:
        gate.run_suite()
    message = str(stop.value)
    assert "1 failed, 1 passed" in message
    assert "test_x.py::test_flaky" in message and "assert 16 == 1" in message

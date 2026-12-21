"""The README number gate fails when a claim stops being checked, not only when it is wrong.

Once, a bad edit blanked "740 passing" to "( passing" and the gate still said
OK, because it then simply checked four claims instead of five. These checks
run the comparison on text; they never run the suite.
"""

from __future__ import annotations

import importlib.util
from pathlib import Path
from types import ModuleType

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "check-readme-numbers.py"
LIVE = {"tests": 741, "passing": 740, "skipped": 1}
GOOD = (
    "**The proof.** 741 tests and `mypy --strict` green on every push.\n"
    "- **741 tests (740 passing, 1 skipped)**, ruff clean across engine, tests, and examples;\n"
    "locally: `.venv/bin/python -m pytest tests -q`.\n"
)


def _gate() -> ModuleType:
    spec = importlib.util.spec_from_file_location("check_readme_numbers", SCRIPT)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_a_correct_readme_passes_and_counts_every_claim() -> None:
    assert _gate().claim_problems(GOOD, LIVE) == ([], 4)


def test_the_shipped_readme_states_every_kind_of_count() -> None:
    gate = _gate()
    text = (SCRIPT.parents[1] / "README.md").read_text()
    for kind, pat in gate.CLAIM_PATTERNS.items():
        assert pat.search(text), f"README states no '<N> {kind}'"
    assert not gate.DANGLING.search(text) and not gate.DOUBLED.search(text)


def test_a_blanked_count_fails() -> None:
    # the real incident: the number went, the word stayed
    problems, checked = _gate().claim_problems(GOOD.replace("(740 passing", "( passing"), LIVE)
    assert checked == 3
    assert any("no '<N> passing' claim" in p for p in problems)
    assert any("line 2: '( passing' has lost its number" in p for p in problems)


@pytest.mark.parametrize(
    ("before", "after", "message"),
    [
        (", 1 skipped)", ")", "no '<N> skipped' claim"),  # a kind removed outright
        ("**741 tests", "**tests", "'**tests' has lost its number"),
        ("(740 passing, 1 skipped)", "(740 passing, skipped)", "', skipped' has lost its number"),
        ("**741 tests", "**741 740 tests", "'741 740 tests' has two numbers"),
        ("740 passing", "739 passing", "'739 passing' in README != live 740"),
    ],
)
def test_every_way_a_claim_breaks_is_named(before: str, after: str, message: str) -> None:
    broken = GOOD.replace(before, after, 1)
    assert broken != GOOD
    problems, _ = _gate().claim_problems(broken, LIVE)
    assert any(message in p for p in problems), problems


def test_ordinary_prose_is_not_a_claim() -> None:
    gate = _gate()
    prose = "ruff clean across engine, tests, and examples; run `pytest tests -q`; demo + tests"
    assert not gate.DANGLING.search(prose) and not gate.DOUBLED.search(prose)

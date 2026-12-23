#!/usr/bin/env python3
"""Number gate: README test counts must match what the suite actually does.

The portfolio's thesis is "every number is re-checkable from the source."
A hand-typed count that drifts from the suite defeats that thesis, so this
gate makes the README's test numbers single-sourced: it runs the suite with
the *same* interpreter and fails the build if the README disagrees with what
pytest actually reports.

It checks three classes of claim against the live run, and fails if any class
is missing, if a claim word has lost its number, or if one claim carries two:

  * "<N> tests"     -> total collected (passed + skipped + xfail + xpass)
  * "<N> passing"   -> passed
  * "<N> skipped"   -> skipped

The "passing" check is the subtle one: a reader runs the `pytest tests -q`
the README itself prints and sees "328 passed, 1 skipped"; if the README
says "329 passing" that is the off-by-one that invites re-checking everything.
No hand-typing: change a test's status and the gate tells you the README is
stale. Wire it into CI (and pre-commit, if one exists); it exits non-zero on
any drift, and refuses to certify numbers against a non-green suite.

    python scripts/check-readme-numbers.py
"""

from __future__ import annotations

import os
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
README = ROOT / "README.md"
TESTS = ROOT / "tests"

# Prose claims. "tests"/"passing"/"skipped" must be whole words, so
# "pytest tests", "demo + tests", "passed ungoverned" never match.
CLAIM_PATTERNS = {
    "tests": re.compile(r"(\d+)\s+tests\b"),
    "passing": re.compile(r"(\d+)\s+passing\b"),
    "skipped": re.compile(r"(\d+)\s+skipped\b"),
}

# Counts in pytest's quiet summary line, e.g. "328 passed, 1 skipped in 1.6s".
_CATEGORIES = ("passed", "failed", "skipped", "error", "errors", "xfailed", "xpassed")

# CI sets these on a tag build, and tests/test_version_consistency.py runs its
# tag == __version__ check only when they hold a version tag. The README states
# the counts of the run a reader does in a checkout, where that test skips, so
# the gate measures that run and leaves them out. The tag check itself is still
# enforced on every tag build by CI's own test step, which keeps the real env.
TAG_BUILD_VARS = ("GITHUB_REF", "GITHUB_REF_NAME")


def suite_env(base: dict[str, str] | None = None) -> dict[str, str]:
    """The environment of the reader's run: ``base`` (default: ours) minus the tag-build vars."""
    env = dict(os.environ if base is None else base)
    for var in TAG_BUILD_VARS:
        env.pop(var, None)
    return env


def failure_report(out: str) -> str:
    """The tests pytest says failed, then the end of its output with the tracebacks."""
    named = [ln for ln in out.splitlines() if re.match(r"(FAILED|ERROR) ", ln)]
    return "\n".join([*(named or ["(pytest named no failing test)"]), "", out[-6000:]])


def run_suite() -> dict[str, int]:
    proc = subprocess.run(
        [sys.executable, "-m", "pytest", str(TESTS), "-q", "-rfE", "--tb=short"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        env=suite_env(),
    )
    out = proc.stdout + proc.stderr

    # The summary is the last line mentioning an outcome.
    summary = ""
    for line in reversed(out.splitlines()):
        if re.search(r"\b(passed|failed|error|skipped|no tests ran)\b", line):
            summary = line
            break
    if not summary:
        sys.exit("number gate: could not find a pytest summary line.\n" + out[-2000:])

    counts = dict.fromkeys(_CATEGORIES, 0)
    for cat in _CATEGORIES:
        m = re.search(rf"(\d+)\s+{cat}\b", summary)
        if m:
            counts[cat] = int(m.group(1))

    failed = counts["failed"] + counts["error"] + counts["errors"]
    if failed or proc.returncode not in (0,):
        # Name what failed. This run can fail when the CI test step just passed (an
        # intermittent test), and then this output is the only record of which one.
        sys.exit(
            "number gate: suite is not green, cannot certify README numbers "
            f"(exit {proc.returncode}): {summary.strip()}\n{failure_report(out)}"
        )

    counts["_collected"] = (
        counts["passed"] + counts["skipped"] + counts["xfailed"] + counts["xpassed"]
    )
    return counts


# A claim word where its number has gone: right after "(", "," or "**" for
# "passing"/"skipped", or "(" / "**" for "tests" (", tests," is ordinary prose).
# Two numbers before one claim word means an edit left a stale one behind.
DANGLING = re.compile(r"(?:\(|,|\*\*)\s*(passing|skipped)\b|(?:\(|\*\*)\s*(tests)\b")
DOUBLED = re.compile(r"\b\d+\s+(\d+)\s+(tests|passing|skipped)\b")


def claim_problems(text: str, expected: dict[str, int]) -> tuple[list[str], int]:
    """Every way the README's test numbers can be wrong, and how many claims were checked.

    A count that disagrees with the suite is the obvious one. The others are
    claims that silently stop being checked: a kind that no longer appears at
    all, a claim word whose number was blanked, or a number left beside a new
    one. Each of those once let a broken README through with fewer claims.
    """
    problems: list[str] = []
    checked = 0
    for kind, pat in CLAIM_PATTERNS.items():
        found = [int(m.group(1)) for m in pat.finditer(text)]
        if not found:
            problems.append(
                f"  no '<N> {kind}' claim in README: every count "
                "(tests, passing, skipped) must be stated so it can be checked"
            )
        for n in found:
            checked += 1
            if n != expected[kind]:
                problems.append(f"  '{n} {kind}' in README != live {expected[kind]}")
    for m in DANGLING.finditer(text):
        line = text.count("\n", 0, m.start()) + 1
        problems.append(f"  line {line}: '{m.group(0).strip()}' has lost its number")
    for m in DOUBLED.finditer(text):
        line = text.count("\n", 0, m.start()) + 1
        problems.append(f"  line {line}: '{m.group(0)}' has two numbers for one claim")
    return problems, checked


def main() -> int:
    if not README.exists():
        sys.exit(f"number gate: {README} not found")

    counts = run_suite()
    expected = {
        "tests": counts["_collected"],
        "passing": counts["passed"],
        "skipped": counts["skipped"],
    }
    drift, checked = claim_problems(README.read_text(), expected)

    if drift:
        print("number gate: README test numbers are stale or incomplete.", file=sys.stderr)
        print("\n".join(drift), file=sys.stderr)
        print(
            f"  live: {counts['_collected']} tests "
            f"({counts['passed']} passing, {counts['skipped']} skipped)",
            file=sys.stderr,
        )
        return 1

    print(
        f"number gate OK: {checked} README claim(s) all match the live suite "
        f"= {counts['_collected']} tests ({counts['passed']} passing, "
        f"{counts['skipped']} skipped)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

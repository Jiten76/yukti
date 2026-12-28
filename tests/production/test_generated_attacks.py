"""The generated attacks at a small size. CI also runs them at full size, and removes each
safeguard, as steps of their own. The rules are in tests/generated/RULES.md."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from tests.generated import drive, late
from tests.generated.world import make


@pytest.mark.parametrize("setup", ["killed and state file lost", "two copies"])
def test_no_leak_and_no_honest_work_stopped(setup: str, tmp_path: Path) -> None:
    out = drive.campaign(setup, [make(500_000 + i) for i in range(60)], tmp_path)
    wrong = {k: n for k, n in out["count"].items() if k.rsplit(" | ", 1)[1] in drive.BAD}
    assert not wrong, json.dumps(out["examples"], indent=1)


@pytest.mark.parametrize("kills", [False, True])
def test_copies_that_arrive_late_change_nothing(kills: bool, tmp_path: Path) -> None:
    out = late.campaign([late.make(k, 700_000 + k + 1_000 * kills) for k in range(80)], tmp_path, 7, kills)
    assert not late.wrong(out), json.dumps(out["examples"], indent=1)

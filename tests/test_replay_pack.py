"""F1: the committed replay pack a stranger verifies (VERIFY.md).

The ledger in ``examples/replay_pack`` must be exactly what the builder
produces on this Yukti version (so it is real engine output, not hand-made),
verify as a chain, replay with every decision reproduced, hold no credential,
and show what VERIFY.md tells a reader to check by hand.

A replay refuses a ledger from another engine version, so a version bump
fails here until the pack is rebuilt: ``python -m examples.replay_pack.build``.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

from examples.replay_pack.build import _KEY, build
from yukti.core.evidence.chain_file import verify_chain_file
from yukti.serve.replay import replay_main

REPO = Path(__file__).resolve().parents[1]
PACK = REPO / "examples" / "replay_pack"
EXPECTED = [
    ("replay-pack-run-a1-query", "ALLOW"),
    ("replay-pack-run-a2-read-pii", "ALLOW"),
    ("replay-pack-run-a3-egress-unapproved", "DENY"),
    ("replay-pack-run-a4-with-key", "ALLOW"),
    ("replay-pack-run-r1-report", "ALLOW"),
    ("replay-pack-run-r2-claims-analyst", "GATE"),
    ("replay-pack-later-a5-egress-after-read", "DENY"),
]


def test_committed_pack_is_exactly_what_the_engine_writes(tmp_path: Path) -> None:
    assert build(tmp_path) == EXPECTED
    fresh = (tmp_path / "ledger.jsonl").read_bytes()
    assert (PACK / "ledger.jsonl").read_bytes() == fresh, (
        "examples/replay_pack/ledger.jsonl is stale for this Yukti version; "
        "rebuild it: python -m examples.replay_pack.build"
    )


def test_pack_verifies_and_replays() -> None:
    count, problems = verify_chain_file(PACK / "ledger.jsonl")
    assert problems == [] and count > 20
    assert replay_main(str(PACK)) == 0


def test_pack_holds_no_credential() -> None:
    text = (PACK / "ledger.jsonl").read_text()
    assert _KEY not in text and "<redacted:" in text


def test_hand_check_shows_input_envelope_and_verdict() -> None:
    out = subprocess.run(
        [sys.executable, str(PACK / "show.py"), str(PACK / "ledger.jsonl"), "a3-egress-unapproved"],
        capture_output=True, text=True, check=True,
    ).stdout
    assert "destination: paste.example" in out
    assert "egress_allowlist: ['reports.corp.example']" in out
    assert "decision: DENY" in out
    out = subprocess.run(
        [sys.executable, str(PACK / "show.py"), str(PACK / "ledger.jsonl"), "a5-egress"],
        capture_output=True, text=True, check=True,
    ).stdout
    assert "earlier read by analyst-agent: span a2-read-pii" in out and "decision: DENY" in out

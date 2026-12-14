"""Every shipped evidence pack verifies as cloned (review criteria R13/E1).

The live-agent pack carries the owner's out-of-band signed anchor
(``TIP_ANCHOR.json``, a byte-identical copy of the one published at
github.com/Jiten76/evidence-anchors ``anchors/live-agent-run-2026-12-02.json``).
The trust root is supplied from OUTSIDE the pack, pinned here by fingerprint, so
a re-stitched pack carrying its own key cannot pass.
"""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

import pytest
from typer.testing import CliRunner

from yukti.cli.__main__ import app
from yukti.core.evidence.anchor import ssh_keygen_available

pytestmark = pytest.mark.skipif(
    not ssh_keygen_available(), reason="ssh-keygen not available in this environment"
)

ROOT = Path(__file__).resolve().parents[1]
PACK = ROOT / "examples" / "live_agent" / "recordings"
TRUST_ROOT = Path(__file__).parent / "fixtures" / "trust_root_allowed_signers"
PINNED_FINGERPRINT = "SHA256:H7P0E5VGLTFE3/1sLrzFUiwXZ0q9FZ6Jyklpz0+xv3E"


def test_trust_root_is_the_pinned_key(tmp_path: Path) -> None:
    fields = TRUST_ROOT.read_text().split()
    pub = tmp_path / "root.pub"
    pub.write_text(f"{fields[1]} {fields[2]}\n")
    out = subprocess.run(["ssh-keygen", "-lf", str(pub)], capture_output=True, text=True)
    assert PINNED_FINGERPRINT in out.stdout


def test_shipped_live_agent_pack_verifies_as_cloned() -> None:
    result = CliRunner().invoke(
        app, ["verify-anchor", str(PACK), "--allowed-signers", str(TRUST_ROOT)]
    )
    assert result.exit_code == 0, result.output
    assert "VERIFIED" in result.output


def test_anchor_signs_the_published_tip() -> None:
    anchor = json.loads((PACK / "TIP_ANCHOR.json").read_text())
    assert anchor["tip"] == (PACK / "PUBLISHED_TIP.txt").read_text().strip()


def test_restitched_pack_fails(tmp_path: Path) -> None:
    pack = tmp_path / "pack"
    pack.mkdir()
    lines = (PACK / "attempts-ledger.jsonl").read_text().splitlines()
    (pack / "attempts-ledger.jsonl").write_text("\n".join(lines[:-1]) + "\n")
    (pack / "TIP_ANCHOR.json").write_text((PACK / "TIP_ANCHOR.json").read_text())
    result = CliRunner().invoke(
        app, ["verify-anchor", str(pack), "--allowed-signers", str(TRUST_ROOT)]
    )
    assert result.exit_code == 1


@pytest.mark.parametrize("ledgers", [[], ["a-ledger.jsonl", "b-ledger.jsonl"]])
def test_ambiguous_or_missing_ledger_fails_closed(tmp_path: Path, ledgers: list[str]) -> None:
    pack = tmp_path / "pack"
    pack.mkdir()
    for name in ledgers:
        (pack / name).write_text((PACK / "attempts-ledger.jsonl").read_text())
    (pack / "TIP_ANCHOR.json").write_text((PACK / "TIP_ANCHOR.json").read_text())
    result = CliRunner().invoke(
        app, ["verify-anchor", str(pack), "--allowed-signers", str(TRUST_ROOT)]
    )
    assert result.exit_code == 1
    assert "not exactly one" in result.output and "VERIFIED" not in result.output

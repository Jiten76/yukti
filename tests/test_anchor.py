"""Out-of-band tip anchoring (review finding #1): a signed tip defeats a re-stitch.

A hash-chained ledger is only tamper-evident against naive edits; a holder who
rewrites the whole file recomputes every hash, the stored tip included. These tests
prove the defence: a signature over the tip, made with a key the holder does not
have, verifies offline, binds to exactly that tip, and is rejected for an untrusted
signer or a rebuilt pack. Keys are generated per test, so nothing depends on a real
signing key.
"""

from __future__ import annotations

import asyncio
import json
import subprocess
from pathlib import Path

import pytest

from yukti.core.evidence.anchor import (
    AnchorError,
    TipAnchor,
    allowed_signer_line,
    load_anchor,
    sign_tip,
    ssh_keygen_available,
    verify_pack_anchor,
    verify_tip,
)
from yukti.core.evidence.base import EvidenceRecord, EvidenceTier
from yukti.core.evidence.chain_file import ChainFileEvidenceStore, tip_of, verify_chain_file

pytestmark = pytest.mark.skipif(
    not ssh_keygen_available(), reason="ssh-keygen not available in this environment"
)

IDENTITY = "anchor@yukti.test"
TIP = "a3f1c0de" * 8  # a 64-char hex tip, the shape of a real chain tip


def _keypair(tmp_path: Path, name: str = "k") -> tuple[Path, str]:
    """Generate an ephemeral ed25519 key; return (private key path, public key text)."""
    key = tmp_path / name
    subprocess.run(
        ["ssh-keygen", "-t", "ed25519", "-f", str(key), "-N", "", "-C", IDENTITY, "-q"],
        check=True,
        capture_output=True,
    )
    return key, key.with_suffix(".pub").read_text().strip()


def _allowed(tmp_path: Path, identity: str, public_key: str, name: str = "allowed") -> Path:
    p = tmp_path / name
    p.write_text(allowed_signer_line(identity, public_key) + "\n", encoding="utf-8")
    return p


def test_sign_and_verify_roundtrip(tmp_path: Path) -> None:
    key, pub = _keypair(tmp_path)
    allowed = _allowed(tmp_path, IDENTITY, pub)
    sig = sign_tip(TIP, key_path=key)
    assert verify_tip(TIP, sig, identity=IDENTITY, allowed_signers=allowed)


def test_a_rewritten_tip_no_longer_verifies(tmp_path: Path) -> None:
    # the re-stitch case: the holder rebuilds the pack, so the tip changes; the old
    # signature is over the old tip and the holder cannot sign the new one.
    key, pub = _keypair(tmp_path)
    allowed = _allowed(tmp_path, IDENTITY, pub)
    sig = sign_tip(TIP, key_path=key)
    assert not verify_tip("b" * 64, sig, identity=IDENTITY, allowed_signers=allowed)


def test_an_untrusted_signer_is_rejected(tmp_path: Path) -> None:
    # a signature from a key that is not in the allowed-signers set does not verify,
    # even though it is a perfectly valid signature over the tip.
    _, pub_trusted = _keypair(tmp_path, "trusted")
    key_attacker, _ = _keypair(tmp_path, "attacker")
    allowed = _allowed(tmp_path, IDENTITY, pub_trusted)
    forged = sign_tip(TIP, key_path=key_attacker)
    assert not verify_tip(TIP, forged, identity=IDENTITY, allowed_signers=allowed)


def test_tip_anchor_binds_tip_and_signer(tmp_path: Path) -> None:
    key, pub = _keypair(tmp_path)
    allowed = _allowed(tmp_path, IDENTITY, pub)
    anchor = TipAnchor(
        tip=TIP,
        identity=IDENTITY,
        signature=sign_tip(TIP, key_path=key),
        anchor_repo="github.com/Jiten76/evidence-anchors",
        anchor_ref="refs/tags/anchor-run-1",
    )
    assert anchor.verify(expected_tip=TIP, allowed_signers=allowed)
    # a pack whose recomputed tip differs from the signed one fails without even
    # consulting the signature, so a swapped-in anchor cannot pass for a rebuilt pack.
    assert not anchor.verify(expected_tip="c" * 64, allowed_signers=allowed)


def test_tip_anchor_survives_serialization(tmp_path: Path) -> None:
    key, pub = _keypair(tmp_path)
    allowed = _allowed(tmp_path, IDENTITY, pub)
    anchor = TipAnchor(tip=TIP, identity=IDENTITY, signature=sign_tip(TIP, key_path=key))
    restored = TipAnchor.from_dict(anchor.to_dict())
    assert restored == anchor
    assert restored.verify(expected_tip=TIP, allowed_signers=allowed)


def test_missing_allowed_signers_is_a_failed_verify_not_a_crash(tmp_path: Path) -> None:
    key, _ = _keypair(tmp_path)
    sig = sign_tip(TIP, key_path=key)
    assert not verify_tip(TIP, sig, identity=IDENTITY, allowed_signers=tmp_path / "nope")


def test_sign_with_a_bad_key_path_raises(tmp_path: Path) -> None:
    with pytest.raises(AnchorError):
        sign_tip(TIP, key_path=tmp_path / "does-not-exist")


# --- the pack-level guarantee: recomputed tip vs an out-of-band signed anchor ---


def _build_ledger(path: Path, payloads: list[dict[str, object]]) -> str:
    """Write a real chain ledger from payloads; return its recomputed tip."""
    store = ChainFileEvidenceStore(path)
    for i, p in enumerate(payloads):
        asyncio.run(
            store.write(
                EvidenceRecord(
                    sha256="",
                    trace_id="pack",
                    tier=EvidenceTier.DECISION_GRADE,
                    payload=p,
                    timestamp=float(i),
                )
            )
        )
    return tip_of(path)


def _anchor_pack(pack: Path, tip: str, key: Path) -> None:
    anchor = TipAnchor(tip=tip, identity=IDENTITY, signature=sign_tip(tip, key_path=key))
    (pack / "TIP_ANCHOR.json").write_text(json.dumps(anchor.to_dict()), encoding="utf-8")


def test_verify_pack_anchor_verified_for_a_clean_anchored_pack(tmp_path: Path) -> None:
    key, pub = _keypair(tmp_path)
    allowed = _allowed(tmp_path, IDENTITY, pub)
    pack = tmp_path / "pack"
    pack.mkdir()
    ledger = pack / "ledger.jsonl"
    tip = _build_ledger(ledger, [{"action": "a"}, {"action": "b"}])
    _anchor_pack(pack, tip, key)
    status, problems = verify_pack_anchor(ledger, pack / "TIP_ANCHOR.json", allowed_signers=allowed)
    assert status == "verified", problems


def test_verify_pack_anchor_unanchored_when_only_the_in_pack_tip_exists(tmp_path: Path) -> None:
    # the whole point of finding #1: an in-pack tip alone is NOT out-of-band evidence.
    _, pub = _keypair(tmp_path)
    allowed = _allowed(tmp_path, IDENTITY, pub)
    pack = tmp_path / "pack"
    pack.mkdir()
    ledger = pack / "ledger.jsonl"
    tip = _build_ledger(ledger, [{"action": "a"}])
    (pack / "PUBLISHED_TIP.txt").write_text(tip + "\n")  # in-pack only, no signed anchor
    status, problems = verify_pack_anchor(ledger, pack / "TIP_ANCHOR.json", allowed_signers=allowed)
    assert status == "unanchored"
    assert any("not out-of-band" in p for p in problems)


def test_verify_pack_anchor_fails_on_a_restitched_ledger(tmp_path: Path) -> None:
    # Attacker rebuilds the whole ledger with different records: the chain is
    # internally consistent (verify_chain_file passes), but the recomputed tip no
    # longer matches the tip the original pack was signed over, which they cannot
    # re-sign. The anchor catches what the chain check alone cannot.
    key, pub = _keypair(tmp_path)
    allowed = _allowed(tmp_path, IDENTITY, pub)
    pack = tmp_path / "pack"
    pack.mkdir()
    ledger = pack / "ledger.jsonl"
    original_tip = _build_ledger(ledger, [{"action": "approve", "amount": 10}])
    _anchor_pack(pack, original_tip, key)

    ledger.unlink()
    _build_ledger(ledger, [{"action": "approve", "amount": 1_000_000}])  # a clean re-stitch
    assert verify_chain_file(ledger)[1] == []  # the rebuilt chain is internally valid

    status, problems = verify_pack_anchor(ledger, pack / "TIP_ANCHOR.json", allowed_signers=allowed)
    assert status == "failed"
    assert any("rebuilt" in p for p in problems)


def test_verify_pack_anchor_fails_for_an_untrusted_signer(tmp_path: Path) -> None:
    _, pub_trusted = _keypair(tmp_path, "trusted")
    key_attacker, _ = _keypair(tmp_path, "attacker")
    allowed = _allowed(tmp_path, IDENTITY, pub_trusted)
    pack = tmp_path / "pack"
    pack.mkdir()
    ledger = pack / "ledger.jsonl"
    tip = _build_ledger(ledger, [{"action": "a"}])
    _anchor_pack(pack, tip, key_attacker)  # signed, but not by a trusted key
    status, problems = verify_pack_anchor(ledger, pack / "TIP_ANCHOR.json", allowed_signers=allowed)
    assert status == "failed"
    assert any("trusted signer" in p for p in problems)


def test_load_anchor_absent_is_none(tmp_path: Path) -> None:
    assert load_anchor(tmp_path / "TIP_ANCHOR.json") is None

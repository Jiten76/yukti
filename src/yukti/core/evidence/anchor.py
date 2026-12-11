"""Out-of-band anchoring for the evidence ledger tip.

A hash-chained ledger is tamper-evident only against naive edits. Anyone who can
rewrite the whole file can re-stitch the chain and recompute every hash, the stored
tip included, so an in-pack ``PUBLISHED_TIP.txt`` proves nothing against a wholesale
rebuild. The defence is a signature over the tip, made with a key the holder of the
pack does not have, and published where the holder cannot rewrite it (an append-only
anchor repo). Re-stitching then requires forging that signature, which the key
defeats; the anchor repo is the independent public copy a third party cross-checks.

Signing and verification use an SSH signing key through ``ssh-keygen -Y`` (no extra
dependency, and the public key can be registered on the forge so the anchor tag
shows as verified). Verification is offline: it needs only the signature and an
allowed-signers file, so a pack still replays without reaching the network.
Publishing the signed tip to the anchor repo is a separate operator step
(``scripts/anchor-tip.sh``), not something a run does for itself.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

#: ssh-keygen signature namespace; binds a signature to this purpose.
SIG_NAMESPACE = "yukti-evidence-tip"


class AnchorError(RuntimeError):
    """Signing or verification could not be carried out (not a bad signature)."""


def ssh_keygen_available() -> bool:
    """True if the ssh-keygen tool needed for signing and verification is present."""
    return shutil.which("ssh-keygen") is not None


def sign_tip(tip: str, *, key_path: Path) -> str:
    """Return an armored SSH signature over ``tip`` made with the key at ``key_path``.

    Raises :class:`AnchorError` if ssh-keygen is missing or signing fails (for
    example a key with a passphrase in a non-interactive context).
    """
    if not ssh_keygen_available():
        raise AnchorError("ssh-keygen not found; cannot sign the tip")
    with tempfile.TemporaryDirectory() as d:
        data = Path(d) / "tip"
        data.write_text(tip, encoding="utf-8")
        proc = subprocess.run(
            ["ssh-keygen", "-Y", "sign", "-f", str(key_path), "-n", SIG_NAMESPACE, str(data)],
            capture_output=True,
            text=True,
        )
        if proc.returncode != 0:
            raise AnchorError(f"ssh-keygen sign failed: {proc.stderr.strip()}")
        sig = Path(f"{data}.sig")
        if not sig.exists():
            raise AnchorError("ssh-keygen produced no signature file")
        return sig.read_text(encoding="utf-8")


def verify_tip(tip: str, signature: str, *, identity: str, allowed_signers: Path) -> bool:
    """True iff ``signature`` is a valid signature over ``tip`` by ``identity``.

    ``identity`` must be listed against the signing key in the ``allowed_signers``
    file (the trusted set of who may anchor). Offline: no network. Returns ``False``
    for a bad signature or an unknown signer; raises :class:`AnchorError` only if the
    tool itself cannot run.
    """
    if not ssh_keygen_available():
        raise AnchorError("ssh-keygen not found; cannot verify the tip")
    if not allowed_signers.exists():
        return False
    with tempfile.TemporaryDirectory() as d:
        sigf = Path(d) / "tip.sig"
        sigf.write_text(signature, encoding="utf-8")
        proc = subprocess.run(
            [
                "ssh-keygen",
                "-Y",
                "verify",
                "-f",
                str(allowed_signers),
                "-I",
                identity,
                "-n",
                SIG_NAMESPACE,
                "-s",
                str(sigf),
            ],
            input=tip,
            capture_output=True,
            text=True,
        )
        return proc.returncode == 0


def allowed_signer_line(identity: str, public_key: str) -> str:
    """Build one ``allowed_signers`` line from an ``identity`` and an SSH public key.

    Keeps only the key type and body (a trailing comment in ``public_key`` is
    dropped), so ``ssh-ed25519 AAAA... me@host`` becomes ``<identity> ssh-ed25519 AAAA...``.
    """
    fields = public_key.split()
    if len(fields) < 2:
        raise AnchorError("public key is not in 'type base64[ comment]' form")
    return f"{identity} {fields[0]} {fields[1]}"


@dataclass(frozen=True)
class TipAnchor:
    """An out-of-band anchor for a ledger tip, recorded in an evidence pack.

    ``signature`` is the SSH signature over ``tip`` by ``identity``. ``anchor_repo``
    and ``anchor_ref`` name the append-only public location the signed tip was
    published to, so a verifier can cross-check the pack against it.
    """

    tip: str
    identity: str
    signature: str
    anchor_repo: str | None = None
    anchor_ref: str | None = None

    def to_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {
            "tip": self.tip,
            "identity": self.identity,
            "signature": self.signature,
        }
        if self.anchor_repo is not None:
            d["anchor_repo"] = self.anchor_repo
        if self.anchor_ref is not None:
            d["anchor_ref"] = self.anchor_ref
        return d

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> TipAnchor:
        return cls(
            tip=str(d["tip"]),
            identity=str(d["identity"]),
            signature=str(d["signature"]),
            anchor_repo=(str(d["anchor_repo"]) if d.get("anchor_repo") is not None else None),
            anchor_ref=(str(d["anchor_ref"]) if d.get("anchor_ref") is not None else None),
        )

    def verify(self, *, expected_tip: str, allowed_signers: Path) -> bool:
        """True iff this anchor signs exactly ``expected_tip`` and the signer is trusted.

        The tip binding is what makes a re-stitch detectable: a rebuilt pack has a
        different tip, so a signature over the old tip no longer matches, and the
        holder cannot sign the new one.
        """
        if self.tip != expected_tip:
            return False
        return verify_tip(
            self.tip, self.signature, identity=self.identity, allowed_signers=allowed_signers
        )


AnchorStatus = Literal["verified", "unanchored", "failed"]


def load_anchor(anchor_path: str | Path) -> TipAnchor | None:
    """Load a :class:`TipAnchor` from a pack's anchor file, or ``None`` if absent."""
    anchor_path = Path(anchor_path)
    if not anchor_path.exists():
        return None
    return TipAnchor.from_dict(json.loads(anchor_path.read_text(encoding="utf-8")))


def verify_pack_anchor(
    ledger_path: str | Path,
    anchor_path: str | Path,
    *,
    allowed_signers: Path,
) -> tuple[AnchorStatus, list[str]]:
    """Cross-check a pack's recomputed tip against an out-of-band signed anchor.

    The ``allowed_signers`` file is the verifier's own trusted set; it must come
    from outside the pack (the published anchor repo, a known-keys config), never
    from the pack itself, or a re-stitcher would simply ship their own key with it.

    Returns ``(status, problems)``:

    * ``"verified"`` — an anchor is present, it signs exactly the recomputed tip,
      and the signer is trusted. This is the only out-of-band guarantee.
    * ``"unanchored"`` — no anchor file is present. Only an in-pack published tip
      may exist, which a full re-stitch rewrites along with the ledger, so it is
      *not* out-of-band evidence. A verifier that requires assurance treats this
      as a failure (Pramana does); a plain replay may still report chain integrity.
    * ``"failed"`` — an anchor is present but does not verify: the recomputed tip
      differs from the signed one (a re-stitch), the signer is not trusted, or the
      signature is bad.
    """
    from yukti.core.evidence.chain_file import tip_of

    anchor = load_anchor(anchor_path)
    if anchor is None:
        return "unanchored", [
            "no signed tip anchor in the pack; only an in-pack tip, which a "
            "re-stitch defeats — this is not out-of-band evidence"
        ]
    recomputed = tip_of(ledger_path)
    if anchor.tip != recomputed:
        return "failed", [
            f"anchored tip {anchor.tip[:12]}… does not match the recomputed ledger "
            f"tip {recomputed[:12]}… — the ledger was rebuilt after it was anchored"
        ]
    if not anchor.verify(expected_tip=recomputed, allowed_signers=allowed_signers):
        return "failed", [
            f"tip anchor signature by {anchor.identity!r} is not from a trusted "
            f"signer (or is invalid) for the recomputed tip"
        ]
    return "verified", []

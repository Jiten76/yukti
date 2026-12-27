"""A human releases one held call, with a signature no agent can make.

Checking that the approver's NAME differs from the requester's does not stop two
compromised agents from approving each other: both names are real. Here an approval is
a signature by a person's own key over the exact call: who may make it, which tool,
which host, the hash of its arguments, and until when. The keys are listed by the
operator in an OpenSSH ``allowed_signers`` file, out of every agent's reach, and by
default only hardware-backed keys (``sk-``: a security key that must be present to
sign) are accepted.

The signature is checked with ``ssh-keygen -Y verify``, as evidence anchors are. An
approval works once, for one call, for at most :data:`MAX_RELEASE_SECONDS`.
"""

from __future__ import annotations

import hashlib
import json
import re
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from yukti.core.identity import normalize_principal

NAMESPACE = "yukti-approval"
MAX_RELEASE_SECONDS = 900.0
FIELDS = frozenset({
    "v", "decision", "intervention_id", "agent", "tool", "target", "args_sha256",
    "expires_at", "approver",
})
_SHA = re.compile(r"[0-9a-f]{64}")
_GOOD = re.compile(r'^Good "yukti-approval" signature for (\S+) with (\S+) key (SHA256:\S+)')


class ApprovalError(Exception):
    def __init__(self, status: int, detail: str) -> None:
        super().__init__(detail)
        self.status, self.detail = status, detail


@dataclass(frozen=True)
class Approvers:
    allowed_signers: Path
    #: laboratory switch: also accept a key held in a file. Off unless set.
    allow_software_keys: bool = False


@dataclass(frozen=True)
class Approval:
    release_id: str
    statement: dict[str, Any]
    key_type: str
    fingerprint: str


def canonical_statement(statement: dict[str, Any]) -> bytes:
    """The exact bytes a human signs."""
    return json.dumps(statement, sort_keys=True, separators=(",", ":")).encode()


def verify_approval(
    approvers: Approvers, statement: Any, signature: Any, *, now: float, agents: set[str]
) -> Approval:
    """Check one signed approval. ``agents`` are every name an agent or relay goes by:
    none of them may approve anything."""
    if not isinstance(statement, dict) or set(statement) != FIELDS or statement.get("v") != 1:
        raise ApprovalError(422, f"statement must be v 1 with exactly {sorted(FIELDS)}")
    if statement["decision"] not in ("approve", "reject"):
        raise ApprovalError(422, "decision must be 'approve' or 'reject'")
    text = ("intervention_id", "agent", "tool", "target", "approver")
    if any(not isinstance(statement[f], str) or not statement[f].strip() for f in text):
        raise ApprovalError(422, f"{', '.join(text)} must be non-empty text")
    if not isinstance(statement["args_sha256"], str) or not _SHA.fullmatch(statement["args_sha256"]):
        raise ApprovalError(422, "args_sha256 must be a SHA-256 in hex")
    expires = statement["expires_at"]
    if isinstance(expires, bool) or not isinstance(expires, (int, float)):
        raise ApprovalError(422, "expires_at must be a time in seconds")
    if not now < expires <= now + MAX_RELEASE_SECONDS:
        raise ApprovalError(422, f"expires_at must be within {MAX_RELEASE_SECONDS:.0f} s from now")
    approver = statement["approver"]
    if normalize_principal(approver) in agents:
        raise ApprovalError(403, "an agent or a relay cannot approve a call")
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._@+-]{0,127}", approver):
        raise ApprovalError(422, "approver is not a plain identity")
    if not isinstance(signature, str) or len(signature) > 8_192:
        raise ApprovalError(422, "signature must be an armored SSH signature")
    message = canonical_statement(statement)
    with tempfile.TemporaryDirectory(prefix="yukti-approval-") as tmp:
        sig = Path(tmp) / "statement.sig"
        sig.write_text(signature)
        try:
            done = subprocess.run(
                ["ssh-keygen", "-Y", "verify", "-f", str(approvers.allowed_signers),
                 "-I", approver, "-n", NAMESPACE, "-s", str(sig)],
                input=message, capture_output=True, timeout=10, check=False,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise ApprovalError(503, f"signatures cannot be checked: {exc}") from exc
    good = _GOOD.match(done.stdout.decode("utf-8", "replace"))
    if done.returncode != 0 or good is None:
        raise ApprovalError(403, f"not signed by a registered key of {approver!r}")
    key_type = good.group(2)
    if not key_type.upper().endswith("-SK") and not approvers.allow_software_keys:
        raise ApprovalError(403, f"{key_type} is not a hardware-backed key")
    return Approval(hashlib.sha256(message).hexdigest(), statement, key_type, good.group(3))

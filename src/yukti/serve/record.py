"""What the ledger records so a verdict can be replayed (review criterion SC5).

The serving path writes three kinds of replay records beside the decision
evidence it always wrote:

* ``governance_activated``: a governance domain went live (server start or a mode
  switch). Carries the mode, the engine version, the ruleset digest and the
  state limits the domain's bounded stores run under. Engine state starts empty
  here, exactly as it does in the server.
* ``envelope_registered``: an operator declared an agent's envelope. Carries the
  canonical envelope, so its bytes are recoverable by digest.
* ``ingest_input``: one span (or one simulated observation) exactly as the
  engine judged it: the already-redacted payload, the authenticated principal,
  the server receive time every clock-dependent store used, and the binding
  configuration in force. ``input_sha256`` is the SHA-256 of its canonical JSON.

Every decision, span-conflict, ingest-error and session finding record carries a
``policy_context`` naming the input it was made on (``input_sha256``,
``input_evidence_sha256``), the receive time, the envelope digest and the
governance bundle (mode, engine version, ruleset digest). ``yukti replay``
(:mod:`yukti.serve.replay`) re-feeds the inputs in ledger order through the same
ingest code and compares what it produces with what was recorded.

Typed objects in a simulated observation's ``extra`` (task envelopes, engagement
scopes, approval records, access profiles, KRI definitions) are recorded with
:func:`encode_value`, which reconstructs only an allowlisted set of governance
types and never imports a name read from the ledger.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import fields, is_dataclass
from typing import Any

from yukti.scenarios.breakout import TaskEnvelope
from yukti.scenarios.cyber_governance import ApprovalRecord, EngagementScope
from yukti.scenarios.data_leak import AccessProfile
from yukti.scenarios.risk_engineering import KRI

ACTIVATION_KEY = "governance_activated"
ENVELOPE_KEY = "envelope_registered"
INPUT_KEY = "ingest_input"
SESSION_FINDING_KEY = "session_age_exceeded"
LATE_FINDING_KEY = "late_finding"

#: The only types a recorded value may be rebuilt as.
_TYPES: dict[str, type[Any]] = {
    t.__name__: t for t in (TaskEnvelope, EngagementScope, ApprovalRecord, AccessProfile, KRI)
}
_TAGS = ("$type", "$set", "$tuple", "$dict")


class UnrecordableValue(TypeError):
    """A value the replay codec cannot record faithfully."""


def canonical_json(doc: Any) -> str:
    return json.dumps(doc, sort_keys=True, separators=(",", ":"), allow_nan=False)


def canonical_sha256(doc: Any) -> str:
    return hashlib.sha256(canonical_json(doc).encode()).hexdigest()


def encode_value(value: Any) -> Any:
    """Encode ``value`` as plain JSON that :func:`decode_value` rebuilds exactly.
    Raises :class:`UnrecordableValue` for anything it cannot rebuild."""
    if value is None or isinstance(value, (bool, int, float, str)):
        return value
    if is_dataclass(value) and not isinstance(value, type):
        name = type(value).__name__
        if _TYPES.get(name) is not type(value):
            raise UnrecordableValue(f"{type(value).__module__}.{name}")
        return {
            "$type": name,
            "fields": {f.name: encode_value(getattr(value, f.name)) for f in fields(value)},
        }
    if isinstance(value, (set, frozenset)):
        items = [encode_value(x) for x in value]
        return {"$set": sorted(items, key=canonical_json)}
    if isinstance(value, tuple):
        return {"$tuple": [encode_value(x) for x in value]}
    if isinstance(value, list):
        return [encode_value(x) for x in value]
    if isinstance(value, dict):
        if not all(isinstance(k, str) for k in value):
            raise UnrecordableValue("dict with non-string keys")
        body = {k: encode_value(v) for k, v in value.items()}
        return {"$dict": body} if any(t in value for t in _TAGS) else body
    raise UnrecordableValue(f"{type(value).__module__}.{type(value).__name__}")


def decode_value(value: Any) -> Any:
    if isinstance(value, list):
        return [decode_value(x) for x in value]
    if not isinstance(value, dict):
        return value
    if "$type" in value:
        cls = _TYPES.get(str(value["$type"]))
        if cls is None:
            raise UnrecordableValue(f"unknown recorded type {value['$type']!r}")
        return cls(**{k: decode_value(v) for k, v in dict(value["fields"]).items()})
    if "$set" in value:
        return frozenset(decode_value(x) for x in value["$set"])
    if "$tuple" in value:
        return tuple(decode_value(x) for x in value["$tuple"])
    if "$dict" in value:
        return {k: decode_value(v) for k, v in dict(value["$dict"]).items()}
    return {k: decode_value(v) for k, v in value.items()}


def outcome_of(payload: dict[str, Any], pattern_names: list[str] | None) -> tuple[Any, ...] | None:
    """The comparable outcome a record states about its input, or ``None`` when
    the record is not an outcome (an observation or pattern record).

    ``pattern_names`` is what the decision record's parent pattern record named
    (``[]`` when nothing matched)."""
    if payload.get("span_id_conflict"):
        return ("span_id_conflict", payload.get("decision"))
    if "ingest_error" in payload:
        return ("ingest_error",)
    if isinstance(payload.get("enforcement_instruction"), dict):
        # the whole instruction as sent, so an edited reason, time or span id is caught
        return ("enforcement_instruction", json.dumps(payload["enforcement_instruction"], sort_keys=True))
    if payload.get(LATE_FINDING_KEY):
        return (LATE_FINDING_KEY, payload.get("decision"), payload.get("rationale"),
                payload.get("agent"), payload.get("happened"))
    if payload.get(SESSION_FINDING_KEY):
        return (SESSION_FINDING_KEY, payload.get("principal"), payload.get("session_started_at"))
    if "decision" in payload and "matched_policies" in payload:
        return (
            "decision",
            payload.get("decision"),
            tuple(payload.get("matched_policies") or ()),
            tuple(pattern_names or ()),
        )
    return None


def input_ref(payload: dict[str, Any]) -> str | None:
    """The input evidence address an outcome record names, if any."""
    ctx = payload.get("policy_context")
    if isinstance(ctx, dict):
        ref = ctx.get("input_evidence_sha256")
        return str(ref) if ref else None
    return None

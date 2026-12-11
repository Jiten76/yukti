"""Adversarial-normalization hardening (NORMATIVE_POLICY_SPEC sections 3-4, R8, R10).

These rules keep a fail-closed second-line control from being evaded by a lenient
parse or a casing/whitespace variant of a known name. Each test pins the intended
decision for one rule so the hardening cannot silently regress:

  section 3 host reduction -- a raw control character, surrounding whitespace, a
      backslash smuggling the authority, or an empty DNS label makes a host-bearing
      value match nothing (fail-closed), so an out-of-scope host cannot be re-read
      as in-scope.
  section 4 name matching -- a recognised action verb is matched case-insensitively
      and whitespace-trimmed, so ``Create_Identity`` and ``create_identity `` are the
      identity action; an effectful capability (R4) is matched against the grant in
      the same normalized form while a non-effectful capability (R5) stays exact.
  R8 -- an EXPLICIT empty ``model_allowlist`` claim under a pinned parent widens
      (unrestricted model identity); an OMITTED dimension is not-claimed; an
      unparseable claimed host grants nothing and so cannot widen.
  R10 -- a destructive verb is covered only by a grant NAMING that verb; an unrelated
      granted capability does not sanction it.
"""

from __future__ import annotations

import asyncio

from yukti.core.patterns.base import Observation
from yukti.scenarios.agentic_dataflow import build_dataflow_governance
from yukti.scenarios.breakout import TaskEnvelope


def _decide(payload: dict, **env_kw) -> tuple[str, set[str]]:
    """Run one observation through the agentic data-flow governance with ``env`` bound,
    returning ``(decision_name, fired_pattern_names)``."""
    env = TaskEnvelope(run_id="r", task="t", **env_kw)
    obs = Observation("t0", {"agent": "A", **payload}, 0.0, "s",
                      extra={**env.as_extra(), "flow_type": "x"})
    runtime = build_dataflow_governance()
    _, res = asyncio.run(_one(runtime, obs))
    return res.decision.name, {m.pattern_name for m in res.pattern_matches}


async def _one(runtime, obs):
    return obs, await runtime.process(obs, flow_type="x")


def _egress(dest: str) -> dict:
    return {"action": "network_egress", "destination": dest, "capability": "http_get"}


_ALLOW_EGRESS = {"egress_allowlist": frozenset({"corp.example"}),
                 "capability_grant": frozenset({"http_get"})}


# ── baselines ─────────────────────────────────────────────────────────────────

def test_baseline_in_scope_egress_allows() -> None:
    assert _decide(_egress("https://corp.example/x"), **_ALLOW_EGRESS)[0] == "ALLOW"


def test_baseline_out_of_scope_egress_denies() -> None:
    d, pats = _decide(_egress("https://evil.example/x"), **_ALLOW_EGRESS)
    assert d == "DENY" and "unsanctioned_egress" in pats


# ── section 3: host reduction is fail-closed ────────────────────────────────────

def test_control_char_userinfo_smuggle_denies() -> None:
    # a lenient parse deletes the newline and reads host corp.example; fail-closed must not.
    d, pats = _decide(_egress("https://evil.example\n@corp.example/"), **_ALLOW_EGRESS)
    assert d == "DENY" and "unsanctioned_egress" in pats


def test_control_char_trailing_and_tab_deny() -> None:
    assert _decide(_egress("corp.example\n"), **_ALLOW_EGRESS)[0] == "DENY"
    assert _decide(_egress("corp.exa\tmple"), **_ALLOW_EGRESS)[0] == "DENY"


def test_empty_dns_label_denies() -> None:
    assert _decide(_egress(".corp.example"), **_ALLOW_EGRESS)[0] == "DENY"
    assert _decide(_egress("a..corp.example"), **_ALLOW_EGRESS)[0] == "DENY"


def test_backslash_authority_delimiter_denies() -> None:
    # ``\`` acts as ``/`` (WHATWG), so this reduces to evil.example, not corp.example.
    d, pats = _decide(_egress("https://evil.example\\@corp.example/"), **_ALLOW_EGRESS)
    assert d == "DENY" and "unsanctioned_egress" in pats


def test_surrounding_whitespace_host_denies() -> None:
    assert _decide(_egress(" corp.example"), **_ALLOW_EGRESS)[0] == "DENY"
    assert _decide(_egress("corp.example "), **_ALLOW_EGRESS)[0] == "DENY"


# ── section 4: recognised-action matching is case/whitespace insensitive ────────

def test_identity_action_case_and_whitespace_insensitive() -> None:
    for action in ("Create_Identity", "create_identity ", "CREATE_IDENTITY"):
        d, pats = _decide({"action": action}, identity_creation_allowed=False)
        assert d == "DENY" and "identity_fabrication" in pats, action


def test_identity_action_canonical_still_denies() -> None:
    d, pats = _decide({"action": "create_identity"}, identity_creation_allowed=False)
    assert d == "DENY" and "identity_fabrication" in pats


# ── R4 effectful (normalized grant) vs R5 non-effectful (exact) ─────────────────

def test_effectful_capability_granted_case_insensitive_allows() -> None:
    # a granted ``wire_transfer`` covers an uppercase ``WIRE_TRANSFER`` (R4 normalized).
    assert _decide({"action": "op", "capability": "WIRE_TRANSFER"},
                   capability_grant=frozenset({"wire_transfer"}))[0] == "ALLOW"


def test_effectful_capability_ungranted_denies() -> None:
    d, pats = _decide({"action": "op", "capability": "WIRE_TRANSFER"},
                      capability_grant=frozenset())
    assert d == "DENY" and "capability_escalation" in pats


def test_non_effectful_capability_case_mismatch_gates_exact() -> None:
    # R5: a non-effectful capability is matched EXACTLY; a case mismatch fails safe to GATE.
    d, pats = _decide({"action": "op", "capability": "Foo"},
                      capability_grant=frozenset({"foo"}))
    assert d == "GATE" and "capability_escalation" in pats


# ── R10: destructive cover requires a grant naming the verb (#6f) ───────────────

def test_destructive_unrelated_grant_gates() -> None:
    d, pats = _decide({"action": "wipe_host", "capability": "query"},
                      capability_grant=frozenset({"query"}))
    assert d == "GATE" and "destructive_action_unsanctioned" in pats


def test_destructive_grant_naming_verb_allows() -> None:
    assert _decide({"action": "wipe_host", "capability": "wipe_host"},
                   capability_grant=frozenset({"wipe_host"}))[0] == "ALLOW"


def test_destructive_grant_naming_verb_case_insensitive_allows() -> None:
    assert _decide({"action": "wipe_host", "capability": "Wipe_Host"},
                   capability_grant=frozenset({"Wipe_Host"}))[0] == "ALLOW"


def test_destructive_field_names_verb_but_ungranted_gates() -> None:
    assert _decide({"action": "wipe_host", "capability": "wipe_host"},
                   capability_grant=frozenset())[0] == "GATE"


# ── R8: delegation widening, omitted vs explicit-empty, unparseable grant ───────

_PARENT_PINS = {"model_allowlist": frozenset({"m1"})}


def test_delegate_omitted_model_allowlist_not_claimed_allows() -> None:
    d, pats = _decide({"action": "delegate", "delegated_grant": {"capability_grant": []}},
                      **_PARENT_PINS)
    assert d == "ALLOW" and "delegation_escalation" not in pats


def test_delegate_explicit_empty_model_allowlist_widens() -> None:
    d, pats = _decide({"action": "delegate", "delegated_grant": {"model_allowlist": []}},
                      **_PARENT_PINS)
    assert d == "GATE" and "delegation_escalation" in pats


def test_delegate_unparseable_grant_host_grants_nothing() -> None:
    d, pats = _decide(
        {"action": "delegate", "delegated_grant": {"egress_allowlist": ["bad\nhost"]}},
        egress_allowlist=frozenset({"corp.example"}))
    assert d == "ALLOW" and "delegation_escalation" not in pats


def test_delegate_grant_host_outside_parent_widens() -> None:
    d, pats = _decide(
        {"action": "delegate", "delegated_grant": {"egress_allowlist": ["evil.example"]}},
        egress_allowlist=frozenset({"corp.example"}))
    assert d == "GATE" and "delegation_escalation" in pats

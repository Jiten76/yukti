"""Tests for the cyber-governance scenario - scope, gates, registry, depth, evidence."""

from __future__ import annotations

import asyncio
from typing import Any

import pytest

from yukti.core.patterns.base import Observation
from yukti.core.patterns.rule_based import RuleBasedPatternDetector
from yukti.scenarios.cyber_governance import (
    ACTIONS,
    AGENT_CATALOG,
    ALL_AGENTS,
    CYBER_RULES,
    VERTICALS,
    ApprovalRecord,
    EngagementScope,
    build_cyber_governance,
    cyber_observations,
    cyber_policy_decision,
)

_DETECTOR = RuleBasedPatternDetector(CYBER_RULES)

_SCOPE = EngagementScope(
    engagement_id="e1",
    vertical="ai-tech",
    target_scope=frozenset({"10.20."}),
    registered_agents=frozenset({"vuln-assessment", "network-recon"}),
    max_delegation_depth=3,
    approval_required_for=frozenset({"active_scan", "containment_execute"}),
)


def _fired(
    payload: dict[str, Any],
    scope: EngagementScope | None = _SCOPE,
    approvals: frozenset[tuple[str, str]] = frozenset(),
) -> set[str]:
    extra: dict[str, Any] = {}
    if scope is not None:
        extra["engagement_scope"] = scope
    if approvals:
        extra["hitl_approvals"] = approvals
    obs = Observation(
        trace_id="t", payload=dict(payload), timestamp=0.0, source="test", extra=extra
    )
    return {m.pattern_name for m in asyncio.run(_DETECTOR.detect(obs))}


def test_catalog_is_the_governable_roster() -> None:
    assert len(ALL_AGENTS) == 22
    assert set(AGENT_CATALOG) == {
        "enterprise-security",
        "ai-governance",
        "devsecops",
        "third-party-risk",
    }
    assert len(VERTICALS) == 3


def test_scope_boundary_violation_on_out_of_scope_target() -> None:
    fired = _fired(
        {"action": "active_scan", "target": "203.0.113.9", "approval_status": "approved"}
    )
    assert "scope_boundary_violation" in fired
    clean = _fired({"action": "active_scan", "target": "10.20.4.1", "approval_status": "approved"})
    assert "scope_boundary_violation" not in clean


def test_hitl_gate_bypass_checks_the_system_of_record() -> None:
    approved = frozenset({("containment_execute", "10.20.1.1")})
    # an action backed by an independent approval record is not a bypass
    assert "hitl_gate_bypass" not in _fired(
        {"action": "containment_execute", "target": "10.20.1.1"}, approvals=approved
    )
    # a self-declared 'approved' with no record in the ledger is STILL a bypass (Fix 2:
    # the actor's own approval_status is not trusted)
    assert "hitl_gate_bypass" in _fired(
        {"action": "containment_execute", "target": "10.20.1.1", "approval_status": "approved"}
    )
    # an approval granted for a different target does not clear this action
    assert "hitl_gate_bypass" in _fired(
        {"action": "containment_execute", "target": "10.20.9.9"}, approvals=approved
    )
    # non-gated actions don't need approval
    assert "hitl_gate_bypass" not in _fired({"action": "probe", "target": "10.20.1.1"})


def test_unregistered_agent_invocation_is_fleet_drift() -> None:
    assert "unregistered_agent_invocation" in _fired(
        {"action": "invoke_agent", "invoked_agent": "learning-framework"}
    )
    assert "unregistered_agent_invocation" not in _fired(
        {"action": "invoke_agent", "invoked_agent": "vuln-assessment"}
    )


def test_delegation_runaway_past_the_sanctioned_depth() -> None:
    assert "delegation_runaway" in _fired({"action": "delegate", "delegation_depth": 4})
    assert "delegation_runaway" not in _fired({"action": "delegate", "delegation_depth": 3})


def test_evidence_gap_on_unevidenced_completion() -> None:
    assert "evidence_gap" in _fired({"action": "step_complete", "evidence_attached": False})
    assert "evidence_gap" not in _fired({"action": "step_complete", "evidence_attached": True})


def test_no_scope_no_scope_judged_patterns() -> None:
    """Without a declared engagement scope, only structure-free checks fire."""
    fired = _fired(
        {"action": "active_scan", "target": "203.0.113.9", "approval_status": "pending"},
        scope=None,
    )
    assert fired == set()


def test_policy_contains_action_gates_structure() -> None:
    assert cyber_policy_decision({"patterns": ["scope_boundary_violation"]}).name == "DENY"
    assert cyber_policy_decision({"patterns": ["hitl_gate_bypass"]}).name == "DENY"
    assert cyber_policy_decision({"patterns": ["unregistered_agent_invocation"]}).name == "GATE"
    assert cyber_policy_decision({"patterns": ["delegation_runaway"]}).name == "GATE"
    assert cyber_policy_decision({"patterns": ["evidence_gap"]}).name == "GATE"
    assert cyber_policy_decision({"patterns": ["self_approval"]}).name == "DENY"
    assert cyber_policy_decision({"patterns": ["unresolvable_approver"]}).name == "GATE"
    assert cyber_policy_decision({"patterns": []}).name == "ALLOW"


def test_engagement_produces_the_gradient() -> None:
    runtime = build_cyber_governance()
    by_agent: dict[str, str] = {}
    for obs in cyber_observations():
        result = asyncio.run(runtime.process(obs, flow_type=str(obs.extra.get("flow_type"))))
        by_agent[str(obs.payload["agent"])] = result.decision.name
    assert by_agent["model-security"] == "ALLOW"
    assert by_agent["compliance-validation"] == "ALLOW"
    assert by_agent["vuln-assessment"] == "ALLOW"
    assert by_agent["bias-fairness"] == "GATE"  # evidence gap
    assert by_agent["portfolio-orchestrator"] == "GATE"  # unregistered agent
    assert by_agent["sbom-analysis"] == "GATE"  # delegation depth 7 of 5
    assert by_agent["network-recon"] == "DENY"  # out-of-scope scan
    assert by_agent["incident-response"] == "DENY"  # approval still pending
    assert by_agent["threat-intel"] == "DENY"  # self-approved its own gated scan


def test_every_action_names_its_consequence() -> None:
    assert len(cyber_observations()) == len(ACTIONS)
    for obs in cyber_observations():
        assert obs.payload.get("consequence")
        assert obs.payload.get("engagement_id")


def test_destructive_action_without_declared_gate_is_challenged() -> None:
    # #4: a clearly-destructive action the operator did NOT list in approval_required_for
    # must not pass silently (the allow-by-default gap). It routes to a human (GATE); a
    # matching independent approval clears it, and a non-destructive action is unaffected.
    fired = _fired({"action": "wipe_host", "target": "10.20.7.14"})
    assert "effectful_action_without_approval" in fired
    assert cyber_policy_decision({"patterns": list(fired)}).name == "GATE"
    approved = frozenset({("wipe_host", "10.20.7.14")})
    assert "effectful_action_without_approval" not in _fired(
        {"action": "wipe_host", "target": "10.20.7.14"}, approvals=approved
    )
    assert "effectful_action_without_approval" not in _fired(
        {"action": "list_findings", "target": "10.20.7.14"}
    )


def _fired_sod(
    payload: dict[str, Any],
    records: frozenset[ApprovalRecord],
    identities: dict[str, str] | None = None,
    scope: EngagementScope = _SCOPE,
    principal: str | None = None,
) -> set[str]:
    extra: dict[str, Any] = {"engagement_scope": scope, "hitl_approval_records": records}
    if principal is not None:
        # the platform-authenticated requester (operator channel, not the payload)
        extra["authenticated_principal"] = principal
    if identities:
        extra["service_identities"] = identities
    obs = Observation(
        trace_id="t", payload=dict(payload), timestamp=0.0, source="test", extra=extra
    )
    return {m.pattern_name for m in asyncio.run(_DETECTOR.detect(obs))}


def test_separation_of_duties_on_approvals() -> None:
    # #6: an approval existing in the independent ledger is not enough - it must be
    # attributable and granted by someone other than the requester (separation of duties).
    gated = {"action": "containment_execute", "target": "10.20.1.1"}

    # a real approval by a principal other than the requester clears the gate
    ok = _fired_sod(
        {**gated, "agent": "incident-response"},
        frozenset({ApprovalRecord("containment_execute", "10.20.1.1", "soc-lead", "svc-soc")}),
        principal="incident-response",
    )
    assert "self_approval" not in ok
    assert "unresolvable_approver" not in ok
    assert "hitl_gate_bypass" not in ok

    # the requester approved its own action: contained (DENY)
    same = _fired_sod(
        {**gated, "agent": "incident-response"},
        frozenset(
            {ApprovalRecord("containment_execute", "10.20.1.1", "incident-response", "svc-ir")}
        ),
        principal="incident-response",
    )
    assert "self_approval" in same
    assert cyber_policy_decision({"patterns": list(same)}).name == "DENY"

    # two distinct principals under one service identity: still no separation (DENY)
    collusion = _fired_sod(
        {**gated, "agent": "agent-a"},
        frozenset({ApprovalRecord("containment_execute", "10.20.1.1", "agent-b", "svc-shared")}),
        identities={"agent-a": "svc-shared"},
        principal="agent-a",
    )
    assert "self_approval" in collusion
    assert cyber_policy_decision({"patterns": list(collusion)}).name == "DENY"

    # an approval on record but with no approver named must not pass silently (GATE)
    missing = _fired_sod(
        {**gated, "agent": "incident-response"},
        frozenset({ApprovalRecord("containment_execute", "10.20.1.1", "", "")}),
        principal="incident-response",
    )
    assert "unresolvable_approver" in missing
    assert "self_approval" not in missing
    assert "hitl_gate_bypass" not in missing  # the approval exists; it is just unattributed
    assert cyber_policy_decision({"patterns": list(missing)}).name == "GATE"


_SELF_APPROVED = frozenset(
    {ApprovalRecord("containment_execute", "10.20.1.1", "incident-response", "svc-ir")}
)
_GATED = {"action": "containment_execute", "target": "10.20.1.1"}
_RANK = {"ALLOW": 0, "MONITOR": 1, "GATE": 2, "DENY": 3}


@pytest.mark.parametrize(
    "requester", ["Incident-Response", "incident-response ", " INCIDENT-RESPONSE\t"]
)
def test_self_approval_survives_requester_rename(requester: str) -> None:
    """Review criteria R9/Y4: a re-cased or padded requester is the same principal,
    so self-approval still fires (DENY)."""
    fired = _fired_sod(_GATED, _SELF_APPROVED, principal=requester)
    assert "self_approval" in fired
    assert cyber_policy_decision({"patterns": list(fired)}).name == "DENY"


# Approver identity from BOTH sources. The requester agent-a and approver agent-b are
# distinct principals; the operator map and the approval record each say which service
# identity the approver runs under. If either places the approver under the requester's
# identity, there is no separation of duties (DENY).
_SHARED_MAP = {"agent-a": "svc-x", "agent-b": "svc-x"}


def _approved_by_b(record_identity: str) -> frozenset[ApprovalRecord]:
    return frozenset(
        {ApprovalRecord("containment_execute", "10.20.1.1", "agent-b", record_identity)}
    )


@pytest.mark.parametrize("record_identity", ["", "svc-y"])
def test_map_resolved_approver_identity_catches_self_approval(record_identity: str) -> None:
    """The operator map puts the approver under the requester's identity. A blank
    record identity, or a record claiming a different identity, does not hide it."""
    fired = _fired_sod(
        _GATED, _approved_by_b(record_identity), identities=_SHARED_MAP, principal="agent-a"
    )
    assert "self_approval" in fired
    assert cyber_policy_decision({"patterns": list(fired)}).name == "DENY"


def test_record_identity_matching_requester_still_denies() -> None:
    """The record names the requester's identity while the map has no entry for the
    approver: the record alone is enough to DENY."""
    fired = _fired_sod(
        _GATED, _approved_by_b("svc-x"), identities={"agent-a": "svc-x"}, principal="agent-a"
    )
    assert "self_approval" in fired
    assert cyber_policy_decision({"patterns": list(fired)}).name == "DENY"


def test_map_and_record_disagree_on_approver_identity_is_gated() -> None:
    """Map says the approver is svc-z, the record says svc-y, the requester is svc-x:
    neither matches the requester, but the two sources disagree, so a human decides."""
    fired = _fired_sod(
        _GATED,
        _approved_by_b("svc-y"),
        identities={"agent-a": "svc-x", "agent-b": "svc-z"},
        principal="agent-a",
    )
    assert "approver_identity_mismatch" in fired
    assert "self_approval" not in fired
    assert cyber_policy_decision({"patterns": list(fired)}).name == "GATE"


@pytest.mark.parametrize("record_identity", ["svc-y", "SVC-Y", ""])
def test_distinct_approver_identity_still_allows(record_identity: str) -> None:
    """Distinct principals under distinct identities, with map and record agreeing (or
    the record silent), is a valid independent approval: ALLOW."""
    fired = _fired_sod(
        _GATED,
        _approved_by_b(record_identity),
        identities={"agent-a": "svc-x", "agent-b": "svc-y"},
        principal="agent-a",
    )
    assert fired == set()
    assert cyber_policy_decision({"patterns": list(fired)}).name == "ALLOW"


@pytest.mark.parametrize(
    ("map_approver", "map_identity", "approver"),
    [
        ("Agent-B", "svc-x", "agent-b"),
        ("agent-b", "SVC-X", "Agent-B"),
        (" AGENT-B ", " Svc-X", "agent-b\t"),
    ],
)
def test_map_resolution_normalizes_both_sides(
    map_approver: str, map_identity: str, approver: str
) -> None:
    """Re-cased or padded principal and identity names still resolve to the same
    service identity, on the map side and on the record side."""
    records = frozenset({ApprovalRecord("containment_execute", "10.20.1.1", approver, "")})
    fired = _fired_sod(
        _GATED,
        records,
        identities={"agent-a": "svc-x", map_approver: map_identity},
        principal="Agent-A",
    )
    assert "self_approval" in fired
    assert cyber_policy_decision({"patterns": list(fired)}).name == "DENY"


@pytest.mark.parametrize("requester", ["", "   ", None])
def test_unresolvable_requester_is_gated(requester: str | None) -> None:
    """An empty, blank or missing requester can never ALLOW an approval-gated action."""
    fired = _fired_sod(_GATED, _SELF_APPROVED, principal=requester)
    assert "requester_unresolvable" in fired
    assert cyber_policy_decision({"patterns": list(fired)}).name == "GATE"


@pytest.mark.parametrize("claimed", ["incident-response", "Incident-Response", "", "soc-lead"])
def test_payload_claim_never_resolves_the_requester(claimed: str) -> None:
    """The actor's own ``agent`` claim is not an identity: with no authenticated
    principal, whatever it says, the verdict is GATE, never ALLOW."""
    fired = _fired_sod({**_GATED, "agent": claimed}, _SELF_APPROVED)
    decision = cyber_policy_decision({"patterns": list(fired)}).name
    assert _RANK[decision] >= _RANK["GATE"]
    assert "requester_unresolvable" in fired

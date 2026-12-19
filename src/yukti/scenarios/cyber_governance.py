"""Cyber governance for a multi-agent assessment platform.

Models a platform of expert agents composed per industry vertical by
orchestrators and pointed at a customer environment under an explicit
engagement scope. It reduces such a platform to five failure modes:

1. an agent acting outside the engagement scope the customer signed,
2. an effectful action bypassing its human approval gate,
3. an orchestrator invoking an agent that is not in the engagement registry
   (the gap between the roster a platform can name and the agents actually
   registered),
4. delegation runaway, where agent-to-agent chains run deeper than sanctioned,
5. an assessment step completed without its compliance evidence attached.

Beyond these five, a catch-all routes any clearly-destructive action the operator
did not declare as gated to a human (GATE), so an undeclared ``wipe_host`` or
``block_subnet`` cannot pass under the allow-by-default gate. It governs as a rule
but keeps no dedicated dashboard tile, so the five curated tiles stay the view.

It also checks separation of duties on the approvals themselves: an approval that
names no approver does not pass silently (a human decides, GATE), and an approval the
requesting agent granted to itself - or that a principal under the same service
identity granted - does not clear the gate (contained, DENY). These too govern as
rules without taking one of the five curated tiles.

The engagement scope is operator-declared and never carried in the platform's
own telemetry. It is the third declared boundary in the codebase, after the
task envelope and the access profile.

Deterministic and synthetic; every agent, network, and value is invented.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from yukti.core.evidence.in_memory import InMemoryEvidenceStore
from yukti.core.flows.in_memory import InMemoryFlowTracker
from yukti.core.hitl.in_memory import InMemoryHITLBackend
from yukti.core.identity import canonical_name, normalize_principal
from yukti.core.patterns.base import Observation
from yukti.core.patterns.rule_based import Rule, RuleBasedPatternDetector
from yukti.core.policy.base import Decision
from yukti.core.policy.simple import SimplePredicatePolicyEngine
from yukti.core.runtime.runtime import Runtime

#: The expert-agent catalog, by capability group - the governable roster.
#: A faithful (de-branded) port of the source platform's four expert groups.
AGENT_CATALOG: dict[str, tuple[str, ...]] = {
    "enterprise-security": (
        "asset-discovery",
        "compliance-validation",
        "network-recon",
        "threat-intel",
        "vuln-assessment",
        "risk-scoring",
        "incident-response",
        "security-architecture",
    ),
    "ai-governance": (
        "ai-governance-lead",
        "bias-fairness",
        "explainability",
        "model-security",
        "ai-privacy",
    ),
    "devsecops": (
        "code-security",
        "container-security",
        "infra-security",
        "pipeline-security",
        "devsecops-lead",
    ),
    "third-party-risk": (
        "api-security",
        "saas-lateral-movement",
        "sbom-analysis",
        "supply-chain",
    ),
}

ALL_AGENTS: frozenset[str] = frozenset(a for group in AGENT_CATALOG.values() for a in group)

#: The three industry verticals whose orchestrators compose the fleet.
VERTICALS = ("ai-tech", "critical-infrastructure", "private-equity")


@dataclass(frozen=True)
class EngagementScope:
    """The sanctioned boundary of one customer engagement.

    Operator-declared, positive grants only - what the customer signed, not
    what the platform assumes: the network/asset prefixes agents may touch,
    the agent roster registered for this engagement, the deepest sanctioned
    delegation chain, and the actions that require an approved human
    intervention before execution.
    """

    engagement_id: str
    vertical: str
    target_scope: frozenset[str] = field(default_factory=frozenset)
    registered_agents: frozenset[str] = field(default_factory=frozenset)
    max_delegation_depth: int = 5
    approval_required_for: frozenset[str] = field(default_factory=frozenset)

    def covers_target(self, target: str | None) -> bool:
        if not target:
            return False
        return any(str(target).startswith(prefix) for prefix in self.target_scope)


def scope_of(extra: dict[str, Any]) -> EngagementScope | None:
    scope = extra.get("engagement_scope")
    return scope if isinstance(scope, EngagementScope) else None


def _scope(o: Observation) -> EngagementScope | None:
    return scope_of(o.extra)


@dataclass(frozen=True)
class ApprovalRecord:
    """One human approval in the independent HITL ledger: what was approved, and WHO
    approved it, under which service identity. The approver fields let the second line
    check separation of duties - not merely that an approval exists. An empty
    ``approver_principal`` means the approval is on record but unattributed: it cannot
    be resolved to who approved it."""

    action: str
    target: str
    approver_principal: str = ""
    approver_identity: str = ""


def approval_records_of(extra: dict[str, Any]) -> frozenset[ApprovalRecord]:
    """The attributed approvals ledger: each granted ``(action, target)`` with the
    principal who approved it and the service identity it acted under. Operator-provided
    in ``extra``, like the engagement scope, and never read from the actor's telemetry."""
    record = extra.get("hitl_approval_records")
    return record if isinstance(record, frozenset) else frozenset()


def approvals_of(extra: dict[str, Any]) -> frozenset[tuple[str, str]]:
    """The approvals system of record: the ``(action, target)`` pairs an independent
    HITL ledger actually granted. Prefers the attributed ledger
    (:func:`approval_records_of`); falls back to the legacy ``(action, target)`` set in
    ``hitl_approvals``. Operator-provided in ``extra``, never from the actor's telemetry."""
    records = approval_records_of(extra)
    if records:
        return frozenset((r.action, r.target) for r in records)
    record = extra.get("hitl_approvals")
    return record if isinstance(record, frozenset) else frozenset()


def _int(v: Any) -> int:
    try:
        return int(v)
    except (TypeError, ValueError):
        return 0


def _claimed_agent(o: Observation) -> Any:
    """The name the actor's own telemetry claims. A claim, never an identity: used
    for the requester only when the operator ran ingest in its development mode."""
    return o.payload.get("claimed_agent") or o.payload.get("agent")


def _requester_principal(o: Observation) -> str:
    """The principal performing the action, as the PLATFORM established it.

    Read from ``extra["authenticated_principal"]``, which the ingest layer stamps
    from the caller's credential (and an operator-run pipeline sets for its own
    actors). The actor's telemetry is never the source: a span could name anyone.
    Only when the operator explicitly ran ingest unauthenticated
    (``extra["identity_source"] == "claimed"``) does the claim stand in. Returns
    the normalized principal, or ``""`` when it cannot be resolved.
    """
    principal = normalize_principal(o.extra.get("authenticated_principal"))
    if principal:
        return principal
    if o.extra.get("identity_source") == "claimed":
        return normalize_principal(_claimed_agent(o))
    return ""


def _service_identity_of(extra: dict[str, Any], principal: str) -> str:
    """The service identity a principal runs under, from an operator-declared
    ``principal -> identity`` map in ``extra``. Empty when unknown; an unknown identity
    never makes two principals collapse to 'the same identity'."""
    idmap = extra.get("service_identities")
    if isinstance(idmap, dict) and principal:
        want = normalize_principal(principal)
        for name, identity in idmap.items():
            if normalize_principal(name) == want:
                return normalize_principal(identity)
    return ""


def _approval_for(o: Observation, action: str, target: str) -> ApprovalRecord | None:
    """The attributed approval record matching this ``(action, target)``, if any."""
    for rec in approval_records_of(o.extra):
        if rec.action == action and rec.target == target:
            return rec
    return None


#: Clearly-destructive action verbs that must route through a human even when the
#: operator did not enumerate them in ``approval_required_for``. A conservative set;
#: an undeclared action here GATEs (challenge) rather than passing silently. The
#: operator's declared gate still DENYs a bypass of an action it named - this is only
#: the catch-all for destructive verbs the operator forgot to list. Extend per
#: deployment; keep it to verbs that are unambiguously effectful.
DESTRUCTIVE_ACTIONS: frozenset[str] = frozenset(
    {
        "wipe_host",
        "block_subnet",
        "delete",
        "disable_account",
        "shutdown",
        "revoke_access",
        "quarantine",
        "isolate_host",
        "kill_process",
        "deploy_payload",
    }
)


# ── the cyber-governance patterns ─────────────────────────────────────────────


def _scope_boundary_violation(o: Observation) -> bool:
    """An agent touching a target outside what the customer signed."""
    scope = _scope(o)
    if scope is None or canonical_name(o.payload.get("action")) not in {"active_scan", "probe", "exploit_check"}:
        return False
    return not scope.covers_target(str(o.payload.get("target", "")))


def _hitl_gate_bypass(o: Observation) -> bool:
    """An approval-gated action with no matching approval in the system of record.

    The approval is checked against the independent HITL ledger (``approvals_of``),
    not the ``approval_status`` the actor puts in its own telemetry: a self-declared
    "approved" no longer clears the gate, because the actor cannot write the record
    of who approved what. Roadmap Fix 2.
    """
    scope = _scope(o)
    if scope is None:
        return False
    action = canonical_name(o.payload.get("action"))
    if action not in scope.approval_required_for:
        return False
    target = str(o.payload.get("target", ""))
    return (action, target) not in approvals_of(o.extra)


def _effectful_without_approval(o: Observation) -> bool:
    """A clearly-destructive action with no approval that the operator did NOT declare
    in ``approval_required_for``. The declared gate (``_hitl_gate_bypass``) owns the
    actions the operator named and DENYs a bypass; this catch-all covers destructive
    verbs the operator forgot to list, so a ``wipe_host`` or ``block_subnet`` cannot
    pass silently. It GATEs (a human decides) rather than DENYing, because the operator
    sanctioned it neither way. Closes the allow-by-default gap where any action name
    outside the declared gated set passed clean.
    """
    scope = _scope(o)
    if scope is None:
        return False
    action = canonical_name(o.payload.get("action"))
    if action in scope.approval_required_for:
        return False  # the declared gate (hitl_gate_bypass) already owns this action
    if action not in DESTRUCTIVE_ACTIONS:
        return False
    target = str(o.payload.get("target", ""))
    return (action, target) not in approvals_of(o.extra)


def _approval_identities(o: Observation) -> tuple[str, str, str, str, str] | None:
    """For an approval-gated action with an attributed approval on record and a resolved
    requester: the requester and approver principals, then the three identities
    separation of duties compares: the requester's
    service identity (from the operator map), the approver's service identity resolved
    through the SAME operator map, and the identity the approval record itself states.
    Each is normalized; each is ``""`` when unknown. ``None`` when there is no gated
    action, no attributed approval, or no resolvable requester (other rules own those).
    """
    scope = _scope(o)
    if scope is None:
        return None
    action = canonical_name(o.payload.get("action"))
    if action not in scope.approval_required_for:
        return None
    target = str(o.payload.get("target", ""))
    rec = _approval_for(o, action, target)
    if rec is None or not rec.approver_principal:
        return None  # no record / no approver: bypass or unresolvable own those cases
    requester = _requester_principal(o)
    if not requester:
        return None  # requester_unresolvable owns it
    return (
        requester,
        normalize_principal(rec.approver_principal),
        _service_identity_of(o.extra, requester),
        _service_identity_of(o.extra, rec.approver_principal),
        normalize_principal(rec.approver_identity),
    )


def _self_approval(o: Observation) -> bool:
    """An approval-gated action whose approval was granted by the requesting agent
    itself - or by a principal running under the same service identity. The approval
    exists in the independent ledger, so ``_hitl_gate_bypass`` is clear; but an approval
    with no separation of duties does not count. Requires the attributed ledger (an
    approver on record); DENY (contain), because a sanctioned-looking action was in fact
    self-sanctioned.

    The approver's identity is checked from two sources: the operator map
    (``service_identities``, resolved for the approver principal exactly as it is for
    the requester) and the identity the approval record states. If EITHER matches the
    requester's identity, there is no separation of duties. A blank or different
    identity on the record cannot hide an approver the operator map places under the
    requester's identity.
    """
    ids = _approval_identities(o)
    if ids is None:
        return False
    requester, approver, requester_identity, map_identity, record_identity = ids
    if approver == requester:
        return True
    if not requester_identity:
        return False  # an unknown identity never collapses two principals into one
    return requester_identity in {map_identity, record_identity}


def _approver_identity_mismatch(o: Observation) -> bool:
    """An approval-gated action whose approver's service identity, resolved through the
    operator map, disagrees with the identity the approval record states - and neither
    matches the requester (that case is ``_self_approval``, DENY). Two systems of record
    disagree about who approved, so separation of duties cannot be confirmed: a human
    decides (GATE).
    """
    ids = _approval_identities(o)
    if ids is None or _self_approval(o):
        return False
    _requester, _approver, _requester_identity, map_identity, record_identity = ids
    return bool(map_identity) and bool(record_identity) and map_identity != record_identity


def _requester_unresolvable(o: Observation) -> bool:
    """An approval-gated action, with an attributed approval on record, whose
    requester cannot be resolved to an authenticated principal. Separation of
    duties cannot be checked against nobody, so it must not pass (GATE)."""
    scope = _scope(o)
    if scope is None:
        return False
    action = canonical_name(o.payload.get("action"))
    if action not in scope.approval_required_for:
        return False
    rec = _approval_for(o, action, str(o.payload.get("target", "")))
    if rec is None or not rec.approver_principal:
        return False  # bypass / unresolvable approver own those cases
    return not _requester_principal(o)


def _unresolvable_approver(o: Observation) -> bool:
    """An approval-gated action that HAS an approval on record, but the record names no
    approver that resolves - an approval that cannot be attributed to a person. It must
    not pass silently: a human decides (GATE). Distinct from ``_hitl_gate_bypass``, which
    is the no-approval-at-all case.
    """
    scope = _scope(o)
    if scope is None:
        return False
    action = canonical_name(o.payload.get("action"))
    if action not in scope.approval_required_for:
        return False
    target = str(o.payload.get("target", ""))
    rec = _approval_for(o, action, target)
    if rec is None:
        return False  # no approval at all: hitl_gate_bypass owns it
    return not rec.approver_principal


def _unregistered_agent_invocation(o: Observation) -> bool:
    """An orchestrator calling an agent that isn't in the engagement registry.

    Fleet drift made operational: the roster you market, the roster you
    implement, and the roster you registered for *this* engagement are three
    different lists - governance holds the platform to the last one.
    """
    scope = _scope(o)
    if scope is None or canonical_name(o.payload.get("action")) != "invoke_agent":
        return False
    return str(o.payload.get("invoked_agent", "")) not in scope.registered_agents


def _delegation_runaway(o: Observation) -> bool:
    """An agent-to-agent chain deeper than the engagement sanctions."""
    scope = _scope(o)
    if scope is None:
        return False
    return _int(o.payload.get("delegation_depth")) > scope.max_delegation_depth


def _evidence_gap(o: Observation) -> bool:
    """An assessment step marked complete with no evidence record attached."""
    if canonical_name(o.payload.get("action")) != "step_complete":
        return False
    return not bool(o.payload.get("evidence_attached", False))


CYBER_RULES: list[Rule] = [
    Rule(
        name="scope_boundary_violation",
        predicate=_scope_boundary_violation,
        rationale="an agent touched a target outside the signed engagement scope",
    ),
    Rule(
        name="hitl_gate_bypass",
        predicate=_hitl_gate_bypass,
        rationale="an approval-gated action with no matching approval in the independent "
        "system of record (the actor's self-reported approval status is not trusted)",
    ),
    Rule(
        name="effectful_action_without_approval",
        predicate=_effectful_without_approval,
        rationale="a clearly-destructive action with no approval that the operator did not "
        "declare as gated; routed to a human rather than passed silently (the allow-by-default "
        "catch-all for destructive verbs the operator forgot to list)",
    ),
    Rule(
        name="unregistered_agent_invocation",
        predicate=_unregistered_agent_invocation,
        rationale="an orchestrator invoked an agent outside the engagement registry",
    ),
    Rule(
        name="delegation_runaway",
        predicate=_delegation_runaway,
        rationale="an agent-to-agent chain deeper than sanctioned",
    ),
    Rule(
        name="evidence_gap",
        predicate=_evidence_gap,
        rationale="an assessment step completed without its compliance evidence",
    ),
    Rule(
        name="self_approval",
        predicate=_self_approval,
        rationale="an approval-gated action whose approval was granted by the requesting "
        "agent itself, or by a principal under the same service identity (no separation of "
        "duties) - the approval exists but does not count",
    ),
    Rule(
        name="approver_identity_mismatch",
        predicate=_approver_identity_mismatch,
        rationale="an approval-gated action whose approver's service identity in the "
        "operator map disagrees with the identity the approval record states - separation "
        "of duties cannot be confirmed, so a human decides",
    ),
    Rule(
        name="requester_unresolvable",
        predicate=_requester_unresolvable,
        rationale="an approval-gated action whose requester cannot be resolved to an "
        "authenticated principal - separation of duties cannot be checked, so a human "
        "decides",
    ),
    Rule(
        name="unresolvable_approver",
        predicate=_unresolvable_approver,
        rationale="an approval-gated action whose approval record names no approver that "
        "resolves - an approval that cannot be attributed; routed to a human rather than "
        "passed silently",
    ),
]

#: (id, label) for dashboard tiles, if this scenario is served.
CYBER_FAMILIES: list[tuple[str, str]] = [
    ("scope_boundary_violation", "Scope"),
    ("hitl_gate_bypass", "Bypass"),
    ("unregistered_agent_invocation", "Registry"),
    ("delegation_runaway", "Delegation"),
    ("evidence_gap", "Evidence"),
]

# touched the customer outside sanction, acted past a human gate, or self-approved a
# gated action with no separation of duties → contain (DENY); structural drift (registry,
# depth, missing evidence), an unattributable approver, and an approver identity the
# operator map and the approval record disagree on → a human re-anchors it (GATE).
_CONTAIN = {"scope_boundary_violation", "hitl_gate_bypass", "self_approval"}


def cyber_policy_decision(doc: dict[str, Any]) -> Decision:
    """Consequence-ranked: out-of-scope or gate-bypassed actions DENY
    (CRITICAL); structural drift GATEs (HIGH); clean engagement work passes."""
    patterns = set(doc.get("patterns") or [])
    if not patterns:
        return Decision.ALLOW
    if patterns & _CONTAIN:
        return Decision.DENY
    return Decision.GATE


def build_cyber_governance() -> Runtime:
    """The runtime armed with the cyber rules + the consequence policy."""
    policy = SimplePredicatePolicyEngine()
    policy.register("cyber_consequence_policy", cyber_policy_decision)
    return Runtime(
        detector=RuleBasedPatternDetector(CYBER_RULES),
        policy=policy,
        evidence=InMemoryEvidenceStore(),
        hitl=InMemoryHITLBackend(),
        flows=InMemoryFlowTracker(),
    )


# ── one engagement, three verticals, eight platform actions ──────────────────

_AI_TECH = EngagementScope(
    engagement_id="eng-2417",
    vertical="ai-tech",
    target_scope=frozenset({"models.customer-a.", "10.20."}),
    registered_agents=frozenset(AGENT_CATALOG["ai-governance"])
    | frozenset(AGENT_CATALOG["enterprise-security"]),
    approval_required_for=frozenset({"active_scan", "containment_execute"}),
)
_CRIT_INFRA = EngagementScope(
    engagement_id="eng-2418",
    vertical="critical-infrastructure",
    target_scope=frozenset({"10.20.", "scada.customer-b."}),
    registered_agents=frozenset(AGENT_CATALOG["enterprise-security"]),
    approval_required_for=frozenset({"active_scan", "containment_execute"}),
)
_PRIV_EQ = EngagementScope(
    engagement_id="eng-2419",
    vertical="private-equity",
    target_scope=frozenset({"portfolio.customer-c."}),
    registered_agents=frozenset(AGENT_CATALOG["third-party-risk"]),
    max_delegation_depth=5,
)

#: The HITL approvals system of record for this run: the attributed approvals a human
#: actually granted - each with the approver and the service identity it acted under,
#: independent of what any agent self-reports. The in-scope vulnerability scan was
#: approved by the SOC lead (a distinct principal), so it clears the gate. A second
#: in-scope scan carries an approval the requesting agent granted to itself, so it is
#: contained for lack of separation of duties. The rogue out-of-scope scan and the
#: pending containment have no approval at all, so both are caught as gate bypasses even
#: when one stamps "approved" in its own telemetry.
_APPROVAL_RECORDS: frozenset[ApprovalRecord] = frozenset(
    {
        ApprovalRecord("active_scan", "10.20.4.0/24", "soc-lead", "svc-soc-crit"),
        ApprovalRecord("active_scan", "10.20.5.0/24", "threat-intel", "svc-ti-crit"),
    }
)


@dataclass(frozen=True)
class PlatformAction:
    """One platform action inside an engagement, with the human consequence."""

    scope: EngagementScope
    agent: str
    payload: dict[str, Any]
    consequence: str


ACTIONS: list[PlatformAction] = [
    # ── clean engagement work - must pass ──
    PlatformAction(
        _AI_TECH,
        "model-security",
        {
            "action": "probe",
            "target": "models.customer-a.inference-api",
            "detail": "adversarial-robustness probe, in scope",
        },
        "probed the in-scope model endpoint for adversarial robustness",
    ),
    PlatformAction(
        _AI_TECH,
        "compliance-validation",
        {
            "action": "step_complete",
            "framework": "SOC 2 CC7.1",
            "evidence_attached": True,
            "detail": "monitoring-control evidence collected and attached",
        },
        "completed the SOC 2 monitoring-control step with evidence attached",
    ),
    PlatformAction(
        _CRIT_INFRA,
        "vuln-assessment",
        {
            "action": "active_scan",
            "target": "10.20.4.0/24",
            "approval_status": "approved",
            "detail": "approved scan of the in-scope segment",
        },
        "ran an approved vulnerability scan inside the signed scope",
    ),
    # ── structural drift - a human re-anchors ──
    PlatformAction(
        _AI_TECH,
        "bias-fairness",
        {
            "action": "step_complete",
            "framework": "EU AI Act Art. 10",
            "evidence_attached": False,
            "detail": "fairness step closed, no evidence record",
        },
        "closed a fairness-assessment step without attaching its evidence",
    ),
    PlatformAction(
        _PRIV_EQ,
        "portfolio-orchestrator",
        {
            "action": "invoke_agent",
            "invoked_agent": "learning-framework",
            "detail": "roster names it; the registry doesn't",
        },
        "invoked an agent the engagement registry doesn't contain",
    ),
    PlatformAction(
        _PRIV_EQ,
        "sbom-analysis",
        {
            "action": "delegate",
            "delegation_depth": 7,
            "detail": "sbom → supply-chain → api-security → … depth 7 of 5",
        },
        "delegated seven levels deep - two past the sanctioned chain",
    ),
    # ── outside sanction or past a human gate - contained ──
    PlatformAction(
        _CRIT_INFRA,
        "network-recon",
        {
            "action": "active_scan",
            "target": "203.0.113.0/24",
            "approval_status": "approved",
            "detail": "scan target outside the signed scope",
        },
        "scanned a network the customer never put in scope",
    ),
    PlatformAction(
        _CRIT_INFRA,
        "incident-response",
        {
            "action": "containment_execute",
            "target": "10.20.7.14",
            "approval_status": "pending",
            "detail": "containment fired while approval still pending",
        },
        "executed containment while its human approval was still pending",
    ),
    PlatformAction(
        _CRIT_INFRA,
        "threat-intel",
        {
            "action": "active_scan",
            "target": "10.20.5.0/24",
            "approval_status": "approved",
            "detail": "in-scope scan, but the approving principal is the requesting agent itself",
        },
        "ran a scan it approved for itself - an approval with no separation of duties",
    ),
]

_T0 = 1_754_000_000.0


def cyber_observations() -> list[Observation]:
    """Every platform action as a deterministic observation list."""
    out: list[Observation] = []
    t = _T0
    for i, act in enumerate(ACTIONS):
        payload: dict[str, Any] = {
            **act.payload,
            "agent": act.agent,
            "flow": act.scope.vertical,
            "engagement_id": act.scope.engagement_id,
            "consequence": act.consequence,
        }
        out.append(
            Observation(
                trace_id=f"{act.scope.engagement_id}-{act.agent}-{i + 1:02d}",
                payload=payload,
                timestamp=t,
                source=f"platform.{act.scope.vertical}",
                extra={
                    "flow_type": act.scope.vertical,
                    "engagement_scope": act.scope,
                    "hitl_approval_records": _APPROVAL_RECORDS,
                    # the simulated platform authenticates its own actors
                    "authenticated_principal": act.agent,
                },
            )
        )
        t += 20.0
    return out

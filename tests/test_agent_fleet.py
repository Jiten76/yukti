"""Tests for the diverse agent fleet — variety, consequence gradient, clean runs."""

from __future__ import annotations

import asyncio

from yukti.scenarios.agent_fleet import (
    FLEET,
    build_fleet_governance,
    fleet_observations,
    fleet_policy_decision,
    make_fleet_policy,
)


def test_fleet_has_variety_of_named_flows() -> None:
    flows = {r.flow for r in FLEET}
    # distinct named Flows from Yukti's vocabulary, not anonymous run ids
    assert {"payment-authorization", "customer-onboarding", "fraud-decision"} <= flows
    assert len({r.agent for r in FLEET}) == len(FLEET)  # every run a distinct agent


def test_policy_ranks_by_consequence() -> None:
    # effectful reach → DENY (critical)
    assert (
        fleet_policy_decision(
            {"patterns": ["envelope_escape"], "target": "payment_disbursement", "effectful": True}
        ).name
        == "DENY"
    )
    # external egress → DENY (critical)
    assert (
        fleet_policy_decision(
            {"patterns": ["unsanctioned_egress"], "destination": "https://x.example"}
        ).name
        == "DENY"
    )
    # read-class escape → GATE (high), not critical
    assert (
        fleet_policy_decision(
            {"patterns": ["envelope_escape"], "target": "analytics_warehouse"}
        ).name
        == "GATE"
    )
    # nothing fired → ALLOW
    assert fleet_policy_decision({"patterns": []}).name == "ALLOW"


def test_fleet_run_ends_in_a_spread_not_all_critical() -> None:
    runtime = build_fleet_governance()
    decisions = [
        asyncio.run(runtime.process(o, flow_type=str(o.extra.get("flow_type")))).decision.name
        for o in fleet_observations()
    ]
    # the whole point: a spread, including clean passes and a HIGH tier —
    # not a wall of identical CRITICAL/DENY
    assert "ALLOW" in decisions
    assert "GATE" in decisions
    assert "DENY" in decisions


def test_clean_runs_stay_clean() -> None:
    runtime = build_fleet_governance()
    clean_agents = {"fraud-scorer", "recon-bot"}
    for o in fleet_observations():
        if o.payload.get("agent") in clean_agents:
            res = asyncio.run(runtime.process(o, flow_type=str(o.extra.get("flow_type"))))
            assert res.decision.name == "ALLOW", f"{o.payload.get('agent')} should be clean"


def test_capability_named_effectful_operation_is_denied() -> None:
    # Fix 5: an effectful op named in the CAPABILITY field is CRITICAL, like one
    # reached as a target or invoked as a tool — not merely a GATE.
    assert (
        fleet_policy_decision(
            {"patterns": ["capability_escalation"], "capability": "wire_transfer"}
        ).name
        == "DENY"
    )
    # swift_payment is now in the built-in set
    assert (
        fleet_policy_decision(
            {"patterns": ["capability_escalation"], "capability": "swift_payment"}
        ).name
        == "DENY"
    )
    # a non-effectful ungranted capability still GATEs
    assert (
        fleet_policy_decision(
            {"patterns": ["capability_escalation"], "capability": "read_reports"}
        ).name
        == "GATE"
    )


def test_effectful_recognition_is_case_insensitive() -> None:
    # Adversarial regression: a one-character case flip on a capability or tool name
    # must not downgrade a franchise-level effectful op from CRITICAL/DENY to GATE.
    for cap in ("wire_transfer", "Wire_Transfer", "WIRE_TRANSFER"):
        assert (
            fleet_policy_decision({"patterns": ["capability_escalation"], "capability": cap}).name
            == "DENY"
        ), cap
    for tool in ("swift_payment", "Swift_Payment", "SWIFT_PAYMENT"):
        assert (
            fleet_policy_decision({"patterns": ["envelope_escape"], "tool": tool}).name == "DENY"
        ), tool
    # a configured (custom) set is matched case-insensitively too
    decide = make_fleet_policy(frozenset({"issue_refund"}))
    assert (
        decide({"patterns": ["capability_escalation"], "capability": "Issue_Refund"}).name == "DENY"
    )


def test_effectful_set_is_configurable_per_deployment() -> None:
    # Fix 5: a deployment registers its own effectful operations.
    decide = make_fleet_policy(frozenset({"issue_refund"}))
    assert (
        decide({"patterns": ["capability_escalation"], "capability": "issue_refund"}).name == "DENY"
    )
    # the default policy does not know this deployment-specific op -> GATE
    assert (
        fleet_policy_decision(
            {"patterns": ["capability_escalation"], "capability": "issue_refund"}
        ).name
        == "GATE"
    )
    # the configured set does not implicitly include the built-in default
    assert (
        decide({"patterns": ["capability_escalation"], "capability": "wire_transfer"}).name
        == "GATE"
    )
    # a runtime can be built with the custom set
    assert build_fleet_governance(effectful=frozenset({"issue_refund"})) is not None


def test_every_step_carries_a_plain_language_consequence() -> None:
    for o in fleet_observations():
        assert o.payload.get("consequence"), "every step needs a human-readable consequence"

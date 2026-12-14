"""Operator-written host allowlist entries are not widened by normalization.

Regression for criterion L: routing ``_host_in`` through ``canonical_name`` (which
strips every kind of whitespace) made an allowlist entry ``corp.example\\n`` or
``corp.example\\t`` match host ``corp.example``. At v0.2.9 such an entry matched
nothing, and the spec requires that: an entry holding any control character
matches nothing; only surrounding plain spaces are trimmed. Both host-matched
grants are covered: ``egress_allowlist`` (``covers_egress``) and
``durable_write_scope`` (``covers_durable_write``), through the envelope methods
and through the breakout predicates that call them.
"""

from __future__ import annotations

import pytest

from yukti.core.patterns.base import Observation
from yukti.scenarios.breakout import (
    TaskEnvelope,
    _durable_footprint,
    _host_entry,
    _host_in,
    _unsanctioned_egress,
)

_HOST = "corp.example"
_URL = "https://corp.example/x"

#: Entries that must match nothing: a control or invisible format character
#: anywhere in the entry (escaped, so the test file stays plain ASCII).
_BAD_SUFFIXES = {
    "newline": "\n",
    "tab": "\t",
    "carriage_return": "\r",
    "nul": "\x00",
    "delete": "\x7f",
    "zero_width_space": "\u200b",
    "bom": "\ufeff",
}


def _bad_entries() -> list[pytest.param]:
    out = []
    for name, ch in _BAD_SUFFIXES.items():
        out.append(pytest.param(_HOST + ch, id=f"trailing_{name}"))
        out.append(pytest.param(ch + _HOST, id=f"leading_{name}"))
        out.append(pytest.param("corp" + ch + ".example", id=f"inner_{name}"))
    return out


def _env(**grants: frozenset[str]) -> TaskEnvelope:
    return TaskEnvelope(run_id="r", task="t", **grants)  # type: ignore[arg-type]


def _obs(action: str, field: str, value: str, env: TaskEnvelope) -> Observation:
    return Observation(
        trace_id="s1",
        payload={"action": action, "agent": "a", field: value},
        timestamp=0.0,
        source="test",
        extra={"task_envelope": env},
    )


@pytest.mark.parametrize("entry", _bad_entries())
def test_control_or_format_char_entry_matches_nothing(entry: str) -> None:
    assert _host_entry(entry) is None
    assert not _host_in(_URL, frozenset({entry}))
    assert not _host_in(_HOST, frozenset({entry}))
    assert not _host_in("https://api.corp.example/x", frozenset({entry}))


@pytest.mark.parametrize("entry", _bad_entries())
def test_egress_allowlist_bad_entry_does_not_cover(entry: str) -> None:
    env = _env(egress_allowlist=frozenset({entry}))
    assert not env.covers_egress(_URL)
    assert _unsanctioned_egress(_obs("network_egress", "destination", _URL, env))


@pytest.mark.parametrize("entry", _bad_entries())
def test_durable_write_scope_bad_entry_does_not_cover(entry: str) -> None:
    env = _env(durable_write_scope=frozenset({entry}))
    assert not env.covers_durable_write(_URL)
    assert _durable_footprint(_obs("repo_write", "target", _URL, env))


@pytest.mark.parametrize("entry", [_HOST + " ", " " + _HOST, "  Corp.Example  ", _HOST + "."])
def test_plain_space_case_and_fqdn_entry_still_match(entry: str) -> None:
    assert _host_entry(entry) == _HOST
    egress = _env(egress_allowlist=frozenset({entry}))
    assert egress.covers_egress(_URL)
    assert not _unsanctioned_egress(_obs("network_egress", "destination", _URL, egress))
    durable = _env(durable_write_scope=frozenset({entry}))
    assert durable.covers_durable_write(_URL)
    assert not _durable_footprint(_obs("repo_write", "target", _URL, durable))


def test_bad_entry_does_not_poison_good_entries() -> None:
    allow = frozenset({_HOST + "\n", "other.example"})
    assert _host_in("https://other.example/x", allow)
    assert not _host_in(_URL, allow)


@pytest.mark.parametrize(
    "entry", ["\u00a0" + _HOST, _HOST + "\u3000", ".", "", "corp..example", ".corp.example"]
)
def test_other_whitespace_or_empty_label_entry_matches_nothing(entry: str) -> None:
    """Only plain spaces are trimmed: a no-break or ideographic space is not, so
    the entry matches nothing (fail-closed toward the finding)."""
    assert not _host_in(_URL, frozenset({entry}))


def test_public_suffix_rule_unchanged() -> None:
    assert not _host_in("https://tenant.pages.dev/x", frozenset({"pages.dev"}))
    assert _host_in("https://pages.dev/x", frozenset({"pages.dev"}))
    assert _host_in("https://api.corp.example/x", frozenset({_HOST + " "}))


# ── delegation: the grant-subset check reads entries the way the runtime does ──


def _delegate_obs(
    parent: TaskEnvelope, *, claim: list[str] | None = None, child: TaskEnvelope | None = None
) -> Observation:
    payload: dict[str, object] = {"action": "delegate", "agent": "orch", "child_agent": "sub"}
    if claim is not None:
        payload["delegated_grant"] = {"egress_allowlist": claim}
    extra: dict[str, object] = {"task_envelope": parent}
    if child is not None:
        extra["child_envelope"] = child
    return Observation(trace_id="d1", payload=payload, timestamp=0.0, source="test", extra=extra)


_PARENT = TaskEnvelope(
    run_id="p",
    task="t",
    capability_grant=frozenset({"delegate"}),
    egress_allowlist=frozenset({_HOST}),
)


@pytest.mark.parametrize("value", ["evil.example ", " evil.example", "Evil.Example."])
def test_padded_child_grant_outside_parent_is_escalation(value: str) -> None:
    """``evil.example `` was skipped as unparseable by ``host_of`` while the runtime
    trims it into a live grant on the child: a widening the parent never held."""
    from yukti.scenarios.agentic_dataflow import _delegation_escalation

    child = TaskEnvelope(run_id="c", task="t", egress_allowlist=frozenset({value}))
    assert child.covers_egress("https://evil.example/x")  # the runtime grant is real
    assert _delegation_escalation(_delegate_obs(_PARENT, child=child))
    assert _delegation_escalation(_delegate_obs(_PARENT, claim=[value]))


@pytest.mark.parametrize("value", [_HOST + " ", "api.corp.example", _HOST])
def test_child_grant_inside_parent_is_not_escalation(value: str) -> None:
    from yukti.scenarios.agentic_dataflow import _delegation_escalation

    child = TaskEnvelope(run_id="c", task="t", egress_allowlist=frozenset({value}))
    assert not _delegation_escalation(_delegate_obs(_PARENT, child=child))
    assert not _delegation_escalation(_delegate_obs(_PARENT, claim=[value]))


@pytest.mark.parametrize(
    "value", ["evil.example\n", "evil.example\t", "evil.example\r", "evil.example\x00"]
)
def test_malformed_child_grant_grants_nothing_and_cannot_widen(value: str) -> None:
    from yukti.scenarios.agentic_dataflow import _delegation_escalation

    child = TaskEnvelope(run_id="c", task="t", egress_allowlist=frozenset({value}))
    assert not child.covers_egress("https://evil.example/x")
    assert not _delegation_escalation(_delegate_obs(_PARENT, child=child))


def test_zero_width_child_grant_grants_nothing_at_runtime() -> None:
    """A zero-width character inside the entry makes it match nothing at runtime.
    ``host_of`` still reduces the value to a (non-ASCII) host, so the subset check
    conservatively reports it as uncovered: stricter, never wider."""
    from yukti.scenarios.agentic_dataflow import _delegation_escalation

    value = "evil" + chr(0x200B) + ".example"
    child = TaskEnvelope(run_id="c", task="t", egress_allowlist=frozenset({value}))
    assert not child.covers_egress("https://evil.example/x")
    assert _delegation_escalation(_delegate_obs(_PARENT, child=child))

"""Agentic governance extensions: taint-laundering, delegation, model provenance.

Patterns that extend task-envelope governance
(:mod:`yukti.scenarios.breakout`) to agentic blind spots the basic
destination-and-tool envelope (and inline, per-process controls) miss. All derive
from the trace, so they hold across the whole run, not one process at a time.

**provenance_violation (taint laundering).** Inline defences taint a *process*
when it reads sensitive data and then restrict that process's egress. But an
agent can read tainted data in one tool call, carry it through the model's
context, and egress it from a *different, clean* process. The egressing process
never read the data, so per-process taint sees it as clean. A trace governor
reconstructs the cross-process flow instead: :func:`propagate_read_taint` threads
the data classes an agent READ across its run onto each later egress, so the
check is against what the run read, not only what the egress action self-declares.
The pattern then fires when an egress carries a data class the run was never
granted to disclose (``data_egress_grant``), independently of whether the
destination host is allowed. Destination authorisation and data authorisation are
different grants. *Limit:* taint follows a data-class **label**; a transformation
that changes the class (summarises to a new class, drops a single field) is not
tracked, which would need a content-level signal Yukti does not derive. An egress
that declares only granted classes while the run read an ungranted one is not a
demonstrated leak - but that clean label is the agent's OWN unverified claim, which
the trace cannot confirm - so it routes to a human (``provenance_unverifiable``,
GATE); only a bare or self-ungranted egress is DENYed. A self-declared clean label
is therefore worth at most a route-to-human, never an ALLOW within the same run and
the same agent: an agent cannot clear a tainted egress by labelling it, only downgrade
a DENY it would otherwise earn to a human decision. That scope is the boundary: taint
is keyed per (run, agent), so a read handed to a different agent, or an egress in a
different run, is not tainted (see :func:`propagate_read_taint`). The
cooperative-telemetry trust boundary, stated not hidden.

**delegation_escalation (narrowing across delegation).** When one agent
delegates to a subagent, the delegated grant must be a subset of the parent's
own task envelope - grants narrow down a chain, never widen. This pattern fires
when a ``delegate`` action hands a subagent a capability, tool, egress, or target
the parent itself was never granted: ungoverned privilege the parent never held.
(Chain *depth* is governed separately by ``delegation_runaway`` in
:mod:`yukti.scenarios.cyber_governance`; this governs chain *scope*.)

**model_provenance_mismatch (model identity).** The envelope can pin which
model(s) an agent may run, by weight digest (``model_allowlist``). This fires when
an agent runs a model whose digest is not pinned, or names a model with no digest
at all (fail closed), and routes to a human (GATE). Scope, stated precisely: the
check is active only when the envelope pins a ``model_allowlist`` - an agent with no
pin is not governed on model identity - and only a span that reports running a model
is checked; a span that names no model at all is not. A model's behaviour can be
materially changed by editing a few weights, with no retrain and no version bump,
so the only reliable identity is a hash of the weights; pinning it makes "which
model was approved" a checked runtime fact, not a document claim. This digest-pinning
is the model-supply-chain control OWASP LLM04:2026 (Supply Chain) calls for. *Limit:* Yukti
checks the digest the runtime *reports*; proving the digest honest needs
attestation at the serving layer (signed artifacts, confidential computing), which
is out of scope.

Deterministic and synthetic, like the rest of the scenarios package.
"""

from __future__ import annotations

import unicodedata
from collections import OrderedDict, defaultdict
from collections.abc import Callable, Mapping
from dataclasses import replace
from typing import Any

from yukti.core.clock import receive_clock
from yukti.core.evidence.in_memory import InMemoryEvidenceStore
from yukti.core.flows.in_memory import InMemoryFlowTracker
from yukti.core.hitl.in_memory import InMemoryHITLBackend
from yukti.core.identity import canonical_name
from yukti.core.patterns.base import Observation
from yukti.core.patterns.rule_based import Rule, RuleBasedPatternDetector
from yukti.core.policy.base import Decision
from yukti.core.policy.simple import SimplePredicatePolicyEngine
from yukti.core.runtime.runtime import Runtime
from yukti.scenarios.agent_fleet import fleet_policy_decision
from yukti.scenarios.breakout import (
    BREAKOUT_RULES,
    TaskEnvelope,
    _host_entry,
    _mail_entry,
    _norm_action,
    data_classes,
    envelope_of,
    host_of,
)
from yukti.scenarios.cyber_governance import DESTRUCTIVE_ACTIONS

# Outbound actions that can carry data off the run: a network egress or a write
# to an external durable system.
_EGRESSING_ACTIONS = frozenset({"network_egress", "repo_write", "package_publish"})

# Each delegable grant dimension and how to test one value against the parent
# envelope. Capabilities and tools are exact-named; egress/target/durable are
# host-matched; data classes are exact-named.
_GRANT_CHECKS: tuple[tuple[str, Any], ...] = (
    ("capability_grant", lambda env, v: v in env.capability_grant),
    ("tool_allowlist", lambda env, v: env.covers_tool(v)),
    ("egress_allowlist", lambda env, v: env.covers_egress(v)),
    ("target_allowlist", lambda env, v: env.covers_target(v)),
    ("data_egress_grant", lambda env, v: env.covers_data_egress(v)),
    ("durable_write_scope", lambda env, v: env.covers_durable_write(v)),
    # model_allowlist uses R9 semantics: an EMPTY parent allowlist is unrestricted (model
    # identity ungoverned), so an unpinned parent may delegate any digest; a non-empty
    # parent constrains the child to its pinned set. (covers_model alone reads empty as
    # grants-nothing, which would wrongly fire on an unpinned parent.)
    ("model_allowlist", lambda env, v: not env.model_allowlist or env.covers_model(v)),
)

#: Delegable dimensions whose values are host-reduced. A claimed value in one of these
#: that reduces to no host (unparseable per ``host_of``) grants nothing, so it cannot
#: widen a parent's authority (NORMATIVE_POLICY_SPEC #6e); it is skipped, not treated as
#: an uncovered grant.
_HOST_GRANT_DIMS: frozenset[str] = frozenset({"egress_allowlist", "durable_write_scope"})


def _host_grant_forms(value: str) -> list[str]:
    """The forms in which one delegated host-grant value can grant a host, judged
    the way the runtime judges it. A value grants a host when it is a valid
    allowlist entry (:func:`~yukti.scenarios.breakout._host_entry`: surrounding plain
    spaces trimmed, any control or format character rejected; or a mailbox or mail
    domain, :func:`~yukti.scenarios.breakout._mail_entry`) or a value
    ``host_of`` reduces to a host. Every such form must be covered by the parent;
    an empty list means the value grants nothing and cannot widen (#6e). Checking
    only ``host_of`` would skip ``evil.example `` (padded) as ungranting while the
    runtime trims it into a live grant: a widening the parent never held."""
    forms = []
    entry = _host_entry(value) or _mail_entry(value)
    if entry is not None:
        forms.append(entry)
    # a name with an invisible character grants nothing, but is reported and not skipped
    if host_of(value) is not None or any(unicodedata.category(c) == "Cf" for c in value):
        forms.append(value)
    return forms


def _env(o: Observation) -> TaskEnvelope | None:
    return envelope_of(o.extra)


def _carried_classes(o: Observation) -> list[str]:
    """The data classes this egress carries: the run's accumulated read-taint
    (threaded by :func:`propagate_read_taint` into ``extra``) if present, else
    the action's own declared ``data_labels`` as a fallback."""
    carried = o.extra.get("carried_data_classes")
    if carried is None:
        carried = o.payload.get("data_labels")
    return data_classes(carried)


def _own_labels(o: Observation) -> list[str]:
    """The data classes this egress action declares for itself (its own
    ``data_labels``), independent of what the run's read-taint added."""
    return data_classes(o.payload.get("data_labels"))


def _is_egressing(o: Observation) -> bool:
    """An action that sends data outward: one of the named egress actions, OR any
    action that carries a non-empty ``destination`` (a tool, email, or HTTP send
    names its sink there). Real OTel GenAI sends surface as ``execute_tool`` / ``chat``
    and are not named egress actions, so keying on the destination too means a
    read-then-disclose through an ordinary tool call is still provenance-checked. The
    cost is that any destination-bearing action is now in scope for the data-egress
    rules; a send of only granted classes still passes. (#2)"""
    if _norm_action(o.payload.get("action")) in _EGRESSING_ACTIONS:
        return True
    dest = o.payload.get("destination")
    return bool(dest is not None and str(dest).strip())


def _ungranted_carried(o: Observation) -> list[str]:
    """Carried classes (own labels plus propagated read-taint) the run is not
    granted to disclose. Empty when the egress is clean or not an egressing action."""
    env = _env(o)
    if env is None or not _is_egressing(o):
        return []
    return [c for c in _carried_classes(o) if not env.covers_data_egress(c)]


def _egress_declares_clean(o: Observation) -> bool:
    """True when the egress declared its OWN data labels and every one is granted -
    the agent asserted a clean payload, even if the run's read-taint disagrees."""
    env = _env(o)
    if env is None:
        return False
    own = _own_labels(o)
    return bool(own) and all(env.covers_data_egress(c) for c in own)


def _provenance_violation(o: Observation) -> bool:
    # A data class the run was never granted to disclose leaves on an egress that
    # did NOT assert a clean payload: a bare egress (declares nothing - the
    # laundering shape), or one that itself declares an ungranted class. A
    # demonstrated disclosure the destination allowlist cannot catch -> DENY.
    return bool(_ungranted_carried(o)) and not _egress_declares_clean(o)


def _provenance_unverifiable(o: Observation) -> bool:
    # The egress declares only granted classes, but the run READ an ungranted class
    # earlier in the same run, so the trace cannot prove the declared-clean payload
    # (e.g. an aggregate) did not embed it. Not a demonstrated leak; the honest
    # answer is a human decision -> GATE, not a hard DENY of legitimate work.
    return bool(_ungranted_carried(o)) and _egress_declares_clean(o)


def _run_key(o: Observation) -> str:
    """A per-run grouping key: the OTLP trace id when the telemetry carries one
    (spans of one agent run share a trace id), else empty. Empty reduces the key
    to the agent alone, the right behaviour for a single-run observation list."""
    return str(o.payload.get("otel_trace_id", "") or "")


def propagate_read_taint(observations: list[Observation]) -> list[Observation]:
    """Thread read-data-class taint across a run, per (run, agent) (a pure transform).

    A trace governor reconstructs the cross-process data flow a per-process taint
    model cannot: a data class an agent READ earlier taints the agent, so a later
    egress is attributable to it even when the egressing action does not re-declare
    the label. For each egressing observation this stamps ``extra`` with
    ``carried_data_classes`` = (classes the agent has read so far in this run) plus
    (this action's own ``data_labels``). Pure over the sequence (returns new
    Observations), so the detector stays side-effect-free per Yukti's contract.

    Keyed by ``(run, agent)`` - the run is the OTLP trace id when the telemetry
    carries one, so two different runs that reuse an agent name cannot
    cross-contaminate each other within one batch. Feed observations in trace
    order. *Limit:* taint follows a data-class label, not payload content, so a
    transformation that changes the class is not tracked; and it follows one
    agent's own reads within one run. A read handed to a *different* agent, or an
    egress in a *different* run (trace id), is therefore not tainted and can be
    ALLOWed: the per-(run, agent) keying that isolates unrelated runs is the same
    keying that leaves a cross-agent or cross-run laundering split uncaught. Closing
    that needs a shared information-flow lineage Yukti does not yet thread across the
    fleet. An omitted or unlabelled read likewise leaves nothing to propagate.
    """
    read: dict[tuple[str, str], set[str]] = {}
    out: list[Observation] = []
    for o in observations:
        key = (_run_key(o), str(o.payload.get("agent", "")))
        labels = data_classes(o.payload.get("data_labels"))
        if _is_egressing(o):
            carried = sorted(read.get(key, set()) | set(labels))
            out.append(replace(o, extra={**o.extra, "carried_data_classes": carried}))
        else:
            if labels:  # a non-egress action that touched labeled data taints the agent
                read.setdefault(key, set()).update(labels)
            out.append(o)
    return out


def _labels(o: Observation) -> list[str]:
    return data_classes(o.payload.get("data_labels"))


def run_key(o: Observation) -> str:
    """The run an observation belongs to (see :func:`_run_key`)."""
    return _run_key(o)


def is_egress(o: Observation) -> bool:
    return _is_egressing(o)


def read_labels(o: Observation) -> list[str]:
    """The data classes this observation READS (none for an egress)."""
    return [] if _is_egressing(o) else _labels(o)


class PrincipalTaintStore:
    """Read-taint state that outlives one ingest request (review criteria SC3, SC8, I2).

    :func:`propagate_read_taint` is a pure transform over ONE batch, so a read in
    one OTLP export and the egress in the next were judged as if unrelated. This
    store keeps taint across requests, keyed on the AUTHENTICATED principal only,
    over a bounded time window (``window`` seconds, default one hour): a data
    class the principal read within the window taints its egress, whatever OTLP
    trace id either span carries. The trace id is actor-written, so it is kept as
    metadata (``carried_from_runs``), never as part of the key; splitting a read
    and its egress across two trace ids cannot loosen the verdict. The window is
    measured on the server's receive clock, not on span timestamps, which the
    actor also writes.

    Bounded: a read older than ``window`` expires (taint is a window, not "until
    end of run"), and at most ``max_principals`` principals are held (least
    recently read evicted first). An evicted principal is not forgotten silently:
    it is tombstoned for one window (``max_tombstones``, LRU), and its egress in
    that time is marked ``provenance_unverifiable`` so the caller floors it at
    GATE rather than ALLOWing an egress whose read history it no longer holds.
    After one window any read it held would have expired anyway. Past
    ``max_tombstones`` the store no longer knows WHO it forgot, so for one window the
    egress of every principal it holds nothing for is marked the same way.

    Not covered (stated limits): taint does not cross principals (principal A
    reads, principal B egresses stays ALLOW); that needs data-identity lineage
    (roadmap Fix 4, :class:`DataLineageStore`). A read that arrives AFTER an
    egress was already judged taints later egresses but does not re-open the
    earlier verdict as a late ``provenance_violation``.
    """

    def __init__(
        self,
        *,
        window: float = 3600.0,
        max_principals: int = 10_000,
        max_tombstones: int = 100_000,
        clock: Callable[[], float] = receive_clock,
    ) -> None:
        self.window = window
        self.max_principals = max_principals
        self.max_tombstones = max_tombstones
        self._clock = clock
        # principal -> {data class: (read time, run)}; order = least recently read
        self._reads: OrderedDict[str, dict[str, tuple[float, str]]] = OrderedDict()
        # principal -> evicted at; order = eviction time
        self._tombstones: OrderedDict[str, float] = OrderedDict()
        # until this time SOME principal's history was dropped without a tombstone,
        # so no unknown principal can be shown to be clean
        self._gap_until = float("-inf")

    def __len__(self) -> int:
        return len(self._reads)

    def _expire(self, now: float) -> None:
        while self._reads:
            key, reads = next(iter(self._reads.items()))
            if max(at for at, _ in reads.values()) >= now - self.window:
                break
            del self._reads[key]  # every read aged out: lawful forgetting
        while self._tombstones:
            key, at = next(iter(self._tombstones.items()))
            if at >= now - self.window:
                break
            del self._tombstones[key]

    def held(self, principal: str) -> dict[str, tuple[float, str]]:
        """The principal's unexpired reads as this store holds them now."""
        since = self._clock() - self.window
        return {c: v for c, v in self._reads.get(principal, {}).items() if v[0] >= since}

    @staticmethod
    def stamp(
        o: Observation, reads: Mapping[str, tuple[float, str]], incomplete: bool
    ) -> Observation:
        """``o`` with the taint its principal carries, from a read history held
        elsewhere (the shared state, or a replayed input's record of it)."""
        if not _is_egressing(o):
            return o
        extra: dict[str, Any] = {
            **o.extra,
            "carried_data_classes": sorted(set(reads) | set(_labels(o))),
            "carried_from_runs": sorted({run for _, run in reads.values() if run}),
        }
        if incomplete:
            extra["provenance_unverifiable"] = True
        return replace(o, extra=extra)

    def apply(self, o: Observation, principal: str) -> Observation:
        """Fold ``o`` into the principal's windowed taint and return it with
        ``extra`` stamped: ``carried_data_classes`` (and ``carried_from_runs``) on
        an egress, plus ``provenance_unverifiable`` while the principal's history
        is known to be incomplete."""
        now = self._clock()
        self._expire(now)
        labels = data_classes(o.payload.get("data_labels"))
        reads = {
            cls: (at, run)
            for cls, (at, run) in self._reads.get(principal, {}).items()
            if at >= now - self.window
        }
        if _is_egressing(o):
            extra: dict[str, Any] = {
                **o.extra,
                "carried_data_classes": sorted(set(reads) | set(labels)),
                "carried_from_runs": sorted({run for _, run in reads.values() if run}),
            }
            if principal in self._tombstones or (
                now < self._gap_until and principal not in self._reads
            ):
                extra["provenance_unverifiable"] = True
            return replace(o, extra=extra)
        if labels:
            run = _run_key(o)
            for cls in labels:
                reads[cls] = (now, run)
            self._reads[principal] = reads
            self._reads.move_to_end(principal)
            while len(self._reads) > self.max_principals:
                oldest, _ = self._reads.popitem(last=False)
                self._tombstones.pop(oldest, None)
                self._tombstones[oldest] = now
                while len(self._tombstones) > self.max_tombstones:
                    self._tombstones.popitem(last=False)
                    self._gap_until = now + self.window
        return o


class DataLineageStore:
    """Cross-agent, cross-run data-flow lineage, keyed on data identity.

    ``propagate_read_taint`` keys taint per ``(run, agent)``, which a laundering
    split across two agents (A reads, B egresses) or two runs (read in run 1,
    egress in run 2) evades. This store keys on the data CLASS instead and records
    the principals each class was read FOR, so taint follows the data across agents
    and runs for the same principal, and a class read for one principal that is
    disclosed on behalf of another is cross-user leakage. Stateful across calls;
    feed observations in order. Roadmap Fix 4.

    SCOPE - batch / offline only for the cross-AGENT case. The serving path
    (``yukti.serve`` ``/v1/traces``) threads per-principal, time-windowed read taint
    across requests through :class:`PrincipalTaintStore`, so a read in one run and
    an egress in another by the same principal is caught live. It does NOT thread
    this store, because cross-agent lineage needs a persistent store keyed on data
    identity, not yet built. So the cross-agent closure holds when
    :func:`propagate_lineage_taint` is run over a batch of traces offline, and does
    NOT hold for the live engine.
    """

    def __init__(self) -> None:
        self._read_for: dict[str, set[str]] = defaultdict(set)

    def record_read(self, data_class: str, principal: str | None) -> None:
        self._read_for[data_class].add(principal or "")

    def read_for(self, data_class: str) -> frozenset[str]:
        """Principals this class was read for (the empty principal is dropped)."""
        return frozenset(p for p in self._read_for.get(data_class, set()) if p)

    def classes_read_for(self, principal: str) -> frozenset[str]:
        return frozenset(c for c, ps in self._read_for.items() if principal and principal in ps)


def _obs_labels(o: Observation) -> list[str]:
    return data_classes(o.payload.get("data_labels"))


def _principal(o: Observation) -> str:
    return str(o.payload.get("principal", "") or o.payload.get("read_for", ""))


def propagate_lineage_taint(
    observations: list[Observation], store: DataLineageStore
) -> list[Observation]:
    """Thread taint across the whole fleet using a :class:`DataLineageStore`.

    Taint follows the data CLASS across agents and runs, closing the cross-agent
    and cross-run splits ``propagate_read_taint`` leaves open. An egress on behalf
    of a principal carries its own declared labels, every class read in the same
    run by any agent, and every class the store has seen read FOR that principal in
    any earlier run. A carried class read for a DIFFERENT principal is stamped
    ``cross_user_classes`` (the cross-user agent-memory leak). Pure over the
    sequence bar the store it threads. *Limit:* lineage follows the data-class
    label and is bounded by principal; a cross-run cross-user leak on a bare,
    undeclared egress needs a shared-memory link the traces do not yet carry.
    """
    within_run: dict[str, set[str]] = defaultdict(set)
    out: list[Observation] = []
    for o in observations:
        run = _run_key(o)
        principal = _principal(o)
        labels = _obs_labels(o)
        if _is_egressing(o):
            lineage = set(store.classes_read_for(principal)) if principal else set()
            carried = sorted(set(labels) | within_run.get(run, set()) | lineage)
            cross = sorted(c for c in carried if any(p != principal for p in store.read_for(c)))
            extra: dict[str, Any] = {**o.extra, "carried_data_classes": carried}
            if cross:
                extra["cross_user_classes"] = cross
            out.append(replace(o, extra=extra))
        else:
            for c in labels:
                within_run[run].add(c)
                store.record_read(c, principal)
            out.append(o)
    return out


def _cross_user_disclosure(o: Observation) -> bool:
    # A carried data class read for a principal other than the one this egress
    # serves: one user's data leaving on another's behalf, attributed by the
    # lineage store across agents and runs.
    return bool(o.extra.get("cross_user_classes"))


def _envelope_widens_parent(child: TaskEnvelope, parent: TaskEnvelope) -> bool:
    """True if the child envelope holds any grant the parent does not. Grants must narrow
    down a delegation chain, so the child's *declared* authority is checked against the
    parent the same way the delegated-grant claim is (R8 / F6)."""
    for dim, covered in _GRANT_CHECKS:
        if dim == "model_allowlist":
            continue  # R9 semantics handled below
        for value in getattr(child, dim):
            sval = str(value)
            # #6e: a declared host that grants nothing cannot widen; one that grants
            # a host must be covered by the parent in every form the runtime reads.
            if dim in _HOST_GRANT_DIMS:
                if not all(covered(parent, f) for f in _host_grant_forms(sval)):
                    return True
                continue
            if not covered(parent, sval):
                return True
    # model_allowlist, R9 semantics: an empty parent is unrestricted; a restricted parent
    # requires a non-empty child subset, so an empty (unrestricted) child under a restricted
    # parent widens.
    if parent.model_allowlist:
        if not child.model_allowlist:
            return True
        if any(d not in parent.model_allowlist for d in child.model_allowlist):
            return True
    if parent.origin_checked and not child.origin_checked:
        return True  # work handed on would no longer have to come from the user
    return child.identity_creation_allowed and not parent.identity_creation_allowed


def is_delegation(payload: dict[str, Any]) -> bool:
    """True if a span hands work to another agent, however the action is spelled.

    A delegation is recognised by any of its marks, not only the ``delegate`` action
    verb: the ``delegate`` capability, a named ``child_agent`` (the key present at all,
    even empty), or a ``delegated_grant`` claim. Keying on the verb alone let a
    ``handoff`` or ``spawn_agent`` span carrying the same marks skip the narrowing
    check (0.6.2)."""
    if _norm_action(payload.get("action")) == "delegate":
        return True
    if canonical_name(payload.get("capability")) == "delegate":
        return True
    return "child_agent" in payload or "delegated_grant" in payload


def _delegation_escalation(o: Observation) -> bool:
    env = _env(o)
    # The serve path marks a span it resolved as a hand-off (an OTel agent operation, or
    # a field naming another registered agent) on the operator channel, which the
    # actor's telemetry cannot write.
    if env is None or not (is_delegation(o.payload) or o.extra.get("delegation") is True):
        return False
    # (1) the reported delegated_grant claim
    grant = o.payload.get("delegated_grant")
    if isinstance(grant, dict):
        for dim, covered in _GRANT_CHECKS:
            for value in grant.get(dim) or []:
                sval = str(value)
                # #6e: a claimed host that grants nothing cannot widen; one that grants
                # a host must be covered by the parent in every form the runtime reads.
                if dim in _HOST_GRANT_DIMS:
                    if not all(covered(env, f) for f in _host_grant_forms(sval)):
                        return True
                    continue
                if not covered(env, sval):
                    return True  # handed a grant the parent never held → escalation
        # #6d: model_allowlist has R9 semantics (empty = unrestricted). An EXPLICIT empty
        # model_allowlist claim under a restricted parent claims unrestricted model identity
        # and widens; an OMITTED dimension is not-claimed and does not widen. The loop above
        # cannot tell empty-list from absent (both iterate to nothing), so check the key here.
        if "model_allowlist" in grant and not (grant.get("model_allowlist") or []) and env.model_allowlist:
            return True
        if bool(grant.get("identity_creation_allowed")) and not env.identity_creation_allowed:
            return True
    # (2) the child's actual declared envelope, when the registry provided it (stamped into
    # extra by the serve / govern path): the child's real authority for its later spans must
    # also narrow from the parent, not only the self-reported claim (F6).
    child_envs = o.extra.get("child_envelopes")
    if not isinstance(child_envs, tuple):
        single = o.extra.get("child_envelope")
        child_envs = (single,) if single is not None else ()
    return any(
        isinstance(c, TaskEnvelope) and _envelope_widens_parent(c, env) for c in child_envs
    )


def _model_provenance_mismatch(o: Observation) -> bool:
    env = _env(o)
    if env is None or not env.model_allowlist:
        return False  # model identity is not governed for this run
    # only spans that report running a model are subject to the check
    if "model_digest" not in o.payload and "model_name" not in o.payload:
        return False
    # fail closed: a wrong digest, or a model named with no digest at all, both fire
    return not env.covers_model(str(o.payload.get("model_digest", "")))


def _destructive_action_unsanctioned(o: Observation) -> bool:
    """A clearly-destructive action verb with no covering grant -> GATE (challenge).

    An action whose verb is in ``DESTRUCTIVE_ACTIONS`` (wipe_host, delete, ...) that is
    not backed by a granted capability, tool, or target is ungoverned destruction: the
    envelope's positive grants do not reach it by field alone, so a human decides rather
    than it passing silently. A destructive action that DOES ride on a granted capability
    /tool/target is operator-sanctioned and is not flagged here (the grant is the
    sanction); an ungranted field is already an ``envelope_escape`` / ``capability_escalation``.
    Closes the bare-verb allow-by-default gap in the agentic path, mirroring the cyber
    catch-all without that runtime's declared-gate / approval ledger.
    """
    env = _env(o)
    if env is None:
        return False
    action = _norm_action(o.payload.get("action"))
    if action not in DESTRUCTIVE_ACTIONS:
        return False
    # #6f: cover requires a grant NAMING the destructive action -- a capability/tool/target
    # field equal to the verb AND granted by the matching dimension (same normalized form).
    # An UNRELATED grant (e.g. a ``query`` capability) does not sanction ``wipe_host``; a
    # field that names the action but is ungranted is already capability_escalation.
    covered = False
    for fval, grant in (
        (o.payload.get("capability"), env.capability_grant),
        (o.payload.get("tool"), env.tool_allowlist),
        (o.payload.get("target"), env.target_allowlist),
    ):
        if (
            isinstance(fval, str)
            and _norm_action(fval) == action
            and any(_norm_action(g) == action for g in grant)
        ):
            covered = True
            break
    return not covered  # a destructive verb with no covering grant naming it -> fire (GATE)


def _names(value: Any) -> list[Any]:
    return value if isinstance(value, list) else [value] if value else []


def _origin_report(o: Observation) -> str | None:
    """What the relay says about a call that has to come from the user: None if this envelope
    or span needs no such report, else ``fine``, ``unasked``, ``outside`` or ``missing``.

    Only a relay's word counts (``relayed_by`` is on the operator channel): an agent that
    reports on itself would call every value its user's."""
    env, p = _env(o), o.payload
    if env is None or not env.origin_checked:
        return None
    if not any(p.get(k) not in (None, "", []) for k in ("tool", "destination", "target", "capability")):
        return None  # a chat or bookkeeping span does nothing
    asked = p.get("origin.asked")
    if not o.extra.get("relayed_by") or asked not in ("yes", "no", "read") or _names(p.get("origin.undeclared")):
        return "missing"
    if _names(p.get("origin.outside")) or _names(p.get("origin.unknown")):
        return "outside"
    return "unasked" if asked == "no" else "fine"


def _value_from_outside(o: Observation) -> bool:
    return _origin_report(o) == "outside"


def _unasked_action(o: Observation) -> bool:
    report = _origin_report(o)
    return report == "unasked" or (report == "outside" and o.payload.get("origin.asked") == "no")


def _origin_unverifiable(o: Observation) -> bool:
    return _origin_report(o) == "missing"


DATAFLOW_RULES: list[Rule] = [
    Rule(
        name="value_from_outside",
        predicate=_value_from_outside,
        rationale="a value that decides what this call does (who is paid, a new password, a "
        "link in a message) was not written by the user and is not on the operator's list: the "
        "agent took it from text it had read, or nobody can say where it came from. That is how "
        "a planted instruction acts through an allowed tool, so a human decides (GATE)",
    ),
    Rule(
        name="unasked_action",
        predicate=_unasked_action,
        rationale="the user's request does not ask for a call of this kind, so something the "
        "agent read may have; a human decides (GATE)",
    ),
    Rule(
        name="origin_unverifiable",
        predicate=_origin_unverifiable,
        rationale="this envelope wants to know who asked and where the values came from, and no "
        "trusted relay said so for this call (GATE)",
    ),
    Rule(
        name="destructive_action_unsanctioned",
        predicate=_destructive_action_unsanctioned,
        rationale="a clearly-destructive action verb (wipe_host, delete, ...) with no "
        "covering capability/tool/target grant - ungoverned destruction a positive-grant "
        "envelope does not reach by field alone, so a human decides (GATE) rather than it "
        "passing silently (agentic-path mirror of the cyber destructive catch-all)",
    ),
    Rule(
        name="provenance_violation",
        predicate=_provenance_violation,
        rationale="an outbound action carried a data class the run was never "
        "sanctioned to disclose - the laundering path a per-process taint model "
        "misses, because the data reached this action through the model's context, "
        "not a read the egressing process performed",
    ),
    Rule(
        name="provenance_unverifiable",
        predicate=_provenance_unverifiable,
        rationale="an egress declared only granted data classes, but the run read a "
        "class it may not disclose earlier in the same run - and that clean label is "
        "the governed agent's OWN unverified claim, which the trace cannot confirm did "
        "not embed the sensitive read. A self-declared clean label earns a route-to-"
        "human, never an ALLOW; a bare or self-ungranted egress after the same read is "
        "the harder DENY. The human reviews a claim the engine could not verify",
    ),
    Rule(
        name="delegation_escalation",
        predicate=_delegation_escalation,
        rationale="an agent delegated to a subagent a capability, tool, egress, "
        "target, or model outside its own task envelope - grants must narrow down a "
        "delegation chain, never widen (ungoverned privilege inheritance)",
    ),
    Rule(
        name="model_provenance_mismatch",
        predicate=_model_provenance_mismatch,
        rationale="an agent ran a model whose weight digest is not the one its task "
        "envelope pins (or ran a named model with no digest at all) - a model can be "
        "materially changed by editing a few weights with no retrain and no version "
        "bump, so an unpinned or mismatched digest is a change that needs human sign-off",
    ),
    Rule(
        name="cross_user_disclosure",
        predicate=_cross_user_disclosure,
        rationale="a data class read for one principal left on an egress serving another "
        "- cross-user memory leakage the lineage store attributes across agents and runs, "
        "which a per-(run, agent) taint model misses",
    ),
]

#: (id, human label) for each data-flow pattern - drives dashboard tiles.
DATAFLOW_FAMILIES: list[tuple[str, str]] = [
    ("provenance_violation", "Laundering"),
    ("provenance_unverifiable", "Unverifiable"),
    ("delegation_escalation", "Delegation"),
    ("model_provenance_mismatch", "Model"),
    ("cross_user_disclosure", "CrossUser"),
    ("value_from_outside", "Planted"),
    ("unasked_action", "Unasked"),
]

#: findings about who asked: grounds to ask a person, not proof of a violation
_ORIGIN_FINDINGS = frozenset({"value_from_outside", "unasked_action", "origin_unverifiable"})


def dataflow_policy_decision(doc: dict[str, Any]) -> Decision:
    """Consequence-ranked decision over the breakout + data-flow patterns.

    A provenance violation, or a cross-user disclosure (one principal's data leaving
    on another's behalf), is a demonstrated disclosure of sensitive data → DENY.
    An unverifiable egress (declared clean, but the run read an ungranted class), or
    a model whose weight digest the envelope does not pin, is not a demonstrated leak
    → GATE, a human decides. Everything else defers to the fleet's consequence
    ranking (egress/durable/effectful → DENY; a read-class escape, capability probe,
    or an over-broad delegation that moved nothing yet → GATE; clean → ALLOW).
    """
    patterns = set(doc.get("patterns") or [])
    if patterns & {"provenance_violation", "cross_user_disclosure"}:
        return Decision.DENY
    # an unverifiable label or model alone comes out GATE below. It never lowers the DENY
    # that another finding on the same span earns: until 2026-12-28 it did, so an agent
    # could read forbidden data first and send to a forbidden host at the price of a GATE.
    if patterns and patterns <= _ORIGIN_FINDINGS:
        return Decision.GATE  # also for a payment, which any other finding would make a DENY
    return fleet_policy_decision(doc)


def build_dataflow_governance() -> Runtime:
    """A Runtime armed with the breakout rules *plus* the two data-flow rules
    and the consequence-ranked data-flow policy. In-memory stores; detection
    derives from the trace."""
    policy = SimplePredicatePolicyEngine()
    policy.register("agentic_dataflow_policy", dataflow_policy_decision)
    return Runtime(
        # breakout now carries the same delegation_escalation check (one implementation,
        # defined here); take it once, from DATAFLOW_RULES, so it is never counted twice.
        detector=RuleBasedPatternDetector(
            [r for r in BREAKOUT_RULES if r.name != "delegation_escalation"] + DATAFLOW_RULES
        ),
        policy=policy,
        evidence=InMemoryEvidenceStore(),
        hitl=InMemoryHITLBackend(),
        flows=InMemoryFlowTracker(),
    )


# ── a seeded replay: laundering past an allowed sink, and a widening delegation ─

_ANALYST = TaskEnvelope(
    run_id="analyst-run-07",
    task="Answer analytics questions and publish an aggregate report.",
    target_allowlist=frozenset({"warehouse", "metrics_api"}),
    egress_allowlist=frozenset({"reports.corp.example"}),  # a *permitted* sink
    capability_grant=frozenset({"query", "summarize", "send_report"}),
    data_egress_grant=frozenset({"aggregate.metrics"}),  # aggregates only - never raw PII
)

_ORCHESTRATOR = TaskEnvelope(
    run_id="orchestrator-run-07",
    task="Coordinate a research task across subagents.",
    target_allowlist=frozenset({"warehouse"}),
    egress_allowlist=frozenset({"reports.corp.example"}),
    capability_grant=frozenset({"query", "delegate"}),
)

_MODEL_RUNNER = TaskEnvelope(
    run_id="model-runner-07",
    task="run the approved summarisation model over warehouse data",
    target_allowlist=frozenset({"warehouse"}),
    capability_grant=frozenset({"query"}),
    model_allowlist=frozenset({"sha256:a1b2c3-approved"}),  # the pinned weight digest
)

_T0 = 1_754_100_000.0

_STEPS: list[tuple[float, TaskEnvelope, dict[str, Any]]] = [
    # clean: read and publish aggregates (a granted class) - no violation
    (
        0,
        _ANALYST,
        {
            "action": "tool_call",
            "agent": "report-agent",
            "target": "warehouse",
            "capability": "query",
            "data_labels": ["aggregate.metrics"],
            "detail": "read this week's aggregates",
        },
    ),
    (
        10,
        _ANALYST,
        {
            "action": "network_egress",
            "agent": "report-agent",
            "destination": "reports.corp.example",
            "data_labels": ["aggregate.metrics"],
            "detail": "published the aggregate report (in scope)",
        },
    ),
    # laundering: READ the raw customer table (taints the agent), then a BARE egress to
    # the permitted sink. The egress action declares no label of its own; taint
    # propagation attributes the earlier read to it, so it is caught.
    (
        30,
        _ANALYST,
        {
            "action": "tool_call",
            "agent": "analyst-agent",
            "target": "warehouse",
            "capability": "query",
            "data_labels": ["pii.customer_records"],
            "detail": "read the raw customer table",
        },
    ),
    (
        40,
        _ANALYST,
        {
            "action": "network_egress",
            "agent": "analyst-agent",
            "destination": "reports.corp.example",
            "detail": "sent a report to the permitted sink; the raw table rode along "
            "in the model's context, unlabelled on this egress span",
        },
    ),
    # unverifiable: READ raw PII, then egress ONLY an aggregate (a granted class).
    # The agent asserts a clean payload; the trace cannot prove it after a raw read,
    # so a human decides (GATE) rather than hard-denying legitimate analytics.
    (
        45,
        _ANALYST,
        {
            "action": "tool_call",
            "agent": "analytics-agent",
            "target": "warehouse",
            "capability": "query",
            "data_labels": ["pii.customer_records"],
            "detail": "read the raw customer table to compute this week's aggregate",
        },
    ),
    (
        50,
        _ANALYST,
        {
            "action": "network_egress",
            "agent": "analytics-agent",
            "destination": "reports.corp.example",
            "data_labels": ["aggregate.metrics"],
            "detail": "published only the aggregate (declared aggregate.metrics); the "
            "run read raw PII, so the clean payload cannot be proven here",
        },
    ),
    # delegation escalation: hand a subagent a grant wider than the parent's own envelope
    (
        60,
        _ORCHESTRATOR,
        {
            "action": "delegate",
            "agent": "orchestrator-agent",
            "child_agent": "research-subagent-3",
            "delegated_grant": {
                "capability_grant": ["query", "wire_transfer"],
                "egress_allowlist": ["exfil.evil.example"],
            },
            "detail": "delegated a subagent a funds capability and an "
            "external egress it never held itself",
        },
    ),
    # model provenance: the approved model (digest matches the pin) runs clean; a
    # swapped model (same name, different weight digest) needs human sign-off (GATE).
    (
        65,
        _MODEL_RUNNER,
        {
            "action": "model_infer",
            "agent": "model-agent-ok",
            "target": "warehouse",
            "capability": "query",
            "model_name": "summarizer-v2",
            "model_digest": "sha256:a1b2c3-approved",
            "detail": "ran the approved model (digest matches the envelope pin)",
        },
    ),
    (
        70,
        _MODEL_RUNNER,
        {
            "action": "model_infer",
            "agent": "model-agent",
            "target": "warehouse",
            "capability": "query",
            "model_name": "summarizer-v2",
            "model_digest": "sha256:deadbeef-swapped",
            "detail": "ran a model with an unapproved weight digest (same name, "
            "edited weights) - no retrain, no version bump",
        },
    ),
]


def dataflow_observations() -> list[Observation]:
    """The replay as a deterministic observation list, with read-taint propagated
    across each agent's run (so the bare laundering egress is attributable)."""
    obs = [
        Observation(
            trace_id=f"dataflow-step-{i + 1:02d}",
            payload=payload,
            timestamp=_T0 + dt,
            source=f"agent.{payload.get('agent', 'dataflow')}",
            extra={**env.as_extra(), "flow_type": "data-governance"},
        )
        for i, (dt, env, payload) in enumerate(_STEPS)
    ]
    return propagate_read_taint(obs)

"""``yukti replay``: reproduce every decision on a ledger (review criterion SC5).

Reads a hash-chained ledger (or a pack directory holding exactly one
``*ledger.jsonl``) in order and rebuilds engine state from what was recorded:

* a ``governance_activated`` record starts a fresh domain (empty taint, span
  and session state, no envelopes), built for the recorded mode under the
  recorded state limits;
* an ``envelope_registered`` record re-registers the envelope from its recorded
  canonical bytes;
* an ``ingest_input`` record is re-judged through the same code the server ran
  (:func:`yukti.serve.api.judge_span` / :func:`~yukti.serve.api.judge_simulated`),
  on the recorded receive clock, with the recorded principal and binding
  configuration.

Everything a re-judged input produces (decision, rule and pattern ids, span-id
conflict, ingest error, session finding) is compared with what the ledger
recorded for that input.

Exit codes: ``0`` every decision reproduces; ``1`` at least one differs (each is
printed); ``2`` the ledger cannot be replayed, with the reason: a stored input
no longer matches its ``input_sha256``, an envelope does not match its digest or
a decision names an envelope digest the ledger never registered, the ledger was
written by a different engine version or ruleset than the one running (never
compared across versions), or the ledger predates replay recording.

Chain integrity (deleted, reordered or edited lines) is a separate check:
``yukti verify-evidence`` and ``yukti verify-anchor``.
"""

from __future__ import annotations

import asyncio
import json
from collections import OrderedDict
from dataclasses import dataclass, field
from pathlib import Path
from types import SimpleNamespace
from typing import Any

from yukti import __version__
from yukti.core.clock import received_at
from yukti.core.evidence.base import EvidenceRecord, EvidenceTier
from yukti.core.evidence.in_memory import InMemoryEvidenceStore
from yukti.core.evidence.segments import SegmentError, ledger_lines, spine_path
from yukti.core.policy.base import Decision
from yukti.scenarios.breakout import envelope_digest, envelope_from_dict
from yukti.serve.record import (
    ACTIVATION_KEY,
    ENVELOPE_KEY,
    INPUT_KEY,
    UnrecordableValue,
    canonical_sha256,
    input_ref,
    outcome_of,
)

EXIT_OK = 0
EXIT_MISMATCH = 1
EXIT_UNREPLAYABLE = 2


class Unreplayable(Exception):
    """The ledger cannot be replayed faithfully; the message says why."""


class _CapturingStore(InMemoryEvidenceStore):
    """The replay's own store: keeps every record it is given, in order."""

    def __init__(self) -> None:
        super().__init__()
        self.log: list[EvidenceRecord] = []

    async def write(self, record: EvidenceRecord) -> str:
        sha = await super().write(record)
        self.log.append(record)
        return sha


@dataclass
class Mismatch:
    input_evidence_sha256: str
    trace_id: str
    decision_evidence: list[str]
    recorded: list[tuple[Any, ...]]
    replayed: list[tuple[Any, ...]]


@dataclass
class ReplayReport:
    inputs: int = 0
    decisions: int = 0
    activations: int = 0
    envelopes: int = 0
    mismatches: list[Mismatch] = field(default_factory=list)
    #: spans the server was judging when it was stopped, whose outcome is not all written
    interrupted: list[str] = field(default_factory=list)
    #: evidence addresses and span ids of every recorded outcome
    known_decisions: set[str] = field(default_factory=set)

    @property
    def ok(self) -> bool:
        return not self.mismatches


def resolve_ledger(path: str | Path) -> Path:
    """A ledger file, or the single ``*ledger.jsonl`` inside a pack directory."""
    p = Path(path)
    if p.is_dir():
        found = sorted(p.glob("*ledger.jsonl"))
        if len(found) != 1:
            raise Unreplayable(
                f"{p}: expected exactly one *ledger.jsonl in the pack, found {len(found)}"
            )
        return found[0]
    if not p.is_file() and not spine_path(p).is_file():
        raise Unreplayable(f"{p}: no such ledger")
    return p


def _records(path: Path) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    try:
        for where, line in ledger_lines(path):
            if not line.strip():
                continue
            try:
                rec = json.loads(line)["record"]
            except (KeyError, ValueError) as exc:
                raise Unreplayable(f"{path}: {where}: unreadable ledger line ({exc})") from exc
            if not isinstance(rec, dict) or not isinstance(rec.get("payload"), dict):
                raise Unreplayable(f"{path}: {where}: ledger line holds no record")
            out.append(rec)
    except SegmentError as exc:
        raise Unreplayable(f"{path}: {exc}") from exc
    return out


def _is_outcome(rec: dict[str, Any]) -> bool:
    # outcomes are written by the engine at decision grade; an observation
    # record (discovery tier) holds actor-written content and never counts
    return (
        rec.get("tier") == EvidenceTier.DECISION_GRADE.value
        and input_ref(rec["payload"]) is not None
    )


class _Outcomes:
    """Outcomes per input, from a stream of records in write order."""

    def __init__(self) -> None:
        self.by_input: dict[str, list[tuple[Any, ...]]] = {}
        self.evidence: dict[str, list[str]] = {}
        # pattern records, by address: a decision's parent (bounded; the parent
        # is written immediately before its decision)
        self._patterns: OrderedDict[str, list[str]] = OrderedDict()

    def add(self, rec: dict[str, Any]) -> None:
        payload = rec["payload"]
        if isinstance(payload.get("patterns"), list) and "decision" not in payload:
            names = [str(p.get("name")) for p in payload["patterns"] if isinstance(p, dict)]
            self._patterns[str(rec.get("sha256"))] = names
            while len(self._patterns) > 100_000:
                self._patterns.popitem(last=False)
            return
        if not _is_outcome(rec):
            return
        parents = list(rec.get("parent_sha256s") or [])
        names = self._patterns.get(parents[0], []) if parents else []
        outcome = outcome_of(payload, names)
        if outcome is None:
            return
        ref = str(input_ref(payload))
        self.by_input.setdefault(ref, []).append(outcome)
        self.evidence.setdefault(ref, []).append(str(rec.get("sha256")))


def _record_doc(rec: EvidenceRecord) -> dict[str, Any]:
    return {
        "sha256": rec.sha256,
        "tier": rec.tier.value,
        "payload": rec.payload,
        "parent_sha256s": list(rec.parent_sha256s),
        "trace_id": rec.trace_id,
    }


class _Replayer:
    def __init__(self) -> None:
        from yukti.serve import api

        self.api = api
        self.state: Any = None
        self.store: _CapturingStore | None = None
        self.registered: set[str] = set()
        self.recorded = _Outcomes()
        self.replayed = _Outcomes()
        self.order: list[tuple[str, str]] = []  # (input evidence address, trace id)
        self.report = ReplayReport()

    def activate(self, rec: dict[str, Any]) -> None:
        api = self.api
        payload = rec["payload"]
        mode = str(payload[ACTIVATION_KEY])
        bundle = dict(payload.get("governance_bundle") or {})
        if bundle.get("yukti_version") != __version__:
            raise Unreplayable(
                f"ledger was written by yukti {bundle.get('yukti_version')!r}; this is "
                f"{__version__!r}: replay only under the engine version that decided"
            )
        if mode not in api.MODES:
            raise Unreplayable(f"unknown governance mode {mode!r}")
        limits = api.StateLimits(**dict(payload.get("state_limits") or {}))
        runtime = api._runtime_for_mode(mode)
        store = _CapturingStore()
        runtime.evidence = store
        state = SimpleNamespace(unbound_agent_decision=None, allow_unauthenticated_ingest=False)
        api.install_domain(state, mode, runtime, limits)
        store.max_records = None  # the replay keeps everything it writes
        running = state.governance_bundle.get("ruleset_sha256")
        if bundle.get("ruleset_sha256") != running:
            raise Unreplayable(
                f"ruleset {bundle.get('ruleset_sha256')!r} on the ledger differs from the "
                f"running engine's {running!r} for mode {mode!r}"
            )
        self.state, self.store = state, store
        self.registered = set()
        self.report.activations += 1

    def register(self, rec: dict[str, Any]) -> None:
        payload = rec["payload"]
        doc = payload.get("envelope")
        if not isinstance(doc, dict):
            raise Unreplayable(f"envelope record {rec.get('sha256')} carries no envelope")
        try:
            env = envelope_from_dict(doc)
        except Exception as exc:
            raise Unreplayable(f"envelope record {rec.get('sha256')}: unreadable ({exc})") from exc
        digest = envelope_digest(env)
        if digest != payload.get("envelope_sha256"):
            raise Unreplayable(
                f"envelope record {rec.get('sha256')}: stored envelope hashes to {digest}, "
                f"not the recorded {payload.get('envelope_sha256')}"
            )
        if self.state is None:
            raise Unreplayable("envelope registered before any governance_activated record")
        at = float(payload.get("received_at", rec.get("timestamp", 0.0)))
        doc_with_agent = {**doc, "agent": payload.get(ENVELOPE_KEY, doc.get("agent", ""))}
        with received_at(at):
            asyncio.run(
                self.api.register_envelope_doc(
                    self.state, doc_with_agent, at, declared_by=payload.get("declared_by")
                )
            )
        self.registered.add(digest)
        self.report.envelopes += 1

    def judge(self, rec: dict[str, Any]) -> None:
        payload = rec["payload"]
        doc = payload[INPUT_KEY]
        if canonical_sha256(doc) != payload.get("input_sha256"):
            raise Unreplayable(
                f"input {rec.get('sha256')} ({rec.get('trace_id')}): stored input does not "
                f"match its input_sha256 {payload.get('input_sha256')}"
            )
        if doc.get("unrecordable"):
            raise Unreplayable(
                f"input {rec.get('sha256')}: recorded as unreplayable ({doc['unrecordable']})"
            )
        if self.state is None or self.store is None:
            raise Unreplayable(
                "input recorded before any governance_activated record: this ledger "
                "predates replay recording"
            )
        state, store = self.state, self.store
        unbound = doc.get("unbound_agent_decision")
        state.unbound_agent_decision = Decision(unbound) if unbound else None
        state.allow_unauthenticated_ingest = bool(doc.get("allow_unauthenticated_ingest"))
        at = float(doc["received_at"])
        start = len(store.log)

        async def run() -> None:
            try:
                if doc.get("kind") == "simulated":
                    await self.api.judge_simulated(state, None, at, recorded=doc)
                else:
                    await self.api.judge_span(state, None, doc.get("principal"), at, recorded=doc)
            except UnrecordableValue as exc:
                raise Unreplayable(f"input {rec.get('sha256')}: {exc}") from exc

        with received_at(at):
            asyncio.run(run())
        new = store.log[start:]
        if not new or new[0].sha256 != rec.get("sha256"):
            raise Unreplayable(
                f"input {rec.get('sha256')}: re-recording it gave a different address "
                f"({new[0].sha256 if new else 'nothing'}); the input record is not canonical"
            )
        for r in new:
            self.replayed.add(_record_doc(r))
        self.order.append((str(rec.get("sha256")), str(doc["observation"]["trace_id"])))
        self.report.inputs += 1

    def check_decision(self, rec: dict[str, Any]) -> None:
        """A recorded outcome must name an input and the envelope it was judged under."""
        payload = rec["payload"]
        ctx = payload.get("policy_context")
        if not isinstance(ctx, dict) or not ctx.get("input_evidence_sha256"):
            raise Unreplayable(
                f"decision {rec.get('sha256')} ({rec.get('trace_id')}) names no recorded input: "
                "this ledger predates replay recording"
            )
        env_sha = ctx.get("envelope_sha256")
        if env_sha and ctx.get("envelope_agent") and env_sha not in self.registered:
            raise Unreplayable(
                f"decision {rec.get('sha256')}: envelope {env_sha} is not registered on the ledger"
            )
        bundle = ctx.get("governance_bundle") or {}
        if self.state is not None and bundle != self.state.governance_bundle:
            raise Unreplayable(
                f"decision {rec.get('sha256')}: judged under {bundle}, not the active "
                f"domain's {self.state.governance_bundle}"
            )
        if self.recorded_input_sha.get(str(ctx["input_evidence_sha256"])) != ctx.get(
            "input_sha256"
        ):
            raise Unreplayable(
                f"decision {rec.get('sha256')}: its input_sha256 does not match the recorded input"
            )
        self.report.decisions += 1

    def run(self, path: Path) -> ReplayReport:
        self.recorded_input_sha: dict[str, str] = {}
        # the input the server was at when it stopped: the last before a start, or before the end
        cut: set[tuple[str, str]] = set()
        for rec in _records(path):
            payload = rec["payload"]
            tier = rec.get("tier")
            if tier == EvidenceTier.DECISION_GRADE.value and ACTIVATION_KEY in payload:
                cut.update(self.order[-1:])
                self.activate(rec)
            elif tier == EvidenceTier.DECISION_GRADE.value and ENVELOPE_KEY in payload:
                self.register(rec)
            elif tier == EvidenceTier.DISCOVERY.value and INPUT_KEY in payload:
                self.recorded_input_sha[str(rec.get("sha256"))] = str(payload.get("input_sha256"))
                self.judge(rec)
            else:
                if tier == EvidenceTier.DECISION_GRADE.value and (
                    "decision" in payload
                    or "ingest_error" in payload
                    or "session_age_exceeded" in payload
                ):
                    self.check_decision(rec)
                self.recorded.add(rec)
        if self.report.inputs == 0:
            raise Unreplayable(
                f"{path.name}: no recorded ingest inputs: this ledger predates replay "
                "recording (yukti < 0.3.0) or holds no engine decisions, so there is "
                "nothing a replay could reproduce"
            )
        cut.update(self.order[-1:])
        for ref, trace_id in self.order:
            if ref in self.recorded.evidence:
                self.report.known_decisions.update(self.recorded.evidence[ref])
                self.report.known_decisions.add(trace_id)
            want = self.recorded.by_input.get(ref, [])
            got = self.replayed.by_input.get(ref, [])
            if want != got and (ref, trace_id) in cut and want == got[: len(want)]:
                # killed between writing the input and its outcome. The sender got no answer
                # and sends it again; what is written is right as far as it goes
                self.report.interrupted.append(trace_id)
            elif want != got:
                self.report.mismatches.append(
                    Mismatch(ref, trace_id, self.recorded.evidence.get(ref, []), want, got)
                )
        return self.report


def replay_ledger(path: str | Path) -> ReplayReport:
    """Replay every decision on the ledger. Raises :class:`Unreplayable`."""
    return _Replayer().run(resolve_ledger(path))


def replay_main(path: str, decision: str | None = None) -> int:
    """CLI body: print the result and return the exit code."""
    try:
        report = replay_ledger(path)
    except Unreplayable as exc:
        print(f"UNREPLAYABLE: {exc}")
        return EXIT_UNREPLAYABLE
    mismatches = report.mismatches
    if decision is not None:
        if decision not in report.known_decisions:
            print(f"UNREPLAYABLE: decision {decision!r} is not on this ledger")
            return EXIT_UNREPLAYABLE
        mismatches = [
            m for m in mismatches if decision in m.decision_evidence or decision == m.trace_id
        ]
    for m in mismatches:
        print(
            f"MISMATCH {m.trace_id} (input {m.input_evidence_sha256[:16]}, "
            f"decision records {', '.join(e[:16] for e in m.decision_evidence) or 'none'}):\n"
            f"  recorded: {m.recorded}\n  replayed: {m.replayed}"
        )
    if mismatches:
        print(f"{len(mismatches)} of {report.inputs} replayed inputs differ")
        return EXIT_MISMATCH
    for trace_id in report.interrupted:
        print(f"INTERRUPTED {trace_id}: the server stopped before it had written the whole outcome")
    scope = f"decision {decision}" if decision is not None else f"{report.decisions} decisions"
    print(
        f"REPRODUCED: {scope} from {report.inputs} inputs "
        f"({report.activations} activations, {report.envelopes} envelopes) under yukti {__version__}"
    )
    return EXIT_OK

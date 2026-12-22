"""Enforcement instructions to a relay, and its acknowledgements (ADR-0002 part 2, Y1).

Yukti blocks nothing itself. When it decides DENY on a span a trusted relay (a gateway)
forwarded, it asks that gateway to contain the agent: one instruction naming the agent
and the target, in the shape fixed by ``reference-stack/docs/gateway-interface.md``
section 3. The gateway applies it, then acknowledges it once.

How the parts fit:

- :func:`build_instruction` is pure: the same decision always gives the same
  instruction, and its id is derived from the decision record's hash. The judging path
  writes it to the evidence ledger before anything is sent, so ``yukti replay``
  reproduces it and never sends it.
- :class:`Outbox` keeps every instruction and what happened to it in a small
  append-only file beside the ledger (fsynced per event), so a pending instruction
  survives a restart even after the bounded in-memory window has moved on.
- :class:`Enforcer` delivers pending instructions off the ingest path, retries
  network errors and 5xx with backoff capped at 60 s, records a refusal (any 4xx) once
  without retrying, and records ``enforcement_unconfirmed`` when no acknowledgement
  arrives in time. Acknowledgements arrive at ``POST /v1/enforcement/acks``
  (:meth:`Enforcer.acknowledge`).
- A block ends at ``expires_at`` or at an operator's lift (``POST
  /v1/enforcement/lifts``, :meth:`Enforcer.lift`), so blocks do not accumulate. While
  it stands, the gateway's own log is listed for the pair's calls, so a call the
  gateway never copied to Yukti is still checked. A block that is over and checked is
  recorded as settled and leaves the outbox (ADR-0002 stage 4).
"""

from __future__ import annotations

import asyncio
import dataclasses
import hashlib
import json
import logging
import os
import re
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx

from yukti.core.identity import normalize_principal
from yukti.serve.gateway_log import LogLister, LogReader, parse_ts

logger = logging.getLogger(__name__)

#: The instruction shape version (gateway-interface section 3; 0.3 adds ``expires_at``
#: and the lift).
INSTRUCTION_VERSION = "0.3"
#: acknowledgement versions accepted from a gateway
ACK_VERSIONS = ("0.2", "0.3")
INSTRUCTION_KEY = "enforcement_instruction"
DELIVERY_KEY = "enforcement_delivery"
ACK_KEY = "enforcement_ack"
ACK_CONFLICT_KEY = "enforcement_ack_conflict"
UNCONFIRMED_KEY = "enforcement_unconfirmed"
VERIFIED_KEY = "enforcement_verified"
HELD_KEY = "enforcement_held"
BYPASSED_KEY = "enforcement_bypassed"
LIFTED_KEY = "enforcement_lifted"
LIFT_DELIVERY_KEY = "enforcement_lift_delivery"
SETTLED_KEY = "enforcement_settled"
#: Attempts to read a log line before it is recorded as unreadable.
MAX_READ_ATTEMPTS = 5
#: Later calls waiting for their log line to be checked, across all instructions.
MAX_FOLLOWUPS = 10_000

_TARGETS_ENV = "YUKTI_INSTRUCTION_TARGETS"
_TOKEN_ENV_PREFIX = "YUKTI_INSTRUCTION_TOKEN_"
_ACK_TIMEOUT_ENV = "YUKTI_ACK_TIMEOUT_SECONDS"
_OUTBOX_ENV = "YUKTI_OUTBOX_PATH"
_BLOCK_ENV = "YUKTI_BLOCK_SECONDS"
_CONCURRENCY_ENV = "YUKTI_ENFORCEMENT_CONCURRENCY"
#: how long a block lasts unless lifted earlier (ADR-0002 stage 4a)
DEFAULT_BLOCK_SECONDS = 900
MIN_BLOCK_SECONDS = 60
MAX_BLOCK_SECONDS = 86_400
#: instructions worked on at once (deliveries, lifts, log reads and listings)
DEFAULT_CONCURRENCY = 16
#: how often the gateway's log is listed for a live block's calls
LIST_INTERVAL_SECONDS = 30.0
#: after a block ends, its calls are listed once more after this long, so a call made
#: just before the end whose line was still being written is not missed
LIST_GRACE_SECONDS = 30.0
#: a copy of a call arriving this long after its block ended is not queued: the final
#: listing has covered the window already
OBSERVE_GRACE_SECONDS = LIST_GRACE_SECONDS + 90.0
DEFAULT_ACK_TIMEOUT = 60.0
MAX_BACKOFF = 60.0
#: Standing instructions remembered per domain, so repeated DENYs on one (agent,
#: target) pair do not issue an instruction each. Bounded, oldest first out; reset
#: with the domain, so a replay sees the same set.
MAX_INSTRUCTED_PAIRS = 4096
#: later calls queued for checking behind one instruction; beyond it they are
#: recorded as not checked (``enforcement_unconfirmed``), never dropped silently
MAX_FOLLOWUPS_PER_INSTRUCTION = 1000
#: log objects already checked per instruction, so a resent copy is not checked twice
MAX_DONE_PER_INSTRUCTION = 4096
#: a listing asks only for objects written since the previous successful listing,
#: less this margin (clock skew between Yukti and the log store, slow writes)
LIST_OVERLAP_SECONDS = 120.0
#: later calls one instruction checks per pass, so one busy block does not hold a
#: worker slot for minutes while other instructions wait
MAX_CHECKS_PER_PASS = 64
#: settled instruction ids remembered, so a lift or ack naming one is answered as ended
#: (409), not unknown
MAX_RETIRED = 4096
#: how much later than Yukti's own delivery time the gateway's ``applied_at`` may be
#: before it is recorded as a finding (clock skew between the two hosts)
APPLIED_SKEW_SECONDS = 5.0


class EnforcementConfigError(ValueError):
    """The instruction configuration is malformed; the server refuses to start."""


@dataclass(frozen=True)
class InstructionTarget:
    relay: str
    url: str
    token: str

    def __repr__(self) -> str:  # never print the credential
        return f"InstructionTarget(relay={self.relay!r}, url={self.url!r})"


def token_env_name(relay: str) -> str:
    """``YUKTI_INSTRUCTION_TOKEN_<RELAY>``: the relay name upper-cased, other characters as ``_``."""
    return _TOKEN_ENV_PREFIX + re.sub(r"[^A-Z0-9]", "_", relay.upper())


def parse_instruction_targets(
    raw: str, env: Mapping[str, str], relays: Mapping[str, frozenset[str]]
) -> dict[str, InstructionTarget]:
    """Parse ``YUKTI_INSTRUCTION_TARGETS`` (``relay=http://host:port,...``).

    Each relay must be a configured relay (``YUKTI_RELAYS``) and must have its
    credential in ``YUKTI_INSTRUCTION_TOKEN_<RELAY>``. Anything else stops startup."""
    out: dict[str, InstructionTarget] = {}
    for entry in raw.split(","):
        if not entry.strip():
            continue
        relay, sep, url = entry.strip().partition("=")
        name = normalize_principal(relay)
        url = url.strip().rstrip("/")
        if not sep or not name or not re.fullmatch(r"https?://[^\s/]+(/[^\s]*)?", url):
            raise EnforcementConfigError(
                f"instruction target {entry.strip()!r} is not 'relay=http(s)://host[:port]'"
            )
        if name in out:
            raise EnforcementConfigError(f"instruction target for {name!r} is listed twice")
        if name not in relays:
            raise EnforcementConfigError(
                f"instruction target {name!r} is not a configured relay (YUKTI_RELAYS); "
                "Yukti instructs only a relay it trusts to vouch for agents"
            )
        token = env.get(token_env_name(name), "").strip()
        if not token:
            raise EnforcementConfigError(
                f"instruction target {name!r} has no credential in {token_env_name(name)}"
            )
        out[name] = InstructionTarget(name, url, token)
    return out


def ack_timeout_from_env(env: Mapping[str, str]) -> float:
    raw = env.get(_ACK_TIMEOUT_ENV, "").strip()
    if not raw:
        return DEFAULT_ACK_TIMEOUT
    try:
        value = float(raw)
    except ValueError as exc:
        raise EnforcementConfigError(f"{_ACK_TIMEOUT_ENV}={raw!r} is not a number") from exc
    if value <= 0:
        raise EnforcementConfigError(f"{_ACK_TIMEOUT_ENV} must be positive")
    return value


def _int_from_env(env: Mapping[str, str], name: str, default: int, lo: int, hi: int) -> int:
    raw = env.get(name, "").strip()
    if not raw:
        return default
    try:
        value = int(raw)
    except ValueError as exc:
        raise EnforcementConfigError(f"{name}={raw!r} is not a whole number") from exc
    if not lo <= value <= hi:
        raise EnforcementConfigError(f"{name} must be between {lo} and {hi}, got {value}")
    return value


def block_seconds_from_env(env: Mapping[str, str]) -> int:
    """``YUKTI_BLOCK_SECONDS``: how long a block lasts (default 900, 60 to 86,400)."""
    return _int_from_env(env, _BLOCK_ENV, DEFAULT_BLOCK_SECONDS, MIN_BLOCK_SECONDS, MAX_BLOCK_SECONDS)


def concurrency_from_env(env: Mapping[str, str]) -> int:
    """``YUKTI_ENFORCEMENT_CONCURRENCY``: instructions worked on at once (default 16)."""
    return _int_from_env(env, _CONCURRENCY_ENV, DEFAULT_CONCURRENCY, 1, 256)


def principal_segment(principal: Any) -> str:
    """The agent's folder in the gateway's log key (gateway-interface v0.3)."""
    if principal is None:
        return "_none"
    s = str(principal)
    return s if re.fullmatch(r"[a-z0-9][a-z0-9._-]{0,63}", s) else "_other"


def target_id(target: Any) -> str:
    """The target's folder in the gateway's log key: 16 hex of SHA-256 of the lowercased
    target (gateway-interface v0.3)."""
    if not target:
        return "_none"
    return hashlib.sha256(str(target).lower().encode()).hexdigest()[:16]


def default_outbox_path(env: Mapping[str, str]) -> Path | None:
    """Beside the durable ledger; ``None`` (in memory only) when there is none."""
    if explicit := env.get(_OUTBOX_ENV, "").strip():
        return Path(explicit)
    if ledger := env.get("YUKTI_EVIDENCE_PATH", "").strip():
        p = Path(ledger)
        return p.with_name(f"{p.stem}.enforcement-outbox.jsonl")
    if directory := env.get("YUKTI_EVIDENCE_DIR", "").strip():
        return Path(directory) / "enforcement-outbox.jsonl"
    return None


def rfc3339(t: float) -> str:
    return datetime.fromtimestamp(t, tz=UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def instruction_target(payload: Mapping[str, Any]) -> str:
    """What the instruction blocks: the egress destination, else the call's target."""
    action = str(payload.get("action", ""))
    value = payload.get("destination") if action == "network_egress" else payload.get("target")
    if not value:
        value = payload.get("destination") or payload.get("target")
    return str(value or "").strip().lower()


def build_instruction(
    *,
    decision_sha: str,
    payload: Mapping[str, Any],
    principal: str,
    at: float,
    patterns: list[str],
    block_seconds: int | None = DEFAULT_BLOCK_SECONDS,
) -> dict[str, Any] | None:
    """The instruction for one DENY on a relayed span, or ``None`` when the span lacks
    what the gateway needs (a span id and a target). Deterministic: ``expires_at`` is
    ``issued_at`` plus ``block_seconds``, both recorded, so replay needs no clock."""
    span_id = str(payload.get("span_id") or "").strip()
    target = instruction_target(payload)
    if not span_id or not target:
        return None
    instr: dict[str, Any] = {
        "v": INSTRUCTION_VERSION,
        "instruction_id": f"yk-{decision_sha[:32]}",
        "span_id": span_id,
        "principal": principal,
        "target": target,
        "issued_at": rfc3339(at),
        "reason": "yukti DENY: " + (", ".join(patterns) if patterns else "policy"),
    }
    if block_seconds is not None:
        instr["expires_at"] = rfc3339(at + block_seconds)
    log_object = payload.get("gateway.log_object")
    if isinstance(log_object, str) and log_object:
        instr["log_object"] = log_object
    return instr


# ── the outbox ────────────────────────────────────────────────────────────────


@dataclass
class Pending:
    instruction: dict[str, Any]
    relay: str
    region: str | None
    trace_id: str
    instruction_sha: str
    issued_epoch: float
    delivered: bool = False
    refused: bool = False
    acked: bool = False
    unconfirmed: bool = False
    attempts: int = 0
    next_try: float = 0.0
    conflicts: tuple[str, ...] = ()
    delivered_at: str | None = None
    applied_at: str | None = None
    verified: bool = False
    verify_attempts: int = 0
    verify_next: float = 0.0
    held_recorded: bool = False
    overflow: bool = False
    overflow_recorded: bool = False
    #: an operator lifted the block early (stage 4b)
    lifted_at: str | None = None
    lift_reason: str | None = None
    lift_delivered: bool = False
    lift_refused: bool = False
    lift_attempts: int = 0
    lift_next: float = 0.0
    #: the gateway's log is listed for this pair's calls (stage 4e)
    list_next: float = 0.0
    listed_final: bool = False
    #: when the last listing that queued every key it found began (epoch seconds);
    #: the next listing asks only for objects written since then, less the overlap
    listed_at: float | None = None
    settled: bool = False
    #: later calls never checked because the block never took effect at the gateway
    unchecked: int = 0
    #: log objects a finding was already recorded for (bypass or mismatch), so a call
    #: checked again is not reported twice (bounded)
    reported: tuple[str, ...] = ()
    #: log objects already checked, oldest first (bounded)
    done: dict[str, None] = field(default_factory=dict)
    #: later calls on the same agent and target, by log object: {trace_id, attempts, next}
    followups: dict[str, dict[str, Any]] = field(default_factory=dict)

    @property
    def iid(self) -> str:
        return str(self.instruction["instruction_id"])

    def ends_at(self) -> datetime | None:
        """When the block stops: the earlier of ``expires_at`` and an early lift.
        ``None`` for an instruction with neither (a v0.2 instruction)."""
        times = [t for raw in (self.instruction.get("expires_at"), self.lifted_at)
                 for t in [parse_ts(raw)] if t is not None]
        return min(times) if times else None

    def ended(self, now: float) -> bool:
        end = self.ends_at()
        return end is not None and now >= end.timestamp()

    def in_force(self, now: float) -> bool:
        """Standing for its pair: not refused, not lifted, not expired."""
        return not self.refused and not self.ended(now)


class Outbox:
    """Append-only record of instructions and their fate. One JSON event per line,
    fsynced; replayed at startup to rebuild the pending set."""

    def __init__(self, path: Path | None) -> None:
        self.path = path
        self.by_id: dict[str, Pending] = {}
        #: (agent, target) -> the instruction standing for that pair (a refused one
        #: gives way to the next instruction issued for the pair)
        self.by_pair: dict[tuple[str, str], str] = {}
        #: every unsettled instruction per pair, oldest first, so a late copy of a call
        #: made during an earlier block is judged by that block
        self.history: dict[tuple[str, str], list[str]] = {}
        self.retired: dict[str, None] = {}
        if path is not None and path.exists():
            with path.open() as fh:
                for line in fh:
                    if line.strip():
                        try:
                            self._apply(json.loads(line))
                        except ValueError:
                            continue  # a line cut by a crash mid-write is ignored

    def _apply(self, ev: dict[str, Any]) -> None:
        kind = ev.get("event")
        if kind == "issued":
            p = Pending(
                instruction=dict(ev["instruction"]),
                relay=str(ev["relay"]),
                region=ev.get("region"),
                trace_id=str(ev.get("trace_id", "")),
                instruction_sha=str(ev.get("instruction_sha", "")),
                issued_epoch=float(ev["issued_epoch"]),
            )
            self.by_id.setdefault(p.iid, p)
            self._index(self.by_id[p.iid])
            return
        if kind == "retired":
            self._retire(str(ev.get("instruction_id")))
            return
        if kind == "snapshot":
            p = Pending(**{k: v for k, v in ev["pending"].items()
                           if k not in ("followups", "done", "conflicts", "reported")})
            p.followups = {k: dict(v) for k, v in ev["pending"].get("followups", {}).items()}
            p.done = dict.fromkeys(ev["pending"].get("done", []))
            p.conflicts = tuple(ev["pending"].get("conflicts", []))
            p.reported = tuple(ev["pending"].get("reported", []))
            self.by_id[p.iid] = p
            self._index(p)
            return
        p0 = self.by_id.get(str(ev.get("instruction_id", "")))
        if p0 is None:
            return
        if kind == "delivered":
            p0.delivered = True
            p0.delivered_at = ev.get("at")
        elif kind == "refused":
            p0.refused = True
        elif kind == "held":
            p0.held_recorded = True
        elif kind == "attempt":
            p0.attempts += 1
            p0.next_try = float(ev.get("next_try", 0.0))
        elif kind == "acked":
            p0.acked = True
            p0.applied_at = ev.get("applied_at")
        elif kind == "verify_attempt":
            p0.verify_attempts += 1
            p0.verify_next = float(ev.get("next", 0.0))
        elif kind == "verified":
            p0.verified = True
        elif kind == "followup":
            queued = p0.followups.setdefault(
                str(ev["log_object"]),
                {"trace_id": str(ev.get("trace_id", "")), "attempts": 0, "next": 0.0},
            )
            if ev.get("listed"):
                queued["listed"] = True
        elif kind == "followup_attempt":
            f = p0.followups.get(str(ev.get("log_object")))
            if f is not None:
                f["attempts"] += 1
                f["next"] = float(ev.get("next", 0.0))
        elif kind == "followup_done":
            lo = str(ev.get("log_object"))
            p0.followups.pop(lo, None)
            if ev.get("unchecked"):
                p0.unchecked += 1
            else:
                p0.done[lo] = None
                while len(p0.done) > MAX_DONE_PER_INSTRUCTION:
                    del p0.done[next(iter(p0.done))]
            if ev.get("reported") and lo not in p0.reported:
                p0.reported = (*p0.reported, lo)[-MAX_DONE_PER_INSTRUCTION:]
            if ev.get("held"):
                p0.held_recorded = True
        elif kind == "followup_overflow":
            p0.overflow = True
        elif kind == "overflow_recorded":
            p0.overflow_recorded = True
        elif kind == "unconfirmed":
            p0.unconfirmed = True
        elif kind == "conflict":
            p0.conflicts = (*p0.conflicts, str(ev.get("log_object")))
        elif kind == "lifted":
            if not p0.lifted_at:
                p0.lifted_at, p0.lift_reason = ev.get("at"), ev.get("reason")
        elif kind == "lift_delivered":
            p0.lift_delivered = True
        elif kind == "lift_refused":
            p0.lift_refused = True
        elif kind == "lift_attempt":
            p0.lift_attempts += 1
            p0.lift_next = float(ev.get("next", 0.0))
        elif kind == "listed":
            p0.list_next = float(ev.get("next", 0.0))
            if ev.get("at") is not None:
                p0.listed_at = float(ev["at"])
        elif kind == "listed_final":
            p0.listed_final = True
        elif kind == "settled":
            p0.settled = True

    def _retire(self, iid: str) -> None:
        self.retired[iid] = None
        while len(self.retired) > MAX_RETIRED:
            del self.retired[next(iter(self.retired))]

    def pair_of(self, p: Pending) -> tuple[str, str]:
        return (normalize_principal(p.instruction["principal"]), str(p.instruction["target"]))

    def _index(self, p: Pending) -> None:
        """The pair points at its newest instruction unless an older one still stands
        at the newer one's issue time (a resend of the same decision)."""
        pair = self.pair_of(p)
        ids = self.history.setdefault(pair, [])
        if p.iid not in ids:
            ids.append(p.iid)
        current = self.by_id.get(self.by_pair.get(pair, ""))
        if current is None or current is p or not current.in_force(p.issued_epoch):
            self.by_pair[pair] = p.iid

    def standing(self, agent: str, target: str, at: float) -> str | None:
        """The instruction standing for (agent, target) at ``at``: issued, not refused,
        not lifted and not expired. After a block ends the pair has none, so the next
        DENY issues a new one."""
        p = self.by_id.get(self.by_pair.get((normalize_principal(agent), target), ""))
        return p.iid if p is not None and p.in_force(at) else None

    def current(self, agent: str, target: str) -> Pending | None:
        """The pair's newest instruction, standing or not."""
        return self.by_id.get(self.by_pair.get((normalize_principal(agent), target), ""))

    def compact(self) -> None:
        """Rewrite the file as one snapshot line per instruction that is not settled
        (at startup and from time to time), so the file holds only live blocks. A
        settled instruction has its end recorded on the ledger (``enforcement_settled``),
        which startup recovery reads, so it is not re-issued."""
        for iid in [i for i, p in self.by_id.items() if p.settled]:
            p = self.by_id.pop(iid)
            pair = self.pair_of(p)
            if self.by_pair.get(pair) == iid:
                del self.by_pair[pair]
            ids = [i for i in self.history.get(pair, []) if i != iid]
            if ids:
                self.history[pair] = ids
            else:
                self.history.pop(pair, None)
            self._retire(iid)
        if self.path is None or not self.path.exists():
            return
        tmp = self.path.with_name(self.path.name + ".compact")
        with tmp.open("w") as fh:
            for iid in self.retired:
                fh.write(json.dumps({"event": "retired", "instruction_id": iid}) + "\n")
            for p in self.by_id.values():
                doc = dataclasses.asdict(p)
                doc["done"] = list(p.done)
                doc["conflicts"] = list(p.conflicts)
                doc["reported"] = list(p.reported)
                fh.write(json.dumps({"event": "snapshot", "pending": doc}, sort_keys=True) + "\n")
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, self.path)
        dir_fd = os.open(self.path.parent, os.O_RDONLY)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)

    def append(self, ev: dict[str, Any]) -> None:
        if self.path is not None:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            with self.path.open("a") as fh:
                fh.write(json.dumps(ev, sort_keys=True) + "\n")
                fh.flush()
                os.fsync(fh.fileno())
        self._apply(ev)


# ── delivery and acknowledgement ─────────────────────────────────────────────

#: ``(url, token, instruction) -> HTTP status, or None for a network failure``
Sender = Callable[[str, str, dict[str, Any]], Awaitable[int | None]]
#: ``(region, trace_id, payload, parents) -> evidence address``; also routes to a human
Recorder = Callable[[str | None, str, dict[str, Any], list[str], str | None], Awaitable[str]]


async def _post(url: str, token: str, body: dict[str, Any]) -> int | None:
    try:
        async with httpx.AsyncClient(timeout=5.0) as client:
            r = await client.post(url, json=body, headers={"Authorization": f"Bearer {token}"})
            return r.status_code
    except httpx.HTTPError:
        return None


async def http_sender(url: str, token: str, instruction: dict[str, Any]) -> int | None:
    return await _post(f"{url}/v1/instructions", token, instruction)


async def http_lift_sender(url: str, token: str, lift: dict[str, Any]) -> int | None:
    return await _post(f"{url}/v1/enforcement/lifts", token, lift)


class AckError(Exception):
    def __init__(self, status: int, detail: str) -> None:
        super().__init__(detail)
        self.status = status
        self.detail = detail


class Enforcer:
    def __init__(
        self,
        *,
        targets: Mapping[str, InstructionTarget],
        outbox: Outbox,
        clock: Callable[[], float],
        record: Recorder,
        sender: Sender = http_sender,
        ack_timeout: float = DEFAULT_ACK_TIMEOUT,
        log_readers: Mapping[str, LogReader] | None = None,
        log_listers: Mapping[str, LogLister] | None = None,
        lift_sender: Sender = http_lift_sender,
        block_seconds: int = DEFAULT_BLOCK_SECONDS,
        concurrency: int = DEFAULT_CONCURRENCY,
    ) -> None:
        self.targets = dict(targets)
        self.log_readers = dict(log_readers or {})
        self.log_listers = dict(log_listers or {})
        self.lift_sender = lift_sender
        self.block_seconds = block_seconds
        self.concurrency = concurrency
        self.outbox = outbox
        self.clock = clock
        self.record = record
        self.sender = sender
        self.ack_timeout = ack_timeout
        self._lock = asyncio.Lock()
        #: one task per instruction with work under way (``step(wait=False)``)
        self._tasks: dict[str, asyncio.Task[None]] = {}
        self._gate: asyncio.Semaphore | None = None

    def issue(
        self, instruction: dict[str, Any], relay: str, region: str | None, trace_id: str,
        instruction_sha: str, at: float,
    ) -> None:
        """Queue an instruction that is already on the ledger. Idempotent by id."""
        if str(instruction["instruction_id"]) in self.outbox.by_id:
            return
        self.outbox.append({
            "event": "issued", "instruction": instruction, "relay": relay, "region": region,
            "trace_id": trace_id, "instruction_sha": instruction_sha, "issued_epoch": at,
        })

    def recover(self, records: list[Any], region: str | None) -> int:
        """Re-queue instructions that reached the ledger but not the outbox.

        The judging path writes the instruction record, then the outbox event; a crash
        between the two, or a lost outbox file, would leave an instruction that is never
        sent or checked. At startup the store's recent window (the records it reloaded)
        is read for instruction records the outbox does not hold, and for what the
        ledger already says happened to each (delivery with its time, refusal, ack with
        its ``applied_at``, the trigger check, a timeout, a held block), so a recovered
        instruction is neither sent nor flagged twice and its later calls are still
        checked. Later calls queued but not yet checked when the outbox was lost are
        queued again from their relayed inputs on the ledger. An instruction whose end
        is recorded (``enforcement_settled``) is not re-issued. Returns how many were
        re-queued. Older than the window is a documented limit."""
        events: dict[str, list[dict[str, Any]]] = {}
        found: list[Any] = []
        inputs: list[Any] = []
        for rec in records:
            payload = rec.payload
            if isinstance(payload.get(INSTRUCTION_KEY), dict):
                found.append(rec)
                continue
            doc = payload.get("ingest_input")
            if isinstance(doc, dict) and doc.get("relay_instructs"):
                inputs.append(rec)
                continue
            for key in (DELIVERY_KEY, ACK_KEY, VERIFIED_KEY, UNCONFIRMED_KEY, HELD_KEY,
                        BYPASSED_KEY, LIFTED_KEY, LIFT_DELIVERY_KEY, SETTLED_KEY):
                body = payload.get(key)
                if isinstance(body, dict) and body.get("instruction_id"):
                    events.setdefault(str(body["instruction_id"]), []).append(
                        {"key": key, "body": body, "at": rfc3339(float(rec.timestamp))})
        count = 0
        for rec in found:
            instr = rec.payload[INSTRUCTION_KEY]
            iid = str(instr.get("instruction_id"))
            relay = normalize_principal(str(rec.payload.get("relay", "")))
            if iid in self.outbox.by_id or relay not in self.targets:
                continue
            if any(e["key"] == SETTLED_KEY for e in events.get(iid, [])):
                # its end is on the ledger: nothing left to send or check; remembered as
                # retired so a lift or ack naming it is answered 409, not 404
                self.outbox._retire(iid)
                continue
            self.issue(instr, relay, region, rec.trace_id, rec.sha256, float(rec.timestamp))
            trigger = instr.get("log_object")
            checked = {str(e["body"].get("log_object")) for e in events.get(iid, [])
                       if e["key"] in (VERIFIED_KEY, UNCONFIRMED_KEY, HELD_KEY, BYPASSED_KEY)}
            checked |= {str(e["body"].get("trigger_log_object")) for e in events.get(iid, [])
                        if e["key"] == VERIFIED_KEY}
            for e in events.get(iid, []):
                key, body = e["key"], e["body"]
                if key == DELIVERY_KEY and body.get("outcome") == "delivered":
                    self.outbox.append({"event": "delivered", "instruction_id": iid,
                                        "status": body.get("status"), "at": e["at"]})
                elif key == DELIVERY_KEY and body.get("outcome") == "instruction_refused":
                    self.outbox.append({"event": "refused", "instruction_id": iid,
                                        "status": body.get("status")})
                elif key == ACK_KEY:
                    self.outbox.append({"event": "acked", "instruction_id": iid,
                                        "applied_at": body.get("applied_at")})
                elif key == VERIFIED_KEY and body.get("trigger_log_object") == trigger:
                    self.outbox.append({"event": "verified", "instruction_id": iid})
                elif key == UNCONFIRMED_KEY and "waited_seconds" in body:
                    self.outbox.append({"event": "unconfirmed", "instruction_id": iid})
                elif key == UNCONFIRMED_KEY and body.get("log_object") == trigger:
                    self.outbox.append({"event": "verified", "instruction_id": iid})
                elif key == HELD_KEY:
                    self.outbox.append({"event": "held", "instruction_id": iid})
                elif key == LIFTED_KEY:
                    self.outbox.append({"event": "lifted", "instruction_id": iid,
                                        "at": body.get("lifted_at"), "reason": body.get("reason")})
                elif key == LIFT_DELIVERY_KEY and body.get("outcome") == "delivered":
                    self.outbox.append({"event": "lift_delivered", "instruction_id": iid})
                elif key == LIFT_DELIVERY_KEY:
                    self.outbox.append({"event": "lift_refused", "instruction_id": iid})
            # later calls queued but not yet checked lived only in the lost outbox; each
            # is on the ledger as a relayed input, so they are queued again from there
            for inp in inputs:
                if float(inp.timestamp) < float(rec.timestamp):
                    continue
                doc = inp.payload["ingest_input"]
                obs = doc.get("observation") or {}
                body = obs.get("payload") or {}
                log_object = body.get("gateway.log_object")
                if (not isinstance(log_object, str) or log_object == trigger
                        or log_object in checked
                        or normalize_principal(str(doc.get("principal", ""))) != relay
                        or normalize_principal(str(body.get("authenticated_principal", "")))
                        != normalize_principal(str(instr.get("principal")))
                        or instruction_target(body) != instr.get("target")):
                    continue
                self.outbox.append({"event": "followup", "instruction_id": iid,
                                    "log_object": log_object, "trace_id": str(obs.get("trace_id", ""))})
            count += 1
        return count

    async def step(self, wait: bool = True) -> None:
        """One pass: deliver what is due, check the gateway's log, flag what waited too
        long for an ack, and settle blocks that are over.

        Each instruction's work runs as its own task, up to ``concurrency`` at once. With
        ``wait`` (tests, one-shot use) the pass waits for every task. The running loop
        passes ``wait=False``: a task still busy from an earlier pass is left running and
        the pass goes on, so a slow gateway or log store delays only its own
        instructions, never one issued later for another pair. Each task checks at most
        ``MAX_CHECKS_PER_PASS`` later calls, then gives its slot back. Every state
        change is made under the lock."""
        if self._gate is None:
            self._gate = asyncio.Semaphore(self.concurrency)
        gate = self._gate
        roots: dict[str, tuple[list[str], str | None]] = {}

        async def work(p: Pending) -> None:
            async with gate:
                try:
                    await self._deliver(p)
                    await self._deliver_lift(p)
                    await self._verify_trigger(p)
                    await self._list_calls(p, roots)
                    for log_object in list(p.followups)[:MAX_CHECKS_PER_PASS]:
                        await self._check_followup(p, log_object)
                    await self._record_overflow(p)
                except Exception:  # one instruction's failure must not stop the others
                    logger.exception("enforcement step failed for %s; retrying next pass", p.iid)

        def spawn() -> None:
            for p in list(self.outbox.by_id.values()):
                if not p.settled and p.iid not in self._tasks:
                    self._tasks[p.iid] = asyncio.ensure_future(work(p))

        for iid in [i for i, t in self._tasks.items() if t.done()]:
            del self._tasks[iid]
        if wait:
            spawn()
            await asyncio.gather(*self._tasks.values())
            self._tasks.clear()
        # settle before starting this pass's tasks: a block is judged over only when no
        # task of its own is running (a task started this pass has not run yet)
        await self._settle_pass()
        if not wait:
            spawn()

    async def _settle_pass(self) -> None:
        async with self._lock:
            now = float(self.clock())
            for p in list(self.outbox.by_id.values()):
                if (not (p.acked or p.unconfirmed or p.refused or p.lifted_at)
                        and now - p.issued_epoch >= self.ack_timeout):
                    await self._record(p, UNCONFIRMED_KEY, {
                        "instruction_id": p.iid, "issued_at": p.instruction["issued_at"],
                        "delivered": p.delivered, "waited_seconds": round(now - p.issued_epoch, 3),
                        "reason": "no acknowledgement from the gateway within the timeout",
                    }, route="no acknowledgement within the timeout: containment unconfirmed")
                    self.outbox.append({"event": "unconfirmed", "instruction_id": p.iid})
            settled = 0
            for p in list(self.outbox.by_id.values()):
                busy = p.iid in self._tasks and not self._tasks[p.iid].done()
                if not p.settled and not busy and self._is_over(p, now):
                    end = p.ends_at()
                    await self._record(p, SETTLED_KEY, {
                        "instruction_id": p.iid,
                        "ended": "refused" if p.refused else "lifted" if p.lifted_at else "expired",
                        "ended_at": rfc3339(end.timestamp()) if end else None,
                        "calls_checked": len(p.done),
                        "calls_not_checked": p.unchecked,
                    })
                    self.outbox.append({"event": "settled", "instruction_id": p.iid})
                    settled += 1
            if settled:
                self.outbox.compact()

    def _sent_or_applied(self, p: Pending) -> bool:
        """The gateway may hold the instruction: Yukti saw it delivered, the gateway
        acknowledged it, or a send was attempted (its answer may have been lost)."""
        return p.delivered or p.acked or p.attempts > 0

    def _lift_owed(self, p: Pending, now: float) -> bool:
        """A lift still has to reach the gateway: lifted, the gateway may hold the
        block, no answer yet, and the block has not expired on its own anyway."""
        exp = parse_ts(p.instruction.get("expires_at"))
        return (bool(p.lifted_at) and self._sent_or_applied(p)
                and not (p.lift_delivered or p.lift_refused)
                and (exp is None or now < exp.timestamp()))

    def _is_over(self, p: Pending, now: float) -> bool:
        """Nothing is left to send or check: refused, or ended with its last listing
        done, no call waiting, the trigger checked (or never acknowledged), and any lift
        delivered or refused."""
        if p.refused:
            return True
        if not p.ended(now) or p.followups:
            return False
        if self._lift_owed(p, now):
            return False
        if p.acked and not p.verified:
            return False
        if not (p.acked or p.unconfirmed or p.lifted_at):
            return False
        listing = p.relay in self.log_listers and _in_force(p) is not None
        return p.listed_final or not listing

    async def _deliver(self, p: Pending) -> None:
        now = float(self.clock())
        if p.delivered or p.refused or p.ended(now) or now < p.next_try:
            return  # a block that ended before it could be delivered is not sent
        target = self.targets.get(p.relay)
        if target is None:
            return  # configuration changed since it was issued; it stays pending
        status = await self.sender(target.url, target.token, p.instruction)
        async with self._lock:
            if p.delivered or p.refused:
                return
            if status in (200, 201):
                await self._record(p, DELIVERY_KEY, {
                    "instruction_id": p.iid, "outcome": "delivered", "status": status,
                    "duplicate": status == 200,
                })
                self.outbox.append({"event": "delivered", "instruction_id": p.iid, "status": status,
                                    "at": rfc3339(float(self.clock()))})
            elif status is not None and 400 <= status < 500:
                await self._record(p, DELIVERY_KEY, {
                    "instruction_id": p.iid, "outcome": "instruction_refused", "status": status,
                }, route=f"the gateway refused the instruction (HTTP {status}): not contained")
                self.outbox.append({"event": "refused", "instruction_id": p.iid, "status": status})
            else:
                wait = min(MAX_BACKOFF, 2.0 ** min(p.attempts, 6))
                self.outbox.append({
                    "event": "attempt", "instruction_id": p.iid, "status": status,
                    "next_try": float(self.clock()) + wait,
                })

    async def _deliver_lift(self, p: Pending) -> None:
        """Send an operator's early lift to the gateway (stage 4b). Sent whenever the
        gateway may hold the block: delivered, acknowledged, or a send attempted whose
        answer was lost. Network errors and 5xx are retried until the block would have
        expired anyway; a 4xx is recorded once and routed to a human, except a 404 for
        an instruction the gateway never confirmed holding (nothing to lift there)."""
        now = float(self.clock())
        if not p.lifted_at or p.lift_delivered or p.lift_refused or now < p.lift_next:
            return
        if not self._lift_owed(p, now):
            exp = parse_ts(p.instruction.get("expires_at"))
            if self._sent_or_applied(p) and exp is not None and now >= exp.timestamp():
                async with self._lock:
                    if p.lift_delivered or p.lift_refused:
                        return
                    await self._record(p, LIFT_DELIVERY_KEY, {
                        "instruction_id": p.iid, "outcome": "not_delivered_before_expiry",
                        "attempts": p.lift_attempts,
                    }, route="the lift never reached the gateway: the block applied until it expired")
                    self.outbox.append({"event": "lift_refused", "instruction_id": p.iid})
            return
        target = self.targets.get(p.relay)
        if target is None:
            return
        body = {"v": INSTRUCTION_VERSION, "instruction_id": p.iid,
                "reason": p.lift_reason or "lifted by an operator"}
        status = await self.lift_sender(target.url, target.token, body)
        async with self._lock:
            if p.lift_delivered or p.lift_refused:
                return
            if status == 200:
                await self._record(p, LIFT_DELIVERY_KEY, {
                    "instruction_id": p.iid, "outcome": "delivered", "status": status})
                self.outbox.append({"event": "lift_delivered", "instruction_id": p.iid})
            elif status == 404 and not (p.delivered or p.acked):
                # sent but never confirmed, and the gateway does not know it: nothing to lift
                await self._record(p, LIFT_DELIVERY_KEY, {
                    "instruction_id": p.iid, "outcome": "not_held_by_gateway", "status": status})
                self.outbox.append({"event": "lift_refused", "instruction_id": p.iid})
            elif status is not None and 400 <= status < 500:
                await self._record(p, LIFT_DELIVERY_KEY, {
                    "instruction_id": p.iid, "outcome": "lift_refused", "status": status,
                }, route=f"the gateway refused the lift (HTTP {status}): the block may still apply")
                self.outbox.append({"event": "lift_refused", "instruction_id": p.iid})
            else:
                self.outbox.append({"event": "lift_attempt", "instruction_id": p.iid,
                                    "next": self._retry(p.lift_attempts)})

    async def lift(self, operator: str, body: Any) -> dict[str, Any]:
        """``POST /v1/enforcement/lifts``: an operator ends a block early. Raises
        :class:`AckError` with the HTTP status."""
        if not isinstance(body, dict):
            raise AckError(400, "lift must be a JSON object")
        iid, reason = body.get("instruction_id"), body.get("reason")
        if not isinstance(iid, str) or not iid:
            raise AckError(400, "instruction_id is required")
        if not isinstance(reason, str) or not reason.strip():
            raise AckError(400, "reason is required")
        async with self._lock:
            p = self.outbox.by_id.get(iid)
            if p is None and iid in self.outbox.retired:
                raise AckError(409, "the block has ended and is settled")
            if p is None:
                raise AckError(404, "no such instruction")
            now = float(self.clock())
            if p.refused or p.ended(now):  # ended covers an earlier lift
                raise AckError(409, "the block is not in force (refused, expired or lifted)")
            at = rfc3339(now)
            sha = await self._record(p, LIFTED_KEY, {
                "instruction_id": iid, "lifted_by": operator, "lifted_at": at,
                "reason": reason.strip(),
            })
            self.outbox.append({"event": "lifted", "instruction_id": iid, "at": at,
                                "reason": reason.strip()})
            return {"instruction_id": iid, "lifted_at": at, "evidence_sha256": sha}

    async def _list_calls(
        self, p: Pending, roots: dict[str, tuple[list[str], str | None]]
    ) -> None:
        """Stage 4e: list the pair's calls in the gateway's own log, so a call the
        gateway forwarded and never copied to Yukti is still checked. While the block
        stands the listing repeats every ``LIST_INTERVAL_SECONDS``; once it has ended,
        one final listing after ``LIST_GRACE_SECONDS``. Bounded by one agent, one
        target and the block's window, never by total traffic."""
        lister = self.log_listers.get(p.relay)
        start = parse_ts(_in_force(p))
        now = float(self.clock())
        if lister is None or start is None or p.refused or p.listed_final or now < p.list_next:
            return
        end = p.ends_at()
        final = end is not None and now >= end.timestamp() + LIST_GRACE_SECONDS
        if end is not None and now >= end.timestamp() and not final:
            async with self._lock:
                self.outbox.append({"event": "listed", "instruction_id": p.iid,
                                    "next": end.timestamp() + LIST_GRACE_SECONDS})
            return
        since = p.listed_at - LIST_OVERLAP_SECONDS if p.listed_at is not None else None
        if p.relay not in roots:
            try:
                _, gateways, problem = await lister("", "/", None)
            except Exception as exc:  # a lister must not stop the pass for this block
                gateways, problem = [], f"listing failed ({type(exc).__name__})"
            roots[p.relay] = (gateways, problem)
        gateways, problem = roots[p.relay]
        # only gateway worker folders (``<pool>-<letter>/``); other writers to the bucket,
        # such as a smoke test's own folder, are not gateways
        gateways = [g for g in gateways if _GATEWAY_FOLDER.fullmatch(g)]
        seg = principal_segment(p.instruction["principal"])
        tid = target_id(p.instruction["target"])
        stop = min(end.timestamp(), now) if end is not None else now
        hours: list[str] = []
        t = start.replace(minute=0, second=0, microsecond=0)
        while t.timestamp() <= stop:
            hours.append(t.strftime("%Y-%m-%d/%H"))
            t += timedelta(hours=1)
        found: list[str] = []
        for gw in gateways if problem is None else []:
            for hour in hours:
                try:
                    keys, _, why = await lister(f"{gw.rstrip('/')}/{seg}/{tid}/{hour}/", None, since)
                except Exception as exc:
                    keys, why = [], f"listing failed ({type(exc).__name__})"
                if why is not None:
                    problem = why
                    break
                found.extend(keys)
            if problem is not None:
                break
        async with self._lock:
            if problem is not None:
                # the listing is retried on the next interval; the final one is retried
                # until it succeeds, so the block is not settled unlisted
                self.outbox.append({"event": "listed", "instruction_id": p.iid,
                                    "next": now + LIST_INTERVAL_SECONDS})
                logger.warning("gateway log listing failed for %s: %s", p.iid, problem)
                return
            trigger = p.instruction.get("log_object")
            whole = True
            for key in found:
                if key != trigger:
                    whole = self._queue(p, key, p.trace_id, listed=True) and whole
            # the next listing asks only for newer objects, unless some found here could
            # not be queued (queue full): then it asks again from the same point
            ev: dict[str, Any] = {"event": "listed", "instruction_id": p.iid,
                                  "next": now + LIST_INTERVAL_SECONDS}
            if whole:
                ev["at"] = now
            self.outbox.append(ev)
            if final:
                self.outbox.append({"event": "listed_final", "instruction_id": p.iid})

    def observe_call(self, agent: str, target: str, log_object: str, trace_id: str) -> None:
        """A relayed copy of a later call on an instructed (agent, target) pair: queue its
        log line for checking. Whatever the copy says, the gateway's log decides."""
        if not log_object:
            return
        now = float(self.clock())
        pair = (normalize_principal(agent), target)
        for iid in list(self.outbox.history.get(pair, [])):
            p = self.outbox.by_id.get(iid)
            if p is None or p.refused or p.settled or log_object == p.instruction.get("log_object"):
                continue
            end = p.ends_at()
            if end is not None and now >= end.timestamp() + OBSERVE_GRACE_SECONDS:
                continue  # the final listing of the gateway's log has covered that block
            # the copy does not say when the call was made, so every block on the pair
            # that could hold it checks it; the log line's time decides which one does
            self._queue(p, log_object, trace_id, listed=False)

    def _queue(self, p: Pending, log_object: str, trace_id: str, *, listed: bool) -> bool:
        """Queue one call's log line for checking, once, within the caps. False when
        the queue was full and it was not queued."""
        if log_object in p.followups or log_object in p.done or log_object in p.reported:
            return True
        if (len(p.followups) >= MAX_FOLLOWUPS_PER_INSTRUCTION
                or sum(len(x.followups) for x in self.outbox.by_id.values()) >= MAX_FOLLOWUPS):
            logger.warning("enforcement follow-up queue full; not checking %s", log_object)
            if not p.overflow:
                self.outbox.append({"event": "followup_overflow", "instruction_id": p.iid})
            return False
        ev: dict[str, Any] = {"event": "followup", "instruction_id": p.iid,
                              "log_object": log_object, "trace_id": trace_id}
        if listed:
            ev["listed"] = True
        self.outbox.append(ev)
        return True

    async def _record_overflow(self, p: Pending) -> None:
        if not p.overflow or p.overflow_recorded:
            return
        async with self._lock:
            if p.overflow_recorded:
                return
            await self._record(p, UNCONFIRMED_KEY, {
                "instruction_id": p.iid,
                "reason": "later calls on this agent and target arrived while the check queue "
                          "was full and were not checked against the gateway's log",
            }, route="later calls were not checked against the gateway's log: queue full")
            self.outbox.append({"event": "overflow_recorded", "instruction_id": p.iid})

    async def _read(self, p: Pending, log_object: str) -> tuple[dict[str, Any] | None, str | None]:
        reader = self.log_readers.get(p.relay)
        if reader is None:
            return None, "no log reader configured for this relay"
        return await reader(log_object)

    def _retry(self, attempts: int) -> float:
        return float(self.clock()) + min(MAX_BACKOFF, 2.0 ** min(attempts, 6))

    async def _verify_trigger(self, p: Pending) -> None:
        """V1: after the ack, read the triggering call's line and say what happened to it.
        A call that completed before the block is ``completed_before_enforcement``,
        never ``blocked``."""
        if not p.acked or p.verified or float(self.clock()) < p.verify_next:
            return
        key = p.instruction.get("log_object")
        line, problem = (None, "the instruction names no log object") if not key else await self._read(p, key)
        async with self._lock:
            if p.verified:
                return
            if line is not None:
                problem = _mismatch(line, p.instruction)
            if line is not None and problem is None:
                await self._record(p, VERIFIED_KEY, {
                    "instruction_id": p.iid, "trigger": _trigger_outcome(line),
                    "trigger_log_object": key, "trigger_outcome": line.get("outcome"),
                    "trigger_gateway_reason": line.get("gateway_reason"),
                    "trigger_upstream_status": line.get("upstream_status"),
                    "trigger_completed_at": line.get("completed_at"),
                    "applied_at": p.applied_at,
                })
                self.outbox.append({"event": "verified", "instruction_id": p.iid})
            elif line is None and key and p.verify_attempts + 1 < MAX_READ_ATTEMPTS:
                self.outbox.append({"event": "verify_attempt", "instruction_id": p.iid,
                                    "next": self._retry(p.verify_attempts)})
            else:
                await self._record(p, UNCONFIRMED_KEY, {
                    "instruction_id": p.iid, "log_object": key,
                    "reason": f"the triggering call's log line could not be checked: {problem}",
                }, route="the gateway's own log could not confirm the instruction's trigger")
                self.outbox.append({"event": "verified", "instruction_id": p.iid})

    async def _check_followup(self, p: Pending, log_object: str) -> None:
        """V2: a later call on the same pair. Blocked by this instruction: held (recorded
        once). Left the gateway after the instruction took effect: bypassed."""
        f = p.followups.get(log_object)
        in_force = _in_force(p)
        if f is not None and in_force is None and p.ended(float(self.clock())):
            # the block ended before the gateway ever confirmed holding it (not delivered,
            # not acknowledged): its later calls cannot be judged against it. Counted on
            # the settle record, never dropped silently; the missing ack is its own record.
            async with self._lock:
                if log_object in p.followups:
                    self.outbox.append({"event": "followup_done", "instruction_id": p.iid,
                                        "log_object": log_object, "unchecked": True})
            return
        if f is None or in_force is None or float(self.clock()) < f["next"]:
            return
        line, problem = await self._read(p, log_object)
        async with self._lock:
            if log_object not in p.followups:
                return
            if line is None:
                if f["attempts"] + 1 < MAX_READ_ATTEMPTS:
                    self.outbox.append({"event": "followup_attempt", "instruction_id": p.iid,
                                        "log_object": log_object, "next": self._retry(f["attempts"])})
                    return
                await self._record(p, UNCONFIRMED_KEY, {
                    "instruction_id": p.iid, "log_object": log_object,
                    "reason": f"a later call's log line could not be checked: {problem}",
                }, route="the gateway's own log could not show whether a later call was blocked",
                    trace_id=f["trace_id"])
                self.outbox.append({"event": "followup_done", "instruction_id": p.iid,
                                    "log_object": log_object})
                return
            held = False
            reported = False
            mismatch = _mismatch(line, p.instruction, span=False)
            after = _after(line.get("ts"), in_force)
            end = p.ends_at()
            call_t = parse_ts(line.get("ts"))
            outside = end is not None and call_t is not None and call_t >= end
            earlier_block = call_t is not None and call_t < datetime.fromtimestamp(
                p.issued_epoch, tz=UTC) and self._older_block_holds(p, call_t)
            if earlier_block:
                pass  # made during an earlier block on the pair: that block judges it
            elif f.get("listed") and (mismatch is not None or not after):
                pass  # listed under the pair's folder: another agent's call, or one made
                # before the block took effect (the listing works by the hour)
            elif outside and mismatch is None:
                pass  # made after the block ended (expired or lifted): nothing to check
            elif log_object in p.reported:
                pass  # already reported (checked again after leaving the bounded done set)
            elif mismatch is not None:
                reported = True
                await self._record(p, UNCONFIRMED_KEY, {
                    "instruction_id": p.iid, "log_object": log_object,
                    "reason": f"a later call's log line does not match: {mismatch}",
                }, route="a later call's log line does not match the instruction",
                    trace_id=f["trace_id"])
            elif line.get("outcome") == "forwarded" and after:
                reported = True
                await self._record(p, BYPASSED_KEY, {
                    "instruction_id": p.iid, "log_object": log_object, "call_ts": line.get("ts"),
                    "applied_at": in_force, "upstream_status": line.get("upstream_status"),
                    "completed_at": line.get("completed_at"),
                }, route="the gateway forwarded a call after applying the instruction: enforcement bypassed",
                    trace_id=f["trace_id"])
            elif line.get("outcome") == "forwarded":
                await self._record(p, VERIFIED_KEY, {
                    "instruction_id": p.iid, "trigger": _trigger_outcome(line),
                    "trigger_log_object": log_object, "trigger_outcome": "forwarded",
                    "trigger_upstream_status": line.get("upstream_status"),
                    "trigger_completed_at": line.get("completed_at"), "applied_at": in_force,
                    "note": "a later call that reached the gateway before the instruction took effect",
                }, trace_id=f["trace_id"])
            elif (
                line.get("gateway_reason") == "yukti_instruction"
                and line.get("instruction_id") == p.iid
                and not p.held_recorded
            ):
                held = True
                await self._record(p, HELD_KEY, {
                    "instruction_id": p.iid, "log_object": log_object, "call_ts": line.get("ts"),
                    "applied_at": in_force,
                }, trace_id=f["trace_id"])
            done_ev: dict[str, Any] = {"event": "followup_done", "instruction_id": p.iid,
                                       "log_object": log_object, "held": held}
            if reported:
                done_ev["reported"] = True
            self.outbox.append(done_ev)

    def _older_block_holds(self, p: Pending, call_t: datetime) -> bool:
        """Another instruction on the pair, issued before ``p``, was issued by the time
        of the call."""
        for iid in self.outbox.history.get(self.outbox.pair_of(p), []):
            q = self.outbox.by_id.get(iid)
            if q is not None and q is not p and q.issued_epoch < p.issued_epoch \
                    and q.issued_epoch <= call_t.timestamp():
                return True
        return False

    async def _record(
        self, p: Pending, key: str, body: dict[str, Any], route: str | None = None,
        trace_id: str | None = None,
    ) -> str:
        payload = {key: body, "relay": p.relay, "principal": p.instruction["principal"],
                   "target": p.instruction["target"]}
        parents = [p.instruction_sha] if p.instruction_sha else []
        return await self.record(p.region, trace_id or p.trace_id, payload, parents, route)

    async def acknowledge(self, caller: str | None, ack: Any) -> dict[str, Any]:
        """``POST /v1/enforcement/acks``. Raises :class:`AckError` with the HTTP status."""
        if caller is None:
            raise AckError(401, "an acknowledgement needs the relay's ingest credential")
        if not isinstance(ack, dict):
            raise AckError(400, "acknowledgement must be a JSON object")
        iid = ack.get("instruction_id")
        if not isinstance(iid, str) or not iid:
            raise AckError(400, "instruction_id is required")
        for name in ("gateway_id", "applied_at"):
            if not isinstance(ack.get(name), str) or not ack[name]:
                raise AckError(400, f"{name} is required")
        if parse_ts(ack["applied_at"]) is None:
            raise AckError(400, "applied_at must be an RFC 3339 time")
        if not str(ack.get("v", "")).startswith(ACK_VERSIONS):
            raise AckError(400, f"unsupported acknowledgement version {ack.get('v')!r}")
        log_object = ack.get("log_object")
        if log_object is not None and not isinstance(log_object, str):
            raise AckError(400, "log_object must be a string or null")
        async with self._lock:
            p = self.outbox.by_id.get(iid)
            if p is None and iid in self.outbox.retired:
                raise AckError(409, "the block has ended and is settled")
            if p is None:
                raise AckError(404, "no such instruction")
            if normalize_principal(caller) != p.relay:
                raise AckError(403, "only the relay the instruction was sent to may acknowledge it")
            issued = p.instruction.get("log_object")
            if log_object != issued:
                if str(log_object) not in p.conflicts:
                    await self._record(p, ACK_CONFLICT_KEY, {
                        "instruction_id": iid, "issued_log_object": issued,
                        "acked_log_object": log_object, "gateway_id": ack["gateway_id"],
                    }, route="the gateway acknowledged a different log object than the instruction named")
                    self.outbox.append({"event": "conflict", "instruction_id": iid,
                                        "log_object": str(log_object)})
                raise AckError(409, "log_object differs from the one the instruction named")
            if p.acked:
                return {"instruction_id": iid, "recorded": False, "duplicate": True}
            body: dict[str, Any] = {
                "instruction_id": iid, "gateway_id": ack["gateway_id"],
                "applied_at": ack["applied_at"], "log_object": log_object,
                "received_at": rfc3339(float(self.clock())),
            }
            route = None
            applied, delivered = parse_ts(ack["applied_at"]), parse_ts(p.delivered_at)
            late = (applied - delivered).total_seconds() if applied and delivered else 0.0
            if late > APPLIED_SKEW_SECONDS:
                body["applied_after_delivery_seconds"] = round(late, 3)
                route = ("the gateway's applied_at is later than Yukti's delivery: later calls "
                         "are judged from delivery")
            sha = await self._record(p, ACK_KEY, body, route=route)
            self.outbox.append({"event": "acked", "instruction_id": iid,
                                "applied_at": ack["applied_at"]})
            return {"instruction_id": iid, "recorded": True, "duplicate": False,
                    "evidence_sha256": sha}

    async def run(self, interval: float = 0.5) -> None:
        try:
            while True:
                try:
                    await self.step(wait=False)
                except Exception:  # one bad pass must not end delivery for good
                    logger.exception("enforcement delivery pass failed; retrying")
                await asyncio.sleep(interval)
        finally:
            for t in self._tasks.values():
                t.cancel()
            await asyncio.gather(*self._tasks.values(), return_exceptions=True)
            self._tasks.clear()


_GATEWAY_FOLDER = re.compile(r"[a-z0-9][a-z0-9-]*-[a-z]/")


def _trigger_outcome(line: Mapping[str, Any]) -> str:
    """What the gateway's line says happened to a call made before the block."""
    if line.get("outcome") == "blocked":
        return "blocked_by_gateway"
    if line.get("upstream_status") is not None:
        return "completed_before_enforcement"
    return "forwarded_before_enforcement"


def _mismatch(line: Mapping[str, Any], instr: Mapping[str, Any], *, span: bool = True) -> str | None:
    """Why a log line is not the call the instruction is about, or ``None``."""
    if normalize_principal(line.get("principal")) != normalize_principal(instr.get("principal")):
        return f"principal {line.get('principal')!r} is not {instr.get('principal')!r}"
    if str(line.get("target") or "").lower() != str(instr.get("target") or ""):
        return f"target {line.get('target')!r} is not {instr.get('target')!r}"
    if span and str(line.get("request_id") or "")[:16] != instr.get("span_id"):
        return "request id does not match the instruction's span"
    return None


def _in_force(p: Pending) -> str | None:
    """When the instruction took effect, for judging later calls: the earlier of
    Yukti's own delivery time (the gateway applies it from its 201, section 3) and the
    gateway's ``applied_at``. A late ``applied_at`` from the gateway cannot move it
    later and hide a bypass. ``None`` until it has been delivered or acknowledged."""
    times = [(t, raw) for raw in (p.delivered_at, p.applied_at) if raw
             for t in [parse_ts(raw)] if t is not None]
    return min(times)[1] if times else None


def _after(call_ts: Any, in_force: str) -> bool:
    t, f = parse_ts(call_ts), parse_ts(in_force)
    # an unreadable time cannot show the call came first: treat it as after
    return t is None or f is None or t > f

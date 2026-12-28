"""FastAPI app + WebSocket - the Yukti serve layer.

Exposes the Runtime as a scale-shaped query API plus a live WebSocket
stream of every :class:`ProcessResult`. Serves the single-file dashboard
at ``/``.

Who may call what (the README's "Only an operator can ..." sections have the details):

- Declaring an envelope, switching the mode and managing credentials take an operator
  credential, and so does reading what Yukti knows about the agents, on the page, over the
  API or on the live stream (:func:`_require_reader`).
- A span is judged as the owner of the ingest credential it arrives with. ``/v1/traces``
  still accepts a span with no credential: it binds no envelope, and the shipped server
  sends it to a human. So anyone who can reach the port can add records to the ledger.
- ``/``, ``/api/meta`` (version and mode names) and ``/readyz`` are open.
- With no credential configured at all this is a local demo: reads are answered to this
  computer only.

There is no rate limiting and no TLS here. A deployment on a network needs a proxy in
front that provides both; a proxy on the same machine makes every caller look local, so
configure credentials before adding one.

Architecture:

- A single Runtime is built at startup with the default governance bundle
  (see :mod:`yukti.serve.patterns`).
- A :class:`FleetSimulator` runs in a background task, generating
  synthetic observations and feeding them through ``runtime.process()``.
  Each :class:`ProcessResult` is broadcast to all connected WebSocket
  clients via a :class:`WebSocketHub`.
- REST endpoints query the Runtime's components through
  :mod:`yukti.serve.aggregator` - aggregates at the fleet level,
  paginated lists below. Never "return everything."
"""

from __future__ import annotations

import asyncio
import base64
import binascii
import bisect
import functools
import hashlib
import ipaddress
import json
import logging
import os
import re
import tempfile
import time
from collections import OrderedDict
from collections.abc import AsyncIterator, Awaitable, Callable, Collection, Iterator, Mapping
from contextlib import asynccontextmanager, contextmanager, suppress
from contextvars import ContextVar
from dataclasses import asdict, dataclass, field, fields, is_dataclass, replace
from pathlib import Path
from types import SimpleNamespace
from typing import Any, cast

from fastapi import Depends, FastAPI, HTTPException, Request, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import HttpUrl
from starlette.requests import HTTPConnection
from starlette.responses import Response
from starlette.types import Scope

from yukti import __version__
from yukti.core.clock import receive_clock, received_at
from yukti.core.evidence.base import EvidenceRecord, EvidenceTier
from yukti.core.evidence.chain_file import ChainFileEvidenceStore, LedgerFlushError
from yukti.core.evidence.in_memory import InMemoryEvidenceStore
from yukti.core.evidence.redaction import (
    DEFAULT_REDACT_KEYS,
    Redacted,
    extend_redacted,
    redact,
    reprove,
)
from yukti.core.evidence.regional import (
    LEDGER_NAME,
    RegionError,
    check_region,
    parse_principal_regions,
)
from yukti.core.evidence.segments import SegmentedEvidenceStore, SegmentPolicy, read_spine
from yukti.core.flows.in_memory import InMemoryFlowTracker
from yukti.core.hitl.base import SLA_SECONDS, Intervention, InterventionType, Priority
from yukti.core.hitl.in_memory import InMemoryHITLBackend
from yukti.core.identity import canonical_name, normalize_principal
from yukti.core.patterns.base import Observation
from yukti.core.policy.base import Decision
from yukti.core.runtime.runtime import ProcessResult, Runtime
from yukti.integrations.opentelemetry import (
    CONTRACT_ATTR,
    REPEATED_ATTR,
    observations_from_otlp,
    validate_contract_span,
)
from yukti.integrations.slack import SlackConfig, SlackIntegration
from yukti.scenarios.agent_fleet import build_fleet_governance
from yukti.scenarios.agentic_dataflow import (
    DATAFLOW_FAMILIES,
    PrincipalTaintStore,
    build_dataflow_governance,
    dataflow_observations,
    is_delegation,
    is_egress,
    read_labels,
    run_key,
)
from yukti.scenarios.breakout import (
    TaskEnvelope,
    data_classes,
    egress_hosts,
    envelope_digest,
    envelope_from_dict,
    envelope_to_dict,
)
from yukti.scenarios.cyber_governance import (
    CYBER_FAMILIES,
    build_cyber_governance,
    cyber_observations,
)
from yukti.scenarios.data_leak import (
    DATA_LEAK_FAMILIES,
    build_data_leak_governance,
    data_leak_observations,
)
from yukti.scenarios.reliability import (
    RELIABILITY_FAMILIES,
    build_reliability_governance,
    reliability_observations,
)
from yukti.scenarios.risk_engineering import (
    RISK_FAMILIES,
    build_risk_governance,
    risk_observations,
)
from yukti.serve import order
from yukti.serve.aggregator import (
    build_action_detail,
    build_fleet_summary,
    build_flow_detail,
    build_flow_type_aggregates,
    page_flows,
    page_pending_actions,
)
from yukti.serve.approvals import ApprovalError, Approvers, verify_approval
from yukti.serve.breakout import BREAKOUT_PATTERN_FAMILIES, BreakoutSimulator
from yukti.serve.dedupe import SeenSpan, SeenSpans, payload_digest
from yukti.serve.enforcement import (
    INSTRUCTION_KEY,
    MAX_INSTRUCTED_PAIRS,
    AckError,
    Enforcer,
    InstructionTarget,
    Outbox,
    Sender,
    ack_timeout_from_env,
    block_seconds_from_env,
    build_instruction,
    concurrency_from_env,
    default_outbox_path,
    http_lift_sender,
    http_sender,
    instruction_target,
    parse_instruction_targets,
)
from yukti.serve.fleet import FleetConfig, FleetSimulator
from yukti.serve.gateway_log import GatewayLogConfigError, LogReader, parse_log_readers
from yukti.serve.patterns import build_runtime_with_default_governance
from yukti.serve.record import (
    ACTIVATION_KEY,
    ENVELOPE_KEY,
    INPUT_KEY,
    LATE_FINDING_KEY,
    SESSION_FINDING_KEY,
    UnrecordableValue,
    canonical_json,
    canonical_sha256,
    decode_value,
    encode_value,
)
from yukti.serve.scenario_stream import ScenarioSimulator
from yukti.serve.sessions import SessionTracker
from yukti.serve.shared_state import (
    SPANS_TOGETHER,
    SharedDomain,
    SharedHITL,
    SharedSeenSpans,
    SharedSessions,
    SharedState,
    StateUnavailable,
    one_request,
    resource_holder,
)

# Rich {id, label, accent} families the dashboard tiles render. Default mode
# mirrors the five fleet-governance families; breakout mode swaps in the five
# breakout patterns. Served via /api/meta so the frontend is data-driven.
DEFAULT_PATTERN_FAMILIES: list[dict[str, str]] = [
    {"id": "egress_data_leak", "label": "Egress", "accent": "egress"},
    {"id": "change_velocity", "label": "Change", "accent": "change"},
    {"id": "retry_amplification", "label": "Retry", "accent": "retry"},
    {"id": "auth_access_anomaly", "label": "Auth", "accent": "auth"},
    {"id": "evidence_shape_drift", "label": "Drift", "accent": "drift"},
]


_ACCENTS = ("egress", "change", "retry", "auth", "drift")


def _rich_families(pairs: list[tuple[str, str]]) -> list[dict[str, str]]:
    """(id, label) pairs -> the {id, label, accent} dicts the tiles render."""
    return [
        {"id": pid, "label": label, "accent": _ACCENTS[i % len(_ACCENTS)]}
        for i, (pid, label) in enumerate(pairs)
    ]


# One entry per servable governance domain: runtime builder, observation
# stream, tile families, and the headline vocabulary the dashboard speaks.
_SCENARIO_MODES: dict[str, dict[str, Any]] = {
    "reliability": {
        "build": build_reliability_governance,
        "observations": reliability_observations,
        "families": _rich_families(RELIABILITY_FAMILIES),
        "headline": {
            "unit": "services",
            "breach": "are out of tolerance",
            "clean": "the fleet is within tolerance",
        },
    },
    "data-leak": {
        "build": build_data_leak_governance,
        "observations": data_leak_observations,
        "families": _rich_families(DATA_LEAK_FAMILIES),
        "headline": {
            "unit": "agents",
            "breach": "mishandled tiered data",
            "clean": "every data touch stayed sanctioned",
        },
    },
    "risk": {
        "build": build_risk_governance,
        "observations": risk_observations,
        "families": _rich_families(RISK_FAMILIES),
        "headline": {
            "unit": "indicators",
            "breach": "need attention",
            "clean": "all indicators are inside their lines",
        },
    },
    "cyber": {
        "build": build_cyber_governance,
        "observations": cyber_observations,
        "families": _rich_families(CYBER_FAMILIES),
        "headline": {
            "unit": "platform actions",
            "breach": "left sanction",
            "clean": "the engagement is inside its signed scope",
        },
    },
    "dataflow": {
        "build": build_dataflow_governance,
        "observations": dataflow_observations,
        "families": _rich_families(DATAFLOW_FAMILIES),
        "headline": {
            "unit": "agent runs",
            "breach": "leaked data or over-delegated",
            "clean": "every run stayed inside its data and delegation grants",
        },
    },
}

MODES = ("breakout", "reliability", "data-leak", "risk", "cyber", "dataflow", "default")

#: Human labels for the mode switcher, in dropdown order.
MODE_LABELS: dict[str, str] = {
    "breakout": "Agent breakout",
    "reliability": "SRE reliability",
    "data-leak": "Data-leak prevention",
    "risk": "Risk engineering",
    "cyber": "Cyber governance",
    "dataflow": "Agentic data-flow",
    "default": "Default fleet",
}

_BREAKOUT_HEADLINE = {
    "unit": "agent runs",
    "breach": "broke containment",
    "clean": "the fleet is inside its envelopes",
}
_DEFAULT_HEADLINE = {
    "unit": "agents",
    "breach": "need attention",
    "clean": "the fleet is inside policy",
}


def _resolve_mode() -> str:
    mode = os.environ.get("YUKTI_MODE", "default")
    return mode if mode in MODES else "default"


_STATIC_DIR = Path(__file__).parent / "static"
_logger = logging.getLogger("yukti.serve")


class NoCacheStaticFiles(StaticFiles):
    """StaticFiles that asks browsers not to cache.

    Without this, edits to platinum.css / dashboard.js / etc. don't take
    effect until the user hard-refreshes - symptom: new HTML loads but
    the cached old JS crashes (e.g. ``cytoscape is not defined`` after we
    removed Cytoscape), which can leave the dashboard stuck on
    "connecting…". ``no-cache`` + a ``?v=`` query string in the HTML are
    belt-and-suspenders.
    """

    async def get_response(self, path: str, scope: Scope) -> Response:
        response = await super().get_response(path, scope)
        response.headers["Cache-Control"] = "no-cache, no-store, must-revalidate"
        response.headers["Pragma"] = "no-cache"
        response.headers["Expires"] = "0"
        return response


class WebSocketHub:
    """Track connected WebSocket clients and broadcast JSON messages."""

    def __init__(self) -> None:
        self._clients: set[WebSocket] = set()
        self._lock = asyncio.Lock()

    async def register(self, ws: WebSocket, subprotocol: str | None = None) -> None:
        await ws.accept(subprotocol=subprotocol)
        async with self._lock:
            self._clients.add(ws)

    async def unregister(self, ws: WebSocket) -> None:
        async with self._lock:
            self._clients.discard(ws)

    async def broadcast(self, message: dict[str, Any]) -> None:
        """Send to every connected client; drop ones that have gone away."""
        async with self._lock:
            clients = list(self._clients)
        stale: list[WebSocket] = []
        for ws in clients:
            try:
                await ws.send_json(message)
            except Exception:
                stale.append(ws)
        if stale:
            async with self._lock:
                for ws in stale:
                    self._clients.discard(ws)

    @property
    def client_count(self) -> int:
        return len(self._clients)


def _json_safe(value: Any) -> Any:
    """Recursively coerce a value into something ``json.dumps`` accepts.

    ``asdict`` recurses nested dataclasses but leaves ``set``/``frozenset`` as-is
    - and an observation's ``extra`` can carry a governance object with frozenset
    fields (e.g. a breakout run's TaskEnvelope allowlists). Without this, every
    WebSocket broadcast would raise on ``json.dumps(frozenset)`` and the client
    would be silently dropped - the timeline would stay empty while tiles (fed by
    a REST snapshot) still moved. Sets become sorted lists; everything else is
    passed through.

    A dataclass becomes a dict of its fields, in the same single pass (the
    result ``asdict`` then this function produced, without ``asdict``'s deep
    copy of every value first).
    """
    if type(value) in _JSON_SCALARS:
        return value
    if isinstance(value, dict):
        return {k: _json_safe(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_json_safe(v) for v in value]
    if isinstance(value, (set, frozenset)):
        return sorted(_json_safe(v) for v in value)
    if is_dataclass(value) and not isinstance(value, type):
        return {f.name: _json_safe(getattr(value, f.name)) for f in fields(value)}
    return value


_JSON_SCALARS: frozenset[type] = frozenset({str, int, float, bool, type(None)})


def _result_to_dict(result: ProcessResult) -> dict[str, Any]:
    """Serialize a ProcessResult for WebSocket / JSON transport.

    ``dataclasses.asdict`` returns ``dict[str, Any]`` and recursively converts
    nested dataclasses; :func:`_json_safe` then makes the whole thing
    JSON-encodable (sets/frozensets become lists). The observation is redacted
    with the same keys and salt the evidence store uses, so a secret ingested
    over ``/v1/traces`` is never broadcast to a dashboard in the clear: the
    stored record is already redacted, and this closes the live transport path.
    """
    stored = result.redacted_payload
    # never deep-copy the raw payload when the stored redacted one replaces it
    shell = replace(result, redacted_payload=None)
    if stored is not None:
        shell = replace(shell, observation=replace(result.observation, payload={}))
    out = cast("dict[str, Any]", _json_safe(shell))
    obs = out.get("observation")
    if isinstance(obs, dict):
        if stored is not None:
            # one redaction pass per span: carry the payload exactly as the
            # evidence store recorded it, and redact only the small remainder.
            rest = {k: v for k, v in obs.items() if k != "payload"}
            rest_red, _ = redact(rest, redact_keys=DEFAULT_REDACT_KEYS, salt="yukti-evidence")
            out["observation"] = {**rest_red, "payload": _json_safe(stored)}
        else:
            out["observation"], _ = redact(
                obs, redact_keys=DEFAULT_REDACT_KEYS, salt="yukti-evidence"
            )
    out.pop("redacted_payload", None)
    return out


#: messages of the request being judged, sent once it is judged
_AFTERWARDS: ContextVar[list[Callable[[], Awaitable[Any]]] | None] = ContextVar(
    "yukti_afterwards", default=None)


class _SlackAfterwards(SlackIntegration):
    """Slack, told after a request is judged and not in the middle of it: others must not
    wait for it, and nothing may change between looking up and judging."""

    async def notify(self, *args: Any, **kwargs: Any) -> None:
        send = functools.partial(super().notify, *args, **kwargs)
        if (later := _AFTERWARDS.get()) is None:
            await send()
        else:
            later.append(send)


@asynccontextmanager
async def _in_one_go(state: Any) -> AsyncIterator[list[Callable[[], Awaitable[Any]]]]:
    """Judge a request while no other one of this copy is judged and no envelope is
    declared here: the ledger is then in the order in which things were looked up, and
    replays. What is slow and not part of judging goes on the list and runs at the end."""
    later: list[Callable[[], Awaitable[Any]]] = []
    token = _AFTERWARDS.set(later)
    try:
        async with state.judging:
            yield later
    finally:
        _AFTERWARDS.reset(token)
        for send in later:
            try:
                await send()
            except Exception:
                _logger.exception("a decision was recorded and could not be announced")


async def _run_pipeline(
    state: Any,
    simulator: FleetSimulator | BreakoutSimulator | ScenarioSimulator,
    hub: WebSocketHub,
) -> None:
    """Background task: feed simulator observations through the runtime, broadcast.
    Each one is recorded and judged like an ingested span (replayable, SC5)."""
    try:
        async for obs in simulator.run():
            try:
                at = float(state.clock())
                with received_at(at):
                    result = await judge_simulated(state, obs, at)
                if hub.client_count:
                    await hub.broadcast({"event": "process_result", "data": _result_to_dict(result)})
            except Exception:
                _logger.exception("pipeline: failed to process observation %s", obs.trace_id)
    except asyncio.CancelledError:
        _logger.info("pipeline: cancelled on shutdown")
        raise


_SimAny = FleetSimulator | BreakoutSimulator | ScenarioSimulator


def _build_for_mode(
    mode: str, fleet_config: FleetConfig | None, limits: StateLimits | None = None
) -> tuple[Runtime, _SimAny, list[dict[str, str]], dict[str, str]]:
    """Build the (runtime, simulator, tile families, headline vocab) for a mode.

    Shared by startup and the live mode switch, so the two never drift - and so
    the opt-in ledger/Slack arming applies whichever way a mode is entered.
    """
    simulator: _SimAny
    runtime = _runtime_for_mode(mode)
    if mode == "breakout":
        simulator = BreakoutSimulator()
        families = BREAKOUT_PATTERN_FAMILIES
        headline = _BREAKOUT_HEADLINE
    elif mode in _SCENARIO_MODES:
        spec = _SCENARIO_MODES[mode]
        simulator = ScenarioSimulator(spec["observations"])
        families = spec["families"]
        headline = spec["headline"]
    else:
        simulator = FleetSimulator(fleet_config)
        families = DEFAULT_PATTERN_FAMILIES
        headline = _DEFAULT_HEADLINE
    if evidence_path := os.environ.get("YUKTI_EVIDENCE_PATH"):
        # the window applies while the file is loaded, not only after: before
        # 0.6.6 the whole ledger was loaded into memory first, so a large ledger
        # could not start again (2026-12-21: 455 MB needed 1.36 GiB and 59 s)
        runtime.evidence = _open_ledger(Path(evidence_path), None, limits)
    if slack_url := os.environ.get("YUKTI_SLACK_WEBHOOK"):
        runtime.integrations.append(_SlackAfterwards(SlackConfig(webhook_url=HttpUrl(slack_url))))
    return runtime, simulator, families, headline


_PRINCIPAL_REGIONS_ENV = "YUKTI_PRINCIPAL_REGIONS"
_DEFAULT_REGION_ENV = "YUKTI_DEFAULT_REGION"
_EVIDENCE_DIR_ENV = "YUKTI_EVIDENCE_DIR"


@dataclass(frozen=True)
class RegionConfig:
    """Regional evidence (review criterion SC7): which region each principal's
    evidence lives in, from OPERATOR configuration, never from a span.

    ``principal_regions`` maps a normalized principal to its region; anything
    else (an unmapped principal, unauthenticated ingest, simulator traffic) is
    the ``default`` region. ``evidence_dir`` holds one chain per region at
    ``<evidence_dir>/<region>/ledger.jsonl``; without it each region keeps its
    own in-memory chain.

    Each region is a separate governance domain: its own runtime, chain, flow
    tracker, work queue, taint, sessions and envelopes, so a record is only
    ever written by its own region's store and no state crosses regions. The
    live dashboard stream and an armed Slack integration carry the DEFAULT
    region only (both move decision content off the region); every region's
    decisions are on its own ledger.
    """

    principal_regions: Mapping[str, str]
    default: str = "default"
    evidence_dir: Path | None = None

    def __post_init__(self) -> None:
        check_region(self.default)
        for region in self.principal_regions.values():
            check_region(region)

    @property
    def regions(self) -> list[str]:
        return sorted({self.default, *self.principal_regions.values()})

    def region_of(self, principal: str | None) -> str:
        if principal is None:
            return self.default
        return self.principal_regions.get(normalize_principal(principal), self.default)

    def ledger(self, region: str) -> Path | None:
        return self.evidence_dir / region / LEDGER_NAME if self.evidence_dir else None


def _region_config_from_env() -> RegionConfig | None:
    raw = os.environ.get(_PRINCIPAL_REGIONS_ENV, "")
    evidence_dir = os.environ.get(_EVIDENCE_DIR_ENV)
    if not raw.strip() and not evidence_dir:
        return None
    mapping = {normalize_principal(p): r for p, r in parse_principal_regions(raw).items()}
    return RegionConfig(
        principal_regions=mapping,
        default=os.environ.get(_DEFAULT_REGION_ENV, "default"),
        evidence_dir=Path(evidence_dir) if evidence_dir else None,
    )


def _open_ledger(
    path: Path, region: str | None, limits: StateLimits | None
) -> ChainFileEvidenceStore:
    """This copy's own ledger: one file, or cut into segments when
    ``YUKTI_LEDGER_SEGMENT_BYTES`` is set (:mod:`yukti.core.evidence.segments`)."""
    window = (limits or StateLimits()).evidence_window
    storage = os.environ.get("YUKTI_LEDGER_STORAGE", "")
    if region is not None and storage.strip() and "{region}" not in storage:
        raise RegionError("with regions, YUKTI_LEDGER_STORAGE must contain {region}")
    policy = SegmentPolicy.from_env(os.environ.get, region)
    if policy is None:
        if read_spine(path):
            raise ValueError(f"{path} is cut into segments; set YUKTI_LEDGER_SEGMENT_BYTES")
        return ChainFileEvidenceStore(path, region=region, max_index=window, exclusive=True)
    return SegmentedEvidenceStore(path, policy=policy, region=region, max_index=window)


async def _seal_when_due(app: FastAPI) -> None:
    """Seal a quiet ledger by age: writes seal a busy one themselves."""
    while True:
        await asyncio.sleep(1.0)
        for dom in (getattr(app.state, "region_domains", None) or {None: app.state}).values():
            store = dom.runtime.evidence
            if isinstance(store, SegmentedEvidenceStore):
                with suppress(LedgerFlushError):  # the store refuses writes from here on
                    store.seal_if_due()


def _regional_evidence(
    runtime: Runtime, config: RegionConfig, region: str, limits: StateLimits | None = None
) -> None:
    """Give ``runtime`` its region's own chain (durable when a directory is set)."""
    ledger = config.ledger(region)
    runtime.evidence = (
        _open_ledger(ledger, region, limits)
        if ledger is not None
        else InMemoryEvidenceStore()
    )


def _domain_for(state: Any, principal: str | None) -> Any:
    """The governance domain a request is judged in: its principal's region
    (SC7), or the app's own (single-region) domain."""
    config: RegionConfig | None = getattr(state, "region_config", None)
    if config is None:
        return state
    return state.region_domains[config.region_of(principal)]


_INGEST_TOKENS_ENV = "YUKTI_INGEST_TOKENS"
_DEV_UNAUTHENTICATED_ENV = "YUKTI_ALLOW_UNAUTHENTICATED_INGEST"
_OPERATOR_TOKENS_ENV = "YUKTI_OPERATOR_TOKENS"
_TAINT_WINDOW_ENV = "YUKTI_TAINT_WINDOW_SECONDS"
_SESSION_IDLE_ENV = "YUKTI_SESSION_IDLE_SECONDS"
_SESSION_MAX_ENV = "YUKTI_SESSION_MAX_SECONDS"
_CLOCK_SKEW_ENV = "YUKTI_CLOCK_SKEW_SECONDS"


async def _json_text(request: Request) -> Any:
    """The body as JSON whose text can be stored. Half of a surrogate pair is legal in a
    JSON escape but is no character: it cannot be written to the state or the ledger, and
    a relay would resend it for ever if it were answered with a server error."""
    raw = await request.body()
    try:
        doc = json.loads(raw)
        if b"\\ud" in raw.lower():
            json.dumps(doc, ensure_ascii=False).encode()
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=f"not storable JSON text: {exc}") from exc
    return doc


def _parse_ingest_tokens(raw: str) -> dict[str, str]:
    """Parse ``YUKTI_INGEST_TOKENS`` (``principal=token,principal2=token2``) into
    a token -> principal map. Split on the first ``=`` so a token may contain one."""
    out: dict[str, str] = {}
    for entry in raw.split(","):
        principal, sep, token = entry.strip().partition("=")
        if sep and principal.strip() and token.strip():
            out[token.strip()] = principal.strip()
    return out


_RELAYS_ENV = "YUKTI_RELAYS"


class RelayConfigError(ValueError):
    """``YUKTI_RELAYS`` (or ``create_app(relays=...)``) is malformed. The server
    refuses to start rather than guess which agents a relay may speak for."""


def parse_relays(raw: str) -> dict[str, frozenset[str]]:
    """Parse ``YUKTI_RELAYS`` (``relay=agent-a|agent-b,relay2=agent-c``) into a
    relay principal -> agent set map, names normalized.

    A relay is a credential the operator trusts to vouch for the agent it
    authenticated (a gateway that verified the agent's token). It may vouch only
    for the agents named here: a wildcard, an empty set or a repeated relay is an
    error, never a default."""
    out: dict[str, frozenset[str]] = {}
    for entry in raw.split(","):
        if not entry.strip():
            continue
        relay, sep, agents = entry.strip().partition("=")
        name = normalize_principal(relay)
        if not sep or not name:
            raise RelayConfigError(f"relay entry {entry.strip()!r} is not 'relay=agent|agent'")
        if name in out:
            raise RelayConfigError(f"relay {name!r} is listed twice")
        out[name] = _relay_agent_set(name, agents.split("|"))
    return out


def _relay_agent_set(relay: str, agents: Any) -> frozenset[str]:
    for name in agents:
        if "\x00" in name or len(name.encode()) > 500:
            raise RelayConfigError(f"relay {relay!r}: agent name too long or not text: {name[:60]!r}")
    names = [normalize_principal(a) for a in agents]
    if any("*" in a for a in names):
        raise RelayConfigError(f"relay {relay!r}: a wildcard is not an agent set")
    agent_set = frozenset(a for a in names if a)
    if not agent_set:
        raise RelayConfigError(f"relay {relay!r} names no agents")
    if relay in agent_set:
        raise RelayConfigError(f"relay {relay!r} cannot vouch for itself")
    return agent_set


def relay_claim(
    payload: Mapping[str, Any], relay_agents: frozenset[str] | None
) -> tuple[str | None, str | None]:
    """What a relay's span says about the agent behind it.

    Returns ``(vouched, refused)``: the agent named in the span's
    ``authenticated_principal`` when it is in the relay's set, or that name as
    ``refused`` when it is not. Both are ``None`` when the sender is not a relay
    or the span names no agent; the span is then judged as its sender."""
    if relay_agents is None:
        return None, None
    claim = str(payload.get("authenticated_principal") or "").strip()
    if not claim:
        return None, None
    if normalize_principal(claim) in relay_agents:
        return claim, None
    return None, claim


@contextmanager
def _unavailable_is_503() -> Iterator[None]:
    """State or ledger the server cannot use right now: the caller retries (exporters
    do on 503); nothing is answered as if it had been judged."""
    try:
        yield
    except (StateUnavailable, LedgerFlushError) as exc:
        _logger.error("ingest refused: %s", exc)
        raise HTTPException(
            status_code=503, detail=f"cannot judge or record safely: {exc}",
            headers={"Retry-After": "1"},
        ) from exc


def _env_flag(name: str) -> bool:
    return os.environ.get(name, "").strip().lower() in {"1", "true", "yes", "on"}


def _bearer(request: HTTPConnection) -> str:
    auth = request.headers.get("authorization", "")
    scheme, _, presented = auth.partition(" ")
    if scheme.lower() == "bearer":
        return presented.strip()
    if request.scope["type"] != "websocket":
        return ""
    # a browser cannot set a header on a WebSocket, so the page sends its token here
    for offered in request.scope.get("subprotocols") or ():
        if offered.startswith(_BEARER_SUBPROTOCOL):
            raw = offered.removeprefix(_BEARER_SUBPROTOCOL)
            with suppress(binascii.Error, ValueError):
                return base64.b64decode(
                    raw + "=" * (-len(raw) % 4), altchars=b"-_", validate=True
                ).decode()
    return ""


#: the live stream's subprotocol, and the one that carries a token (base64url, unpadded).
#: The server only ever answers with the first, so a token is never sent back.
_SUBPROTOCOL = "yukti"
_BEARER_SUBPROTOCOL = "yukti.bearer."

#: how often an open live stream checks that its credential still holds
STREAM_RECHECK_SECONDS = 30.0


def token_sha256(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


class TokenTable(dict[str, str]):
    """A token -> principal map, looked up by the token's SHA-256.

    One hash per request however many tokens there are. Comparing the presented token
    with every entry, as before 0.8, cost more with each agent added. What a lookup's
    timing can reveal is about the hash, which does not help guess the token."""

    def __init__(self, tokens: Mapping[str, str]) -> None:
        super().__init__(tokens)
        self._by_hash = {token_sha256(t): p for t, p in tokens.items()}

    def match(self, digest: str) -> str | None:
        return self._by_hash.get(digest)


def _match_token(presented: str, table: TokenTable) -> str | None:
    return table.match(token_sha256(presented)) if presented else None


def _registered(state: Any, presented: str) -> tuple[str, bool] | None:
    """``(principal, revoked)`` for a token registered or revoked while running."""
    db: SharedState | None = getattr(state, "credentials", None)
    return db.credential(token_sha256(presented)) if db is not None and presented else None


def _ingest_principal(state: Any, presented: str) -> str | None:
    known = _registered(state, presented)
    if known is not None:
        who = None if known[1] else known[0]
    else:
        who = _match_token(presented, state.ingest_principals)
    if presented and getattr(state, "credentials", None) is not None:
        guesses: OrderedDict[str, str | None] = state.credential_guesses
        guesses[token_sha256(presented)] = who
        guesses.move_to_end(token_sha256(presented))
        while len(guesses) > _GUESSES:
            guesses.popitem(last=False)
    return who


#: credentials whose last known owner is kept, only to know what to look up with them
_GUESSES = 50_000


def _presumed_principal(request: Request) -> tuple[str | None, str | None]:
    """Who this caller was when last seen, and the hash of its credential, so that whom
    the credential belongs to NOW can be asked together with everything else. Nothing may
    be judged or answered for the presumed caller before the two are found to agree."""
    state, presented = request.app.state, _bearer(request)
    if not presented or getattr(state, "credentials", None) is None:
        return _authenticated_principal(request), None
    digest = token_sha256(presented)
    who = state.credential_guesses.get(digest, state.ingest_principals.match(digest))
    return who or _certified_principal(request), digest


#: Recorded as ``declared_by`` when the control plane is open (the explicit
#: development flag with no operator credential configured): the record says so.
UNAUTHENTICATED_DEMO_OPERATOR = "unauthenticated-demo"


def _require_operator(request: HTTPConnection) -> str:
    """Authorize a control-plane change (declare an envelope, switch the mode) or read.

    The governed boundary is the operator's to declare, never the agent's. An
    agent's ingest credential is refused here even though it is valid on
    ``/v1/traces``: an agent able to widen its own envelope would turn its own
    DENY into ALLOW, which is self-authorization. Rules:

    * a bearer token in ``operator_principals`` is accepted and its operator
      name is returned (it is recorded on the envelope's evidence record);
    * an ingest credential (bearer token or forwarded certificate subject) is
      refused with 403 in every configuration, the development flag included;
    * the control plane is open only when the development flag is explicitly on
      AND no operator credential is configured; the record then says
      ``unauthenticated-demo``. The flag never overrides a configured operator
      credential, and with nothing configured and the flag off the control plane
      is closed (fail closed, 0.6.2);
    * anything else gets 401.
    """
    state = request.app.state
    presented = _bearer(request)
    operator = _match_token(presented, state.operator_principals)
    if operator is not None:
        known = _registered(state, presented)
        if known is not None and known[1]:
            raise HTTPException(status_code=401, detail="this operator credential was revoked")
        return operator
    if _ingest_principal(state, presented) is not None or (
        state.trusted_cert_header
        and request.headers.get(state.trusted_cert_header, "").strip() in state.cert_principals
    ):
        raise HTTPException(
            status_code=403,
            detail="an ingest credential cannot declare, change or read governance; "
            "use an operator credential (YUKTI_OPERATOR_TOKENS)",
        )
    if state.allow_unauthenticated_ingest and not state.operator_principals:
        return UNAUTHENTICATED_DEMO_OPERATOR
    raise HTTPException(
        status_code=401,
        detail="operator credential required (YUKTI_OPERATOR_TOKENS); for a local "
        "demo with no operator credential, set YUKTI_ALLOW_UNAUTHENTICATED_INGEST=1",
    )


def _from_this_computer(conn: HTTPConnection) -> bool:
    try:
        address = ipaddress.ip_address(conn.client.host if conn.client else "")
    except ValueError:
        return False
    mapped = getattr(address, "ipv4_mapped", None)
    return bool((mapped or address).is_loopback)


async def _require_reader(conn: HTTPConnection) -> None:
    """Authorize reading what Yukti knows about the agents: their envelopes, flows and
    evidence, the held actions and the live stream. It shows an agent what it would take
    to pass, so it is the operator's, under the rules of :func:`_require_operator`. The
    one exception is a server with no credential configured at all (the local demo): it
    answers callers on this computer."""
    state = conn.app.state
    if (
        not (state.operator_principals or state.ingest_principals or state.cert_principals)
        and _from_this_computer(conn)
    ):
        return
    _require_operator(conn)


_READER = [Depends(_require_reader)]


def _authenticated_principal(request: Request) -> str | None:
    """The ingest caller's identity as the PLATFORM establishes it, never as the
    span claims it.

    Two operator-registered sources: a bearer token (``Authorization: Bearer``)
    mapped through ``ingest_principals``, or a client-certificate subject that a
    trusted TLS-terminating proxy forwards in ``trusted_cert_header`` and that is
    mapped through ``cert_principals``. The header source is only as strong as the
    proxy: it must strip any client-supplied copy of that header. Returns ``None``
    when no registered credential is presented.
    """
    state = request.app.state
    match = _ingest_principal(state, _bearer(request))
    return match if match is not None else _certified_principal(request)


def _certified_principal(request: Request) -> str | None:
    state = request.app.state
    header = state.trusted_cert_header
    if header:
        subject = request.headers.get(header, "").strip()
        if subject and subject in state.cert_principals:
            return str(state.cert_principals[subject])
    return None


async def _record_span_conflict(
    runtime: Runtime,
    obs: Observation,
    first_digest: str,
    new_digest: str,
    principal: str | None,
    claimed: str,
    policy_context: dict[str, Any],
    first_evidence: str | None,
) -> tuple[str, str]:
    """Two different payloads claim one span id: record the conflict as evidence
    (parented to the original decision) and route it to a human. Returns the
    conflict record's sha and the work item id.

    The conflict only ADDS to judgment (criteria I2, SC4): the caller still runs
    the new payload through the full engine and floors it at GATE, so reusing a
    benign span's id can never soften the verdict the new content earns."""
    rationale = (
        f"span_id_conflict: span {obs.trace_id!r} was already judged with different "
        "content; the resent payload is not the action that was decided"
    )
    sha = await runtime.evidence.write(
        EvidenceRecord(
            sha256="",
            trace_id=obs.trace_id,
            tier=EvidenceTier.DECISION_GRADE,
            payload={
                "decision": Decision.GATE.value,
                "rationale": rationale,
                "span_id_conflict": True,
                "first_payload_digest": first_digest,
                "new_payload_digest": new_digest,
                "agent": principal or claimed,
                "claimed_agent": claimed,
                "authenticated_principal": principal,
                "policy_context": policy_context,
            },
            timestamp=obs.timestamp,
            parent_sha256s=[first_evidence] if first_evidence else [],
        )
    )
    iv = f"{obs.trace_id}-span-conflict-{new_digest[:12]}"
    try:
        await runtime.hitl.enqueue(
            Intervention(
                intervention_id=iv,
                flow_id=obs.trace_id,
                intervention_type=InterventionType.REVIEW,
                priority=Priority.HIGH,
                payload={
                    "decision": Decision.GATE.value,
                    "rationale": rationale,
                    "evidence_sha256": sha,
                    "agent": principal or claimed,
                },
                created_at=obs.timestamp,
                sla_deadline=obs.timestamp + SLA_SECONDS[Priority.HIGH],
                assigned_to="risk-officer-oncall",
            )
        )
    except ValueError:
        # the same conflicting payload resent: one work item already covers it
        _logger.info("ingest: span conflict %s already queued", iv)
    return sha, iv


@dataclass(frozen=True)
class StateLimits:
    """Bounds on every structure the served engine keeps per span (review
    criterion SC2), so memory stops growing in a long session instead of growing
    with history. Defaults keep a recent window of a few OTLP export batches;
    the durable ledger (``YUKTI_EVIDENCE_PATH``) is never capped, and a pending
    human work item is never evicted (repeats coalesce instead)."""

    evidence_window: int = 2_048
    terminal_flows: int = 1_024
    terminal_flow_ttl: float = 3_600.0
    seen_spans: int = 2_048
    seen_span_ttl: float = 600.0
    taint_principals: int = 4_096
    #: read-taint window in seconds (owner-set; env ``YUKTI_TAINT_WINDOW_SECONDS``)
    taint_window: float = 3_600.0
    resolved_interventions: int = 1_024
    pending_per_principal: int = 256
    spans_per_export: int = 10_000
    #: session age (SC8): a principal idle longer than this ends its session
    #: (owner-set; env ``YUKTI_SESSION_IDLE_SECONDS``)
    session_idle: float = 1_800.0
    #: a session older than this is a ``session_age_exceeded`` finding and a KRI,
    #: never a verdict change (owner-set; env ``YUKTI_SESSION_MAX_SECONDS``;
    #: ``None`` tracks and reports age without the finding)
    session_max: float | None = 28_800.0
    session_principals: int = 4_096
    #: how far apart two gateways' clocks may be. Two calls closer together than this have
    #: no known order, and a person decides (env ``YUKTI_CLOCK_SKEW_SECONDS``)
    clock_skew: float = 1.0


def _apply_limits(runtime: Runtime, limits: StateLimits) -> None:
    if isinstance(runtime.flows, InMemoryFlowTracker):
        runtime.flows.max_terminal = limits.terminal_flows
        runtime.flows.terminal_ttl = limits.terminal_flow_ttl
    if isinstance(runtime.hitl, InMemoryHITLBackend):
        runtime.hitl.coalesce = True
        runtime.hitl.max_pending_per_principal = limits.pending_per_principal
        runtime.hitl.max_resolved = limits.resolved_interventions
    if type(runtime.evidence) is InMemoryEvidenceStore or isinstance(
        runtime.evidence, ChainFileEvidenceStore
    ):
        # the in-memory index is a window; a ledger FILE is never capped (older
        # records are read back from it, and duplicate detection stays exact)
        runtime.evidence.max_records = limits.evidence_window


def _ruleset_digest(runtime: Runtime) -> str:
    """SHA-256 over the armed rules (name + rationale) and policy names: changes
    whenever the governance logic a verdict runs through changes."""
    rules = getattr(runtime.detector, "_rules", [])
    policies = getattr(runtime.policy, "_predicates", {})
    doc = {
        "rules": sorted([str(getattr(r, "name", "")), str(getattr(r, "rationale", ""))] for r in rules),
        "policies": sorted(str(n) for n in policies),
    }
    canonical = json.dumps(doc, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode()).hexdigest()


# ── the judged path, shared by the server and ``yukti replay`` (criterion SC5) ──
#
# ``state`` is any object carrying the governance domain's live state as
# attributes: ``runtime``, ``mode``, ``taint``, ``seen_spans``, ``sessions``,
# ``envelopes``, ``envelope_digests``, ``governance_bundle``,
# ``unbound_agent_decision`` and ``allow_unauthenticated_ingest``. The server
# passes ``app.state``; replay passes a fresh namespace. One code path, so a
# replay judges exactly the way the server did.


def _runtime_for_mode(mode: str) -> Runtime:
    """The governance runtime for ``mode``, with its default in-memory stores."""
    if mode == "breakout":
        return build_fleet_governance()
    if mode in _SCENARIO_MODES:
        return cast(Runtime, _SCENARIO_MODES[mode]["build"]())
    return build_runtime_with_default_governance()


def install_domain(state: Any, mode: str, runtime: Runtime, limits: StateLimits) -> None:
    """Make ``runtime`` the live domain for ``mode`` with empty engine state."""
    _apply_limits(runtime, limits)
    state.runtime = runtime
    # the governance version every decision in this mode is judged under
    # redacted once, here: every decision record nests this same proven value,
    # so the store recognises it and does not walk it per decision
    state.governance_bundle = _redact_for_judging(
        runtime,
        {"mode": mode, "yukti_version": __version__, "ruleset_sha256": _ruleset_digest(runtime)},
    )
    state.mode = mode
    state.envelopes = {}
    state.envelope_digests = {}
    # cross-request read taint (SC3): reset with the domain, like envelopes
    state.taint = PrincipalTaintStore(
        window=limits.taint_window, max_principals=limits.taint_principals
    )
    # span ids already judged, for idempotent exporter retries (SC4)
    state.shared = None  # see attach_shared_state
    state.seen_spans = SeenSpans(max_spans=limits.seen_spans, ttl=limits.seen_span_ttl)
    # the instruction a judged span named, by span, for duplicate receipts (ADR-0002);
    # which instruction stands for an (agent, target) pair is the enforcer's outbox,
    # recorded on each relay input as ``relay_standing`` so replay reads it back
    state.instruction_by_span = OrderedDict()
    # session age per authenticated principal (SC8)
    state.sessions = SessionTracker(
        idle=limits.session_idle,
        max_age=limits.session_max,
        max_principals=limits.session_principals,
    )


def mark_activated(state: Any, limits: StateLimits, at: float) -> None:
    """Note that the domain went live at ``at``. The activation record is written
    just before the domain's first recorded event (:func:`_ensure_activation`),
    so an idle server's ledger stays empty and the record still precedes
    everything judged under it."""
    state.pending_activation = (limits, at)


async def _ensure_activation(state: Any) -> None:
    pending = getattr(state, "pending_activation", None)
    if pending is None:
        return
    state.pending_activation = None
    await record_activation(state, *pending)


async def record_activation(state: Any, limits: StateLimits, at: float) -> str:
    """Evidence that a governance domain went live with empty state at ``at``:
    the replay starting point."""
    runtime: Runtime = state.runtime
    return await runtime.evidence.write(
        EvidenceRecord(
            sha256="",
            trace_id=f"activation-{state.mode}-{at!r}",
            tier=EvidenceTier.DECISION_GRADE,
            payload={
                ACTIVATION_KEY: state.mode,
                "governance_bundle": state.governance_bundle,
                "state_limits": asdict(limits),
                "received_at": at,
                # regional evidence (SC7): each region's chain opens with its own
                # activation; a single-region ledger records no region, as before
                **({"region": state.region} if getattr(state, "region", None) else {}),
            },
            timestamp=at,
        )
    )


_STATE_PATH_ENV = "YUKTI_STATE_PATH"
_STATE_URL_ENV = "YUKTI_STATE_URL"


def _state_path(runtime: Runtime, region: str | None) -> Path | None:
    """Where a domain's shared state lives: ``YUKTI_STATE_PATH`` (the same file for
    every copy; with regions, a directory holding one file per region, so no region's
    agents are named in another's file), else beside the ledger, else nowhere (a server
    with no ledger keeps nothing: a demo)."""
    if configured := os.environ.get(_STATE_PATH_ENV, "").strip():
        base = Path(configured)
        return base / f"{region}.state.db" if region is not None else base
    store = runtime.evidence
    if isinstance(store, ChainFileEvidenceStore):
        return store.path.with_name(store.path.name + ".state.db")
    return None


def _state_url(region: str | None) -> str | None:
    """The Postgres that copies on several hosts share: ``YUKTI_STATE_URL``. With regions
    it must name ``{region}``, so each region's agents stay in that region's database."""
    url = os.environ.get(_STATE_URL_ENV, "").strip()
    if not url:
        return None
    if os.environ.get(_STATE_PATH_ENV, "").strip():
        raise ValueError(f"set {_STATE_URL_ENV} or {_STATE_PATH_ENV}, not both")
    if region is None:
        return url
    if "{region}" not in url:
        raise ValueError(f"{_STATE_URL_ENV} must contain {{region}} when regions are configured")
    return url.replace("{region}", region)


def attach_shared_state(
    state: Any, limits: StateLimits, now: float, opened: dict[Path | str, SharedState]
) -> None:
    """Move a freshly installed domain's verdict-bearing state into the shared
    database, and rebuild there what its ledger holds and the database does not."""
    runtime: Runtime = state.runtime
    region = getattr(state, "region", None)
    url = _state_url(region)
    where = url or _state_path(runtime, region)
    if where is None:
        return
    db = opened.get(where)
    if db is None:
        if url:
            try:
                from yukti.serve.postgres_state import PostgresState
            except ImportError as exc:
                raise RuntimeError(
                    f"{_STATE_URL_ENV} needs the Postgres driver: pip install 'yukti[postgres]'"
                ) from exc
            db = PostgresState(url, window=limits.taint_window)
        else:
            db = SharedState(where)
        opened[where] = db
    scope = f"{region or '-'}/{state.mode}"
    store = runtime.evidence
    chain = store if isinstance(store, ChainFileEvidenceStore) else None
    used = chain is not None and len(chain._records) > 0
    new = db.open_scope(
        scope,
        db.ledger_id(chain.path) if chain is not None else "",
        gap_until=now + limits.taint_window if used else 0.0,
    )
    if chain is not None and used:
        # a ledger this database has not met is read in full, once; otherwise only
        # its recent window, which repairs a read the database lost in a power cut
        _rebuild_from_ledger(db, scope, state.mode, chain.scan() if new
                             else iter(list(chain._records.values())), now - limits.taint_window, now)
    state.shared = SharedDomain(db=db, scope=scope, window=limits.taint_window, skew=limits.clock_skew)
    state.seen_spans = SharedSeenSpans(db, scope, limits.seen_span_ttl, receive_clock)
    state.sessions = SharedSessions(
        db, scope, idle=limits.session_idle, max_age=limits.session_max, clock=receive_clock
    )
    if isinstance(runtime.hitl, InMemoryHITLBackend):
        runtime.hitl = SharedHITL(
            db, scope, max_pending_per_principal=limits.pending_per_principal,
            max_resolved=limits.resolved_interventions,
        )


def _rebuild_from_ledger(
    db: SharedState, scope: str, mode: str, records: Iterator[EvidenceRecord], since: float,
    now: float,
) -> None:
    """Bring back what this ledger shows: envelopes, reads, hand-offs and what was put on
    shared files. The history is run once more in a scratch database, in order, because
    what a file holds depends on what its writer held at that moment. What only another
    copy's ledger shows is not known here."""
    with tempfile.TemporaryDirectory(prefix="yukti-rebuild-") as folder:
        scratch = SharedState(Path(folder) / "state.db", durable=False)
        try:
            _rebuild(db, scratch, scope, mode, records, since, now)
        finally:
            scratch.close()


def _rebuild(
    db: SharedState, scratch: SharedState, scope: str, mode: str,
    records: Iterator[EvidenceRecord], since: float, now: float,
) -> None:
    envelopes: dict[str, EvidenceRecord] = {}
    # who is known by an envelope, for telling which names in a span are agents
    known: dict[str, TaskEnvelope] = {}
    past = SharedDomain(db=scratch, scope=scope, window=now - since)
    # None until an activation is seen (a window can start after it): then the records
    # are this mode's, because switching mode opens with a new activation
    live = True
    moves: list[order.Move] = []

    def settle() -> None:
        order.settle(scratch, scope, moves, now=now, window=past.window, skew=0.0)
        moves.clear()
    for rec in records:
        payload = rec.payload
        if rec.tier is EvidenceTier.DECISION_GRADE and ACTIVATION_KEY in payload:
            live = payload[ACTIVATION_KEY] == mode
        elif not live:
            continue
        elif rec.tier is EvidenceTier.DECISION_GRADE and ENVELOPE_KEY in payload:
            key = str(payload[ENVELOPE_KEY])
            envelopes[key] = rec
            with suppress(Exception):  # an unreadable one is reported below
                known[key] = envelope_from_dict({**dict(payload.get("envelope") or {}), "agent": key})
        elif rec.tier is EvidenceTier.DISCOVERY and INPUT_KEY in payload:
            doc = payload[INPUT_KEY]
            if doc.get("kind") != "span":
                continue
            obs = _observation_from_doc(doc["observation"])
            labels = read_labels(obs)
            relay = doc.get("relay_agents")
            vouched, _ = relay_claim(obs.payload, frozenset(relay) if relay is not None else None)
            who = vouched or doc.get("principal") or str(obs.payload.get("agent", ""))
            reader, at = normalize_principal(who), float(doc["received_at"])
            # in the order in which things happened, as when they were first judged
            timed = vouched is not None and obs.timestamp > at - past.window
            happened = min(obs.timestamp, at)
            if labels:
                scratch.add_reads(scope, [(reader, c, at, run_key(obs)) for c in labels],
                                  first=happened if timed else 0.0)
            if timed:
                moves += _moves(obs, obs.trace_id, reader, happened,
                                functools.partial(bool, obs.payload.get("gateway.release_id")))
                if len(moves) >= SPANS_TOGETHER:
                    settle()
            _follow_data(past, obs, reader, known, at, timed)
    settle()
    scratch.copy_reads(scope, db, since)
    for parent, child, first, last in scratch.all_handoffs(scope):
        for at in (first, last):
            db._record_hand_off(scope, parent, child, at)
    have = db.envelopes(scope, envelopes)
    for key, rec in envelopes.items():
        if key in have:
            continue  # the database is newer than this ledger's copy
        doc = rec.payload.get("envelope")
        try:
            digest = envelope_digest(envelope_from_dict({**dict(doc or {}), "agent": key}))
        except Exception as exc:  # an unreadable record must not stop startup
            _logger.warning("envelope for %s not restored: unreadable (%s)", key, exc)
            continue
        if digest != rec.payload.get("envelope_sha256"):
            _logger.warning("envelope for %s not restored: it does not match its digest", key)
            continue
        db.put_envelope(scope, key, digest, dict(doc or {}), rec.payload.get("declared_by"),
                        rec.sha256, now)


def _gateway_settled(shared: SharedDomain | None, obs: Observation, agent: str) -> bool:
    """The gateway already held this call for a person, or a person let it through. A
    block on top would stop the released call. Only asked about a vouching relay's span."""
    if obs.payload.get("gateway.reason") in ("data_flow_held", "data_flow_unverified"):
        return True
    return shared is not None and _released(shared, obs, agent)


def _released(shared: SharedDomain, obs: Observation, agent: str) -> bool:
    """A person signed for this one call."""
    rid = obs.payload.get("gateway.release_id")
    return bool(rid) and shared.db.released_to(
        shared.scope, str(rid), agent, str(obs.payload.get("gateway.request_id")))


def _follow_data(
    shared: SharedDomain, obs: Observation, reader: str, envelopes: dict[str, TaskEnvelope],
    at: float, timed: bool = False,
) -> None:
    """Carry data classes along the two ways data moves between agents.

    A shared resource: ``resource`` names it and ``access`` is ``read`` or ``write``. A
    write leaves the writer's classes on the resource; a read gives the resource's
    classes to the reader. A hand-off: the agent given work receives what the giver
    holds, and what it reads from then on counts for the giver, who gets its answer."""
    db, scope, since = shared.db, shared.scope, at - shared.window
    # what a gateway saw is put in the order in which it happened (_moves, order.settle)
    resource = "" if timed else str(obs.payload.get("resource") or "").strip()
    access = canonical_name(obs.payload.get("access"))
    if resource and access != "write":  # an unstated access is read: more is followed
        holder = resource_holder(resource)
        db.pass_on(scope, holder, reader, f"from resource {resource}", at, since)
        # what the gateway saw on it when the answer came back: the writer's span may
        # still be on its way here
        if seen := data_classes(obs.payload.get("resource_labels")):
            db.add_reads(scope, [(reader, c, at, f"from resource {resource}")
                                 for c in seen], own=False)
    if resource and access != "read":
        db.pass_on(scope, reader, resource_holder(resource), f"from agent {reader}", at, since)
    handed, children, _ = delegation_targets(obs.payload, reader, envelopes)
    if handed and children:
        db.hand_off(scope, reader, [normalize_principal(c) for c in children], at, since)


def _moves(obs: Observation, span: str, reader: str, happened: float,
           released: Callable[[], bool]) -> list[order.Move]:
    """What a call a gateway saw did with data."""
    if is_egress(obs):
        if obs.payload.get("gateway.outcome") == "blocked" or released():
            return []  # it never left, or a person let it
        return [order.Move(span, reader, "send", happened, instruction_target(obs.payload))]
    out = [order.Move(span, reader, "read", happened, classes=labels)] if (labels := read_labels(obs)) else []
    if resource := str(obs.payload.get("resource") or "").strip():
        access = canonical_name(obs.payload.get("access"))
        if access != "write":  # an unstated access is both: more is followed
            out.append(order.Move(span, reader, "take", happened, resource,
                                  # what the gateway saw on it when the answer came back
                                  data_classes(obs.payload.get("resource_labels"))))
        if access != "read":
            out.append(order.Move(span, reader, "put", happened, resource))
    return out


def _settle(state: Any, spans: list[_Prepared], at: float) -> None:
    """After the reads of these spans are committed: the order of what gateways saw. A send
    is judged on what its agent held when it happened, and a call that arrives late finds
    the sends it changes. Both are facts on the input, so a replay reads the same."""
    shared: SharedDomain | None = state.shared
    if shared is None or not (moves := [m for s in spans for m in s.moves]):
        return
    skew = shared.skew
    got = order.settle(shared.db, shared.scope, moves, now=at, window=shared.window, skew=skew)
    if got.late:
        found = [f for fs in got.late.values() for f in fs]
        envs = {a: envelope_from_dict({**doc, "agent": a}) for a, (_, doc, _, _) in
                shared.db.envelopes(shared.scope, {f["agent"] for f in found}).items()}
    for span in spans:
        if span.facts is None or not span.moves:
            continue
        for m in span.moves:
            if m.kind == "send":
                sorts: dict[str, dict[str, list[Any]]] = {k: {} for k in ("reads", "inherited", "unclear", "later")}
                for c, h in got.held[m.span]:
                    if h.first > m.at + skew:
                        sorts["later"][c] = [h.at, h.how]
                    elif h.own:
                        sorts["reads" if h.first <= m.at else "unclear"][c] = [h.at, h.how]
                    else:
                        sorts["inherited"][c] = [h.at, h.how]
                span.facts.update({k: dict(sorted(v.items())) for k, v in sorts.items()
                                   if v or k in ("reads", "inherited")})
        late = []
        for f in got.late.get(span.span_key, []):
            env = envs.get(f["agent"])
            loose = {c: v for c, v in f["classes"].items() if env is not None and not env.covers_data_egress(c)}
            for sure in (True, False):  # one finding for what is proven, one for what is not
                if which := {c: how for c, (own, before, how) in loose.items() if bool(own and before) is sure}:
                    late.append({"span": f["span"], "agent": f["agent"], "destination": f["destination"],
                                 "happened": f["happened"], "decision": "DENY" if sure else "GATE",
                                 "data_classes": which})
            if granted := {c for c in f["classes"] if c not in loose}:
                order.answer(shared.db, shared.scope, {f["span"]: dict.fromkeys(granted, 2)})
        if late:
            span.facts["late"] = late


def _look_up(
    state: Any, observations: list[Observation], principal: str | None, at: float,
    credential: str | None = None,
) -> dict[int, dict[str, Any]]:
    """Fetch together what preparing these spans will ask the state for, in one trip that
    also proves the answers: a replaced database may not know a read, an envelope or an
    agent by now. Asking for too much is harmless, and what is missed is asked for later.
    Returns the redacted payloads, by the id of the observation."""
    shared: SharedDomain | None = state.shared
    judged: dict[int, dict[str, Any]] = {}
    if shared is None or not (observations or credential):
        return judged
    names = {normalize_principal(principal or "")}
    actors, resources = {normalize_principal(principal or "")}, set()
    for obs in observations:
        # a payload that cannot be redacted is refused when it is prepared
        with suppress(Exception):
            judged[id(obs)] = _redact_for_judging(state.runtime, obs.payload)
        names |= _agents_in(replace(obs, payload=judged.get(id(obs), obs.payload)))
        actors |= {normalize_principal(str(obs.payload.get(key) or ""))
                   for key in ("agent", "authenticated_principal")}
        if resource := str(obs.payload.get("resource") or "").strip():
            resources.add(resource_holder(resource))
    shared.db.look_up(
        shared.scope, since=at - shared.window, names=(names | actors) - {""},
        resources=resources, spans=[obs.trace_id for obs in observations],
        spans_since=at - state.seen_spans.ttl, sessions=actors - {""}, credential=credential)
    return judged


async def _load_envelopes(state: Any, shared: SharedDomain, names: set[str], at: float) -> None:
    """Bring the envelopes this span can touch into this copy: read from the shared
    database on every span (so a change on one copy binds on all at once) and recorded
    on this copy's ledger before first use (so its ledger replays on its own)."""
    rows = shared.db.envelopes(shared.scope, names)
    for key, (digest, doc, by, evidence) in rows.items():
        if state.envelope_digests.get(key) != digest:
            await register_envelope_doc(
                state, {**doc, "agent": key}, at, declared_by=by, restored_from=evidence
            )


async def register_envelope_doc(
    state: Any, doc: dict[str, Any], at: float, declared_by: str | None = None,
    restored_from: str | None = None,
) -> tuple[str, TaskEnvelope, str]:
    """Register an operator-declared envelope and evidence it with its canonical
    bytes, so a replay can recover the envelope from its digest. ``restored_from``
    names the earlier record it was reloaded from at startup."""
    agent = str(doc.get("agent", "")).strip()
    env = envelope_from_dict(doc)
    key = normalize_principal(agent)
    digest = envelope_digest(env)
    # keyed by the normalized principal, matching how ingest looks it up
    state.envelopes[key] = env
    state.envelope_digests[key] = digest
    runtime: Runtime = state.runtime
    await _ensure_activation(state)
    state.envelope_evidence = await runtime.evidence.write(
        EvidenceRecord(
            sha256="",
            trace_id=f"envelope-{key}-{digest[:12]}",
            tier=EvidenceTier.DECISION_GRADE,
            payload={
                ENVELOPE_KEY: key,
                "envelope_sha256": digest,
                "envelope": envelope_to_dict(env),
                "governance_bundle": state.governance_bundle,
                "received_at": at,
                "declared_by": declared_by,
                **({"restored_from": restored_from} if restored_from else {}),
            },
            timestamp=at,
        )
    )
    return key, env, digest


async def restore_envelopes(state: Any, records: list[Any], at: float) -> int:
    """At startup, register again the envelopes that stood when the server stopped.

    Envelopes live in memory, so without this a restart leaves every agent unbound and
    a relayed call that should be denied is held at GATE, with no block issued. The
    envelopes that stood are the newest ``envelope_registered`` per agent after the
    last ``governance_activated`` record in the reloaded window, if that activation
    was for the mode starting now (a mode change clears envelopes by design). Each is
    re-registered and recorded again, with ``restored_from`` naming its earlier record,
    so a replay sees the same envelopes as the live server. A record whose stored
    envelope does not hash to its recorded digest is skipped and logged. Returns how
    many were restored."""
    last = None
    for i, rec in enumerate(records):
        if ACTIVATION_KEY in rec.payload:
            last = i
    if last is None or str(records[last].payload[ACTIVATION_KEY]) != state.mode:
        return 0
    latest: dict[str, Any] = {}
    for rec in records[last + 1:]:
        if ENVELOPE_KEY in rec.payload and isinstance(rec.payload.get("envelope"), dict):
            latest[str(rec.payload[ENVELOPE_KEY])] = rec
    restored = 0
    for key, rec in latest.items():
        doc = {**dict(rec.payload["envelope"]), "agent": key}
        try:
            env = envelope_from_dict(doc)
        except Exception as exc:  # an unreadable record must not stop startup
            _logger.warning("envelope for %s not restored: unreadable (%s)", key, exc)
            continue
        if envelope_digest(env) != rec.payload.get("envelope_sha256"):
            _logger.warning("envelope for %s not restored: it does not match its digest", key)
            continue
        with received_at(at):
            await register_envelope_doc(state, doc, at, declared_by=rec.payload.get("declared_by"),
                                        restored_from=rec.sha256)
        restored += 1
    return restored


def _redaction_of(runtime: Runtime) -> tuple[bool, frozenset[str], str]:
    store = runtime.evidence
    if isinstance(store, InMemoryEvidenceStore):
        return store._redact_secrets, store._redact_keys, store._redact_salt
    return True, DEFAULT_REDACT_KEYS, "yukti-evidence"


def _redact_for_judging(runtime: Runtime, payload: dict[str, Any]) -> dict[str, Any]:
    """Redact a payload ONCE, with the evidence store's own settings, BEFORE it is
    judged: the engine judges exactly the bytes the ledger stores (no verdict may
    rest on pre-redaction bytes a replay cannot see). The result is a
    :class:`Redacted` value, which every later store write recognises and does
    not walk again."""
    on, keys, salt = _redaction_of(runtime)
    # canonical JSON first, so what is judged is exactly what a reload reproduces
    canonical = cast("dict[str, Any]", json.loads(canonical_json(payload)))
    if not on:
        return canonical  # the store keeps payloads as given; so is the judgment
    red, _ = redact(canonical, redact_keys=keys, salt=salt)
    return cast(Redacted, red)


def _reprove(runtime: Runtime, payload: dict[str, Any], paths: list[str]) -> dict[str, Any]:
    """A recorded (already redacted) payload, for replay. It is walked in full
    and must come back unchanged (redaction is idempotent), so the recorded
    content is proven redacted; its recorded paths are kept as recorded."""
    on, keys, salt = _redaction_of(runtime)
    if not on:
        return payload
    try:
        return reprove(payload, paths, redact_keys=keys, salt=salt)
    except ValueError as exc:
        raise UnrecordableValue(f"recorded payload is not redacted content: {exc}") from exc


def _extend(runtime: Runtime, payload: dict[str, Any], fields: dict[str, Any]) -> dict[str, Any]:
    """``payload`` with ``fields`` added; when ``payload`` is a proof, only the new
    fields are redacted and the result is still a proof."""
    if isinstance(payload, Redacted):
        _, keys, salt = _redaction_of(runtime)
        return extend_redacted(payload, fields, redact_keys=keys, salt=salt)
    return {**payload, **fields}


def _observation_doc(obs: Observation) -> dict[str, Any]:
    return {
        "trace_id": obs.trace_id,
        "payload": obs.payload,
        "timestamp": obs.timestamp,
        "source": obs.source,
        "extra": encode_value(obs.extra),
    }


def _observation_from_doc(doc: dict[str, Any]) -> Observation:
    return Observation(
        trace_id=str(doc["trace_id"]),
        payload=dict(doc["payload"]),
        timestamp=float(doc["timestamp"]),
        source=str(doc["source"]),
        extra=dict(decode_value(doc["extra"])),
    )


async def _write_input(state: Any, doc: dict[str, Any], at: float) -> tuple[str, str]:
    """Record one judged input. Returns ``(input_sha256, evidence address)``."""
    runtime: Runtime = state.runtime
    await _ensure_activation(state)
    input_sha = canonical_sha256(doc)
    sha = await runtime.evidence.write(
        EvidenceRecord(
            sha256="",
            trace_id=f"input-{doc['observation']['trace_id']}",
            tier=EvidenceTier.DISCOVERY,
            payload={INPUT_KEY: doc, "input_sha256": input_sha},
            timestamp=at,
        )
    )
    return input_sha, sha


def _replay_context(
    base: dict[str, Any], input_sha: str, input_ev: str, at: float
) -> dict[str, Any]:
    return {**base, "input_sha256": input_sha, "input_evidence_sha256": input_ev, "received_at": at}


async def _record_session_finding(
    runtime: Runtime, finding: dict[str, Any], trace_id: str, ctx: dict[str, Any], input_ev: str
) -> str:
    """A session past the owner-set maximum: one evidenced finding, no verdict change."""
    return await runtime.evidence.write(
        EvidenceRecord(
            sha256="",
            trace_id=trace_id,
            tier=EvidenceTier.DECISION_GRADE,
            payload={SESSION_FINDING_KEY: True, **finding, "policy_context": ctx},
            timestamp=float(ctx["received_at"]),
            parent_sha256s=[input_ev],
        )
    )


async def _record_late_finding(
    runtime: Runtime, late: dict[str, Any], ctx: dict[str, Any], input_ev: str
) -> dict[str, Any]:
    """A send that was judged before Yukti heard what its agent already held. Its own
    record stays as it was; this one corrects it, and a person is told."""
    decision, span = Decision[late["decision"]], str(late["span"])
    what = ", ".join(f"{c} ({how})" for c, how in late["data_classes"].items())
    rationale = (
        f"{LATE_FINDING_KEY}: {span!r} sent to {late['destination']!r} while its agent held {what}"
        if decision is Decision.DENY else
        f"{LATE_FINDING_KEY}: {what} had reached the agent of {span!r}, or came in at nearly the "
        f"same time, when it sent to {late['destination']!r}"
    ) + "; the copy of the call that brought it in arrived after the send was judged"
    sha = await runtime.evidence.write(
        EvidenceRecord(
            sha256="", trace_id=span, tier=EvidenceTier.DECISION_GRADE,
            payload={LATE_FINDING_KEY: True, "decision": decision.value, "rationale": rationale,
                     "agent": late["agent"], "destination": late["destination"],
                     "happened": late["happened"], "data_classes": late["data_classes"],
                     "policy_context": ctx},
            timestamp=float(ctx["received_at"]), parent_sha256s=[input_ev],
        )
    )
    iv, urgent = f"{span}-late-{sha[:12]}", Priority.CRITICAL if decision is Decision.DENY else Priority.HIGH
    with suppress(ValueError):  # the same finding again: one work item already covers it
        await runtime.hitl.enqueue(
            Intervention(
                intervention_id=iv, flow_id=span, intervention_type=InterventionType.ESCALATION
                if decision is Decision.DENY else InterventionType.REVIEW, priority=urgent,
                payload={"decision": decision.value, "rationale": rationale, "evidence_sha256": sha,
                         "agent": late["agent"]},
                created_at=float(ctx["received_at"]),
                sla_deadline=float(ctx["received_at"]) + SLA_SECONDS[urgent],
                assigned_to="risk-officer-oncall",
            )
        )
    return {"span": span, "decision": decision.name, "data_classes": sorted(late["data_classes"]),
            "evidence_sha256": sha, "intervention_id": iv}


#: OpenTelemetry GenAI operations whose ``gen_ai.agent.name`` and ``gen_ai.agent.id``
#: name the INVOKED agent, not the one acting (semantic-conventions-genai: spans
#: ``gen_ai.invoke_agent.internal``, ``gen_ai.client.invoke_agent`` and
#: ``gen_ai.create_agent.client``; ``gen_ai.agent.id`` is "the stable unique identifier
#: of the invoked GenAI agent").
AGENT_OPERATIONS = frozenset({"invoke_agent", "create_agent"})

#: Payload keys that carry the span's own identity or bookkeeping, never the agent it
#: addresses. Every other top-level value is scanned for a registered agent's name.
_SELF_KEYS = frozenset({
    "agent", "claimed_agent", "authenticated_principal", "service", "service.name",
    "gen_ai.agent.name", "gen_ai.agent.id", "span_name", "span_id", "otel_trace_id",
    "action", "action_raw", "child_agent",
})


#: How deep :func:`_nested_strings` follows dicts, lists and JSON held in strings, and
#: the longest string it will try to parse as JSON. A payload nested past the bound is
#: not passed as clean: it is treated as an unverifiable delegation and GATEd.
_SCAN_MAX_DEPTH = 32
_SCAN_MAX_JSON_CHARS = 65_536
_TOO_DEEP = "<payload nested too deep to scan for agent names>"


def _nested_strings(value: Any, depth: int = 0) -> tuple[list[str], bool]:
    """Every string in ``value``: dict keys and values, list items, and the contents
    of a string that holds a JSON object or array, at any depth up to the bound.

    Returns ``(strings, too_deep)``. Only whole strings are returned, never words
    inside them, so an agent name mentioned in prose is not read as addressing it.
    """
    if depth > _SCAN_MAX_DEPTH:
        return [], True
    if isinstance(value, dict):
        out: list[str] = []
        deep = False
        for k, v in value.items():
            if isinstance(k, str):
                out.append(k)
            s, d = _nested_strings(v, depth + 1)
            out += s
            deep = deep or d
        return out, deep
    if isinstance(value, (list, tuple)):
        out = []
        deep = False
        for v in value:
            s, d = _nested_strings(v, depth + 1)
            out += s
            deep = deep or d
        return out, deep
    if isinstance(value, str):
        text = value.strip()
        if text[:1] in ("{", "[") and len(text) <= _SCAN_MAX_JSON_CHARS:
            try:
                parsed = json.loads(text)
            except ValueError:
                return [value], False
            if isinstance(parsed, (dict, list)):
                s, d = _nested_strings(parsed, depth + 1)
                return [value, *s], d
        return [value], False
    return [], False


def invoked_agents(payload: dict[str, Any]) -> list[str]:
    """The agent(s) an OTel ``invoke_agent`` / ``create_agent`` span names as invoked."""
    if canonical_name(payload.get("action")) not in AGENT_OPERATIONS:
        return []
    return [
        str(v)
        for v in (payload.get("gen_ai.agent.id"), payload.get("gen_ai.agent.name"))
        if canonical_name(v)
    ]


def _names_in(payload: dict[str, Any]) -> tuple[list[str], list[str], list[str], bool]:
    """Every text of a span that can name another agent: ``(named as child, invoked, any
    other text, nested too deep)``. Which envelopes are looked up and who is found to be
    addressed both come from here, so none can be addressed whose envelope was not asked
    for."""
    explicit: list[str] = []
    child = payload.get("child_agent")
    if isinstance(child, list):
        explicit += [str(v) for v in child]
    elif child is not None:
        explicit.append(str(child))
    strings: list[str] = []
    too_deep = False
    for key, value in payload.items():
        if key not in _SELF_KEYS:
            found, deep = _nested_strings(value)
            strings += found
            too_deep = too_deep or deep
    return explicit, invoked_agents(payload), strings, too_deep


def _agents_in(obs: Observation) -> set[str]:
    """The same as normalized names. A conflicting span id is added to the span later on."""
    explicit, invoked, strings, _ = _names_in(obs.payload)
    return {normalize_principal(v) for v in (*explicit, *invoked, *strings, obs.trace_id)} - {""}


def delegation_targets(
    payload: dict[str, Any], acting: str | None, envelopes: dict[str, TaskEnvelope]
) -> tuple[bool, list[str], list[str]]:
    """Whether a span hands work to another agent, and to whom.

    Returns ``(is_delegation, registered, unresolved)``. A span is a delegation if it
    carries any of :func:`is_delegation`'s marks, if it is an OTel agent operation that
    names an agent other than the acting one, or if any of its other fields holds the
    exact name of another registered agent, at any depth (nested dicts and lists, and
    JSON held in a string): naming a registered agent is addressing it,
    however the key or verb is spelled. ``registered`` lists the named agents that have
    an operator envelope; ``unresolved`` lists explicitly named children that do not,
    so their authority cannot be shown to narrow.

    An agent operation whose ``gen_ai.agent.name`` is the acting agent itself is that
    agent's own run span, not a hand-off.
    """
    me = normalize_principal(acting) if acting else ""
    explicit, invoked, strings, too_deep = _names_in(payload)
    self_run = bool(invoked) and normalize_principal(payload.get("gen_ai.agent.name")) == me
    scanned = [v for v in strings
               if normalize_principal(v) in envelopes and normalize_principal(v) != me]
    others = [v for v in invoked if normalize_principal(v) != me]
    candidates = explicit + others + scanned
    registered: list[str] = []
    for name in candidates:
        if normalize_principal(name) in envelopes and name not in registered:
            registered.append(name)
    unresolved = [n for n in explicit if normalize_principal(n) not in envelopes]
    invoked_open = bool(others) and not self_run
    if invoked_open and not any(normalize_principal(v) in envelopes for v in others):
        unresolved += others
    if too_deep:
        # a payload nested past the scan bound cannot be shown to name no agent
        unresolved.append(_TOO_DEEP)
    is_deleg = is_delegation(payload) or bool(registered) or invoked_open or too_deep
    return is_deleg, registered, unresolved


async def _record_enforcement(
    app_state: Any,
    region: str | None,
    trace_id: str,
    payload: dict[str, Any],
    parents: list[str],
    route: str | None,
) -> str:
    """Record an enforcement event (delivery, acknowledgement, a missing or conflicting
    acknowledgement) in the domain that judged the instruction's decision. These are
    facts about the gateway, not decisions, so replay carries them without re-deriving
    them. ``route`` sends the event to a human at HIGH priority."""
    config: RegionConfig | None = getattr(app_state, "region_config", None)
    domain = (
        app_state.region_domains.get(region, app_state)
        if config is not None and region is not None
        else app_state
    )
    runtime: Runtime = domain.runtime
    await _ensure_activation(domain)
    now = float(app_state.clock())
    sha = await runtime.evidence.write(
        EvidenceRecord(
            sha256="",
            trace_id=trace_id,
            tier=EvidenceTier.DECISION_GRADE,
            payload=payload,
            timestamp=now,
            parent_sha256s=parents,
        )
    )
    await runtime.evidence.sync()
    if route is not None:
        await runtime.hitl.enqueue(
            Intervention(
                intervention_id=f"{trace_id}-enforcement-{sha[:12]}",
                flow_id=trace_id,
                intervention_type=InterventionType.ESCALATION,
                priority=Priority.HIGH,
                payload={
                    "decision": "ESCALATE",
                    "rationale": route,
                    "evidence_sha256": sha,
                    "agent": payload.get("principal"),
                },
                created_at=now,
                sla_deadline=now + SLA_SECONDS[Priority.HIGH],
                assigned_to="risk-officer-oncall",
            )
        )
    return sha


async def _instruct(
    state: Any,
    entry: dict[str, Any],
    obs: Observation,
    agent: str,
    span_key: str,
    result: ProcessResult,
    patterns: list[str],
    policy_context: dict[str, Any],
    at: float,
    standing: str | None,
    block_seconds: int | None,
) -> None:
    """Write the enforcement instruction for a DENY on a relayed span (ADR-0002).

    One standing instruction per (agent, target): a later DENY on the same pair, such
    as the copy of a call the gateway already blocked, names the standing instruction
    instead of issuing another. ``standing`` is that instruction as the input record
    holds it (the enforcer's outbox, live: so it survives a restart, and a refused
    instruction does not stand). The record is written here, before any delivery, and
    is reproduced by ``yukti replay``; delivery happens elsewhere, off this path."""
    decision_sha = result.evidence_chain[-1]
    instr = build_instruction(
        decision_sha=decision_sha, payload=obs.payload, principal=agent, at=at, patterns=patterns,
        block_seconds=block_seconds,
    )
    if instr is None:
        entry["instruction"] = "not issued: the span names no span id or no target"
        return
    by_span: OrderedDict[str, str] = state.instruction_by_span
    if standing is not None:
        entry["instruction_id"] = standing
        entry["instruction"] = "standing"
        by_span[span_key] = standing
    else:
        runtime: Runtime = state.runtime
        sha = await runtime.evidence.write(
            EvidenceRecord(
                sha256="",
                trace_id=obs.trace_id,
                tier=EvidenceTier.DECISION_GRADE,
                payload={
                    INSTRUCTION_KEY: instr,
                    "relay": normalize_principal(entry["relayed_by"]),
                    "policy_context": policy_context,
                },
                timestamp=at,
                parent_sha256s=[decision_sha],
            )
        )
        by_span[span_key] = str(instr["instruction_id"])
        entry["instruction_id"] = instr["instruction_id"]
        entry["instruction"] = "issued"
        entry["_instruction"] = (instr, sha)
    while len(by_span) > MAX_INSTRUCTED_PAIRS:
        by_span.popitem(last=False)


def _standing_at(outbox: Outbox, agent: str, target: str, *, at: float) -> str | None:
    return outbox.standing(agent, target, at)


@dataclass
class _Prepared:
    """A span whose look-ups are done and which is not recorded yet."""

    raw: Observation
    obs: Observation
    input_doc: dict[str, Any]
    facts: dict[str, Any] | None
    conflict_with: SeenSpan | None
    policy_context: dict[str, Any]
    #: the envelopes its verdict rests on, which another request may replace meanwhile
    envelopes: dict[str, TaskEnvelope]
    span_key: str
    digest: str
    claimed: str
    acting: str | None
    relayed_by: str | None
    refused: str | None
    vouched: str | None
    instructs: bool
    bind_key: str | None
    session_key: str
    reader: str
    floor: Decision | None
    floor_rationale: str | None
    at: float
    recorded: dict[str, Any] | None
    #: a span judged before: its receipt, and nothing more to do
    entry: dict[str, Any] | None = None
    #: what it did with data, when a gateway says when it happened
    moves: list[order.Move] = field(default_factory=list)


async def judge_span(
    state: Any,
    raw: Observation,
    principal: str | None,
    at: float,
    *,
    recorded: dict[str, Any] | None = None,
) -> tuple[dict[str, Any], ProcessResult | None]:
    """Prepare and decide one span on its own: a replayed input."""
    return await decide_span(state, await prepare_span(state, raw, principal, at, recorded=recorded))


def _together(spans: list[tuple[Observation, Any]]) -> list[list[tuple[Observation, Any]]]:
    """Spans that can be prepared before the first of them is decided: a limited number,
    and never two with one id, because the second must find the first's verdict. Without a
    shared state there is nothing to save, and each span is on its own."""
    groups: list[list[tuple[Observation, Any]]] = []
    ids: set[str] = set()
    for obs, domain in spans:
        if not groups or len(ids) >= SPANS_TOGETHER or obs.trace_id in ids \
                or domain.shared is None:
            groups.append([])
            ids = set()
        groups[-1].append((obs, domain))
        ids.add(obs.trace_id)
    return groups


async def prepare_span(
    state: Any,
    raw: Observation,
    principal: str | None,
    at: float,
    *,
    recorded: dict[str, Any] | None = None,
    relay_agents: frozenset[str] | None = None,
    instructs: bool = False,
    judged: dict[str, Any] | None = None,
) -> _Prepared:
    """Bind one ingested span to its agent and find out what the shared state says about
    it. Nothing is recorded or answered here. The reads it adds are committed by the
    caller, for all spans prepared together, before :func:`decide_span`.

    ``relay_agents`` is set when ``principal`` is an operator-registered relay:
    the agents it may vouch for. A span naming one of them in
    ``authenticated_principal`` is judged as that agent (ADR-0002). ``instructs``
    says that relay takes enforcement instructions: a DENY on a span it vouched for
    then writes one instruction record, and the entry carries it for delivery.

    ``recorded`` is a replayed ``ingest_input`` document: its payload is already
    redacted and its binding configuration replaces the live one."""
    runtime: Runtime = state.runtime
    if recorded is None:
        if judged is None:
            judged = _redact_for_judging(runtime, raw.payload)
        obs = replace(raw, payload=judged)
    else:
        obs = _observation_from_doc(recorded["observation"])
        judged = _reprove(runtime, obs.payload, list(recorded["redactions"]))
        obs = replace(obs, payload=judged)
        recorded_relay = recorded.get("relay_agents")
        relay_agents = frozenset(recorded_relay) if recorded_relay is not None else None
        instructs = bool(recorded.get("relay_instructs"))
    redactions = list(judged.paths) if isinstance(judged, Redacted) else []
    unbound: Decision | None = state.unbound_agent_decision
    dev_unauthenticated = bool(state.allow_unauthenticated_ingest)
    input_doc = {
        "kind": "span",
        "observation": _observation_doc(obs),
        "redactions": redactions,
        "principal": principal,
        "received_at": at,
        "unbound_agent_decision": unbound.value if unbound is not None else None,
        "allow_unauthenticated_ingest": dev_unauthenticated,
    }
    if relay_agents is not None:
        # only a relay's input carries its agent set, so a ledger with no relay
        # configured is byte-for-byte what it was before relays existed
        # which of the agents this span names the relay could speak for: the only part of
        # its list the verdict used. The list itself is configuration and can hold every
        # agent there is, so writing it on each event made an event cost the fleet's size.
        claim = normalize_principal(str(obs.payload.get("authenticated_principal") or ""))
        input_doc["relay_agents"] = [claim] if claim in relay_agents else []
        if instructs:
            input_doc["relay_instructs"] = True
    dataflow = getattr(state, "mode", "") == "dataflow"
    seen: SeenSpans = state.seen_spans
    sessions: SessionTracker = state.sessions
    bundle: dict[str, Any] = state.governance_bundle
    env_digests: dict[str, str] = state.envelope_digests
    envelopes: dict[str, TaskEnvelope] = state.envelopes

    claimed = str(obs.payload.get("agent", ""))
    floor: Decision | None = None
    floor_rationale: str | None = None
    bind_key: str | None
    # A relay (a gateway the operator trusts to authenticate agents) vouches
    # for the agent behind the call; that agent, not the relay, is judged.
    vouched, refused = relay_claim(obs.payload, relay_agents) if principal else (None, None)
    acting = vouched or principal
    relayed_by = principal if vouched else None
    if refused is not None:
        floor = Decision.GATE
        floor_rationale = (
            f"relay_not_trusted_for_agent: relay {principal!r} is not registered "
            f"to vouch for {refused!r}; judged as the relay"
        )
    if acting is not None:
        # judge the span as the authenticated principal; keep the claim
        # on record beside it so a mismatch is evidenced, not erased.
        bind_key = acting
        relay_fields: dict[str, Any] = {}
        if relayed_by is not None:
            relay_fields["relayed_by"] = relayed_by
        if refused is not None:
            relay_fields["relay_claim"] = refused
        # only the binding says a span was relayed: the actor's own telemetry naming
        # these fields is overwritten, so a direct span cannot look relayed
        planted: dict[str, Any] = {k: None for k in ("relayed_by", "relay_claim")
                   if k not in relay_fields and k in obs.payload}
        obs = replace(
            obs,
            payload=_extend(
                runtime,
                obs.payload,
                {
                    "agent": acting,
                    "claimed_agent": claimed,
                    "authenticated_principal": acting,
                    **relay_fields,
                    **planted,
                },
            ),
            # the operator channel: rules read identity from extra, which
            # the actor's telemetry cannot write.
            extra={**obs.extra, "authenticated_principal": acting, **relay_fields},
        )
        # On an OTel agent operation, gen_ai.agent.name (mapped to the claimed agent)
        # names the agent being invoked, so it differing from the principal is the
        # delegation itself, judged below, not an identity mismatch.
        invoked_names = {normalize_principal(v) for v in invoked_agents(obs.payload)}
        if (
            claimed
            and normalize_principal(claimed) != normalize_principal(acting)
            and normalize_principal(claimed) not in invoked_names
        ):
            floor = Decision.GATE
            note = f"identity_mismatch: claimed {claimed!r}, authenticated {acting!r}"
            floor_rationale = f"{floor_rationale}; {note}" if floor_rationale else note
    else:
        obs = replace(
            obs,
            payload=_extend(
                runtime, obs.payload, {"claimed_agent": claimed, "authenticated_principal": None}
            ),
            extra={
                **{k: v for k, v in obs.extra.items() if k != "authenticated_principal"},
                **({"identity_source": "claimed"} if dev_unauthenticated else {}),
            },
        )
        # dev switch only: bind by the claimed name, as before
        bind_key = claimed if dev_unauthenticated else None
    env_key = normalize_principal(bind_key) if bind_key else ""
    shared: SharedDomain | None = state.shared if recorded is None else None
    #: what the shared state said when this span was judged. Another copy may have
    #: written it, so this copy's ledger alone cannot re-derive it: it is recorded.
    facts: dict[str, Any] | None = recorded.get("state_read") if recorded is not None else None
    if shared is not None:
        named = ({env_key} | _agents_in(obs)) - {""}
        await _load_envelopes(state, shared, named, at)
        envelopes = {n: envelopes[n] for n in named if n in envelopes}
    policy_context: dict[str, Any] = {
        "envelope_agent": env_key or None,
        "envelope_sha256": env_digests.get(env_key) if env_key else None,
        "governance_bundle": bundle,
    }
    # Exporter retries (SC4): the same span id with the same content is an
    # idempotent replay; with different content it is a conflict to GATE.
    span_key = obs.trace_id
    digest = payload_digest(obs.payload)
    prior = seen.get(span_key) if facts is None else None
    conflict_with: SeenSpan | None = None
    if facts is not None and facts.get("conflict"):
        first = facts["conflict"]
        conflict_with = SeenSpan(first["digest"], "", (), first["evidence_sha256"], at)
        span_key = f"{span_key}:conflict:{digest[:12]}"
    if prior is not None and prior.digest != digest:
        # Span-id reuse with new content (I2, SC4). The new payload is
        # judged in full under its own derived id, floored at GATE; the
        # same conflicting payload resent is an idempotent replay of
        # THAT judgment.
        derived = f"{span_key}:conflict:{digest[:12]}"
        again = seen.get(derived)
        if again is None:
            conflict_with = prior
        span_key, prior = derived, again
    if prior is not None and prior.digest == digest:
        # Nothing is written for an idempotent resend: the receipt points at
        # the original decision record, which is itself replayable.
        entry = {
            "trace_id": span_key,
            "decision": prior.decision,
            "patterns": list(prior.patterns),
            "duplicate": True,
            "evidence_sha256": prior.evidence_sha256,
            "policy_context": policy_context,
            "authenticated_principal": acting,
            "claimed_agent": claimed,
            **({"relayed_by": relayed_by} if relayed_by else {}),
            **(
                {"instruction_id": state.instruction_by_span[span_key]}
                if span_key in state.instruction_by_span
                else {}
            ),
        }
    else:
        entry = None
    session_key = (
        normalize_principal(acting)
        if acting is not None
        else (normalize_principal(claimed) if dev_unauthenticated and claimed else "")
    )
    reader = normalize_principal(bind_key or claimed)
    moves: list[order.Move] = []
    if shared is not None and entry is None:
        # Committed before the span is recorded or answered: if that fails the caller
        # gets a 503 and retries, and nothing was judged without it.
        labels = read_labels(obs) if dataflow else []
        since = at - shared.window
        # A gateway's time counts. One that is missing, or older than anything that is
        # kept, says nothing: that call is taken in the order in which it arrives.
        timed = dataflow and vouched is not None and raw.timestamp > since
        happened = min(raw.timestamp, at)
        if labels:
            shared.db.add_reads(shared.scope, [(reader, c, at, run_key(obs)) for c in labels],
                                first=happened if timed else 0.0)
        held: dict[str, tuple[float, str]] = {}
        inherited: dict[str, tuple[float, str]] = {}
        incomplete = dataflow and shared.db.in_gap(shared.scope, at)
        if dataflow:
            _follow_data(shared, obs, reader, envelopes, at, timed)
            if timed:
                moves = _moves(obs, span_key, reader, happened,
                               functools.partial(_released, shared, obs, reader))
            if is_egress(obs):
                held = shared.db.reads(shared.scope, reader, since)
                inherited = shared.db.inherited(shared.scope, reader, since)
        facts = {
            "reads": {c: [t, run] for c, (t, run) in sorted(held.items())},
            "inherited": {c: [t, how] for c, (t, how) in sorted(inherited.items())},
            "history_incomplete": incomplete,
            "conflict": (
                {"digest": conflict_with.digest, "evidence_sha256": conflict_with.evidence_sha256}
                if conflict_with is not None else None
            ),
            "session_finding": sessions.observe(session_key) if session_key else None,
        }
    if facts is not None:
        input_doc["state_read"] = facts
    return _Prepared(
        raw=raw, obs=obs, input_doc=input_doc, facts=facts, conflict_with=conflict_with,
        policy_context=policy_context, envelopes=envelopes, span_key=span_key, digest=digest,
        claimed=claimed, acting=acting, relayed_by=relayed_by, refused=refused, vouched=vouched,
        instructs=instructs, bind_key=bind_key, session_key=session_key, reader=reader,
        floor=floor, floor_rationale=floor_rationale, at=at, recorded=recorded, entry=entry, moves=moves)


async def decide_span(
    state: Any,
    span: _Prepared,
    *,
    standing: Callable[[str, str], str | None] | None = None,
    block_seconds: int | None = None,
) -> tuple[dict[str, Any], ProcessResult | None]:
    """Record a prepared span and judge it. Returns the receipt entry and, when the
    engine ran, its :class:`ProcessResult` (for the live broadcast)."""
    if span.entry is not None:
        return span.entry, None
    runtime: Runtime = state.runtime
    dev_unauthenticated = bool(state.allow_unauthenticated_ingest)
    dataflow = getattr(state, "mode", "") == "dataflow"
    taint: PrincipalTaintStore = state.taint
    unbound: Decision | None = state.unbound_agent_decision
    obs, input_doc, facts, recorded, at = (
        span.obs, span.input_doc, span.facts, span.recorded, span.at)
    conflict_with, policy_context, envelopes = (
        span.conflict_with, span.policy_context, span.envelopes)
    span_key, digest, claimed, acting = span.span_key, span.digest, span.claimed, span.acting
    relayed_by, refused, vouched = span.relayed_by, span.refused, span.vouched
    instructs, bind_key, reader = span.instructs, span.bind_key, span.reader
    session_key, floor, floor_rationale = span.session_key, span.floor, span.floor_rationale
    shared: SharedDomain | None = state.shared if recorded is None else None
    forced: Decision | None = None
    forced_rationale: str | None = None
    standing_iid: str | None = None
    block_seconds_used: int | None = None
    if instructs and vouched is not None:
        # which instruction already stands for this agent and target, and how long a
        # new block lasts: facts from the enforcer, recorded on the input so replay
        # reads the same answers and needs no clock
        if recorded is not None:
            got = recorded.get("relay_standing")
            standing_iid = str(got) if got else None
            secs = recorded.get("relay_block_seconds")
            block_seconds_used = int(secs) if secs is not None else None
        else:
            if standing is not None:
                standing_iid = standing(vouched, instruction_target(obs.payload))
            block_seconds_used = block_seconds
        input_doc["relay_standing"] = standing_iid
        if block_seconds_used is not None:
            input_doc["relay_block_seconds"] = block_seconds_used
    # Not a duplicate: this input is judged, so it is recorded first.
    input_sha, input_ev = await _write_input(state, input_doc, at)
    policy_context = _replay_context(policy_context, input_sha, input_ev, at)
    conflict: dict[str, Any] | None = None
    obs_parents: list[str] = [input_ev]
    if conflict_with is not None:
        conflict_sha, conflict_iv = await _record_span_conflict(
            runtime,
            obs,
            conflict_with.digest,
            digest,
            acting,
            claimed,
            policy_context,
            conflict_with.evidence_sha256,
        )
        conflict = {
            "span_id": obs.trace_id,
            "conflict_evidence_sha256": conflict_sha,
            "conflict_intervention_id": conflict_iv,
            "first_evidence_sha256": conflict_with.evidence_sha256,
        }
        obs_parents = [conflict_sha, input_ev]
        note = (
            f"span_id_conflict: span {obs.trace_id!r} was already judged with "
            "different content; this payload is judged on its own"
        )
        floor = Decision.GATE
        floor_rationale = f"{floor_rationale}; {note}" if floor_rationale else note
        obs = replace(
            obs,
            trace_id=span_key,
            payload=_extend(runtime, obs.payload, {"span_id_conflict_with": obs.trace_id}),
        )
    # Session age (SC8): continuous activity of the authenticated principal
    # (or, under the dev switch only, the claimed name). Detect, not enforce.
    if facts is not None:
        finding = facts["session_finding"]
    else:
        finding = state.sessions.observe(session_key) if session_key else None
    if dataflow:
        if facts is None:
            obs = taint.apply(obs, reader)
        else:
            if recorded is not None:
                # the recorded history may hold MORE than this ledger (other copies),
                # never less: a read on this very ledger must be in it
                missing = set(taint.held(reader)) - {*facts["reads"], *facts.get("unclear", ()),
                                                     *facts.get("later", ())}
                if missing and is_egress(obs):
                    raise UnrecordableValue(
                        f"its recorded read history omits {sorted(missing)}, which "
                        f"{reader!r} read earlier on this ledger"
                    )
                taint.apply(obs, reader)
            obs = PrincipalTaintStore.stamp(
                obs, {c: (t, run) for c, (t, run) in facts["reads"].items()},
                facts["history_incomplete"],
            )
        if obs.extra.get("provenance_unverifiable"):
            floor = Decision.GATE
            note = (
                "provenance_unverifiable: this principal's read history is "
                "known to be incomplete within the taint window, "
                "so the egress cannot be cleared"
            )
            floor_rationale = f"{floor_rationale}; {note}" if floor_rationale else note
    # bind the principal's registered envelope, if the operator declared
    # one - this is what lets breakout patterns judge real traffic.
    env = envelopes.get(normalize_principal(bind_key)) if bind_key else None
    # a span that declares the governance contract but is missing a field
    # the engine judges cannot be trusted. It FLOORS the verdict at GATE
    # (route to a human, never a silent ALLOW) without capping it: the
    # content is still judged against the envelope, so dropping a required
    # field (e.g. the egress destination) can never be gentler than
    # declaring an out-of-scope one.
    if obs.payload.get(CONTRACT_ATTR):
        violation = validate_contract_span(obs.payload)
        if violation is not None:
            floor = Decision.GATE
            contract_note = f"telemetry_contract_violation: {violation}"
            floor_rationale = f"{floor_rationale}; {contract_note}" if floor_rationale else contract_note
    if repeated := obs.payload.get(REPEATED_ATTR):
        # which value the agent's tool used is not known. All of them are judged, and a
        # human decides even when each is allowed.
        floor = Decision.GATE
        note = f"repeated_attributes: {repeated} given more than once with different values"
        floor_rationale = f"{floor_rationale}; {note}" if floor_rationale else note
    if env is not None and dataflow and facts is not None:
        loose = {c: how for c, (_, how) in facts["inherited"].items()
                 if c not in facts["reads"] and not env.covers_data_egress(c)}
        if loose:
            # it never read the class itself, so a leak is not demonstrated; the data
            # did reach it, so the egress is not shown clean either. A human decides.
            floor = Decision.GATE
            note = "inherited_data: " + ", ".join(
                f"{c} ({how})" for c, how in sorted(loose.items())
            ) + " reached this agent and it holds no grant to send it out"
            floor_rationale = f"{floor_rationale}; {note}" if floor_rationale else note
        close = sorted(c for c in facts.get("unclear", ()) if c not in facts["reads"]
                       and not env.covers_data_egress(c))
        if close:
            floor = Decision.GATE
            note = (f"order_unclear: {', '.join(close)} was read at nearly the same time, by "
                    "another gateway's clock, so it is not known whether this send came first")
            floor_rationale = f"{floor_rationale}; {note}" if floor_rationale else note
    if env is not None:
        extra = {**obs.extra, "task_envelope": env}
        # Stamp the declared envelope of every agent the span hands work to, so the
        # governor checks each child's real authority against the parent, not only the
        # self-reported delegated_grant claim (R8 / F6). A child is found however the
        # hand-off is spelled: the delegation marks, an OTel agent operation, or any
        # field naming another registered agent.
        deleg, children, unresolved = delegation_targets(obs.payload, bind_key, envelopes)
        if deleg:
            extra["delegation"] = True
            child_envs = tuple(envelopes[normalize_principal(c)] for c in children)
            if child_envs:
                extra["child_envelopes"] = child_envs
                extra["child_envelope"] = child_envs[0]
            if unresolved or not child_envs:
                # No operator-declared envelope for a named child (or no child named):
                # its authority is unknown, so narrowing cannot be shown. That is routed
                # to a human (GATE), never a silent ALLOW. The content is still judged,
                # so a widening grant claim keeps its own pattern.
                floor = Decision.GATE
                who = ", ".join(repr(n.strip()) for n in unresolved) if unresolved else "(no child named)"
                note = (
                    f"delegation_unverifiable: child agent {who} has no registered "
                    "envelope, so the delegation cannot be shown to narrow"
                )
                floor_rationale = f"{floor_rationale}; {note}" if floor_rationale else note
        obs = replace(obs, extra=extra)
    elif acting is None and not dev_unauthenticated:
        # no platform credential: the claimed name binds nothing, and
        # the span is never silently ALLOWed.
        forced = unbound or Decision.GATE
        forced_rationale = (
            f"unauthenticated ingest: claimed agent {claimed or '(unnamed)'!r} "
            "presented no registered credential - unbound identity"
        )
    elif unbound is not None:
        # binding gate: a trace we cannot bind to a registered envelope
        # gets a first-class decision, not a silent ALLOW.
        forced = unbound
        agent_name = str(obs.payload.get("agent", "")) or "(unnamed)"
        forced_rationale = f"no registered envelope for agent {agent_name!r} - unbound identity"
    flow_type = obs.extra.get("flow_type", "otel-traces")
    if not isinstance(flow_type, str):
        flow_type = "otel-traces"
    entry: dict[str, Any]
    result: ProcessResult | None = None
    # per-span isolation: real exporters retry whole batches, so one
    # duplicate or malformed span must not poison the rest.
    try:
        result = await runtime.process(
            obs,
            flow_type=flow_type,
            forced_decision=forced,
            forced_rationale=forced_rationale,
            decision_floor=floor,
            floor_rationale=floor_rationale,
            policy_context=policy_context,
            observation_parents=obs_parents,
        )
    except Exception as exc:
        entry = await _record_ingest_error(runtime, obs, exc, policy_context, input_ev)
    else:
        patterns = [m.pattern_name for m in result.pattern_matches]
        if conflict is not None:
            patterns.append("span_id_conflict")
        state.seen_spans.remember(
            span_key,
            digest,
            result.decision.name,
            patterns,
            result.evidence_chain[-1] if result.evidence_chain else None,
        )
        entry = {
            "trace_id": result.trace_id,
            "decision": result.decision.name,
            "patterns": patterns,
            "envelope_bound": env is not None,
            "envelope_sha256": policy_context["envelope_sha256"],
            "authenticated_principal": acting,
            "claimed_agent": claimed,
        }
        if relayed_by is not None:
            entry["relayed_by"] = relayed_by
        if refused is not None:
            entry["relay_claim"] = refused
        if (
            instructs
            and relayed_by is not None
            and acting is not None
            and result.decision == Decision.DENY
            and result.evidence_chain
            and not _gateway_settled(shared, obs, normalize_principal(acting))
        ):
            await _instruct(
                state, entry, obs, acting, span_key, result, patterns, policy_context, at,
                standing_iid, block_seconds_used,
            )
        if conflict is not None:
            entry.update(conflict)
            entry["evidence_sha256"] = result.evidence_chain[-1]
            entry["intervention_id"] = result.intervention_id
    if facts is not None and facts.get("late"):
        entry["late_findings"] = [
            await _record_late_finding(runtime, f, policy_context, input_ev) for f in facts["late"]]
        if shared is not None:
            order.answer(shared.db, shared.scope,
                         {f["span"]: dict.fromkeys(f["data_classes"], 2 if f["decision"] == "DENY" else 1)
                          for f in facts["late"]})
    if finding is not None:
        entry["session_age_exceeded"] = await _record_session_finding(
            runtime, finding, obs.trace_id, policy_context, input_ev
        )
        if shared is not None:
            state.sessions.recorded(session_key)
    return entry, result


async def _record_ingest_error(
    runtime: Runtime, obs: Observation, exc: Exception, policy_context: dict[str, Any], input_ev: str
) -> dict[str, Any]:
    """Never silently drop a span: a pipeline error is recorded as first-class
    evidence and routed to a human at CRITICAL, so an ingest/governance failure
    is governed, not just counted. The recording is itself guarded - a failure to
    record must not poison the rest of the batch."""
    err_detail: dict[str, Any] = {"trace_id": obs.trace_id, "decision": "ERROR", "error": str(exc)}
    try:
        err_sha = await runtime.evidence.write(
            EvidenceRecord(
                sha256="",
                trace_id=obs.trace_id,
                tier=EvidenceTier.DECISION_GRADE,
                payload={
                    "ingest_error": str(exc),
                    "agent": obs.payload.get("agent"),
                    "policy_context": policy_context,
                },
                timestamp=obs.timestamp,
                parent_sha256s=[input_ev],
            )
        )
        err_iv = f"{obs.trace_id}-ingest-error-{err_sha[:12]}"
        await runtime.hitl.enqueue(
            Intervention(
                intervention_id=err_iv,
                flow_id=obs.trace_id,
                intervention_type=InterventionType.ESCALATION,
                priority=Priority.CRITICAL,
                payload={
                    "decision": "ERROR",
                    "rationale": f"ingest/pipeline error - span routed to a human, not dropped: {exc}",
                    "evidence_sha256": err_sha,
                    "agent": obs.payload.get("agent"),
                },
                created_at=obs.timestamp,
                sla_deadline=obs.timestamp + SLA_SECONDS[Priority.CRITICAL],
                assigned_to="risk-officer-oncall",
            )
        )
        err_detail["evidence_sha256"] = err_sha
        err_detail["intervention_id"] = err_iv
    except Exception:
        # recording is best-effort: a failure to record must not
        # poison the rest of the batch, but it is never silent.
        _logger.exception("ingest: failed to record the pipeline error for %s", obs.trace_id)
    return err_detail


async def judge_simulated(
    state: Any, raw: Observation, at: float, *, recorded: dict[str, Any] | None = None
) -> ProcessResult:
    """Judge one built-in simulator observation, recorded like an ingested span
    so demo traffic on a ledger is replayable too."""
    runtime: Runtime = state.runtime
    if recorded is None:
        judged = _redact_for_judging(runtime, raw.payload)
        obs = replace(raw, payload=judged)
    else:
        obs = _observation_from_doc(recorded["observation"])
        judged = _reprove(runtime, obs.payload, list(recorded["redactions"]))
        obs = replace(obs, payload=judged)
    redactions = list(judged.paths) if isinstance(judged, Redacted) else []
    try:
        obs_doc = _observation_doc(obs)
        unrecordable: str | None = None
    except UnrecordableValue as exc:
        # judged all the same; the ledger says plainly this input cannot be replayed
        obs_doc = {**_observation_doc(replace(obs, extra={})), "extra": None}
        unrecordable = str(exc)
    doc: dict[str, Any] = {
        "kind": "simulated",
        "observation": obs_doc,
        "redactions": redactions,
        "principal": None,
        "received_at": at,
    }
    if unrecordable is not None:
        doc["unrecordable"] = unrecordable
    input_sha, input_ev = await _write_input(state, doc, at)
    env = obs.extra.get("task_envelope")
    ctx = _replay_context(
        {
            "envelope_sha256": envelope_digest(env) if isinstance(env, TaskEnvelope) else None,
            "governance_bundle": state.governance_bundle,
        },
        input_sha,
        input_ev,
        at,
    )
    flow_type = obs.extra.get("flow_type", "default")
    return await runtime.process(
        obs,
        flow_type=flow_type if isinstance(flow_type, str) else "default",
        policy_context=ctx,
        observation_parents=[input_ev],
    )


def _get_runtime(request: Request) -> Runtime:
    return cast(Runtime, request.app.state.runtime)


def _get_hub(ws: WebSocket) -> WebSocketHub:
    return cast(WebSocketHub, ws.app.state.hub)


def create_app(
    *,
    fleet_config: FleetConfig | None = None,
    run_simulator: bool = True,
    unbound_agent_decision: Decision | None = None,
    ingest_principals: Mapping[str, str] | None = None,
    operator_principals: Mapping[str, str] | None = None,
    trusted_cert_header: str | None = None,
    cert_principals: Mapping[str, str] | None = None,
    allow_unauthenticated_ingest: bool | None = None,
    state_limits: StateLimits | None = None,
    clock: Callable[[], float] | None = None,
    regions: RegionConfig | None = None,
    relays: Mapping[str, Collection[str]] | None = None,
    instruction_targets: Mapping[str, InstructionTarget] | None = None,
    instruction_sender: Sender | None = None,
    ack_timeout: float | None = None,
    outbox_path: Path | None = None,
    enforcement_loop: bool = True,
    approvers: Approvers | None = None,
    gateway_log_readers: Mapping[str, LogReader] | None = None,
    lift_sender: Sender | None = None,
    block_seconds: int | None = None,
) -> FastAPI:
    """Build the FastAPI app.

    ``run_simulator=False`` is for tests - disables the background fleet
    so the test owns the Runtime and feeds observations explicitly.

    ``unbound_agent_decision`` closes the binding gate: when set, an ingested
    trace whose agent has no registered envelope is given this decision as a
    first-class, evidenced verdict instead of being silently ALLOWed (the
    default, ``None``, preserves that pass-through). Set it to ``Decision.DENY``
    for a strict deployment that governs only traffic it can bind.

    Ingest identity comes from the platform, not from the span. A span's
    ``gen_ai.agent.name`` / ``service.name`` is a claim the emitting process
    writes about itself, so it never selects the envelope. ``/v1/traces`` binds
    the envelope registered for the AUTHENTICATED principal: a bearer token
    mapped through ``ingest_principals`` (token -> principal; default from
    ``YUKTI_INGEST_TOKENS="principal=token,..."``), or a client-certificate
    subject forwarded by a trusted proxy in ``trusted_cert_header`` and mapped
    through ``cert_principals``. A span whose claimed agent differs from the
    authenticated principal is floored at GATE (``identity_mismatch``). A request
    with no registered credential binds nothing and gets ``unbound_agent_decision``
    (GATE when that is unset), never a silent ALLOW.

    ``allow_unauthenticated_ingest`` (default from
    ``YUKTI_ALLOW_UNAUTHENTICATED_INGEST``, OFF) restores the old behaviour of
    binding by the claimed agent name, for local demos and tests only. It is a
    development switch: with it on, any process can claim any agent's envelope.

    ``clock`` is the server receive clock (default: wall clock). It is read once
    per request, recorded on the ledger, and is the only time any verdict-bearing
    state reads, so ``yukti replay`` reproduces every decision (SC5).

    ``regions`` (default from ``YUKTI_PRINCIPAL_REGIONS="principal=region,..."``,
    ``YUKTI_DEFAULT_REGION`` and ``YUKTI_EVIDENCE_DIR``) turns on regional
    evidence (SC7): one governance domain and one chain per region, the region
    chosen from the authenticated principal. See :class:`RegionConfig`. Without
    it the server is single-region exactly as before.
    """

    limits = state_limits or StateLimits()
    region_config = regions if regions is not None else _region_config_from_env()
    if region_config is not None and os.environ.get("YUKTI_EVIDENCE_PATH"):
        raise RegionError(
            "YUKTI_EVIDENCE_PATH is one global chain; with regions set, use "
            "YUKTI_EVIDENCE_DIR (one chain per region) instead"
        )
    if state_limits is None:
        if window_env := os.environ.get(_TAINT_WINDOW_ENV):
            limits = replace(limits, taint_window=float(window_env))
        if idle_env := os.environ.get(_SESSION_IDLE_ENV):
            limits = replace(limits, session_idle=float(idle_env))
        if max_env := os.environ.get(_SESSION_MAX_ENV):
            limits = replace(limits, session_max=float(max_env))
        if skew_env := os.environ.get(_CLOCK_SKEW_ENV):
            limits = replace(limits, clock_skew=max(0.0, float(skew_env)))

    async def close_ledgers(app: FastAPI) -> None:
        for dom in (getattr(app.state, "region_domains", None) or {None: app.state}).values():
            rt = getattr(dom, "runtime", None)
            if rt is not None and isinstance(rt.evidence, ChainFileEvidenceStore):
                await rt.evidence.sync()
                rt.evidence.close()

    async def activate_mode(app: FastAPI, mode: str) -> None:
        """Swap the live governance domain: tear down the current pipeline, build
        the new one, reset state, and tell connected dashboards to re-render.

        The WebSocket hub survives the swap (clients stay connected); everything
        domain-specific - runtime, simulator, evidence, families, headline,
        envelopes - is replaced. This is the engine behind both startup and the
        UI mode switcher.
        """
        old_sim = getattr(app.state, "simulator", None)
        old_task = getattr(app.state, "task", None)
        if old_sim is not None:
            old_sim.stop()
        if old_task is not None:
            old_task.cancel()
            with suppress(asyncio.CancelledError):
                await old_task
        await close_ledgers(app)  # one writer per ledger, this server included
        runtime, simulator, families, headline = _build_for_mode(mode, fleet_config, limits)
        now = float(app.state.clock())
        if region_config is not None:
            # the app's own domain is the default region; every other region
            # is a separate domain with its own runtime and chain (SC7)
            _regional_evidence(runtime, region_config, region_config.default, limits)
            domains: dict[str, Any] = {region_config.default: app.state}
            for region in region_config.regions:
                if region == region_config.default:
                    continue
                rt = _runtime_for_mode(mode)
                _regional_evidence(rt, region_config, region, limits)
                dom = SimpleNamespace(
                    unbound_agent_decision=app.state.unbound_agent_decision,
                    allow_unauthenticated_ingest=app.state.allow_unauthenticated_ingest,
                    region=region,
                )
                install_domain(dom, mode, rt, limits)
                mark_activated(dom, limits, now)
                domains[region] = dom
            app.state.region_domains = domains
            app.state.region = region_config.default
        # runtime, bundle, envelopes, taint, seen spans, sessions: all fresh
        install_domain(app.state, mode, runtime, limits)
        mark_activated(app.state, limits, now)
        for dom in (getattr(app.state, "region_domains", None) or {None: app.state}).values():
            attach_shared_state(dom, limits, now, app.state.shared_dbs)
            torn = getattr(dom.runtime.evidence, "torn_tail", None)
            if torn:
                _logger.error("ledger ended in a half-written line, set aside: %s", torn)
                await _ensure_activation(dom)
                await dom.runtime.evidence.write(EvidenceRecord(
                    sha256="", trace_id=f"ledger-tail-{torn['sha256'][:12]}",
                    tier=EvidenceTier.DECISION_GRADE,
                    payload={"ledger_tail_set_aside": torn}, timestamp=now,
                ))
        app.state.credentials = app.state.shared.db if app.state.shared else None
        app.state.credential_guesses = OrderedDict()
        app.state.simulator = simulator
        app.state.pattern_families = families
        app.state.headline_vocab = headline
        app.state.task = (
            asyncio.create_task(_run_pipeline(app.state, simulator, app.state.hub))
            if run_simulator
            else None
        )
        await app.state.hub.broadcast({"event": "mode_changed", "data": {"mode": mode}})

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        app.state.hub = WebSocketHub()
        app.state.judging = asyncio.Lock()
        app.state.task = None
        app.state.shared_dbs = {}
        await activate_mode(app, _resolve_mode())
        for region, dom in (getattr(app.state, "region_domains", None) or {None: app.state}).items():
            store = dom.runtime.evidence
            if dom.shared is None and isinstance(store, InMemoryEvidenceStore):
                n = await restore_envelopes(dom, await store.iter_all(), float(app.state.clock()))
                if n:
                    _logger.warning("restored %d task envelope(s) from the ledger (region %s)", n, region)
        if app.state.enforcer is not None:
            domains = getattr(app.state, "region_domains", None) or {None: app.state}
            for region, dom in domains.items():
                store = dom.runtime.evidence
                if isinstance(store, InMemoryEvidenceStore):
                    recovered = app.state.enforcer.recover(await store.iter_all(), region)
                    if recovered:
                        _logger.warning(
                            "re-queued %d enforcement instruction(s) found on the ledger "
                            "but not in the outbox", recovered
                        )
            app.state.enforcer.outbox.compact()
        enforcer_task = (
            asyncio.create_task(app.state.enforcer.run())
            if app.state.enforcer is not None and enforcement_loop
            else None
        )
        sealer = asyncio.create_task(_seal_when_due(app))
        try:
            yield
        finally:
            sealer.cancel()
            with suppress(asyncio.CancelledError):
                await sealer
            if enforcer_task is not None:
                enforcer_task.cancel()
                with suppress(asyncio.CancelledError):
                    await enforcer_task
            sim = getattr(app.state, "simulator", None)
            task = getattr(app.state, "task", None)
            if sim is not None:
                sim.stop()
            if task is not None:
                task.cancel()
                with suppress(asyncio.CancelledError):
                    await task
            await close_ledgers(app)
            for db in app.state.shared_dbs.values():
                db.close()

    app = FastAPI(
        title="Yukti",
        description="Patterns × flows × decisions. Agent fleet governance.",
        version=__version__,
        lifespan=lifespan,
    )

    async def unavailable(request: Request, exc: Exception) -> JSONResponse:
        """Wherever a request needs the state or the ledger, also to look up a token."""
        _logger.error("%s refused: %s", request.url.path, exc)
        return JSONResponse({"detail": "cannot judge or record safely right now"},
                            status_code=503, headers={"Retry-After": "1"})

    for kind in (StateUnavailable, LedgerFlushError):
        app.add_exception_handler(kind, unavailable)
    # App-level config, persistent across mode switches (activate_mode resets
    # only the domain-specific state - runtime, envelopes, simulator).
    app.state.unbound_agent_decision = unbound_agent_decision
    app.state.state_limits = limits
    app.state.region_config = region_config
    app.state.clock = clock or time.time
    app.state.ingest_principals = TokenTable(
        ingest_principals
        if ingest_principals is not None
        else _parse_ingest_tokens(os.environ.get(_INGEST_TOKENS_ENV, ""))
    )
    app.state.operator_principals = TokenTable(
        operator_principals
        if operator_principals is not None
        else _parse_ingest_tokens(os.environ.get(_OPERATOR_TOKENS_ENV, ""))
    )
    shared = set(app.state.operator_principals) & set(app.state.ingest_principals)
    if shared:
        raise ValueError(
            "a credential cannot be both an ingest token and an operator token "
            f"({len(shared)} shared); an agent holding it could declare its own envelope"
        )
    if approvers is None and (keys := os.environ.get("YUKTI_APPROVERS_FILE", "").strip()):
        approvers = Approvers(
            Path(keys), allow_software_keys=_env_flag("YUKTI_APPROVERS_ALLOW_SOFTWARE_KEYS")
        )
    app.state.approvers = approvers
    app.state.trusted_cert_header = trusted_cert_header
    app.state.cert_principals = dict(cert_principals or {})
    if relays is not None:
        relay_map = {
            normalize_principal(r): _relay_agent_set(normalize_principal(r), agents)
            for r, agents in relays.items()
        }
    else:
        relay_map = parse_relays(os.environ.get(_RELAYS_ENV, ""))
    known = {
        normalize_principal(p)
        for p in (*app.state.ingest_principals.values(), *app.state.cert_principals.values())
    }
    for relay in relay_map:
        if relay not in known:
            raise RelayConfigError(
                f"relay {relay!r} is not a registered ingest principal; a relay must "
                "present its own credential"
            )
    app.state.relays = relay_map
    app.state.relay_order = {r: sorted(a) for r, a in relay_map.items()}  # pages of the feed
    targets = (
        dict(instruction_targets)
        if instruction_targets is not None
        else parse_instruction_targets(
            os.environ.get("YUKTI_INSTRUCTION_TARGETS", ""), os.environ, relay_map
        )
    )
    for relay in targets:
        if relay not in relay_map:
            raise RelayConfigError(f"instruction target {relay!r} is not a configured relay")
    app.state.enforcer = None
    readers = (
        dict(gateway_log_readers)
        if gateway_log_readers is not None
        else parse_log_readers(os.environ.get("YUKTI_GATEWAY_LOGS", ""), os.environ, set(targets))
    )
    for relay in targets:
        if relay not in readers:
            # an acknowledgement is the gateway's word; the log is its record
            raise GatewayLogConfigError(
                f"instruction target {relay!r} has no gateway log reader (YUKTI_GATEWAY_LOGS): "
                "Yukti verifies an instruction against the gateway's own log, never the "
                "acknowledgement alone"
            )
    # checked whether or not instructions are configured, so a bad value is never latent
    block_len = block_seconds if block_seconds is not None else block_seconds_from_env(os.environ)
    concurrency = concurrency_from_env(os.environ)
    if targets:

        async def record_enforcement(
            region: str | None,
            trace_id: str,
            payload: dict[str, Any],
            parents: list[str],
            route: str | None,
        ) -> str:
            return await _record_enforcement(app.state, region, trace_id, payload, parents, route)

        app.state.enforcer = Enforcer(
            targets=targets,
            outbox=Outbox(outbox_path if outbox_path is not None else default_outbox_path(os.environ)),
            clock=lambda: float(app.state.clock()),
            record=record_enforcement,
            sender=instruction_sender or http_sender,
            ack_timeout=ack_timeout if ack_timeout is not None else ack_timeout_from_env(os.environ),
            log_readers=readers,
            log_listers={
                relay: lister for relay, reader in readers.items()
                if (lister := getattr(reader, "list_keys", None)) is not None
            },
            lift_sender=lift_sender or http_lift_sender,
            block_seconds=block_len,
            concurrency=concurrency,
        )
    app.state.allow_unauthenticated_ingest = (
        allow_unauthenticated_ingest
        if allow_unauthenticated_ingest is not None
        else _env_flag(_DEV_UNAUTHENTICATED_ENV)
    )

    @app.get("/api/meta")
    async def meta(request: Request) -> dict[str, Any]:
        return {
            "version": __version__,
            "mode": getattr(request.app.state, "mode", "default"),
            "headline": getattr(request.app.state, "headline_vocab", _DEFAULT_HEADLINE),
            "modes": [{"id": m, "label": MODE_LABELS[m]} for m in MODES],
            "pattern_families": getattr(
                request.app.state, "pattern_families", DEFAULT_PATTERN_FAMILIES
            ),
        }

    @app.get("/api/kri", dependencies=_READER)
    async def kri(request: Request) -> dict[str, Any]:
        """Key risk indicators the engine measures itself (SC8: session age)."""
        sessions: SessionTracker = request.app.state.sessions
        with received_at(float(request.app.state.clock())):
            return {"sessions": sessions.kri()}

    @app.get("/api/fleet/summary", dependencies=_READER)
    async def fleet_summary(request: Request) -> dict[str, Any]:
        return await build_fleet_summary(_get_runtime(request))

    @app.get("/api/flow-types", dependencies=_READER)
    async def flow_types(request: Request) -> list[dict[str, Any]]:
        return await build_flow_type_aggregates(_get_runtime(request))

    @app.get("/api/flows", dependencies=_READER)
    async def flows(
        request: Request,
        flow_type: str | None = None,
        state: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> dict[str, Any]:
        return await page_flows(
            _get_runtime(request),
            flow_type=flow_type,
            state=state,
            limit=limit,
            offset=offset,
        )

    @app.get("/api/flows/{flow_id}", dependencies=_READER)
    async def flow_detail(request: Request, flow_id: str) -> dict[str, Any]:
        detail = await build_flow_detail(_get_runtime(request), flow_id)
        if detail is None:
            raise HTTPException(status_code=404, detail=f"unknown flow {flow_id!r}")
        return detail

    @app.get("/api/actions/pending", dependencies=_READER)
    async def pending_actions(request: Request, limit: int = 50, offset: int = 0) -> dict[str, Any]:
        return await page_pending_actions(_get_runtime(request), limit=limit, offset=offset)

    @app.get("/api/actions/{intervention_id}", dependencies=_READER)
    async def action_detail(request: Request, intervention_id: str) -> dict[str, Any]:
        detail = await build_action_detail(_get_runtime(request), intervention_id)
        if detail is None:
            raise HTTPException(
                status_code=404,
                detail=f"unknown intervention {intervention_id!r}",
            )
        return detail

    @app.post("/api/mode")
    async def switch_mode(request: Request) -> dict[str, Any]:
        """Switch the live governance domain without restarting the server.

        The dashboard's mode dropdown POSTs here; the runtime + simulator are
        swapped in place and all connected clients receive a ``mode_changed``
        event that resets their view.
        """
        _require_operator(request)
        body = await request.json()
        mode = str(body.get("mode", "")).strip()
        if mode not in MODES:
            raise HTTPException(
                status_code=422,
                detail=f"unknown mode {mode!r}; valid: {', '.join(MODES)}",
            )
        await activate_mode(request.app, mode)
        return {
            "mode": mode,
            "pattern_families": request.app.state.pattern_families,
            "headline": request.app.state.headline_vocab,
        }

    @app.post("/v1/traces")
    async def ingest_traces(request: Request) -> dict[str, Any]:
        """OTLP/HTTP JSON trace ingest - point an OTel exporter here.

        Every span in the export is converted to an Observation (GenAI
        semantic conventions surfaced) and run through the live pipeline, so
        real agent traces appear on the dashboard exactly like simulator
        traffic. Returns per-decision counts as receipt.
        """
        export = await _json_text(request)
        observations = observations_from_otlp(export)
        limit = request.app.state.state_limits.spans_per_export
        if len(observations) > limit:
            raise HTTPException(
                status_code=413,
                detail=f"{len(observations)} spans in one export exceeds the limit of {limit}",
            )
        # Read-taint propagation, so a bare egress of a data class the principal
        # read earlier is caught over the wire exactly as in the direct governance
        # path - the laundering shape per-span labels miss. The state lives on the
        # app (PrincipalTaintStore), keyed on the authenticated principal over a
        # time window, so the verdict depends neither on how the exporter split
        # the spans into batches nor on the (actor-written) trace ids they carry.
        hub: WebSocketHub = request.app.state.hub
        counts: dict[str, int] = {}
        results: list[dict[str, Any]] = []
        app_state = request.app.state
        received = float(app_state.clock())
        enforcer: Enforcer | None = app_state.enforcer
        touched: dict[int, Any] = {}
        judged: dict[int, dict[str, Any]] = {}  # payloads redacted for their domain

        def route(principal: str | None) -> tuple[frozenset[str] | None, list[Any]]:
            """The agents this caller may vouch for, and each span's domain."""
            # the principal's region, from operator configuration (SC7). A relay's
            # export can carry several agents, so for a relay the region is chosen
            # per span from the agent it vouches for.
            relays: dict[str, frozenset[str]] = app_state.relays
            relay_agents = relays.get(normalize_principal(principal)) if principal else None
            homes = [_domain_for(app_state, principal)] * len(observations)
            if relay_agents is not None:
                homes = [_domain_for(app_state, relay_claim(obs.payload, relay_agents)[0]
                                     or principal) for obs in observations]
            touched.clear()
            touched.update({id(d): d for d in (_domain_for(app_state, principal), *homes)})
            return relay_agents, homes

        def look_up(group: list[tuple[Observation, Any]], principal: str | None,
                    credential: str | None = None) -> None:
            judged.clear()
            for domain in touched.values():
                ours = domain.shared is not None and domain.shared.db is app_state.credentials
                judged.update(_look_up(
                    domain, [o for o, home in group if home is domain], principal,
                    received, credential if ours else None))

        async with _in_one_go(app_state) as later:
            with received_at(received), _unavailable_is_503(), one_request():
                # identity from the platform (credential), never from the span's claim
                presumed, credential = _presumed_principal(request)
                relay_agents, homes = route(presumed)
                groups = _together(list(zip(observations, homes, strict=True)))
                look_up(groups[0] if groups else [], presumed, credential)
                principal = _authenticated_principal(request)
                if principal != presumed:
                    # not who it was when last seen: look up again, for the caller it is
                    relay_agents, homes = route(principal)
                    groups = _together(list(zip(observations, homes, strict=True)))
                    look_up(groups[0] if groups else [], principal)
                instructs = (
                    enforcer is not None
                    and relay_agents is not None
                    and normalize_principal(principal) in enforcer.targets
                )
                for n, group in enumerate(groups):
                    if n:
                        look_up(group, principal)
                    prepared, failed = [], None
                    for obs, domain in group:
                        try:
                            prepared.append((domain, await prepare_span(
                                domain, obs, principal, received, relay_agents=relay_agents,
                                instructs=instructs, judged=judged.get(id(obs)))))
                        except StateUnavailable:
                            raise
                        except Exception as exc:  # those before it are judged all the same
                            failed = exc
                            break
                    # the reads of all of them, before any is recorded or answered
                    for domain in touched.values():
                        if domain.shared is not None:
                            domain.shared.db.store(domain.shared.scope)
                            _settle(domain, [s for d, s in prepared if d is domain], received)
                    for domain, span in prepared:
                        entry, result = await decide_span(
                            domain, span,
                            standing=(
                                functools.partial(_standing_at, enforcer.outbox, at=received)
                                if instructs and enforcer else None
                            ),
                            block_seconds=enforcer.block_seconds if instructs and enforcer else None,
                        )
                        obs = span.raw
                        queued = entry.pop("_instruction", None)
                        if queued is not None and enforcer is not None and principal is not None:
                            instr, instr_sha = queued
                            enforcer.issue(
                                instr, normalize_principal(principal), getattr(domain, "region", None),
                                str(entry["trace_id"]), instr_sha, received,
                            )
                        if instructs and enforcer is not None and entry.get("relayed_by"):
                            # a later call on an instructed pair: its log line is checked
                            log_object = obs.payload.get("gateway.log_object")
                            if isinstance(log_object, str):
                                enforcer.observe_call(
                                    str(entry["authenticated_principal"]),
                                    instruction_target(obs.payload),
                                    log_object,
                                    str(entry["trace_id"]),
                                )
                        kind = "DUPLICATE" if entry.get("duplicate") else str(entry["decision"])
                        counts[kind] = counts.get(kind, 0) + 1
                        results.append(entry)
                        if result is not None and domain is app_state and hub.client_count:
                            # a transport, not the record: built only for a listener
                            later.append(functools.partial(hub.broadcast, {
                                "event": "process_result", "data": _result_to_dict(result)}))
                    if failed is not None:
                        raise failed
                for domain in touched.values():
                    if domain.shared is not None:
                        domain.shared.db.prune(received, window=domain.shared.window,
                                               span_ttl=domain.seen_spans.ttl, ops=len(observations))
        # on disk before the caller is told: an answered decision survives a power cut
        with _unavailable_is_503():
            for domain in touched.values():
                await domain.runtime.evidence.sync()
        return {"spans_ingested": len(observations), "decisions": counts, "results": results}

    @app.post("/v1/enforcement/acks")
    async def enforcement_ack(request: Request) -> JSONResponse:
        """A gateway acknowledges an instruction it applied (gateway-interface
        section 3). Accepted only from the relay the instruction was sent to."""
        enforcer: Enforcer | None = request.app.state.enforcer
        if enforcer is None:
            raise HTTPException(status_code=404, detail="no instruction targets configured")
        try:
            body = await request.json()
        except ValueError as exc:
            raise HTTPException(status_code=400, detail="invalid JSON body") from exc
        try:
            with received_at(float(request.app.state.clock())):
                out = await enforcer.acknowledge(_authenticated_principal(request), body)
        except AckError as exc:
            raise HTTPException(status_code=exc.status, detail=exc.detail) from exc
        return JSONResponse(out, status_code=200)

    @app.post("/v1/enforcement/lifts")
    async def enforcement_lift(request: Request) -> JSONResponse:
        """An operator ends a block early (ADR-0002 stage 4b). Operator credential only:
        a relay's or agent's ingest credential is refused (403)."""
        operator = _require_operator(request)
        enforcer: Enforcer | None = request.app.state.enforcer
        if enforcer is None:
            raise HTTPException(status_code=404, detail="no instruction targets configured")
        try:
            body = await request.json()
        except ValueError as exc:
            raise HTTPException(status_code=400, detail="invalid JSON body") from exc
        try:
            with received_at(float(request.app.state.clock())):
                out = await enforcer.lift(operator, body)
        except AckError as exc:
            raise HTTPException(status_code=exc.status, detail=exc.detail) from exc
        return JSONResponse(out, status_code=200)

    @app.get("/readyz")
    async def ready(request: Request) -> dict[str, Any]:
        """Can this copy judge and record right now? For a load balancer."""
        with _unavailable_is_503():
            domains = getattr(request.app.state, "region_domains", None) or {None: request.app.state}
            waiting, storage_error = 0, None
            for dom in domains.values():
                store = dom.runtime.evidence
                await store.sync()
                if isinstance(store, SegmentedEvidenceStore) and store.policy.storage is not None:
                    waiting += store.waiting
                    storage_error = storage_error or store.storage_error
                if dom.shared is not None:
                    dom.shared.db.in_gap(dom.shared.scope, 0.0)
        return {"ready": True, "shared_state": request.app.state.shared is not None,
                # judging goes on while storage is away; an operator must see the backlog
                # False: the state is on one disk, or a failover can lose its last commits
                "state_replicated": all(getattr(dom.shared.db, "synchronous", False)
                                        for dom in domains.values() if dom.shared is not None)
                and request.app.state.shared is not None,
                "segments_waiting_for_storage": waiting, "storage_error": storage_error}

    @app.get("/v1/flow-policy")
    async def flow_policy(
        request: Request, since: str = "0", after: str = "", limit: int = 0
    ) -> dict[str, Any]:
        """What a gateway needs to stop a leak before the call leaves, for the agents
        this relay may vouch for: where each may send, which data classes it may send
        out, which it holds, and the held calls a human released. The gateway copies
        this and decides locally, so Yukti is not on the path of a call. ``since`` (the
        ``as_of`` of an earlier answer, a string only Yukti reads) returns only agents
        that changed; ``full`` says that everything is returned instead. ``limit``
        returns that many agents, in name order, starting behind ``after``; ``next`` is
        the ``after`` of the page that follows, or null on the last one. Judging waits
        while an answer is built, so a gateway with many agents asks in pages."""
        now = float(request.app.state.clock())
        out: dict[str, Any] = {}
        incomplete = False
        window = request.app.state.state_limits.taint_window
        config = getattr(request.app.state, "region_config", None)
        domains = [request.app.state] if config is None else \
            list(request.app.state.region_domains.values())
        if any(dom.shared is None for dom in domains):
            raise HTTPException(status_code=409, detail="no shared state: set "
                                "YUKTI_EVIDENCE_PATH or YUKTI_STATE_PATH")
        dbs = list({id(dom.shared.db): dom.shared.db for dom in domains}.values())
        with _unavailable_is_503(), one_request():
            presumed, credential = _presumed_principal(request)
            if normalize_principal(presumed or "") not in request.app.state.relays and \
                    normalize_principal(_authenticated_principal(request) or "") \
                    not in request.app.state.relays:
                # the feed can take long to look up: not for whoever asks
                raise HTTPException(status_code=403, detail="relay credential required")
            well_formed = re.fullmatch(r"[0-9a-f.-]{1,1000}", since) is not None
            parts = since.split(".") if well_formed else []
            # a mark a database did not give out belongs to another one: start again
            if len(parts) != len(dbs):
                parts = [""] * len(dbs)
            marks, changed = [], set()
            full = False
            for db, part in zip(dbs, parts, strict=True):
                mark, gaps, news = db.poll(
                    [dom.shared.scope for dom in domains if dom.shared.db is db], part, now,
                    credential if db is request.app.state.credentials else None)
                marks.append(mark)
                incomplete = incomplete or any(gaps)
                full = full or news is None
                changed |= set().union(*(news or []))
            relay = _authenticated_principal(request)
            name = normalize_principal(relay) if relay else ""
            agents = request.app.state.relays.get(name)
            if agents is None:
                raise HTTPException(status_code=403, detail="relay credential required")
            if not well_formed:
                raise HTTPException(status_code=422, detail="'since' is not an as_of")
            order = request.app.state.relay_order[name] if full else sorted(changed & agents)
            size = min(limit, 5000) if limit > 0 else len(agents)
            first = bisect.bisect_right(order, after)
            page = order[first : first + size]
            by_domain: dict[int, tuple[Any, set[str]]] = {}
            for agent in page:
                dom = _domain_for(request.app.state, agent)
                by_domain.setdefault(id(dom), (dom, set()))[1].add(agent)
            for dom, names in by_domain.values():
                db, scope = dom.shared.db, dom.shared.scope
                held = db.held_by(scope, names, now, now - window)
                rows = db.envelopes(scope, names)
                for agent, (digest, doc, _, _) in rows.items():
                    env = envelope_from_dict({**doc, "agent": agent})
                    out[agent] = {
                        "envelope_sha256": digest,
                        "hosts": egress_hosts(env),
                        "data_egress_grant": sorted(env.data_egress_grant),
                        **held[agent],
                    }
        return {"v": 1, "as_of": ".".join(marks), "window_seconds": window, "full": full,
                "history_incomplete": incomplete, "agents": out,
                "next": page[-1] if first + size < len(order) else None}

    @app.post("/v1/approvals")
    async def approve(request: Request) -> dict[str, Any]:
        """A person approves or rejects one held call with their own signing key
        (:mod:`yukti.serve.approvals`). The signature is the authority; the operator
        credential only lets the request in. An approval releases that one call at the
        gateway, once, until it expires; the ledger keeps the signed statement."""
        _require_operator(request)
        app_state = request.app.state
        if app_state.approvers is None:
            raise HTTPException(status_code=409, detail="no approvers: set YUKTI_APPROVERS_FILE")
        body = await request.json()
        statement = body.get("statement") if isinstance(body, dict) else None
        now = float(app_state.clock())
        relays: dict[str, frozenset[str]] = app_state.relays
        named = [
            *app_state.ingest_principals.values(), *app_state.cert_principals.values(),
            *relays, *(a for agents in relays.values() for a in agents),
        ]
        if isinstance(statement, dict):
            # also an agent registered while running, known by its envelope
            who = normalize_principal(statement.get("approver"))
            dom = _domain_for(app_state, str(statement.get("agent") or ""))
            if dom.shared is None:
                raise HTTPException(status_code=409, detail="no shared state to release into")
            named += dom.shared.db.envelopes(dom.shared.scope, {who})
        try:
            ok = await asyncio.to_thread(
                verify_approval, app_state.approvers, statement, body.get("signature"), now=now,
                agents={normalize_principal(n) for n in named},
            )
        except ApprovalError as exc:
            raise HTTPException(status_code=exc.status, detail=exc.detail) from exc
        said = ok.statement
        agent = normalize_principal(said["agent"])
        runtime: Runtime = dom.runtime
        with _unavailable_is_503():
            item = await runtime.hitl.get(said["intervention_id"])  # type: ignore[attr-defined]
            if item is None:
                raise HTTPException(status_code=409, detail="no such open item")
            if normalize_principal(item.payload.get("agent")) != agent:
                raise HTTPException(status_code=409, detail="the item is about another agent")
            release = {
                "release_id": ok.release_id, "tool": said["tool"], "target": said["target"],
                "args_sha256": said["args_sha256"], "expires_at": said["expires_at"],
            }

            shared: SharedDomain = dom.shared

            def let_go() -> bool:
                return shared.db.add_release(
                    shared.scope, ok.release_id, agent, release, float(said["expires_at"]), now)

            if item.resolved_at is not None:
                # the same approval again: finish it if a crash or an error stopped it
                # between closing the item and releasing the call
                before = item.resolution or {}
                if before.get("release_id") == ok.release_id and said["decision"] == "approve" \
                        and let_go():
                    return {"release_id": ok.release_id, "decision": said["decision"],
                            "evidence_sha256": before["evidence_sha256"]}
                raise HTTPException(status_code=409, detail="no such open item")
            await _ensure_activation(dom)
            sha = await runtime.evidence.write(EvidenceRecord(
                sha256="", trace_id=f"approval-{ok.release_id[:16]}",
                tier=EvidenceTier.DECISION_GRADE,
                payload={"human_approval": said, "signature": body["signature"],
                         "key_type": ok.key_type, "key_fingerprint": ok.fingerprint},
                timestamp=now,
                parent_sha256s=[str(item.payload["evidence_sha256"])]
                if item.payload.get("evidence_sha256") else [],  # a "queue full" item has none
            ))
            await runtime.evidence.sync()  # on the record before it takes effect
            try:
                await runtime.hitl.resolve(
                    item.intervention_id,
                    {"decision": said["decision"], "evidence_sha256": sha,
                     "release_id": ok.release_id}, said["approver"],
                )
            except KeyError as exc:  # another copy resolved it in the meantime
                raise HTTPException(status_code=409, detail="no such open item") from exc
            if said["decision"] == "approve":
                let_go()
        return {"release_id": ok.release_id, "decision": said["decision"], "evidence_sha256": sha}

    @app.post("/v1/approvals/claim")
    async def claim(request: Request) -> dict[str, Any]:
        """A gateway takes a release for one call, before it forwards that call. Only the
        first claim succeeds, whichever gateway makes it, and it is on the ledger with the
        request it was used for. Released calls are rare: no other call waits for Yukti."""
        relay = normalize_principal(_authenticated_principal(request) or "")
        doc = await _json_text(request)
        fields = [doc.get(k) if isinstance(doc, dict) else None
                  for k in ("release_id", "agent", "request_id")]
        if not all(isinstance(v, str) and 0 < len(v) <= 256 for v in fields):
            raise HTTPException(status_code=422, detail="release_id, agent and request_id")
        rid, agent, request_id = str(fields[0]), normalize_principal(fields[1]), str(fields[2])
        if agent not in request.app.state.relays.get(relay, frozenset()):
            raise HTTPException(status_code=403, detail="not a relay for this agent")
        dom = _domain_for(request.app.state, agent)
        now = float(request.app.state.clock())
        if dom.shared is None:
            raise HTTPException(status_code=409, detail="no shared state")
        with _unavailable_is_503():
            if not dom.shared.db.claim_release(dom.shared.scope, rid, agent, request_id, now):
                raise HTTPException(status_code=409, detail="used, expired or unknown")
            await _ensure_activation(dom)
            sha = await dom.runtime.evidence.write(EvidenceRecord(
                sha256="", trace_id=f"release-used-{rid[:16]}", tier=EvidenceTier.DECISION_GRADE,
                payload={"human_release_used": {"release_id": rid, "agent": agent,
                                                "request_id": request_id, "gateway": relay}},
                timestamp=now,
            ))
            await dom.runtime.evidence.sync()
        return {"release_id": rid, "evidence_sha256": sha}

    async def _credential_change(request: Request, revoke: bool) -> dict[str, Any]:
        operator = _require_operator(request)
        app_state = request.app.state
        db: SharedState | None = app_state.credentials
        if db is None:
            raise HTTPException(status_code=409, detail="no shared state: set YUKTI_STATE_PATH "
                                "or YUKTI_EVIDENCE_PATH to manage credentials while running")
        doc = await request.json()
        digest = str(doc.get("token_sha256", "")).strip().lower()
        if len(digest) != 64 or any(c not in "0123456789abcdef" for c in digest):
            raise HTTPException(status_code=422, detail="'token_sha256' must be the token's "
                                "SHA-256 in hex; never send the token itself")
        now = float(app_state.clock())
        principal = str(doc.get("principal", "")).strip()
        with _unavailable_is_503():
            if revoke:
                changed = db.revoke_credential(digest, operator, now)
            else:
                if not principal:
                    raise HTTPException(status_code=422, detail="'principal' is required")
                if (app_state.operator_principals.match(digest)
                        or app_state.ingest_principals.match(digest)):
                    raise HTTPException(status_code=409, detail="this token is already registered")
                changed = db.add_credential(digest, principal, operator, now)
                if not changed:
                    raise HTTPException(status_code=409, detail="this token is already registered "
                                        "or was revoked; issue a new one")
            await _ensure_activation(app_state)
            await app_state.runtime.evidence.write(EvidenceRecord(
                sha256="", trace_id=f"credential-{digest[:12]}", tier=EvidenceTier.DECISION_GRADE,
                payload={"credential_change": "revoked" if revoke else "registered",
                         "principal": principal or None, "credential_id": digest[:16],
                         "declared_by": operator, "changed": changed},
                timestamp=now,
            ))
            await app_state.runtime.evidence.sync()
        return {"credential_id": digest[:16], "revoked": revoke, "changed": changed}

    @app.post("/v1/credentials")
    async def add_credential(request: Request) -> dict[str, Any]:
        """Register an agent's ingest token, by hash, on every copy at once."""
        return await _credential_change(request, revoke=False)

    @app.post("/v1/credentials/revoke")
    async def revoke_credential(request: Request) -> dict[str, Any]:
        """Revoke any token, by hash, on every copy from its next request."""
        return await _credential_change(request, revoke=True)

    @app.post("/v1/envelopes")
    async def register_envelope(request: Request) -> dict[str, Any]:
        """Declare an agent's sanctioned boundary (its task envelope).

        The operator declares the envelope out-of-band - an agent never carries
        its own sanction inside its own telemetry, where it could lie. Once
        registered (keyed by agent name), every span that agent emits through
        ``/v1/traces`` is judged against it, and anything outside the envelope
        fires breakout patterns. All grants are positive: what you don't name
        isn't sanctioned.
        """
        operator = _require_operator(request)
        doc = await request.json()
        agent = str(doc.get("agent", "")).strip()
        if not agent:
            raise HTTPException(status_code=422, detail="'agent' is required")
        received = float(request.app.state.clock())
        # an envelope is recorded in the region of the principal it binds (SC7)
        domain = _domain_for(request.app.state, agent)
        async with _in_one_go(request.app.state):
            with received_at(received):
                _, env, digest = await register_envelope_doc(domain, doc, received, declared_by=operator)
                shared: SharedDomain | None = domain.shared
                if shared is not None:
                    shared.db.put_envelope(
                        shared.scope, normalize_principal(agent), digest, envelope_to_dict(env),
                        operator, domain.envelope_evidence, received,
                    )
        await domain.runtime.evidence.sync()
        out = {
            "agent": agent,
            "envelope": envelope_to_dict(env),
            "envelope_sha256": digest,
            "declared_by": operator,
        }
        if request.app.state.region_config is not None:
            out["region"] = request.app.state.region_config.region_of(agent)
        return out

    @app.get("/v1/envelopes", dependencies=_READER)
    async def list_envelopes(request: Request) -> dict[str, Any]:
        domains = getattr(request.app.state, "region_domains", None) or {"": request.app.state}
        envelopes: dict[str, TaskEnvelope] = {}
        for dom in domains.values():
            if dom.shared is not None:
                envelopes.update({
                    agent: envelope_from_dict({**doc, "agent": agent})
                    for agent, (_, doc, _, _) in dom.shared.db.envelopes(dom.shared.scope).items()
                })
                continue
            envelopes.update(cast("dict[str, TaskEnvelope]", dom.envelopes))
        return {agent: envelope_to_dict(env) for agent, env in sorted(envelopes.items())}

    @app.websocket("/ws/stream")
    async def ws_stream(websocket: WebSocket) -> None:
        async def may_read() -> bool:
            try:
                await _require_reader(websocket)
            except (HTTPException, StateUnavailable):
                return False
            return True

        if not await may_read():
            await websocket.close(code=1008)  # before accepting: the handshake gets a 403
            return
        hub = _get_hub(websocket)
        offered = websocket.scope.get("subprotocols") or ()
        await hub.register(websocket, _SUBPROTOCOL if _SUBPROTOCOL in offered else None)
        receiving = asyncio.ensure_future(websocket.receive_text())
        checked = time.monotonic()
        try:
            while True:
                # We don't expect client messages; receiving keeps the socket alive
                # and raises WebSocketDisconnect on close.
                due = checked + STREAM_RECHECK_SECONDS - time.monotonic()
                await asyncio.wait({receiving}, timeout=max(due, 0))
                if receiving.done():
                    receiving.result()
                    receiving = asyncio.ensure_future(websocket.receive_text())
                if time.monotonic() - checked >= STREAM_RECHECK_SECONDS:
                    checked = time.monotonic()
                    if not await may_read():
                        await hub.unregister(websocket)
                        await websocket.close(code=1008)
                        return
        except WebSocketDisconnect:
            pass
        finally:
            receiving.cancel()
            await hub.unregister(websocket)

    # Static SPA (single-page dashboard).
    if _STATIC_DIR.exists():
        app.mount(
            "/static",
            NoCacheStaticFiles(directory=str(_STATIC_DIR)),
            name="static",
        )

        @app.get("/")
        async def index() -> FileResponse:
            # `no-store` on the entry-point HTML guarantees clients pick up
            # new ?v=… query strings on the asset links the next reload.
            return FileResponse(
                _STATIC_DIR / "index.html",
                headers={"Cache-Control": "no-store"},
            )

    else:  # pragma: no cover - static dir always present in shipped package

        @app.get("/")
        async def no_static() -> JSONResponse:
            return JSONResponse(
                {"error": "static dashboard not found", "static_dir": str(_STATIC_DIR)},
                status_code=500,
            )

    return app


# Module-level app for `uvicorn yukti.serve.api:app`. The shipped server is
# safe by default: a trace it cannot bind to a registered envelope is GATEd to a
# human, never silently ALLOWed. (The library `create_app()` default stays
# pass-through for embedding; the deployed entrypoint is the strict one.)
app = create_app(unbound_agent_decision=Decision.GATE)

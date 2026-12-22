"""FastAPI app + WebSocket - the Yukti serve layer.

Exposes the Runtime as a scale-shaped query API plus a live WebSocket
stream of every :class:`ProcessResult`. Serves the single-file dashboard
at ``/``.

Threat model, stated plainly: this layer is **demo-grade and
unauthenticated** - there is no authn/authz or rate limiting on any
endpoint, including the OTLP ingest, so anyone who can reach the port can
inject observations into the evidence ledger. Run it bound to localhost
(the README's default). A network-exposed deployment needs an
authenticating reverse proxy in front; auth on the serve layer itself is
roadmap.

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
import functools
import hashlib
import hmac
import json
import logging
import os
import time
from collections import OrderedDict
from collections.abc import AsyncIterator, Callable, Collection, Mapping
from contextlib import asynccontextmanager, suppress
from dataclasses import asdict, dataclass, fields, is_dataclass, replace
from pathlib import Path
from types import SimpleNamespace
from typing import Any, cast

from fastapi import FastAPI, HTTPException, Request, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import HttpUrl
from starlette.responses import Response
from starlette.types import Scope

from yukti import __version__
from yukti.core.clock import received_at
from yukti.core.evidence.base import EvidenceRecord, EvidenceTier
from yukti.core.evidence.chain_file import ChainFileEvidenceStore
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
from yukti.core.flows.in_memory import InMemoryFlowTracker
from yukti.core.hitl.base import SLA_SECONDS, Intervention, InterventionType, Priority
from yukti.core.hitl.in_memory import InMemoryHITLBackend
from yukti.core.identity import canonical_name, normalize_principal
from yukti.core.patterns.base import Observation
from yukti.core.policy.base import Decision
from yukti.core.runtime.runtime import ProcessResult, Runtime
from yukti.integrations.opentelemetry import (
    CONTRACT_ATTR,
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
)
from yukti.scenarios.breakout import (
    TaskEnvelope,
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
from yukti.serve.aggregator import (
    build_action_detail,
    build_fleet_summary,
    build_flow_detail,
    build_flow_type_aggregates,
    page_flows,
    page_pending_actions,
)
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
    SESSION_FINDING_KEY,
    UnrecordableValue,
    canonical_json,
    canonical_sha256,
    decode_value,
    encode_value,
)
from yukti.serve.scenario_stream import ScenarioSimulator
from yukti.serve.sessions import SessionTracker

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

    async def register(self, ws: WebSocket) -> None:
        await ws.accept()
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
        runtime.evidence = ChainFileEvidenceStore(
            evidence_path, max_index=(limits or StateLimits()).evidence_window
        )
    if slack_url := os.environ.get("YUKTI_SLACK_WEBHOOK"):
        runtime.integrations.append(SlackIntegration(SlackConfig(webhook_url=HttpUrl(slack_url))))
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


def _regional_evidence(
    runtime: Runtime, config: RegionConfig, region: str, limits: StateLimits | None = None
) -> None:
    """Give ``runtime`` its region's own chain (durable when a directory is set)."""
    ledger = config.ledger(region)
    runtime.evidence = (
        ChainFileEvidenceStore(
            ledger, region=region, max_index=(limits or StateLimits()).evidence_window
        )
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


def _env_flag(name: str) -> bool:
    return os.environ.get(name, "").strip().lower() in {"1", "true", "yes", "on"}


def _bearer(request: Request) -> str:
    auth = request.headers.get("authorization", "")
    scheme, _, presented = auth.partition(" ")
    return presented.strip() if scheme.lower() == "bearer" else ""


def _match_token(presented: str, table: Mapping[str, str]) -> str | None:
    """Constant-time lookup of a presented bearer token in a token -> principal map."""
    match: str | None = None
    if presented:
        for token, principal in table.items():
            if hmac.compare_digest(token.encode(), presented.encode()):
                match = principal
    return match


#: Recorded as ``declared_by`` when the control plane is open (the explicit
#: development flag with no operator credential configured): the record says so.
UNAUTHENTICATED_DEMO_OPERATOR = "unauthenticated-demo"


def _require_operator(request: Request) -> str:
    """Authorize a control-plane change (declare an envelope, switch the mode).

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
        return operator
    if _match_token(presented, state.ingest_principals) is not None or (
        state.trusted_cert_header
        and request.headers.get(state.trusted_cert_header, "").strip() in state.cert_principals
    ):
        raise HTTPException(
            status_code=403,
            detail="an ingest credential cannot declare or change governance; "
            "use an operator credential (YUKTI_OPERATOR_TOKENS)",
        )
    if state.allow_unauthenticated_ingest and not state.operator_principals:
        return UNAUTHENTICATED_DEMO_OPERATOR
    raise HTTPException(
        status_code=401,
        detail="operator credential required (YUKTI_OPERATOR_TOKENS); for a local "
        "demo with no operator credential, set YUKTI_ALLOW_UNAUTHENTICATED_INGEST=1",
    )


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
    # compare every entry in constant time; never short-circuit on a hit
    match = _match_token(_bearer(request), state.ingest_principals)
    if match is not None:
        return match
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
    await runtime.evidence.write(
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
    explicit: list[str] = []
    child = payload.get("child_agent")
    if isinstance(child, list):
        explicit += [str(v) for v in child]
    elif child is not None:
        explicit.append(str(child))
    invoked = invoked_agents(payload)
    self_run = bool(invoked) and normalize_principal(payload.get("gen_ai.agent.name")) == me
    scanned: list[str] = []
    too_deep = False
    for key, value in payload.items():
        if key in _SELF_KEYS:
            continue
        strings, deep = _nested_strings(value)
        too_deep = too_deep or deep
        for v in strings:
            if normalize_principal(v) in envelopes and normalize_principal(v) != me:
                scanned.append(v)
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


async def judge_span(
    state: Any,
    raw: Observation,
    principal: str | None,
    at: float,
    *,
    recorded: dict[str, Any] | None = None,
    relay_agents: frozenset[str] | None = None,
    instructs: bool = False,
    standing: Callable[[str, str], str | None] | None = None,
    block_seconds: int | None = None,
) -> tuple[dict[str, Any], ProcessResult | None]:
    """Judge one ingested span. Returns the receipt entry and, when the engine
    ran, its :class:`ProcessResult` (for the live broadcast).

    ``relay_agents`` is set when ``principal`` is an operator-registered relay:
    the agents it may vouch for. A span naming one of them in
    ``authenticated_principal`` is judged as that agent (ADR-0002). ``instructs``
    says that relay takes enforcement instructions: a DENY on a span it vouched for
    then writes one instruction record, and the entry carries it for delivery.

    ``recorded`` is a replayed ``ingest_input`` document: its payload is already
    redacted and its binding configuration replaces the live one."""
    runtime: Runtime = state.runtime
    if recorded is None:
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
        input_doc["relay_agents"] = sorted(relay_agents)
        if instructs:
            input_doc["relay_instructs"] = True
    dataflow = getattr(state, "mode", "") == "dataflow"
    taint: PrincipalTaintStore = state.taint
    seen: SeenSpans = state.seen_spans
    sessions: SessionTracker = state.sessions
    bundle: dict[str, Any] = state.governance_bundle
    env_digests: dict[str, str] = state.envelope_digests
    envelopes: dict[str, TaskEnvelope] = state.envelopes

    claimed = str(obs.payload.get("agent", ""))
    forced: Decision | None = None
    forced_rationale: str | None = None
    floor: Decision | None = None
    floor_rationale: str | None = None
    bind_key: str | None
    # A relay (a gateway the operator trusts to authenticate agents) vouches
    # for the agent behind the call; that agent, not the relay, is judged.
    vouched, refused = relay_claim(obs.payload, relay_agents) if principal else (None, None)
    acting = vouched or principal
    relayed_by = principal if vouched else None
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
    policy_context: dict[str, Any] = {
        "envelope_agent": env_key or None,
        "envelope_sha256": env_digests.get(env_key) if env_key else None,
        "governance_bundle": bundle,
    }
    # Exporter retries (SC4): the same span id with the same content is an
    # idempotent replay; with different content it is a conflict to GATE.
    span_key = obs.trace_id
    digest = payload_digest(obs.payload)
    prior = seen.get(span_key)
    conflict_with: SeenSpan | None = None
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
        return (
            {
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
            },
            None,
        )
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
    session_key = (
        normalize_principal(acting)
        if acting is not None
        else (normalize_principal(claimed) if dev_unauthenticated and claimed else "")
    )
    finding = sessions.observe(session_key) if session_key else None
    if dataflow:
        obs = taint.apply(obs, normalize_principal(bind_key or claimed))
        if obs.extra.get("provenance_unverifiable"):
            floor = Decision.GATE
            note = (
                "provenance_unverifiable: this principal's read history was "
                "evicted from the bounded taint store within the taint window, "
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
        seen.remember(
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
        ):
            await _instruct(
                state, entry, obs, acting, span_key, result, patterns, policy_context, at,
                standing_iid, block_seconds_used,
            )
        if conflict is not None:
            entry.update(conflict)
            entry["evidence_sha256"] = result.evidence_chain[-1]
            entry["intervention_id"] = result.intervention_id
    if finding is not None:
        entry["session_age_exceeded"] = await _record_session_finding(
            runtime, finding, obs.trace_id, policy_context, input_ev
        )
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
        app.state.task = None
        await activate_mode(app, _resolve_mode())
        for region, dom in (getattr(app.state, "region_domains", None) or {None: app.state}).items():
            store = dom.runtime.evidence
            if isinstance(store, InMemoryEvidenceStore):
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
        try:
            yield
        finally:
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

    app = FastAPI(
        title="Yukti",
        description="Patterns × flows × decisions. Agent fleet governance.",
        version=__version__,
        lifespan=lifespan,
    )
    # App-level config, persistent across mode switches (activate_mode resets
    # only the domain-specific state - runtime, envelopes, simulator).
    app.state.unbound_agent_decision = unbound_agent_decision
    app.state.state_limits = limits
    app.state.region_config = region_config
    app.state.clock = clock or time.time
    app.state.ingest_principals = dict(
        ingest_principals
        if ingest_principals is not None
        else _parse_ingest_tokens(os.environ.get(_INGEST_TOKENS_ENV, ""))
    )
    app.state.operator_principals = dict(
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

    @app.get("/api/kri")
    async def kri(request: Request) -> dict[str, Any]:
        """Key risk indicators the engine measures itself (SC8: session age)."""
        sessions: SessionTracker = request.app.state.sessions
        with received_at(float(request.app.state.clock())):
            return {"sessions": sessions.kri()}

    @app.get("/api/fleet/summary")
    async def fleet_summary(request: Request) -> dict[str, Any]:
        return await build_fleet_summary(_get_runtime(request))

    @app.get("/api/flow-types")
    async def flow_types(request: Request) -> list[dict[str, Any]]:
        return await build_flow_type_aggregates(_get_runtime(request))

    @app.get("/api/flows")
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

    @app.get("/api/flows/{flow_id}")
    async def flow_detail(request: Request, flow_id: str) -> dict[str, Any]:
        detail = await build_flow_detail(_get_runtime(request), flow_id)
        if detail is None:
            raise HTTPException(status_code=404, detail=f"unknown flow {flow_id!r}")
        return detail

    @app.get("/api/actions/pending")
    async def pending_actions(request: Request, limit: int = 50, offset: int = 0) -> dict[str, Any]:
        return await page_pending_actions(_get_runtime(request), limit=limit, offset=offset)

    @app.get("/api/actions/{intervention_id}")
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
        export = await request.json()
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
        # identity from the platform (credential), never from the span's claim
        principal = _authenticated_principal(request)
        counts: dict[str, int] = {}
        results: list[dict[str, Any]] = []
        received = float(request.app.state.clock())
        # the principal's region, from operator configuration (SC7). A relay's
        # export can carry several agents, so for a relay the region is chosen
        # per span from the agent it vouches for.
        relays: dict[str, frozenset[str]] = request.app.state.relays
        relay_agents = relays.get(normalize_principal(principal)) if principal else None
        enforcer: Enforcer | None = request.app.state.enforcer
        instructs = (
            enforcer is not None
            and relay_agents is not None
            and normalize_principal(principal) in enforcer.targets
        )
        export_domain = _domain_for(request.app.state, principal)
        with received_at(received):
            for obs in observations:
                domain = export_domain
                if relay_agents is not None:
                    vouched, _ = relay_claim(obs.payload, relay_agents)
                    domain = _domain_for(request.app.state, vouched or principal)
                live = domain is request.app.state
                entry, result = await judge_span(
                    domain, obs, principal, received, relay_agents=relay_agents,
                    instructs=instructs,
                    standing=(
                        functools.partial(_standing_at, enforcer.outbox, at=received)
                        if instructs and enforcer else None
                    ),
                    block_seconds=enforcer.block_seconds if instructs and enforcer else None,
                )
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
                if result is not None and live and hub.client_count:
                    # a transport, not the record: built only for a listener
                    await hub.broadcast({"event": "process_result", "data": _result_to_dict(result)})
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
        with received_at(received):
            _, env, digest = await register_envelope_doc(domain, doc, received, declared_by=operator)
        out = {
            "agent": agent,
            "envelope": envelope_to_dict(env),
            "envelope_sha256": digest,
            "declared_by": operator,
        }
        if request.app.state.region_config is not None:
            out["region"] = request.app.state.region_config.region_of(agent)
        return out

    @app.get("/v1/envelopes")
    async def list_envelopes(request: Request) -> dict[str, Any]:
        domains = getattr(request.app.state, "region_domains", None) or {"": request.app.state}
        envelopes: dict[str, TaskEnvelope] = {}
        for dom in domains.values():
            envelopes.update(cast("dict[str, TaskEnvelope]", dom.envelopes))
        return {agent: envelope_to_dict(env) for agent, env in sorted(envelopes.items())}

    @app.websocket("/ws/stream")
    async def ws_stream(websocket: WebSocket) -> None:
        hub = _get_hub(websocket)
        await hub.register(websocket)
        try:
            while True:
                # We don't expect client messages; this keeps the socket alive
                # and triggers WebSocketDisconnect on close.
                await websocket.receive_text()
        except WebSocketDisconnect:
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

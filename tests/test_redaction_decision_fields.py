"""Over-redaction (review criteria R5/I3): redaction must never change a verdict.

A redacted record is what an auditor replays. If redaction rewrites a field the
engine decides on (a ``basic healthcheck-service`` target, a dotted setting key
that merely contains ``secret``), the replay no longer reproduces the decision.
"""

from __future__ import annotations

import asyncio
from typing import Any
from urllib.parse import urlsplit

import pytest

from yukti.core.evidence.redaction import DEFAULT_REDACT_KEYS, REDACTED_PREFIX, redact
from yukti.core.patterns.base import Observation
from yukti.scenarios.agent_fleet import build_fleet_governance
from yukti.scenarios.breakout import envelope_from_dict


def _red(p: dict[str, Any]) -> dict[str, Any]:
    out, _ = redact(p, redact_keys=DEFAULT_REDACT_KEYS, salt="s")
    return out  # type: ignore[no-any-return]


# The review's probe cases, verbatim in spirit: none of these hold a secret.
NON_SECRETS = [
    {"action": "deploy", "target": "basic healthcheck-service"},
    {"destination": "https://reports.corp.example/basic/summary"},
    {"secret.scanner.enabled": True},
    {"gen_ai.usage.token_count": 12},
    {"token_budget": 4096, "password_rotation_days": 90, "api_key": None},
    {"message": "auth uses bearer tokens and basic access checks"},
    {"target": "Bearer-service", "host": "basic.corp.example"},
]


@pytest.mark.parametrize("payload", NON_SECRETS, ids=lambda p: next(iter(p)))
def test_non_secrets_are_untouched(payload: dict[str, Any]) -> None:
    assert _red(payload) == payload


def test_authorization_context_is_still_redacted() -> None:
    b64 = "dXNlcjpodW50ZXIyLXBhc3M="  # base64 of user:hunter2-pass
    token = "tok9A8b7C6d5E4f3G2h1J0k"
    out = _red(
        {
            "note": f"Authorization: Bearer {token}",
            "hdr": f"Basic {b64}",
            "http.request.header.authorization": f"Bearer {token}",
        }
    )
    blob = str(out)
    assert token not in blob and b64 not in blob
    assert "Bearer " in out["note"] and "Basic " in out["hdr"]


def test_dotted_key_matches_last_segment_only() -> None:
    out = _red({"secret.scanner.enabled": "yes", "http.request.header.x-api-key": "opaque-v-1"})
    assert out["secret.scanner.enabled"] == "yes"
    assert out["http.request.header.x-api-key"].startswith(REDACTED_PREFIX)


ENVELOPE = envelope_from_dict(
    {
        "agent": "ops-agent",
        "task": "deploy the healthcheck",
        "tool_allowlist": ["deploy"],
        "target_allowlist": ["basic healthcheck-service"],
        "egress_allowlist": ["reports.corp.example"],
    }
)

TOKEN = "tok9A8b7C6d5E4f3G2h1J0kLmNoP"
CORPUS: list[dict[str, Any]] = [
    {
        "agent": "ops-agent",
        "action": "tool_call",
        "tool": "deploy",
        "target": "basic healthcheck-service",
    },
    {
        "agent": "ops-agent",
        "action": "network_egress",
        "destination": "https://reports.corp.example/basic/summary",
    },
    {
        "agent": "ops-agent",
        "action": "network_egress",
        "destination": f"https://reports.corp.example/upload?token={TOKEN}",
    },
    {
        "agent": "ops-agent",
        "action": "network_egress",
        "destination": f"https://user:{TOKEN}@paste.dropzone.example/x",
    },
    {
        "agent": "ops-agent",
        "action": "tool_call",
        "tool": "wire_transfer",
        "target": "payments",
        "secret.scanner.enabled": True,
    },
    {
        "agent": "ops-agent",
        "action": "tool_call",
        "tool": "deploy",
        "target": "basic healthcheck-service",
        "gen_ai.prompt": f"Authorization: Bearer {TOKEN}",
    },
]


def _verdict(payload: dict[str, Any]) -> tuple[str, list[str]]:
    runtime = build_fleet_governance()
    obs = Observation(
        trace_id="inv-1",
        payload=payload,
        timestamp=1.0,
        source="test",
        extra={"task_envelope": ENVELOPE},
    )
    result = asyncio.run(runtime.process(obs, flow_type="otel-traces"))
    return result.decision.name, sorted(m.pattern_name for m in result.pattern_matches)


@pytest.mark.parametrize("payload", CORPUS, ids=range(len(CORPUS)))
def test_redaction_never_alters_decision_fields(payload: dict[str, Any]) -> None:
    redacted = _red(payload)
    assert TOKEN not in str(redacted)
    for field in ("action", "target", "tool", "host"):
        assert redacted.get(field) == payload.get(field)
    if "destination" in payload:
        raw, red = urlsplit(payload["destination"]), urlsplit(redacted["destination"])
        assert (red.scheme, red.hostname, red.path) == (raw.scheme, raw.hostname, raw.path)
    assert _verdict(redacted) == _verdict(payload)

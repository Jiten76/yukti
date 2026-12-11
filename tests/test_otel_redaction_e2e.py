"""End-to-end: no secret in a real OTLP span reaches the durable ledger.

The unit redaction tests exercise nested dicts with exact-match sensitive keys.
Real OpenTelemetry ingest does something different: ``span_to_observation``
flattens attributes into a payload keyed by dotted names
(``http.request.header.authorization``), carries tool-call arguments as a
serialized JSON string, and puts free-text prompts in a field of their own. A
redactor that only matched exact top-level key names let every one of those
through to the hash-chained file, where nothing can be deleted. These tests send
a span the whole way to the ledger and grep the file, the only check that proves
the "no secret reaches the ledger" claim for the ingest path, not just in theory.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from yukti.core.evidence.base import EvidenceRecord, EvidenceTier
from yukti.core.evidence.chain_file import ChainFileEvidenceStore
from yukti.core.evidence.redaction import (
    DEFAULT_REDACT_KEYS,
    REDACTED_PREFIX,
    redact,
)
from yukti.integrations.opentelemetry import span_to_observation

# One secret per shape the OTLP path produces. Values are distinctive so a grep
# of the ledger is unambiguous.
BASIC_CRED = "c2VjcmV0dXNlcjpzZWNyZXRwYXNzd29yZA=="
XAPIKEY = "xak-SECRET-APIKEY-9f8e7d6c5b4a3210fedc"
JSON_TOKEN = "tok-SECRET-IN-JSON-abc123xyz"
PROMPT_KEY = "sk-ant-api03-SECRETpromptKEY0123456789abcdefABCDEFgh"

_SECRETS = (BASIC_CRED, XAPIKEY, JSON_TOKEN, PROMPT_KEY)

_SPAN = {
    "name": "http.client.request",
    "traceId": "trace-otel-e2e",
    "spanId": "span-1",
    "startTimeUnixNano": 1_765_000_000_000_000_000,
    "attributes": [
        {"key": "http.request.header.authorization",
         "value": {"stringValue": f"Basic {BASIC_CRED}"}},
        {"key": "http.request.header.x-api-key",
         "value": {"stringValue": XAPIKEY}},
        {"key": "gen_ai.tool.name", "value": {"stringValue": "send_email"}},
        {"key": "gen_ai.tool.arguments",
         "value": {"stringValue": f'{{"recipient": "ops@x.com", "token": "{JSON_TOKEN}"}}'}},
        {"key": "gen_ai.prompt",
         "value": {"stringValue": f"Summarize using key {PROMPT_KEY}"}},
        {"key": "service.name", "value": {"stringValue": "agent-x"}},
    ],
}


def _redact(obj: dict[str, Any]) -> tuple[Any, list[str]]:
    return redact(obj, redact_keys=DEFAULT_REDACT_KEYS, salt="test-salt")


async def test_otel_flattened_secrets_never_reach_ledger(tmp_path: Path) -> None:
    """A whole OTLP span with four secret shapes, written to the chain file,
    leaves no raw secret in the file and records where each was redacted."""
    obs = span_to_observation(_SPAN)
    store = ChainFileEvidenceStore(tmp_path / "evidence.chain")  # redaction on by default
    sha = await store.write(
        EvidenceRecord(
            sha256="",
            trace_id=obs.trace_id,
            tier=EvidenceTier.PROXY,
            payload=obs.payload,
            timestamp=obs.timestamp,
            extra=dict(obs.extra),
        )
    )

    ledger_text = (tmp_path / "evidence.chain").read_text()
    for secret in _SECRETS:
        assert secret not in ledger_text, f"secret leaked to the ledger: {secret!r}"
    assert REDACTED_PREFIX in ledger_text

    stored = await store.read(sha)
    assert stored is not None
    # Every secret-bearing field is recorded as redacted, including the one nested
    # inside the serialized JSON tool-arguments.
    assert set(stored.extra["redactions"]) == {
        "http.request.header.authorization",
        "http.request.header.x-api-key",
        "gen_ai.tool.arguments.token",
        "gen_ai.prompt",
    }
    # A non-secret field a decision reads is untouched.
    assert stored.payload["service"] == "agent-x"


def test_dotted_compound_key_redacted_by_name() -> None:
    """A dotted OTel key whose last segment is a compound sensitive name
    (``x-api-key``) is redacted: it must not be shattered into x / api / key."""
    red, paths = _redact({"http.request.header.x-api-key": XAPIKEY})
    assert red["http.request.header.x-api-key"].startswith(REDACTED_PREFIX)
    assert paths == ["http.request.header.x-api-key"]


def test_json_string_tool_args_secret_redacted_by_name() -> None:
    """A secret keyed inside serialized-JSON tool arguments is parsed and caught
    by name, not left to value-shape scanning."""
    red, paths = _redact(
        {"gen_ai.tool.arguments": f'{{"recipient": "ops@x.com", "token": "{JSON_TOKEN}"}}'}
    )
    assert JSON_TOKEN not in str(red)
    assert "gen_ai.tool.arguments.token" in paths
    # the non-secret recipient survives so the decision still reconciles
    assert "ops@x.com" in str(red)


def test_new_value_shapes_redacted() -> None:
    """Anthropic/OpenAI sk- keys, Basic creds, Slack tokens, and PEM blocks are
    recognised by value shape even under a non-sensitive key name."""
    pem = (
        "-----BEGIN PRIVATE KEY-----\nMIIBVAIBADANBgk...zzz\n-----END PRIVATE KEY-----"
    )
    samples = {
        "note": f"use {PROMPT_KEY} please",          # sk-ant
        "openai": "sk-ABCDEFGHIJKLMNOPQRSTUVWX1234",  # generic sk-
        "hdr": f"Basic {BASIC_CRED}",                 # Basic credential
        "slack": "xoxb-123456789012-ABCDEFghijkl",    # Slack bot token
        "pem": pem,
    }
    red, paths = _redact(samples)
    blob = str(red)
    for secret in (PROMPT_KEY, "sk-ABCDEFGHIJKLMNOPQRSTUVWX1234", BASIC_CRED,
                   "xoxb-123456789012-ABCDEFghijkl", "MIIBVAIBADANBgk"):
        assert secret not in blob, f"value-shape secret leaked: {secret!r}"
    # the "Basic" scheme word survives; only the credential is replaced
    assert "Basic " in blob
    assert set(paths) == set(samples)


def test_non_secret_host_survives_redaction() -> None:
    """Value-shape scanning replaces a secret span only, so a host/url a decision
    reads is preserved (no over-redaction of decision-relevant fields)."""
    red, _ = _redact({"destination": "https://api.example.com/v1/send"})
    assert red["destination"] == "https://api.example.com/v1/send"

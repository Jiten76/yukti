"""Serve layer: a secret ingested over ``/v1/traces`` is never served in the clear.

The durable ledger already redacts, but the zero-config served dashboard uses the
in-memory store and pushes every result to connected dashboards over a WebSocket.
These tests reproduce the exact exposure a reviewer would hit - POST a span
carrying real secret shapes to the default (in-memory, no ``YUKTI_EVIDENCE_PATH``)
app - and prove the live transport path and the stored record are both redacted.
Redaction is a store guarantee, and the broadcast serializer redacts the
observation, so a dashboard never receives a raw credential.
"""

from __future__ import annotations

import json
from collections.abc import Iterator

import pytest
from fastapi.testclient import TestClient

from yukti.core.evidence.redaction import REDACTED_PREFIX
from yukti.serve.api import create_app

# Distinctive secret values, one per shape, so a substring check is unambiguous:
# a Basic credential (value shape), an x-api-key (sensitive key name), and an
# Anthropic sk-ant key carried in a free-text prompt (value shape).
BASIC_CRED = "c2VjcmV0dXNlcjpzZWNyZXRwYXNzd29yZA=="
XAPIKEY = "xak-SECRET-APIKEY-9f8e7d6c5b4a3210fedc"
PROMPT_KEY = "sk-ant-api03-SECRETpromptKEY0123456789abcdefABCDEFgh"
_SECRETS = (BASIC_CRED, XAPIKEY, PROMPT_KEY)

_SECRET_SPAN = {
    "traceId": "run-secret-serve",
    "spanId": "01",
    "name": "http.client.request",
    "startTimeUnixNano": "1765000000000000000",
    "attributes": [
        {"key": "gen_ai.agent.name", "value": {"stringValue": "agent-x"}},
        {"key": "action", "value": {"stringValue": "tool_call"}},
        {"key": "target", "value": {"stringValue": "warehouse"}},
        {"key": "http.request.header.authorization",
         "value": {"stringValue": f"Basic {BASIC_CRED}"}},
        {"key": "http.request.header.x-api-key", "value": {"stringValue": XAPIKEY}},
        {"key": "gen_ai.prompt", "value": {"stringValue": f"use key {PROMPT_KEY}"}},
    ],
}
_EXPORT = {"resourceSpans": [{"scopeSpans": [{"spans": [_SECRET_SPAN]}]}]}


@pytest.fixture()
def client(monkeypatch: pytest.MonkeyPatch) -> Iterator[TestClient]:
    # Default backend: NO YUKTI_EVIDENCE_PATH, so runtime.evidence is the
    # in-memory store - the exact configuration the reviewer flagged.
    monkeypatch.delenv("YUKTI_EVIDENCE_PATH", raising=False)
    monkeypatch.setenv("YUKTI_MODE", "default")
    app = create_app(run_simulator=False, allow_unauthenticated_ingest=True)
    with TestClient(app) as c:
        yield c


def test_secret_over_traces_is_not_broadcast_in_the_clear(client: TestClient) -> None:
    """POST a span with secrets to the default in-memory served app; the WebSocket
    broadcast must carry redaction markers, never the raw credentials."""
    with client.websocket_connect("/ws/stream") as ws:
        resp = client.post("/v1/traces", json=_EXPORT).json()
        # A processed (non-ERROR) span always broadcasts; assert that first so the
        # receive below can never block on a span that errored out.
        assert "ERROR" not in resp["decisions"], resp
        msg = ws.receive_json()
        assert msg["event"] == "process_result"
        blob = json.dumps(msg["data"])
    for secret in _SECRETS:
        assert secret not in blob, f"secret broadcast in the clear: {secret!r}"
    assert REDACTED_PREFIX in blob  # redaction actually happened on the wire


def test_secret_over_traces_is_redacted_in_the_default_store(client: TestClient) -> None:
    """The record stored on the default in-memory backend is redacted too, so a
    REST read-back or aggregator never surfaces the raw secret."""
    client.post("/v1/traces", json=_EXPORT)
    runtime = client.app.state.runtime  # type: ignore[attr-defined]
    records = list(runtime.evidence._records.values())
    assert records, "the observation should have produced at least one record"
    blob = json.dumps(
        [{"payload": r.payload, "extra": r.extra} for r in records], default=str
    )
    for secret in _SECRETS:
        assert secret not in blob, f"secret held unredacted in the default store: {secret!r}"
    assert REDACTED_PREFIX in blob

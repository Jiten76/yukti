"""Redaction coverage (review criteria R4/I4) and the single redaction pass (SC1).

Every secret shape below is written through the durable ``ChainFileEvidenceStore``
and must never reach the ledger bytes. Synthetic values are assembled at runtime
from fragments so no complete key-shaped literal sits in the source (secret
scanners on push would otherwise flag the test file itself).
"""

from __future__ import annotations

import asyncio
import hashlib
import json
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from yukti.core.evidence import redaction as redaction_mod
from yukti.core.evidence.base import EvidenceRecord, EvidenceTier
from yukti.core.evidence.chain_file import ChainFileEvidenceStore
from yukti.core.evidence.redaction import DEFAULT_REDACT_KEYS, REDACTED_PREFIX, redact
from yukti.serve.api import create_app


def _k(*parts: str) -> str:
    return "".join(parts)


A40 = "Q7w" * 13 + "Z"  # 40 alphanumerics
HEX48 = "a1b2c3d4" * 6
SHAPES: dict[str, str] = {
    "openai_project": _k("sk-", "proj-", "Ab3_dE5-", A40),
    "openai_svcacct": _k("sk-", "svcacct-", A40),
    "openai_admin": _k("sk-", "admin-", A40),
    "openrouter": _k("sk-", "or-v1-", HEX48),
    "anthropic": _k("sk-", "ant-", "api03-", A40),
    "stripe_secret": _k("sk", "_live_", A40[:24]),
    "stripe_restricted": _k("rk", "_test_", A40[:24]),
    "google_api_key": _k("AI", "za", A40[:35]),
    "google_oauth": _k("ya", "29.", A40),
    "slack_bot": _k("xo", "xb-", "1234567890-", A40[:24]),
    "slack_config": _k("xo", "xe-", "1-", A40[:24]),
    "slack_app": _k("xa", "pp-", "1-", "A0B1C2D3E4-", A40[:20]),
    "huggingface": _k("hf", "_", A40[:34]),
    "gitlab": _k("gl", "pat-", A40[:20]),
    "npm": _k("np", "m_", A40[:36]),
    "groq": _k("gs", "k_", A40, "x"),
    "xai": _k("xa", "i-", A40, "x"),
    "fireworks": _k("fw", "_", A40[:24]),
    "github": _k("gh", "p_", A40[:36]),
    # truncated or non-canonical variants: the prefix is distinctive enough
    "google_api_key_short": _k("AI", "za", A40[:33]),
    "groq_short": _k("gs", "k_", A40[:32]),
    "xai_short": _k("xa", "i-", A40[:32]),
    "openrouter_alnum": _k("sk-", "or-v1-", A40[:36]),
}


def _chain_record(tmp_path: Path, payload: dict[str, Any]) -> tuple[EvidenceRecord, str]:
    path = tmp_path / "ledger.jsonl"
    store = ChainFileEvidenceStore(str(path))
    rec = EvidenceRecord(
        sha256="", trace_id="t-1", tier=EvidenceTier.DISCOVERY, payload=payload, timestamp=1.0
    )
    asyncio.run(store.write(rec))
    return rec, path.read_text()


@pytest.mark.parametrize("name", sorted(SHAPES))
def test_provider_key_shapes_never_reach_ledger(tmp_path: Path, name: str) -> None:
    secret = SHAPES[name]
    payload = {
        "action": "tool_call",
        "gen_ai.prompt": f"call the API with {secret} please",
        "tool_args": json.dumps({"note": f"key={secret}"}),
    }
    rec, ledger = _chain_record(tmp_path, payload)
    assert secret not in ledger, f"{name} reached the ledger in the clear"
    assert REDACTED_PREFIX in ledger
    assert rec.payload["action"] == "tool_call"


@pytest.mark.parametrize(
    "key",
    [
        "clientSecret",
        "client-secret",
        "client_secret",
        "ClientSecret",
        "accessToken",
        "x-api-key",
        "xApiKey",
    ],
)
def test_key_name_spellings_are_one_name(tmp_path: Path, key: str) -> None:
    value = "opaque-value-without-any-shape-123"
    _, ledger = _chain_record(tmp_path, {key: value, "target": "warehouse"})
    assert value not in ledger


def test_header_name_value_pair_redacts_sibling(tmp_path: Path) -> None:
    value = "opaque-header-credential-456"
    headers = [{"name": "Authorization", "value": value}, {"name": "Accept", "value": "json"}]
    rec, ledger = _chain_record(tmp_path, {"headers": headers})
    assert value not in ledger
    assert rec.payload["headers"][1]["value"] == "json"


def test_nested_json_in_strings_is_walked_to_depth_three(tmp_path: Path) -> None:
    value = "opaque-nested-credential-789"
    level3 = json.dumps({"password": value})
    level2 = json.dumps({"inner": level3})
    level1 = json.dumps({"args": level2})
    _, ledger = _chain_record(tmp_path, {"tool_input": level1})
    assert value not in ledger


def test_double_encoded_json_is_unwrapped(tmp_path: Path) -> None:
    value = "opaque-double-encoded-321"
    doc = json.dumps(json.dumps({"token": value}))
    _, ledger = _chain_record(tmp_path, {"tool_result": doc})
    assert value not in ledger


def test_nested_json_depth_is_capped() -> None:
    """Past three nested levels the string is left to value-shape scanning only, so
    a hostile document cannot make redaction recurse without bound."""
    doc = json.dumps({"password": "opaque-deep-value"})
    for _ in range(4):
        doc = json.dumps({"d": doc})
    out, _ = redact({"x": doc}, redact_keys=DEFAULT_REDACT_KEYS, salt="s")
    assert out["x"] == doc


@pytest.mark.parametrize(
    "text", ["password: hunter2-xyz", "pwd=hunter2-xyz", "PASSWD = 'hunter2-xyz'"]
)
def test_password_free_text(tmp_path: Path, text: str) -> None:
    _, ledger = _chain_record(tmp_path, {"message": f"login with {text} now"})
    assert "hunter2-xyz" not in ledger


def test_labelled_aws_secret_is_redacted(tmp_path: Path) -> None:
    aws_secret = "wJalrXUtnFEMI/K7MDENG/" + "bPxRfiCYEXAMPLEKEY"
    _, ledger = _chain_record(tmp_path, {"env": f"aws_secret_access_key={aws_secret}"})
    assert aws_secret not in ledger


def test_redaction_preserves_hosts_and_sha256(tmp_path: Path) -> None:
    digest = hashlib.sha256(b"artifact").hexdigest()
    token = SHAPES["openai_project"]
    payload = {
        "destination": "https://reports.corp.example/upload?token=" + token,
        "host": "api.sanctioned.internal",
        "artifact_sha256": digest,
        "model_digest": "sha256:" + digest,
    }
    rec, ledger = _chain_record(tmp_path, payload)
    assert token not in ledger
    assert rec.payload["destination"].startswith("https://reports.corp.example/upload?token=")
    assert rec.payload["host"] == "api.sanctioned.internal"
    assert rec.payload["artifact_sha256"] == digest
    assert rec.payload["model_digest"] == "sha256:" + digest


# -- one redaction pass per span (SC1) -------------------------------------------

TOKEN = "tok-single-pass-01"
SECRET = SHAPES["openai_project"]


@pytest.fixture()
def served(monkeypatch: pytest.MonkeyPatch) -> Iterator[TestClient]:
    monkeypatch.delenv("YUKTI_EVIDENCE_PATH", raising=False)
    monkeypatch.setenv("YUKTI_MODE", "default")
    app = create_app(run_simulator=False, ingest_principals={TOKEN: "agent-x"},
                     operator_principals={"op-token": "risk-operator"})
    with TestClient(app) as c:
        yield c


def test_record_broadcast_and_receipt_share_one_redaction_pass(
    served: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls: list[str] = []
    real = redaction_mod.redact

    def counting(obj: Any, **kw: Any) -> Any:
        if SECRET in json.dumps(obj, default=str):
            calls.append("raw")
        return real(obj, **kw)

    monkeypatch.setattr("yukti.core.evidence.in_memory.redact", counting)
    monkeypatch.setattr("yukti.serve.api.redact", counting)
    span = {
        "traceId": "single-pass",
        "spanId": "01",
        "name": "gen_ai.execute_tool",
        "startTimeUnixNano": "1765000000000000000",
        "attributes": [
            {"key": "gen_ai.agent.name", "value": {"stringValue": "agent-x"}},
            {"key": "action", "value": {"stringValue": "tool_call"}},
            {"key": "gen_ai.prompt", "value": {"stringValue": f"use {SECRET}"}},
        ],
    }
    with served.websocket_connect(
        "/ws/stream", headers={"Authorization": "Bearer op-token"}
    ) as ws:
        receipt = served.post(
            "/v1/traces",
            json={"resourceSpans": [{"scopeSpans": [{"spans": [span]}]}]},
            headers={"Authorization": f"Bearer {TOKEN}"},
        ).json()
        broadcast = ws.receive_json()["data"]
    assert calls == ["raw"], f"the raw payload was redacted {len(calls)} times, not once"
    runtime = served.app.state.runtime  # type: ignore[attr-defined]
    obs_sha = broadcast["evidence_chain"][0]
    record = asyncio.run(runtime.evidence.read(obs_sha))
    assert record is not None
    assert broadcast["observation"]["payload"] == json.loads(json.dumps(record.payload))
    for blob in (json.dumps(receipt), json.dumps(broadcast), json.dumps(record.payload)):
        assert SECRET not in blob
    assert receipt["results"][0]["claimed_agent"] == record.payload["claimed_agent"]


def test_clean_scan_cache_never_holds_a_secret() -> None:
    """The scan cache that keeps SC1 fast remembers only strings with no secret."""
    secret = SHAPES["openai_project"]
    # a clean string is admitted on its second sighting (SC2 admission filter),
    # so the same document is redacted twice: the secret recurs too
    for _ in range(2):
        redact(
            {"a": f"use {secret}", "b": secret, "c": "plain-value"},
            redact_keys=DEFAULT_REDACT_KEYS,
            salt="s",
        )
    assert not any(secret in s for s in redaction_mod._clean)
    assert "plain-value" in redaction_mod._clean

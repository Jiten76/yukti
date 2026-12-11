"""Redaction before hashing (roadmap Fix 1): no secret reaches the durable ledger.

Built first in the Sakshi attestation project and upstreamed here. Proves that a
value under a sensitive key is replaced before the record is content-addressed and
chained, that the redaction is recorded, that a changed secret is still detectable
without being stored, and that a record with no secret is untouched.
"""

from __future__ import annotations

import json
from pathlib import Path

from yukti.core.evidence.base import EvidenceRecord, EvidenceTier
from yukti.core.evidence.chain_file import ChainFileEvidenceStore, verify_chain_file
from yukti.core.evidence.in_memory import InMemoryEvidenceStore
from yukti.core.evidence.redaction import DEFAULT_REDACT_KEYS, REDACTED_PREFIX, redact

AUTH_SECRET = "Bearer sk-live-SECRET123"
TOKEN_SECRET = "tok-SECRET-abc"


def _record(payload: dict[str, object]) -> EvidenceRecord:
    return EvidenceRecord(
        sha256="",
        trace_id="trace-redact",
        tier=EvidenceTier.DECISION_GRADE,
        payload=payload,
        timestamp=1_765_000_000.0,
    )


async def test_secret_is_redacted_before_hashing(tmp_path: Path) -> None:
    path = tmp_path / "evidence.chain"
    store = ChainFileEvidenceStore(path)
    rec = _record(
        {
            "action": "tool_call",
            "headers": {"authorization": AUTH_SECRET},
            "token": TOKEN_SECRET,
        }
    )
    sha = await store.write(rec)

    # the raw secrets never reach the append-only file
    ledger_text = path.read_text()
    assert AUTH_SECRET not in ledger_text
    assert TOKEN_SECRET not in ledger_text
    assert REDACTED_PREFIX in ledger_text

    # the stored record carries placeholders, and records where it redacted
    stored = await store.read(sha)
    assert stored is not None
    assert stored.payload["token"].startswith(REDACTED_PREFIX)
    assert stored.payload["headers"]["authorization"].startswith(REDACTED_PREFIX)
    assert stored.payload["action"] == "tool_call"  # non-secret field untouched
    assert stored.extra["redactions"] == ["headers.authorization", "token"]


async def test_redacted_record_still_content_addresses_and_verifies(tmp_path: Path) -> None:
    path = tmp_path / "evidence.chain"
    store = ChainFileEvidenceStore(path)
    await store.write(_record({"action": "egress", "api_key": "live-KEY-xyz"}))
    count, problems = verify_chain_file(path)
    assert count == 1
    assert problems == []  # the redacted record addresses and chains correctly


async def test_no_raw_secret_survives_a_restart(tmp_path: Path) -> None:
    path = tmp_path / "evidence.chain"
    sha = await ChainFileEvidenceStore(path).write(_record({"password": "hunter2-SECRET"}))
    reopened = ChainFileEvidenceStore(path)
    rec = await reopened.read(sha)
    assert rec is not None
    assert rec.payload["password"].startswith(REDACTED_PREFIX)
    assert "hunter2-SECRET" not in path.read_text()


async def test_decision_fields_are_never_redacted(tmp_path: Path) -> None:
    path = tmp_path / "evidence.chain"
    store = ChainFileEvidenceStore(path)
    rec = _record(
        {
            "action": "network_egress",
            "target": "notes.app.internal",
            "destination": "api.sanctioned.internal",
            "capability": "http_get",
            "status": "200",
            "headers": {"authorization": AUTH_SECRET},
        }
    )
    sha = await store.write(rec)
    stored = await store.read(sha)
    assert stored is not None
    # everything the reconciler and the engine judge on is left intact
    assert stored.payload["action"] == "network_egress"
    assert stored.payload["target"] == "notes.app.internal"
    assert stored.payload["destination"] == "api.sanctioned.internal"
    assert stored.payload["capability"] == "http_get"
    assert stored.payload["status"] == "200"
    assert stored.payload["headers"]["authorization"].startswith(REDACTED_PREFIX)


async def test_clean_record_is_untouched_and_keeps_sha_parity(tmp_path: Path) -> None:
    payload = {"action": "tool_call", "agent": "payout-agent", "n": 7}
    chain = ChainFileEvidenceStore(tmp_path / "evidence.chain")
    mem = InMemoryEvidenceStore()
    chain_sha = await chain.write(_record(dict(payload)))
    mem_sha = await mem.write(_record(dict(payload)))

    assert chain_sha == mem_sha  # no sensitive key -> redaction is a no-op
    stored = await chain.read(chain_sha)
    assert stored is not None
    assert "redactions" not in stored.extra  # clean records are not annotated


def test_fingerprint_is_stable_and_changes_with_the_secret() -> None:
    a1, paths = redact({"token": "AAA"}, redact_keys=DEFAULT_REDACT_KEYS, salt="s")
    a2, _ = redact({"token": "AAA"}, redact_keys=DEFAULT_REDACT_KEYS, salt="s")
    b, _ = redact({"token": "BBB"}, redact_keys=DEFAULT_REDACT_KEYS, salt="s")
    assert paths == ["token"]
    assert a1["token"].startswith(REDACTED_PREFIX)
    assert a1["token"] == a2["token"]  # stable for the same value
    assert a1["token"] != b["token"]  # a changed credential is detectable
    assert "AAA" not in a1["token"]  # without storing the value


def test_value_shape_secrets_are_redacted_without_a_sensitive_key() -> None:
    # Each secret sits under an ORDINARY key, so key-name matching alone misses it;
    # value-shape scanning catches the span. These are the shapes the external review
    # drove through the ledger (URL query token, URL credentials, free-text Bearer/JWT,
    # a GitHub token in a command, an AWS key id).
    payload = {
        "msg": "calling https://api.example.com/v1?token=sk-live-SECRET123&page=2",
        "url": "https://alice:hunter2PASS@db.internal/health",
        "note": "sent Authorization: Bearer eyJhbGciOi.PAYLOADAAAA.SIGSIGSIGS now",
        "cmd": "git push https://x:ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789@github.com",
        "aws": "key id AKIAIOSFODNN7EXAMPLE in the trace",
    }
    red, paths = redact(payload, redact_keys=DEFAULT_REDACT_KEYS, salt="s")
    blob = json.dumps(red)
    for secret in (
        "sk-live-SECRET123",
        "hunter2PASS",
        "eyJhbGciOi.PAYLOADAAAA.SIGSIGSIGS",
        "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789",
        "AKIAIOSFODNN7EXAMPLE",
    ):
        assert secret not in blob, f"leaked: {secret}"
    # decision-relevant structure survives the span redaction, so replay still decides
    assert "api.example.com" in blob
    assert "page=2" in blob  # a non-secret query parameter is left verbatim
    assert "db.internal" in blob
    assert "github.com" in blob
    assert set(paths) == {"aws", "cmd", "msg", "note", "url"}


def test_otel_attribute_value_is_redacted_by_key_name() -> None:
    # OTLP-JSON carries attributes as a list of {"key": name, "value": {...}}, so the
    # sensitive name is a VALUE, not a dict key. The matching attribute's value, even
    # an opaque one no pattern would catch, is still redacted; others are untouched.
    payload = {
        "attributes": [
            {
                "key": "http.request.header.authorization",
                "value": {"stringValue": "opaque-OTEL-SECRET"},
            },
            {"key": "http.request.method", "value": {"stringValue": "GET"}},
        ]
    }
    red, paths = redact(payload, redact_keys=DEFAULT_REDACT_KEYS, salt="s")
    blob = json.dumps(red)
    assert "opaque-OTEL-SECRET" not in blob
    assert "GET" in blob  # a non-sensitive attribute value is left intact
    assert "attributes[0].value" in paths
    assert "attributes[1].value" not in paths

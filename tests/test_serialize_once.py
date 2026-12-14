"""The ledger encodes each record once (SC1, after SC5).

The content address, the chain entry hash and the ledger line are assembled
from one encoding of the payload and ``extra``. These tests pin that the
assembled bytes are exactly what the plain ``json.dumps(..., sort_keys=True)``
definitions produce, so no address or ledger byte changes.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import random
from dataclasses import asdict
from pathlib import Path
from typing import Any

from yukti.core.evidence.base import (
    EvidenceRecord,
    EvidenceStore,
    EvidenceTier,
    identity_json,
    record_json,
)
from yukti.core.evidence.chain_file import ChainFileEvidenceStore, verify_chain_file
from yukti.core.evidence.redaction import DEFAULT_REDACT_KEYS, redact


def _reference_identity(record: EvidenceRecord) -> str:
    # the definition content_address used before it was assembled from parts
    return json.dumps(
        {
            "trace_id": record.trace_id,
            "tier": record.tier.value,
            "timestamp": record.timestamp,
            "payload": record.payload,
            "source_query": record.source_query,
            "parent_sha256s": sorted(record.parent_sha256s),
            "do_not_claim": record.do_not_claim,
            "extra": record.extra,
        },
        sort_keys=True,
    )


def _reference_doc(record: EvidenceRecord) -> str:
    doc = asdict(record)
    doc["tier"] = record.tier.value
    return json.dumps(doc, sort_keys=True)


def _value(rng: random.Random, depth: int = 0) -> Any:
    r = rng.random()
    if depth > 3 or r < 0.4:
        return rng.choice(
            ["plain", "é ü ☃", 'q"uote\\', "", 0, -7, 1.5, 1e-9, 1755600000.123456, True, None]
        )
    if r < 0.6:
        return [_value(rng, depth + 1) for _ in range(rng.randint(0, 3))]
    return {
        rng.choice(["b", "a", "Z", "key", "é", "a b", "10", "9"]) + str(i): _value(rng, depth + 1)
        for i in range(rng.randint(0, 4))
    }


def _record(rng: random.Random, i: int) -> EvidenceRecord:
    return EvidenceRecord(
        sha256=rng.choice(["", "ab" * 32]),
        # non-ASCII, quotes, backslashes, control and separator characters
        trace_id=rng.choice(
            [f"t-{i}-" + chr(0xE9), f'q"{i}' + chr(92) + chr(10) + chr(1) + chr(0x2028), f"p-{i}"]
        ),
        tier=rng.choice(list(EvidenceTier)),
        payload={"p": _value(rng), "n": i},
        timestamp=rng.choice([0.0, 1.25, 1755600000.0 + i / 7, 1e-7, 3e22, -0.0]),
        source_query=rng.choice([None, "select 1", "q☃"]),
        parent_sha256s=[rng.choice(["c" * 64, "a" * 64, "b" * 64]) for _ in range(rng.randint(0, 3))],
        do_not_claim=rng.choice([[], ["x"], ["b", "a"]]),
        extra=rng.choice([{}, {"k": _value(rng)}]),
    )


def test_assembled_bytes_equal_the_plain_definitions() -> None:
    rng = random.Random(1214)
    for i in range(3000):
        rec = _record(rng, i)
        assert identity_json(rec) == _reference_identity(rec)
        pj = json.dumps(rec.payload, sort_keys=True)
        ej = json.dumps(rec.extra, sort_keys=True)
        assert record_json(rec, payload_json=pj, extra_json=ej) == _reference_doc(rec)
        assert identity_json(rec, payload_json=pj, extra_json=ej) == _reference_identity(rec)
        assert EvidenceStore.content_address(rec) == hashlib.sha256(
            _reference_identity(rec).encode()
        ).hexdigest()


def _reference_line(doc: dict[str, Any], prev: str) -> tuple[str, str]:
    entry = hashlib.sha256(
        json.dumps({"record": doc, "prev_entry": prev}, sort_keys=True).encode()
    ).hexdigest()
    line = json.dumps({"record": doc, "prev_entry": prev, "entry_sha256": entry}, sort_keys=True)
    return entry, line


def test_ledger_lines_equal_the_plain_definitions(tmp_path: Path) -> None:
    rng = random.Random(77)
    path = tmp_path / "ledger.jsonl"
    store = ChainFileEvidenceStore(path)
    token = "gh" + "p_" + "Zy98Xw76" * 5

    async def run() -> None:
        for i in range(400):
            rec = _record(rng, i)
            rec.sha256 = ""
            if i % 3 == 0:
                rec.payload = {**rec.payload, "token": token}
            if i % 5 == 0:
                # an already-redacted proof under the store's own settings
                proved, _ = redact(rec.payload, redact_keys=DEFAULT_REDACT_KEYS, salt="yukti-evidence")
                rec.payload = proved
            await store.write(rec)

    asyncio.run(run())
    count, problems = verify_chain_file(path)
    assert count == 400 and problems == []
    prev = "0" * 64
    for raw in path.read_text().splitlines():
        entry = json.loads(raw)
        expected_entry, expected_line = _reference_line(entry["record"], prev)
        assert raw == expected_line
        assert entry["entry_sha256"] == expected_entry
        assert token not in raw
        prev = expected_entry

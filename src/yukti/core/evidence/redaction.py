"""Redact secrets before they are hashed into the evidence ledger.

A hash-chained ledger makes anything written to it undeletable, so a credential
that lands in a payload cannot simply be removed later: this was the root of the
Cursor incident. The fix is to never hash it. Any value under a sensitive key is
replaced, before the content address is computed, with a salted fingerprint
``<redacted:FP>``. The fingerprint is stable for a given value, so a reviewer can
see whether a credential changed between records, and it reveals nothing about
the value (a salted SHA-256 prefix). The key paths that were redacted are
recorded on the record, so the ledger shows that redaction happened and where,
without storing what was redacted.

Only a value under a sensitive KEY is touched, never the action / target / host /
status / capability fields a decision is made on, so a redacted record still
reconciles and still content-addresses deterministically.
"""

from __future__ import annotations

import hashlib
import json
from typing import Any

#: Keys whose values are secrets. Matched case-insensitively, at any depth.
DEFAULT_REDACT_KEYS: frozenset[str] = frozenset(
    {
        "authorization",
        "proxy-authorization",
        "cookie",
        "set-cookie",
        "x-api-key",
        "api-key",
        "api_key",
        "apikey",
        "token",
        "access_token",
        "refresh_token",
        "id_token",
        "session_token",
        "secret",
        "client_secret",
        "password",
        "passwd",
        "private_key",
        "credentials",
    }
)

REDACTED_PREFIX = "<redacted:"
_FP_LEN = 12


def _fingerprint(value: Any, salt: str) -> str:
    canonical = json.dumps(value, sort_keys=True, default=str)
    return hashlib.sha256(f"{salt}:{canonical}".encode()).hexdigest()[:_FP_LEN]


def redact(obj: Any, *, redact_keys: frozenset[str], salt: str) -> tuple[Any, list[str]]:
    """Return ``(redacted_copy, paths)`` without mutating the input.

    ``paths`` is the sorted, de-duplicated list of dotted key paths whose value
    was replaced (``headers.authorization``, ``items[0].token``). An empty list
    means nothing was sensitive and the copy is structurally identical.
    """
    paths: set[str] = set()

    def walk(node: Any, path: str) -> Any:
        if isinstance(node, dict):
            out: dict[str, Any] = {}
            for k, v in node.items():
                child = f"{path}.{k}" if path else str(k)
                if isinstance(k, str) and k.lower() in redact_keys:
                    out[k] = f"{REDACTED_PREFIX}{_fingerprint(v, salt)}>"
                    paths.add(child)
                else:
                    out[k] = walk(v, child)
            return out
        if isinstance(node, list):
            return [walk(x, f"{path}[{i}]") for i, x in enumerate(node)]
        return node

    redacted = walk(obj, "")
    return redacted, sorted(paths)

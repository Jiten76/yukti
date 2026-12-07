"""Redact secrets before they are hashed into the evidence ledger.

A hash-chained ledger makes anything written to it undeletable, so a credential
that lands in a payload cannot simply be removed later: this was the root of the
Cursor incident. The fix is to never hash it. A secret is replaced, before the
content address is computed, with a salted fingerprint ``<redacted:FP>``. The
fingerprint is stable for a given value, so a reviewer can see whether a
credential changed between records, and it reveals nothing about the value (a
salted SHA-256 prefix). The paths where redaction happened are recorded on the
record, so the ledger shows that redaction happened and where, without storing
what was redacted.

Two layers catch a secret:

1. **Key name.** Any value under a sensitive key (``authorization``, ``token``,
   ``aws_secret_access_key`` and the like) is replaced wholesale. The OpenTelemetry
   attribute shape ``{"key": "...authorization", "value": ...}`` is recognised too,
   so a secret carried as an attribute value, not as a dict key, is still caught.
2. **Value shape.** Every string value is scanned for recognisable secret shapes
   (JWTs, GitHub and AWS keys, ``Bearer`` tokens, URL credentials, and secret query
   parameters), and only the matched span is replaced. Scanning the span, not the
   whole string, means a URL's host survives redaction while its token does not, so
   the action / target / host / destination a decision is made on still reconciles
   and still content-addresses deterministically.
"""

from __future__ import annotations

import hashlib
import json
import re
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
        "x-auth-token",
        "auth_token",
        "token",
        "access_token",
        "refresh_token",
        "id_token",
        "session_token",
        "secret",
        "client_secret",
        "secret_key",
        "secret_access_key",
        "aws_secret_access_key",
        "aws_access_key_id",
        "aws_session_token",
        "x-amz-security-token",
        "password",
        "passwd",
        "private_key",
        "private-key",
        "credentials",
    }
)

REDACTED_PREFIX = "<redacted:"
_FP_LEN = 12

#: (pattern, group) pairs. Only the given capture group's span is replaced; group 0
#: means the whole match. Patterns are specific enough not to match hosts, action
#: verbs, or status fields a decision is made on.
_VALUE_PATTERNS: tuple[tuple[re.Pattern[str], int], ...] = (
    # JSON Web Token (three base64url segments after the "eyJ" header marker)
    (re.compile(r"eyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}"), 0),
    # GitHub tokens: classic (ghp_/gho_/ghu_/ghs_/ghr_) and fine-grained PAT
    (re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}\b"), 0),
    (re.compile(r"\bgithub_pat_[0-9A-Za-z_]{40,}\b"), 0),
    # AWS access key id
    (re.compile(r"\b(?:AKIA|ASIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|A3T)[A-Z0-9]{16}\b"), 0),
    # "Bearer <token>" in free text: redact the token, keep the scheme word
    (re.compile(r"(?i)\bbearer\s+([A-Za-z0-9._~+/-]{10,}={0,2})"), 1),
    # URL credentials: scheme://USERINFO@host -> redact the userinfo, keep scheme/host
    (re.compile(r"(?i)\b([a-z][a-z0-9+.-]*://)([^\s/@]+)(@)"), 2),
    # secret-bearing URL query parameters: redact the value, keep the key
    (
        re.compile(
            r"(?i)([?&](?:access_token|token|api[_-]?key|apikey|key|sig|signature|"
            r"password|passwd|secret|client_secret|auth|sessionid|credential)=)"
            r"([^&#\s]+)"
        ),
        2,
    ),
)


def _fingerprint(value: Any, salt: str) -> str:
    canonical = json.dumps(value, sort_keys=True, default=str)
    return hashlib.sha256(f"{salt}:{canonical}".encode()).hexdigest()[:_FP_LEN]


def _redact_text(s: str, salt: str) -> tuple[str, int]:
    """Replace every recognised secret span in ``s`` with a fingerprint.

    Returns ``(new_string, count)``. Patterns are applied in sequence; because a
    replaced span becomes ``<redacted:FP>`` (which matches no secret shape), a
    later pattern never re-redacts an earlier match.
    """
    count = 0
    for pat, grp in _VALUE_PATTERNS:
        parts: list[str] = []
        last = 0
        for m in pat.finditer(s):
            secret = m.group(grp)
            if not secret:
                continue
            gs, ge = m.span(grp)
            parts.append(s[last:gs])
            parts.append(f"{REDACTED_PREFIX}{_fingerprint(secret, salt)}>")
            last = ge
            count += 1
        if count:
            parts.append(s[last:])
            s = "".join(parts)
    return s, count


def _is_sensitive_name(name: str, redact_keys: frozenset[str]) -> bool:
    """True if ``name`` is, or ends in, a sensitive key (for OTel attribute keys).

    Matches ``authorization`` directly and ``http.request.header.authorization`` by
    its last dotted segment, and treats ``-`` and ``_`` as interchangeable.
    """
    low = name.lower()
    if low in redact_keys or low.replace("-", "_") in redact_keys:
        return True
    segs = [seg for seg in re.split(r"[^a-z0-9]+", low) if seg]
    if segs and (segs[-1] in redact_keys or segs[-1].replace("-", "_") in redact_keys):
        return True
    return any(seg in redact_keys for seg in segs)


def _redact_value_leaf(v: Any, salt: str) -> Any:
    """Replace every string leaf under ``v`` with a fingerprint, keeping structure.

    Used for an OpenTelemetry attribute's ``value`` wrapper (``{"stringValue": ...}``)
    once its key is known sensitive: the secret is the value, the wrapper is not.
    """
    if isinstance(v, str):
        return f"{REDACTED_PREFIX}{_fingerprint(v, salt)}>"
    if isinstance(v, dict):
        return {k: _redact_value_leaf(x, salt) for k, x in v.items()}
    if isinstance(v, list):
        return [_redact_value_leaf(x, salt) for x in v]
    return v


def redact(obj: Any, *, redact_keys: frozenset[str], salt: str) -> tuple[Any, list[str]]:
    """Return ``(redacted_copy, paths)`` without mutating the input.

    ``paths`` is the sorted, de-duplicated list of dotted paths whose value was
    redacted (``headers.authorization``, ``items[0].token``, ``message`` for a
    value-shape match). An empty list means nothing was sensitive and the copy is
    structurally identical.
    """
    paths: set[str] = set()

    def walk(node: Any, path: str) -> Any:
        if isinstance(node, dict):
            # OpenTelemetry attribute shape: {"key": "<sensitive>", "value": <...>}
            key_field = node.get("key")
            if (
                isinstance(key_field, str)
                and "value" in node
                and _is_sensitive_name(key_field, redact_keys)
            ):
                out_kv: dict[Any, Any] = {}
                for k, v in node.items():
                    child = f"{path}.{k}" if path else str(k)
                    if k == "value":
                        out_kv[k] = _redact_value_leaf(v, salt)
                        paths.add(child)
                    else:
                        out_kv[k] = walk(v, child)
                return out_kv

            out: dict[Any, Any] = {}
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
        if isinstance(node, str):
            new_s, n = _redact_text(node, salt)
            if n:
                paths.add(path or "(root)")
            return new_s
        return node

    redacted = walk(obj, "")
    return redacted, sorted(paths)

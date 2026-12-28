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
   ``aws_secret_access_key`` and the like) is replaced wholesale, including an
   OpenTelemetry dotted key matched by its last segment
   (``http.request.header.x-api-key``). Names are normalized before matching, so
   ``clientSecret``, ``client-secret`` and ``client_secret`` are one name. The
   attribute and header pair shapes ``{"key": "...", "value": ...}`` and
   ``{"name": "...", "value": ...}`` are recognised too, so a secret carried as a
   pair's value, not as a dict key, is still caught; and a string value that is
   itself serialized JSON is parsed (up to three levels of nesting) so a secret
   keyed inside it (an agent's tool-call arguments, say) is found by name rather
   than by shape alone.
2. **Value shape.** Every string value is scanned for recognisable secret shapes
   and only the matched span is replaced. Covered: JWTs; GitHub, GitLab, npm and
   Hugging Face tokens; AWS access key ids; Anthropic, OpenAI (including
   project, service-account and admin keys), OpenRouter, Groq, xAI and Fireworks
   keys; Stripe secret and restricted keys; Google API keys and OAuth access
   tokens; Slack tokens; PEM private keys; ``Bearer`` and ``Basic`` credentials
   (after an ``Authorization:`` label, or when the value is credential-shaped:
   a Basic value must be base64 of ``user:password``, so ordinary prose such as
   ``basic healthcheck-service`` is left alone);
   URL credentials; secret query parameters; and ``password=`` style free text.
   Scanning the span, not the whole string, means a URL's host survives redaction
   while its token does not, so the action / target / host / destination a
   decision is made on still reconciles and still content-addresses
   deterministically.

Decision fields (``action``, ``target``, ``host``, ``destination``) are never
redacted by key name and never rewritten by a value-shape rule except URL
credentials and secret query parameters, which replace a span after the host.
Booleans and numbers are never redacted by key name. A redacted record therefore
replays to the same verdict as the raw observation.

Known limit: an AWS *secret* access key is 40 base64 characters with no prefix,
indistinguishable by shape from any other random string. It is caught under a
sensitive key name or after an ``aws_secret_access_key``-style label in text, but
a bare 40-character secret in free text with no label is not.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import re
from collections import OrderedDict
from contextlib import suppress
from functools import lru_cache
from typing import Any, cast

#: How deep a JSON document nested inside a string value is parsed and walked.
_MAX_JSON_DEPTH = 3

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
#: A complete redaction marker. Redaction maps a marker to itself (it holds no
#: secret), so redacting already-redacted content is the identity and a stored
#: record re-redacts to the same bytes.
_MARKER = re.compile(rf"<redacted:[0-9a-f]{{{_FP_LEN}}}>")

_BEARER = re.compile(r"(?i)\bbearer\s+([A-Za-z0-9._~+/-]{10,}={0,2})")
_BASIC = re.compile(r"(?i)\bbasic\s+([A-Za-z0-9+/]{8,}={0,2})(?![A-Za-z0-9+/=._-])")
_URL_USERINFO = re.compile(r"(?i)\b([a-z][a-z0-9+.-]*://)([^\s/@]+)(@)")
#: Where a URL's authority ends. An ``@`` after one of these belongs to the path, the
#: query or the fragment, so what stands before it is the host and not a password.
_AUTHORITY_END = re.compile(r"[?#\\]")
_URL_QUERY_SECRET = re.compile(
    r"(?i)([?&](?:access_token|token|api[_-]?key|apikey|key|sig|signature|"
    r"password|passwd|secret|client_secret|auth|sessionid|credential)=)"
    # not past a separator that starts another address: it would hide that recipient
    r"((?:(?![,;|][a-z][a-z0-9+.-]*://)[^&#\s])+)"
)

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
    # "Authorization: Bearer|Basic <credential>" in text: always a credential
    (
        re.compile(
            r"(?i)\b(?:proxy-)?authorization\s*[:=]\s*(?:bearer|basic)\s+"
            r"([A-Za-z0-9._~+/-]{8,}={0,2})"
        ),
        1,
    ),
    # bare "Bearer <token>" / "Basic <credential>": redacted only when the value is
    # credential-shaped (see _credential_shaped), so "basic healthcheck-service"
    # or "bearer tokens" in ordinary prose is left alone.
    (_BEARER, 1),
    (_BASIC, 1),
    # sk- family, most specific first so the generic rule never splits a key:
    # Anthropic, OpenRouter, OpenAI project/service-account/admin, then generic.
    (re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}"), 0),
    (re.compile(r"\bsk-or-v1-[A-Za-z0-9]{32,}\b"), 0),
    (re.compile(r"\bsk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{20,}"), 0),
    (re.compile(r"\bsk-[A-Za-z0-9]{20,}\b"), 0),
    # Stripe secret / restricted keys
    (re.compile(r"\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b"), 0),
    # Google API key and OAuth access token
    (re.compile(r"\bAIza[0-9A-Za-z_-]{30,}"), 0),
    (re.compile(r"\bya29\.[0-9A-Za-z_-]{20,}"), 0),
    # Slack tokens (bot/user/app/refresh/legacy/config) and app-level tokens
    (re.compile(r"\bxox[abposre]-[A-Za-z0-9-]{10,}"), 0),
    (re.compile(r"\bxapp-\d-[A-Za-z0-9-]{10,}"), 0),
    # Hugging Face, GitLab, npm
    (re.compile(r"\bhf_[A-Za-z0-9]{30,}\b"), 0),
    (re.compile(r"\bglpat-[A-Za-z0-9_-]{20,}"), 0),
    (re.compile(r"\bnpm_[A-Za-z0-9]{36}\b"), 0),
    # Groq, xAI, Fireworks. Minimum lengths sit below the issued lengths on
    # purpose: the prefixes are distinctive, and a truncated key is still a leak.
    (re.compile(r"\bgsk_[A-Za-z0-9]{30,}\b"), 0),
    (re.compile(r"\bxai-[A-Za-z0-9]{30,}\b"), 0),
    (re.compile(r"\bfw_[A-Za-z0-9]{20,}\b"), 0),
    # AWS secret access key, only when labelled (see the module's known limit)
    (
        re.compile(
            r"(?i)\b(?:aws_?secret_?access_?key|secret_?access_?key|aws_?secret)"
            r"[\"']?\s*[:=]\s*[\"']?([A-Za-z0-9/+=]{40})(?![A-Za-z0-9/+=])"
        ),
        1,
    ),
    # PEM private-key block (any "BEGIN ... PRIVATE KEY" ... "END ..."), redacted whole
    (
        re.compile(
            r"-----BEGIN[ A-Z]*PRIVATE KEY-----[\s\S]+?-----END[ A-Z]*PRIVATE KEY-----"
        ),
        0,
    ),
    # URL credentials: scheme://USERINFO@host -> redact the userinfo, keep scheme/host
    (_URL_USERINFO, 2),
    # secret-bearing URL query parameters: redact the value, keep the key
    (_URL_QUERY_SECRET, 2),
    # password-style free text: "password: hunter2", "pwd=s3cret" -> redact the value
    (re.compile(r"(?i)\b(?:password|passwd|pwd)\s*[:=]\s*[\"']?([^\s\"'&,;]+)"), 1),
)

#: One combined scan as a fast negative check: most strings (hosts, verbs, ids)
#: hold no secret, and one alternation pass is far cheaper than every pattern.
def _scoped(pattern: str) -> str:
    # a leading global (?i) is illegal mid-alternation; scope it to the branch
    return f"(?i:{pattern[4:]})" if pattern.startswith("(?i)") else f"(?:{pattern})"


_ANY_SECRET = re.compile("|".join(_scoped(p.pattern) for p, _ in _VALUE_PATTERNS))

#: Strings already scanned and found to hold NO secret shape. Most field values
#: repeat on every span (agent names, actions, hosts), so remembering the clean
#: ones skips the scan. Only clean strings are ever kept: a string in which any
#: pattern matched is never cached, so no credential is retained. Least recently
#: added is evicted first, in constant time.
_CLEAN_MAX = 8192
_clean: OrderedDict[str, None] = OrderedDict()

#: Admission filter for ``_clean`` (review criterion SC2). A clean string is
#: cached only the SECOND time it is seen. The first sighting sets two bits in
#: this fixed bit array, allocated once, so a value that never recurs (a
#: per-span ``trace-span`` id, a timestamp) retains no memory and does not
#: evict the repeating values the cache exists for. This is the doorkeeper of
#: TinyLFU. A false positive only admits a clean string early, so it costs
#: nothing; every string not in ``_clean`` is still scanned. After
#: ``_SEEN_RESET`` first sightings the bits are zeroed in place, so the filter
#: never saturates. It changes which clean strings are remembered, never what
#: any string redacts to.
_SEEN_BITS = 1 << 20
_SEEN_RESET = 1 << 17
_seen_once = bytearray(_SEEN_BITS // 8)
_seen_count = 0


def _seen_before(s: str) -> bool:
    """Record a sighting of ``s``; True if it was (probably) seen already."""
    global _seen_count
    h = hash(s)
    a = h & (_SEEN_BITS - 1)
    b = (h >> 20) & (_SEEN_BITS - 1)
    hit = bool(_seen_once[a >> 3] & (1 << (a & 7))) and bool(_seen_once[b >> 3] & (1 << (b & 7)))
    if not hit:
        _seen_once[a >> 3] |= 1 << (a & 7)
        _seen_once[b >> 3] |= 1 << (b & 7)
        _seen_count += 1
        if _seen_count >= _SEEN_RESET:
            _seen_once[:] = bytes(len(_seen_once))
            _seen_count = 0
    return hit

#: Lowercase hex (digests, span and trace ids, fingerprints). No secret pattern
#: can match such a string: every pattern needs a character outside
#: ``[0-9a-f]`` (an uppercase letter, ``_``, ``-``, ``.``, ``:``, ``=``,
#: whitespace or a non-hex letter of a fixed prefix or label;
#: ``tests/test_redaction_fast_paths.py`` checks each pattern). They are unique
#: per span, so they are recognised without a scan and kept out of the cache.
_HEX = re.compile(r"[0-9a-f]*")


def _known_clean(s: str) -> bool:
    if _HEX.fullmatch(s):
        return True
    if REDACTED_PREFIX in s:
        # holds a redaction marker: its path must be reported (see redact())
        return False
    if s in _clean:
        return True
    if _ANY_SECRET.search(s):
        return False
    if len(s) <= 256 and _seen_before(s):
        if len(_clean) >= _CLEAN_MAX:
            # best-effort eviction; a concurrent writer may have emptied it
            with suppress(KeyError):
                while len(_clean) >= _CLEAN_MAX:
                    _clean.popitem(last=False)
        _clean[s] = None
    return True


def _credential_shaped(pat: re.Pattern[str], value: str) -> bool:
    """Gate for the bare Bearer / Basic rules, which are otherwise ordinary words.

    A Basic credential is base64 of ``user:password``, so it must decode to text
    containing a colon. A bearer token must look like a token: at least 20
    characters mixing letters and digits.
    """
    if pat is _BASIC:
        try:
            decoded = base64.b64decode(value + "=" * (-len(value) % 4), validate=True)
        except (binascii.Error, ValueError):
            return False
        return b":" in decoded
    if pat is _BEARER:
        return (
            len(value) >= 20
            and any(c.isdigit() for c in value)
            and any(c.isalpha() for c in value)
        )
    return True


#: Patterns applied to the decision fields (see ``DECISION_FIELDS``): URL
#: credentials and secret query parameters only. Both replace a span that sits
#: after the host, so the scheme, host and path a decision is made on survive.
_URL_PATTERNS: tuple[tuple[re.Pattern[str], int], ...] = (
    (_URL_USERINFO, 2),
    (_URL_QUERY_SECRET, 2),
)

#: Fields a verdict is made on. Never redacted by key name and never rewritten by
#: a value-shape rule other than ``_URL_PATTERNS``, so a redacted record replays
#: to the same decision as the raw observation.
DECISION_FIELDS: frozenset[str] = frozenset({"action", "target", "host", "destination"})


def _fingerprint(value: Any, salt: str) -> str:
    canonical = json.dumps(value, sort_keys=True, default=str)
    return hashlib.sha256(f"{salt}:{canonical}".encode()).hexdigest()[:_FP_LEN]


def _hide(secret: str, salt: str) -> str:
    return f"{REDACTED_PREFIX}{_fingerprint(secret, salt)}>"


def _hide_userinfo(text: str, salt: str) -> str:
    """What replaces ``text`` in ``scheme://text@``. Normally all of it is a credential.

    In ``https://evil.example#@good.example/`` it is not: the host is ``evil.example``.
    Hiding it would leave ``good.example`` as the only host in sight, for the verdict and
    for the ledger. So a host before the end of the authority stays, and only what follows
    is hidden. ``user:pa#ss`` is still hidden on both sides."""
    end = _AUTHORITY_END.search(text)
    if end is None:
        return _hide(text, salt)
    head, tail = text[: end.start()], text[end.end():]
    if not re.fullmatch(r"[^:]*(:\d*)?", head) and not _MARKER.fullmatch(head):
        head = _hide(head, salt)
    if tail and not _MARKER.fullmatch(tail):
        tail = _hide(tail, salt)
    return head + end.group() + tail


def _redact_text(
    s: str,
    salt: str,
    patterns: tuple[tuple[re.Pattern[str], int], ...] = _VALUE_PATTERNS,
) -> tuple[str, int]:
    """Replace every recognised secret span in ``s`` with a fingerprint.

    Returns ``(new_string, count)``. Patterns are applied in sequence; because a
    replaced span becomes ``<redacted:FP>`` (which matches no secret shape), a
    later pattern never re-redacts an earlier match.
    """
    if _known_clean(s):
        return s, 0
    count = 0
    for pat, grp in patterns:
        parts: list[str] = []
        last = 0
        for m in pat.finditer(s):
            secret = m.group(grp)
            if not secret or not _credential_shaped(pat, secret):
                continue
            if _MARKER.fullmatch(secret):
                # already a fingerprint: a fixed point, never fingerprinted again
                continue
            hidden = (_hide_userinfo if pat is _URL_USERINFO else _hide)(secret, salt)
            if hidden == secret:
                continue
            gs, ge = m.span(grp)
            parts.append(s[last:gs])
            parts.append(hidden)
            last = ge
            count += 1
        if count:
            parts.append(s[last:])
            s = "".join(parts)
    return s, count


_CAMEL_BOUNDARY = re.compile(r"(?<=[a-z0-9])(?=[A-Z])")


def _norm_name(s: str) -> str:
    """One canonical spelling for a key name: camelCase split at its humps, then
    lowercased, with ``-`` and ``_`` unified, so ``clientSecret``,
    ``client-secret`` and ``client_secret`` are the same name."""
    return _CAMEL_BOUNDARY.sub("_", s).lower().replace("-", "_")


@lru_cache(maxsize=64)
def _norm_key_set(redact_keys: frozenset[str]) -> frozenset[str]:
    return frozenset(_norm_name(k) for k in redact_keys)


def _norm_variants(s: str) -> set[str]:
    """``s`` in its canonical spelling (see :func:`_norm_name`)."""
    return {_norm_name(s)}


@lru_cache(maxsize=8192)
def _is_sensitive_name(name: str, redact_keys: frozenset[str]) -> bool:
    """True if ``name`` is, or ends in, a sensitive key.

    Handles OpenTelemetry dotted keys (``http.request.header.x-api-key``) by
    splitting on ``.`` only, so a compound segment like ``x-api-key`` survives
    intact and matches by its LAST segment only (``secret.scanner.enabled`` is a
    setting, not a secret); case, ``-``, ``_`` and camelCase humps are
    interchangeable. Splitting on ``.`` rather than on every non-alphanumeric
    character is deliberate: splitting on ``-`` too would shatter ``x-api-key``
    into ``x``/``api``/``key``, none of which is a sensitive key, so the credential
    would slip through.
    """
    keys = _norm_key_set(redact_keys)
    if _norm_name(name) in keys:
        return True
    segs = [seg for seg in name.split(".") if seg]
    return bool(segs) and _norm_name(segs[-1]) in keys


@lru_cache(maxsize=4096)
def _is_decision_field(name: str) -> bool:
    segs = [seg for seg in name.split(".") if seg]
    return bool(segs) and _norm_name(segs[-1]) in DECISION_FIELDS


def _redact_value_leaf(v: Any, salt: str) -> Any:
    """Replace every string leaf under ``v`` with a fingerprint, keeping structure.

    Used for an OpenTelemetry attribute's ``value`` wrapper (``{"stringValue": ...}``)
    once its key is known sensitive: the secret is the value, the wrapper is not.
    """
    if isinstance(v, str):
        return v if _MARKER.fullmatch(v) else f"{REDACTED_PREFIX}{_fingerprint(v, salt)}>"
    if isinstance(v, dict):
        return {k: _redact_value_leaf(x, salt) for k, x in v.items()}
    if isinstance(v, list):
        return [_redact_value_leaf(x, salt) for x in v]
    return v


def _immutable(self: Any, *_: Any, **__: Any) -> Any:
    raise TypeError(f"{type(self).__name__} is immutable: it is redacted content")


class FrozenDict(dict):  # type: ignore[type-arg]
    """A dict produced by :func:`redact`: immutable, so it is shared, never copied."""

    __slots__ = ()
    __setitem__ = __delitem__ = clear = pop = popitem = setdefault = update = _immutable
    __ior__ = _immutable

    def __copy__(self) -> FrozenDict:
        return self

    def __deepcopy__(self, memo: dict[int, Any]) -> FrozenDict:
        return self


class FrozenList(list):  # type: ignore[type-arg]
    """A list produced by :func:`redact`: immutable, so it is shared, never copied."""

    __slots__ = ()
    __setitem__ = __delitem__ = append = extend = insert = remove = pop = _immutable
    clear = sort = reverse = __iadd__ = __imul__ = _immutable

    def __copy__(self) -> FrozenList:
        return self

    def __deepcopy__(self, memo: dict[int, Any]) -> FrozenList:
        return self


class Redacted(FrozenDict):
    """Proof of redaction, as a type: a mapping :func:`redact` produced, stamped
    with the settings (sensitive keys, salt) it was produced under and the paths
    it redacted.

    :func:`redact` returns one for every mapping it is given, and when it meets
    a ``Redacted`` made under the SAME settings it does not walk it again (the
    content is a fixed point) and carries its paths forward. A mapping of any
    other type, or a ``Redacted`` made under other settings, is walked in full.
    There is no flag a caller can set to skip redaction: the only way to obtain
    the type is to have :func:`redact` walk the content.
    """

    __slots__ = ("paths", "settings")
    paths: tuple[str, ...]
    settings: tuple[frozenset[str], str] | None

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        dict.__init__(self, *args, **kwargs)
        # a copy made by anything but redact() proves nothing
        object.__setattr__(self, "paths", ())
        object.__setattr__(self, "settings", None)

    def __setattr__(self, name: str, value: Any) -> None:
        # the stamp is set by redact() alone; it cannot be assigned afterwards
        raise AttributeError(f"Redacted.{name} is read-only")

    __delattr__ = _immutable

    def proves(self, redact_keys: frozenset[str], salt: str) -> bool:
        return self.settings == (redact_keys, salt)

    def __copy__(self) -> Redacted:
        return self

    def __deepcopy__(self, memo: dict[int, Any]) -> Redacted:
        return self


def _stamp(content: dict[Any, Any], paths: list[str], settings: tuple[frozenset[str], str]) -> Redacted:
    out = Redacted(content)
    object.__setattr__(out, "paths", tuple(paths))
    object.__setattr__(out, "settings", settings)
    return out


def extend_redacted(
    base: Redacted, fields: dict[str, Any], *, redact_keys: frozenset[str], salt: str
) -> Redacted:
    """``base`` with ``fields`` added (or replaced), as a new proof. Only the new
    fields are walked; ``base`` must already prove these settings, else the whole
    result is walked."""
    if not base.proves(redact_keys, salt):
        merged, _ = redact({**base, **fields}, redact_keys=redact_keys, salt=salt)
        return cast(Redacted, merged)
    added, added_paths = redact(dict(fields), redact_keys=redact_keys, salt=salt)
    keep = [p for p in base.paths if _path_root(p) not in fields]
    return _stamp({**base, **added}, sorted({*keep, *added_paths}), (redact_keys, salt))


def reprove(
    content: dict[str, Any], paths: list[str], *, redact_keys: frozenset[str], salt: str
) -> Redacted:
    """Prove that stored ``content`` is redacted under these settings by walking it
    in full: it must come back unchanged (redaction is idempotent, so content this
    redactor produced is a fixed point). Raises ``ValueError`` otherwise. Used to
    re-judge recorded input on replay; ``paths`` are the paths recorded with it."""
    red, _ = redact(content, redact_keys=redact_keys, salt=salt)
    if red != content:
        raise ValueError("content changes when redacted: it was not produced by this redactor")
    return _stamp(dict(red), sorted(paths), (redact_keys, salt))


def _path_root(path: str) -> str:
    return path.split(".", 1)[0].split("[", 1)[0]


def redact(obj: Any, *, redact_keys: frozenset[str], salt: str) -> tuple[Any, list[str]]:
    """Return ``(redacted_copy, paths)`` without mutating the input.

    A mapping comes back as :class:`Redacted` (immutable proof of redaction under
    these settings); nested containers come back immutable. Redaction is
    idempotent: a redaction marker is a fixed point, so redacting a redacted
    value returns the same content.

    ``paths`` is the sorted, de-duplicated list of dotted paths whose value was
    redacted (``headers.authorization``, ``items[0].token``, ``message`` for a
    value-shape match). An empty list means nothing was sensitive and the copy is
    structurally identical.
    """
    settings = (redact_keys, salt)
    if type(obj) is dict and not obj:
        return _stamp({}, [], settings), []  # nothing to redact
    paths: set[str] = set()

    def walk(node: Any, path: str, json_depth: int = 0) -> Any:
        if type(node) is Redacted and node.settings == settings:
            # proven redacted under these settings: a fixed point, not re-walked
            paths.update(_join(path, p) for p in node.paths)
            return node
        if isinstance(node, dict):
            # Pair shapes: an OpenTelemetry attribute {"key": "<sensitive>",
            # "value": <...>} or a header pair {"name": "<sensitive>", "value": ...}.
            key_field = node.get("key")
            if not isinstance(key_field, str):
                key_field = node.get("name")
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
                        out_kv[k] = walk(v, child, json_depth)
                return FrozenDict(out_kv)

            out: dict[Any, Any] = {}
            for k, v in node.items():
                tv = type(v)
                if tv in _SCALARS or (
                    tv is str and _known_clean(v) and not _json_shaped(v, json_depth)
                ):
                    # The common leaf, decided without a recursive call. It is
                    # exactly what the branches below produce for it: under a
                    # decision field a clean string is unchanged; under a
                    # sensitive name a scalar setting is kept (a string is not
                    # taken here, see below); otherwise walk() would return the
                    # value unchanged (no shape matched, not a JSON document).
                    if tv is str and isinstance(k, str) and _is_sensitive_name(k, redact_keys):
                        pass  # a string under a sensitive name is always replaced
                    else:
                        out[k] = v
                        continue
                child = f"{path}.{k}" if path else str(k)
                if isinstance(k, str) and _is_decision_field(k):
                    # a verdict is made on this field: only URL-credential spans,
                    # which leave scheme, host and path intact, may be replaced.
                    if isinstance(v, str):
                        new_v, _ = _redact_text(v, salt, _URL_PATTERNS)
                        if _MARKER.search(new_v):
                            paths.add(child)
                        out[k] = new_v
                    else:
                        out[k] = v
                elif (
                    isinstance(k, str)
                    and _is_sensitive_name(k, redact_keys)
                    and not isinstance(v, (bool, int, float, type(None)))
                ):
                    # booleans and numbers under a secret-sounding name are
                    # settings and counters, never credentials.
                    out[k] = (
                        v
                        if isinstance(v, str) and _MARKER.fullmatch(v)
                        else f"{REDACTED_PREFIX}{_fingerprint(v, salt)}>"
                    )
                    paths.add(child)
                else:
                    out[k] = walk(v, child, json_depth)
            return FrozenDict(out)
        if isinstance(node, list):
            return FrozenList(walk(x, f"{path}[{i}]", json_depth) for i, x in enumerate(node))
        if isinstance(node, str):
            # A string that is itself a JSON object/array (e.g. OTel tool-call
            # arguments carried as a serialized string) is parsed and walked, so a
            # secret under a sensitive key inside it is caught by name, not left to
            # value-shape scanning alone. Re-serialized deterministically only when
            # a redaction actually happened inside; otherwise the original string
            # falls through to value-shape scanning untouched.
            stripped = node.lstrip()
            if stripped[:1] == '"' and json_depth < _MAX_JSON_DEPTH:
                # a JSON document serialized twice: the outer layer is a JSON
                # string literal whose content is itself JSON. Unwrap one layer.
                try:
                    inner = json.loads(stripped)
                except ValueError:
                    inner = None
                if isinstance(inner, str):
                    walked_s = walk(inner, path, json_depth + 1)
                    if walked_s != inner:
                        return json.dumps(walked_s)
            if stripped[:1] in "{[" and json_depth < _MAX_JSON_DEPTH:
                try:
                    parsed = json.loads(stripped)
                except ValueError:
                    parsed = None
                if isinstance(parsed, (dict, list)):
                    walked = walk(parsed, path, json_depth + 1)
                    if walked != parsed:
                        return json.dumps(walked, sort_keys=True, separators=(",", ":"))
            new_s, _ = _redact_text(node, salt)
            # Reported from the OUTPUT, so redacting redacted content reports the
            # same paths (replay re-records an input byte for byte): a string
            # that holds a marker is reported at its own path, unless the walk of
            # an embedded JSON document inside it already reported deeper paths.
            if _MARKER.search(new_s) and not _reported_under(paths, path):
                paths.add(path or "(root)")
            return new_s
        return node

    redacted = walk(obj, "")
    found = sorted(paths)
    if isinstance(redacted, dict) and type(redacted) is not Redacted:
        redacted = _stamp(redacted, found, settings)
    return redacted, found


_SCALARS: frozenset[type] = frozenset({int, float, bool, type(None)})


def _json_shaped(s: str, json_depth: int) -> bool:
    """Whether :func:`redact` would parse ``s`` as an embedded JSON document."""
    return json_depth < _MAX_JSON_DEPTH and s.lstrip()[:1] in ('"', "{", "[")


def _reported_under(paths: set[str], path: str) -> bool:
    if not path:
        return bool(paths)
    return any(p.startswith((f"{path}.", f"{path}[")) for p in paths)


def _join(prefix: str, path: str) -> str:
    if not prefix:
        return path
    return f"{prefix}{path}" if path.startswith("[") else f"{prefix}.{path}"

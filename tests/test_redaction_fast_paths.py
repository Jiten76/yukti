"""Redaction fast paths are sound (SC1 after SC5).

Each span is redacted once. What makes skipping a second walk safe is a type,
:class:`Redacted`, that only :func:`redact` produces and that records the
settings it was made under. These tests pin that: no copy, flag or foreign
settings earns the skip, redaction is idempotent, and the lowercase-hex fast
negative can never hide a secret.
"""

from __future__ import annotations

import copy
import json
import random
from typing import Any

import pytest

import yukti.core.evidence.redaction as redaction_mod
from yukti.core.evidence.base import EvidenceRecord, EvidenceTier
from yukti.core.evidence.in_memory import InMemoryEvidenceStore
from yukti.core.evidence.redaction import (
    _HEX,
    _VALUE_PATTERNS,
    DEFAULT_REDACT_KEYS,
    REDACTED_PREFIX,
    Redacted,
    extend_redacted,
    redact,
    reprove,
)

KEYS = DEFAULT_REDACT_KEYS
SALT = "yukti-evidence"
# assembled from fragments so no credential-shaped literal is tracked
TOKEN = "gh" + "p_" + "A1b2C3d4" * 5
QUERY_URL = "https://api.example.com/v1/x?" + "tok" + "en=" + "zz99" * 4


def _hit(value: str) -> bool:
    return REDACTED_PREFIX in value


def test_redact_returns_a_proof_stamped_with_its_settings() -> None:
    out, paths = redact({"token": "abc", "n": {"u": QUERY_URL}}, redact_keys=KEYS, salt=SALT)
    assert type(out) is Redacted
    assert out.proves(KEYS, SALT)
    assert not out.proves(KEYS, "other-salt")
    assert not out.proves(frozenset({"token"}), SALT)
    assert list(out.paths) == paths == ["n.u", "token"]


def test_proof_is_immutable_and_shared_not_copied() -> None:
    out, _ = redact({"a": [1, {"b": 2}]}, redact_keys=KEYS, salt=SALT)
    with pytest.raises(TypeError):
        out["a"] = 3
    with pytest.raises(TypeError):
        out["a"].append(4)
    with pytest.raises(TypeError):
        out["a"][1]["c"] = 5
    assert copy.deepcopy(out) is out
    assert copy.copy(out) is out


def test_a_hand_made_proof_proves_nothing() -> None:
    # constructing the type directly (or copying one into a new value) never
    # carries settings: only redact() stamps them
    fake = Redacted({"token": TOKEN})
    assert fake.settings is None and not fake.proves(KEYS, SALT)
    out, paths = redact(fake, redact_keys=KEYS, salt=SALT)
    assert paths == ["token"] and _hit(out["token"])
    with pytest.raises(AttributeError):
        fake.settings = (KEYS, SALT)  # type: ignore[misc]


def test_a_proof_under_other_settings_is_walked_in_full() -> None:
    other, _ = redact({"note": "plain"}, redact_keys=frozenset({"zzz"}), salt="x")
    tampered = {**other, "token": TOKEN}
    out, paths = redact(tampered, redact_keys=KEYS, salt=SALT)
    assert paths == ["token"] and _hit(out["token"])
    # a nested proof made under foreign settings is also walked
    # (a key-name secret: value shapes are redacted under any key set)
    inner, _ = redact({"api_key": "plain-k"}, redact_keys=frozenset({"zzz"}), salt="x")
    assert inner["api_key"] == "plain-k"
    out2, paths2 = redact({"inner": inner}, redact_keys=KEYS, salt=SALT)
    assert paths2 == ["inner.api_key"] and _hit(out2["inner"]["api_key"])


def test_a_nested_proof_is_reused_and_its_paths_carried() -> None:
    inner, _ = redact({"token": TOKEN, "u": QUERY_URL}, redact_keys=KEYS, salt=SALT)
    out, paths = redact({"outer": inner, "x": [inner]}, redact_keys=KEYS, salt=SALT)
    assert out["outer"] is inner and out["x"][0] is inner
    assert paths == ["outer.token", "outer.u", "x[0].token", "x[0].u"]


@pytest.mark.parametrize(
    "doc",
    [
        {"token": TOKEN},
        {"headers": {"authorization": "Bearer " + "Ab1" * 10}},
        {"u": QUERY_URL, "items": [{"api_key": "k1"}, {"name": "x-api-key", "value": "v"}]},
        {"message": "pass" + "word: hunter2 and " + TOKEN},
        {"nested": '{"client_secret": "' + "s3cr3t" * 4 + '"}'},
        {"n": 3, "flag": True, "none": None, "token": "x7"},
    ],
)
def test_redaction_is_idempotent(doc: dict[str, Any]) -> None:
    once, paths = redact(doc, redact_keys=KEYS, salt=SALT)
    # a plain copy of the redacted content (no proof) re-redacts to itself
    twice, _ = redact(dict(once), redact_keys=KEYS, salt=SALT)
    assert twice == once
    assert paths  # every case redacts something
    proved = reprove(dict(once), paths, redact_keys=KEYS, salt=SALT)
    assert proved == once and list(proved.paths) == paths


def test_reprove_refuses_content_the_redactor_would_change() -> None:
    with pytest.raises(ValueError):
        reprove({"token": TOKEN}, [], redact_keys=KEYS, salt=SALT)


def test_extend_walks_only_new_fields_but_still_redacts_them() -> None:
    base, _ = redact({"u": QUERY_URL}, redact_keys=KEYS, salt=SALT)
    ext = extend_redacted(base, {"token": TOKEN, "agent": "a"}, redact_keys=KEYS, salt=SALT)
    assert ext.proves(KEYS, SALT) and _hit(ext["token"]) and ext["agent"] == "a"
    assert list(ext.paths) == ["token", "u"]
    # replacing a redacted field drops its old path
    ext2 = extend_redacted(base, {"u": "https://h/plain"}, redact_keys=KEYS, salt=SALT)
    assert list(ext2.paths) == [] and ext2["u"] == "https://h/plain"
    # a base that does not prove these settings is walked whole
    raw = Redacted({"token": TOKEN})
    ext3 = extend_redacted(raw, {"agent": "a"}, redact_keys=KEYS, salt=SALT)
    assert _hit(ext3["token"])


@pytest.mark.asyncio
async def test_store_redacts_a_plain_record_and_skips_only_a_matching_proof() -> None:
    store = InMemoryEvidenceStore()
    plain = EvidenceRecord(
        sha256="", trace_id="t1", tier=EvidenceTier.DISCOVERY,
        payload={"token": TOKEN}, timestamp=1.0, extra={"api_key": "k"},
    )
    await store.write(plain)
    assert _hit(plain.payload["token"]) and _hit(plain.extra["api_key"])
    assert plain.extra["redactions"] == ["extra.api_key", "token"]
    # a proof under the wrong salt is walked by the store
    foreign, _ = redact({"note": "x"}, redact_keys=KEYS, salt="not-the-store-salt")
    rec = EvidenceRecord(
        sha256="", trace_id="t2", tier=EvidenceTier.DISCOVERY,
        payload={**foreign, "token": TOKEN}, timestamp=1.0,
    )
    await store.write(rec)
    assert _hit(rec.payload["token"])


#: For each secret pattern, in order: a character every match must contain that
#: is not lowercase hex (from a fixed prefix, label or separator in the pattern).
#: This is the argument behind the ``_HEX`` fast negative, one row per pattern.
_NON_HEX_WITNESS = (
    "y",  # JWT: "eyJ" header marker
    "_",  # GitHub classic token prefix
    "_",  # github_pat_
    "A",  # AWS key id prefixes all start with uppercase A
    "u",  # "authorization" label
    "r",  # "bearer"
    "s",  # "basic"
    "-",  # sk-ant-
    "-",  # sk-or-v1-
    "-",  # sk-proj- / svcacct / admin
    "-",  # sk-
    "_",  # sk_live_ / rk_test_
    "I",  # AIza
    "y",  # ya29.
    "x",  # xox?-
    "x",  # xapp-
    "_",  # hf_
    "-",  # glpat-
    "_",  # npm_
    "_",  # gsk_
    "-",  # xai-
    "_",  # fw_
    "s",  # aws secret access key label
    "-",  # PEM armour
    ":",  # scheme://
    "=",  # ?key=value
    "w",  # password / passwd / pwd label
)


def test_every_secret_pattern_needs_a_non_hex_character() -> None:
    assert len(_NON_HEX_WITNESS) == len(_VALUE_PATTERNS)
    for (pat, _), witness in zip(_VALUE_PATTERNS, _NON_HEX_WITNESS, strict=True):
        assert witness not in "0123456789abcdef", pat.pattern
        assert witness.lower() in pat.pattern.lower(), (witness, pat.pattern)


def test_no_lowercase_hex_string_matches_any_secret_pattern() -> None:
    rng = random.Random(20261214)
    for _ in range(4000):
        s = "".join(rng.choice("0123456789abcdef") for _ in range(rng.randint(1, 160)))
        assert _HEX.fullmatch(s)
        for pat, _ in _VALUE_PATTERNS:
            assert not pat.search(s), (pat.pattern, s)


def test_hex_strings_are_not_cached_and_eviction_is_bounded() -> None:
    digest = "ab12" * 16
    redact({"d": digest}, redact_keys=KEYS, salt=SALT)
    assert digest not in redaction_mod._clean
    before = redaction_mod._CLEAN_MAX
    try:
        redaction_mod._CLEAN_MAX = 4
        once = f"plain-value-once-{SALT}-x"
        redact({"v": once}, redact_keys=KEYS, salt=SALT)
        assert once not in redaction_mod._clean  # first sighting: not admitted
        for i in range(10):
            # admitted on the second sighting (SC2 admission filter)
            for _ in range(2):
                redact({"v": f"plain-value-{i}-x"}, redact_keys=KEYS, salt=SALT)
        assert len(redaction_mod._clean) <= 4
        assert "plain-value-9-x" in redaction_mod._clean
    finally:
        redaction_mod._CLEAN_MAX = before


# Every family the redactor handles, as leaves for random payloads. Assembled
# from fragments so no credential-shaped literal is tracked.
_FAMILY_LEAVES: tuple[Any, ...] = (
    "plain",
    "warehouse",
    "",
    " padded ",
    "{not json",
    "ab12" * 16,
    "https://h.example/x?" + "tok" + "en=abcd1234&q=1",  # URL query
    "https://us" + "er:pw@h.example/x",  # URL userinfo
    "Bea" + "rer " + "Ab1" * 10,  # bare bearer
    "Authorization: Bea" + "rer " + "abcdefghij1234567890xyz",  # labelled
    "Ba" + "sic " + "dXNlcjpwYXNz",  # Basic (user:pass)
    TOKEN,  # value shape
    "AK" + "IA" + "ABCDEFGHIJKLMNOP",  # AWS key id
    "pass" + "word: hunter2",  # password text
    "-----BEGIN " + "PRIVATE KEY-----\nabc\n-----END " + "PRIVATE KEY-----",  # PEM
    '  {"api_key": "zz", "n": 1}',  # embedded JSON, key name inside
    '"{\\"secret\\": \\"v\\"}"',  # double-encoded JSON
    '[{"name":"Authorization","value":"Bea' + 'rer abcdefghij1234567890"}]',  # pair
    "see https://r.example/u?" + "tok" + "en=abc123 and pwd=x9",  # two in one
    3,
    2.5,
    True,
    None,
)
_FAMILY_KEYS = (
    "action", "target", "host", "destination", "token", "api_key", "clientSecret",
    "x-api-key", "http.request.header.authorization", "note", "value", "key", "name",
    "secret.scanner.enabled", "password",
)  # fmt: skip


def _payload(rng: random.Random, depth: int = 0) -> Any:
    r = rng.random()
    if depth > 3 or r < 0.4:
        return rng.choice(_FAMILY_LEAVES)
    if r < 0.55:
        return [_payload(rng, depth + 1) for _ in range(rng.randint(0, 4))]
    if r < 0.65:
        return {"key": rng.choice(_FAMILY_KEYS), "value": _payload(rng, depth + 1)}
    return {
        rng.choice(_FAMILY_KEYS) + ("" if rng.random() < 0.7 else str(i)): _payload(rng, depth + 1)
        for i in range(rng.randint(0, 6))
    }


def test_redaction_is_idempotent_with_paths_over_random_payloads() -> None:
    """redact(redact(p)) == redact(p), content AND reported paths: replay re-records
    a recorded input byte for byte only if this holds for every family."""
    rng = random.Random(20261214)
    redacted_any = 0
    for _ in range(5000):
        doc = {"p": _payload(rng)}
        once, paths = redact(doc, redact_keys=KEYS, salt=SALT)
        twice, paths2 = redact(json.loads(json.dumps(once)), redact_keys=KEYS, salt=SALT)
        assert twice == once, doc
        assert paths2 == paths, doc
        redacted_any += bool(paths)
        if paths:
            proved = reprove(json.loads(json.dumps(once)), paths, redact_keys=KEYS, salt=SALT)
            assert list(proved.paths) == paths
    assert redacted_any > 2000  # the property was exercised on redacting payloads


@pytest.mark.parametrize("leaf", [v for v in _FAMILY_LEAVES if isinstance(v, str)])
def test_each_family_reports_the_same_path_twice(leaf: str) -> None:
    for key in ("destination", "note", "items"):
        doc = {key: [leaf]} if key == "items" else {key: leaf}
        once, paths = redact(doc, redact_keys=KEYS, salt=SALT)
        twice, paths2 = redact(dict(once), redact_keys=KEYS, salt=SALT)
        assert (twice, paths2) == (once, paths), (key, leaf)

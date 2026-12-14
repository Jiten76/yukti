"""Names, compared one way everywhere.

A principal or an action name arrives from several places (an ingest credential
map, an envelope registration, an approval record, a span's claim). Comparing them
raw let a re-cased or padded name ("Incident-Response", "delegate ",
"wire_transfer\u00a0") miss a match that should have fired, so every comparison
goes through :func:`canonical_name` (principals through its alias
:func:`normalize_principal`).
"""

from __future__ import annotations

import unicodedata
from functools import lru_cache
from typing import Any


def canonical_name(value: Any) -> str:
    """Canonical form of a vocabulary name (an action, tool, capability or
    principal): NFKC-folded (full-width and compatibility forms collapse),
    invisible format characters (zero-width space, joiners, BOM) removed, Unicode
    whitespace stripped from both ends, then casefolded. ``None`` and values that
    render empty normalize to ``""`` (unresolved)."""
    if value is None:
        return ""
    return _canonical(str(value))


@lru_cache(maxsize=4096)
def _canonical(text: str) -> str:
    if text.isascii():
        # NFKC is the identity on ASCII and ASCII has no format characters
        return text.strip().casefold()
    text = unicodedata.normalize("NFKC", text)
    text = "".join(ch for ch in text if unicodedata.category(ch) != "Cf")
    return text.strip().casefold()


def normalize_principal(value: Any) -> str:
    """Canonical form of a principal name (see :func:`canonical_name`)."""
    return canonical_name(value)

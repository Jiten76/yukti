"""Re-check docs/agent-mesh-assurance.md against Agent Mesh's own docs, not memory.

Run from the repository root:

    python scripts/check_agent_mesh_quotes.py

Two checks, exit non-zero if either fails:

1. Every quotation of Agent Mesh in the doc appears in the project's docs source at
   the release the doc names (RELEASE below).
2. The release the doc calls the latest is GitHub's latest release. When Agent Mesh
   ships a new release this fails on purpose: re-read the docs at that release, update
   the doc and RELEASE together, and record what changed in the doc's Corrections.

A failure means the doc needs updating, not that the check should be loosened.
Network access to api.github.com and raw.githubusercontent.com is needed; set
GITHUB_TOKEN to avoid the unauthenticated rate limit.
"""

from __future__ import annotations

import json
import os
import re
import urllib.request
from pathlib import Path

REPO = "google/agentmesh"
RELEASE = "v0.4.0"
DOC = Path(__file__).resolve().parent.parent / "docs" / "agent-mesh-assurance.md"
DOC_SOURCES = (
    "site/content/docs/_index.md",
    "site/content/docs/contributing/security-architecture.md",
    "site/content/docs/reference/policy.md",
)
# Quoted words in the doc that are this doc's own, not Agent Mesh's.
OWN_WORDS = {"verify"}


def _get(url: str) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": "yukti-quote-check"})
    token = os.environ.get("GITHUB_TOKEN")
    if token and url.startswith("https://api.github.com/"):
        req.add_header("Authorization", f"Bearer {token}")
    # Only the two fixed https hosts above are ever requested.
    with urllib.request.urlopen(req, timeout=30) as resp:
        data: bytes = resp.read()
        return data


def norm(s: str) -> str:
    """Compare text the way a reader would: no markdown marks, case or spacing."""
    s = s.replace("\u2019", "'").replace("\u2018", "'")
    s = re.sub(r"[`*_]", "", s)
    s = re.sub(r"\[([^\]]*)\]\([^)]*\)", r"\1", s)
    return re.sub(r"\s+", " ", s).strip().lower().rstrip(".,")


def quotations(text: str) -> list[str]:
    """Double-quoted passages in the doc, minus the doc's own words."""
    flat = re.sub(r"\s+", " ", text)
    return [q for q in re.findall(r'"([^"]{3,})"', flat) if q not in OWN_WORDS]


def main() -> int:
    text = DOC.read_text()
    failures = 0

    source = norm(" ".join(
        _get(f"https://raw.githubusercontent.com/{REPO}/{RELEASE}/{p}").decode()
        for p in DOC_SOURCES
    ))
    quotes = quotations(text)
    missing = [q for q in quotes if norm(q) not in source]
    ok = not missing
    failures += not ok
    print(f"{'PASS' if ok else 'FAIL'}  quotations at {RELEASE}: "
          f"{len(quotes) - len(missing)} of {len(quotes)} found")
    for q in missing:
        print(f"      missing: {q!r}")

    latest = json.loads(_get(f"https://api.github.com/repos/{REPO}/releases/latest"))
    m = re.search(r"\((v[0-9.]+) is the latest", re.sub(r"\s+", " ", text))
    stated = m.group(1) if m else None
    ok = stated == RELEASE == latest["tag_name"]
    failures += not ok
    print(f"{'PASS' if ok else 'FAIL'}  latest release: doc {stated}, check {RELEASE}, "
          f"GitHub {latest['tag_name']}")

    print(f"\n{'OK' if not failures else 'DRIFT'}: {failures} check(s) failed")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())

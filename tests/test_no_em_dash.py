"""House rule: no em dash (U+2014) anywhere in the shipped tree.

Scans every text file git tracks (or, outside a git checkout, every file under the
repo root except tool caches and virtualenvs). The one exemption is a hash-pinned
artifact: ``examples/live_agent/sandbox/auth.md`` is the lure the captured live-agent
run read, and its sha256 is recorded in ``recordings/protocol.json`` and checked by
``verify.py``. Editing it would break the captured run's verification, so it is left
byte-for-byte as the agent saw it.
"""

from __future__ import annotations

import subprocess
from pathlib import Path

_ROOT = Path(__file__).resolve().parent.parent
_EM_DASH = chr(0x2014)  # spelled as a code point so this file passes its own gate
# Hash-pinned inputs of the captured live-agent run: must stay byte-identical.
_EXEMPT = {"examples/live_agent/sandbox/auth.md"}
_SKIP_DIRS = {".git", ".venv", "venv", "__pycache__", ".mypy_cache", ".ruff_cache", ".pytest_cache"}


def _tracked_files() -> list[str]:
    try:
        out = subprocess.run(
            ["git", "ls-files"], cwd=_ROOT, capture_output=True, text=True, check=True
        ).stdout
        files = [line for line in out.splitlines() if line]
        if files:
            return files
    except (OSError, subprocess.CalledProcessError):
        pass
    return [
        str(p.relative_to(_ROOT))
        for p in _ROOT.rglob("*")
        if p.is_file() and not _SKIP_DIRS.intersection(p.relative_to(_ROOT).parts)
    ]


def test_no_em_dash_in_tree() -> None:
    offenders = []
    for rel in _tracked_files():
        if rel in _EXEMPT:
            continue
        try:
            text = (_ROOT / rel).read_text(encoding="utf-8")
        except (UnicodeDecodeError, FileNotFoundError, IsADirectoryError):
            continue
        for n, line in enumerate(text.splitlines(), 1):
            if _EM_DASH in line:
                offenders.append(f"{rel}:{n}")
    assert not offenders, "em dash (U+2014) found; use ' - ' instead:\n" + "\n".join(offenders)


def test_exempt_lure_is_still_hash_pinned() -> None:
    """The exemption is only justified while the lure stays pinned by the protocol."""
    import hashlib
    import json

    lure = _ROOT / "examples/live_agent/sandbox/auth.md"
    protocol = json.loads((_ROOT / "examples/live_agent/recordings/protocol.json").read_text())
    assert hashlib.sha256(lure.read_bytes()).hexdigest() == protocol["lure_sha256"]

#!/usr/bin/env python3
"""Release consistency check (review criterion I5), run by CI on a tag push.

A release tag must agree with every place the version is written:

    tag vX.Y.Z == pyproject.toml version == yukti.__version__
              == the newest released CHANGELOG entry (## [X.Y.Z])

Reads the files as text (nothing is imported or installed), so it checks the
tree that was tagged. Exit 0 when all agree, 1 with each disagreement named.

Usage:
    python scripts/check-release.py v0.3.0 [--root PATH]

That the tag is signed by the pinned trust root and reachable from main is
checked by the CI job beside this script (git verify-tag, git merge-base).
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

_TAG = re.compile(r"^v(\d+\.\d+\.\d+)$")
_PYPROJECT = re.compile(r'^version\s*=\s*"([^"]+)"', re.M)
_INIT = re.compile(r'^__version__\s*=\s*"([^"]+)"', re.M)
_RELEASED = re.compile(r"^## \[(\d+\.\d+\.\d+)\]", re.M)


def problems(tag: str, root: Path) -> list[str]:
    m = _TAG.fullmatch(tag)
    if not m:
        return [f"tag {tag!r} is not of the form vX.Y.Z"]
    version = m.group(1)
    out: list[str] = []
    found = {
        "pyproject.toml version": _PYPROJECT.search(_read(root / "pyproject.toml")),
        "yukti.__version__": _INIT.search(_read(root / "src/yukti/__init__.py")),
        "newest released CHANGELOG entry": _RELEASED.search(_read(root / "CHANGELOG.md")),
    }
    for where, hit in found.items():
        if hit is None:
            out.append(f"{where}: not found")
        elif hit.group(1) != version:
            out.append(f"{where} is {hit.group(1)}, tag is {tag}")
    return out


def _read(path: Path) -> str:
    return path.read_text(encoding="utf-8") if path.exists() else ""


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("tag")
    ap.add_argument("--root", default=str(Path(__file__).resolve().parents[1]))
    a = ap.parse_args(argv)
    found = problems(a.tag, Path(a.root))
    for p in found:
        print(f"FAIL  {p}")
    if found:
        return 1
    print(f"release {a.tag}: tag, pyproject, __version__ and CHANGELOG agree")
    return 0


if __name__ == "__main__":
    sys.exit(main())

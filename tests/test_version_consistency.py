"""The version is defined once and may not drift.

``yukti.__version__`` is the single source of truth. The package metadata
(``pyproject.toml``), the served API (``/api/meta`` and the OpenAPI ``info``),
the CHANGELOG's latest released entry, and (on a tag-push CI run) the git
release tag must all agree with it. These guards fail CI the moment any copy
diverges.

Two real escapes motivate the set. The served version reported ``0.2.2`` across
four releases while ``pyproject.toml`` moved on to ``0.2.6`` (the file-vs-file
guard below). Then ``v0.2.7`` was tagged while both version files still read
``0.2.6`` and the CHANGELOG had no ``0.2.7`` entry: the same drift one level up,
code vs tag, which the file-vs-file guard cannot see. The changelog and tag
guards below close that gap.
"""

from __future__ import annotations

import os
import re
import tomllib
from pathlib import Path

import pytest

from yukti import __version__
from yukti.serve.api import create_app

_ROOT = Path(__file__).resolve().parents[1]
_PYPROJECT = _ROOT / "pyproject.toml"
_CHANGELOG = _ROOT / "CHANGELOG.md"

# A released changelog heading: ``## [1.2.3] - 2026-...``. ``[Unreleased]`` has no
# semantic version and is intentionally skipped.
_RELEASED_HEADING = re.compile(r"^##\s*\[(\d+\.\d+\.\d+)\]", re.MULTILINE)
# A git version tag, with or without a leading ``v``, from GITHUB_REF / GITHUB_REF_NAME.
_VERSION_TAG = re.compile(r"(?:refs/tags/)?v?(\d+\.\d+\.\d+)$")


def _pyproject_version() -> str:
    data = tomllib.loads(_PYPROJECT.read_text())
    return str(data["project"]["version"])


def _latest_released_changelog_version() -> str | None:
    m = _RELEASED_HEADING.search(_CHANGELOG.read_text())
    return m.group(1) if m else None


def _release_tag_version() -> str | None:
    """The semantic version of the tag being built, when CI builds a tag.

    GitHub Actions sets ``GITHUB_REF=refs/tags/v0.2.7`` (and ``GITHUB_REF_NAME``)
    on a tag push. Returns ``None`` off a tag build, so this is a CI release guard
    rather than a local-checkout requirement (dev clones carry no release tags)."""
    for var in ("GITHUB_REF", "GITHUB_REF_NAME"):
        ref = os.environ.get(var, "")
        m = _VERSION_TAG.match(ref) or _VERSION_TAG.search(ref)
        if m:
            return m.group(1)
    return None


def test_pyproject_version_matches_dunder() -> None:
    """A release bump must touch __version__, not only pyproject (or vice versa)."""
    assert _pyproject_version() == __version__


def test_served_openapi_version_derives_from_dunder() -> None:
    """The FastAPI app version must come from __version__, never a re-hardcoded literal."""
    app = create_app(run_simulator=False)
    assert app.version == __version__


def test_changelog_latest_release_matches_dunder() -> None:
    """The newest released CHANGELOG entry must name the current version.

    Catches a bump that updates the version files but forgets the changelog entry
    (and vice versa): the second half of the v0.2.7 miss."""
    latest = _latest_released_changelog_version()
    assert latest is not None, "no released '## [x.y.z]' heading found in CHANGELOG.md"
    assert latest == __version__, (
        f"CHANGELOG latest release {latest!r} != __version__ {__version__!r}: "
        "add the release entry or bump __version__"
    )


def test_release_tag_matches_dunder() -> None:
    """On a tag-push CI build, the git tag must equal __version__.

    This is the guard that would have caught v0.2.7: the tag said 0.2.7 while the
    code said 0.2.6. Skips off a tag build (local dev, branch/PR CI carry no tag)."""
    tag_version = _release_tag_version()
    if tag_version is None:
        pytest.skip("not a tag-push build (no version tag in GITHUB_REF)")
    assert tag_version == __version__, (
        f"release tag {tag_version!r} != __version__ {__version__!r}: "
        "the code version must match the tag being released"
    )

"""The version is defined once and may not drift.

``yukti.__version__`` is the single source of truth. The package metadata
(``pyproject.toml``), the served API (``/api/meta`` and the OpenAPI ``info``),
and the CLI all derive from it. These guards fail CI the moment any copy
diverges — the exact failure that let the served version report ``0.2.2``
across four releases while ``pyproject.toml`` moved on to ``0.2.6``.
"""

from __future__ import annotations

import tomllib
from pathlib import Path

from yukti import __version__
from yukti.serve.api import create_app

_PYPROJECT = Path(__file__).resolve().parents[1] / "pyproject.toml"


def _pyproject_version() -> str:
    data = tomllib.loads(_PYPROJECT.read_text())
    return str(data["project"]["version"])


def test_pyproject_version_matches_dunder() -> None:
    """A release bump must touch __version__, not only pyproject (or vice versa)."""
    assert _pyproject_version() == __version__


def test_served_openapi_version_derives_from_dunder() -> None:
    """The FastAPI app version must come from __version__, never a re-hardcoded literal."""
    app = create_app(run_simulator=False)
    assert app.version == __version__

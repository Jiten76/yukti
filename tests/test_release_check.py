"""I5: tag, pyproject version, __version__ and the newest CHANGELOG release agree.

``scripts/check-release.py`` is what the tag-push CI job runs; it must pass on
this tree for its own version and name every disagreement otherwise.
"""

from __future__ import annotations

import importlib.util
import re
import shutil
from pathlib import Path
from types import ModuleType

REPO = Path(__file__).resolve().parents[1]


def _mod() -> ModuleType:
    spec = importlib.util.spec_from_file_location("check_release", REPO / "scripts/check-release.py")
    assert spec and spec.loader
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def _version() -> str:
    m = re.search(r'^version = "([^"]+)"', (REPO / "pyproject.toml").read_text(), re.M)
    assert m
    return m.group(1)


def _copy(tmp: Path) -> Path:
    for rel in ("pyproject.toml", "CHANGELOG.md", "src/yukti/__init__.py"):
        (tmp / rel).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(REPO / rel, tmp / rel)
    return tmp


def test_this_tree_agrees_with_its_own_version() -> None:
    assert _mod().problems(f"v{_version()}", REPO) == []


def test_each_disagreement_is_named(tmp_path: Path) -> None:
    check = _mod()
    root = _copy(tmp_path)
    v = _version()
    assert check.problems("0.3.0", root) == ["tag '0.3.0' is not of the form vX.Y.Z"]
    assert len(check.problems("v9.9.9", root)) == 3
    init = root / "src/yukti/__init__.py"
    init.write_text(init.read_text().replace(f'"{v}"', '"0.0.1"'))
    assert check.problems(f"v{v}", root) == [f"yukti.__version__ is 0.0.1, tag is v{v}"]
    log = root / "CHANGELOG.md"
    log.write_text(log.read_text().replace("## [Unreleased]", "## [Unreleased]\n\n## [9.0.0] - x", 1))
    assert any("CHANGELOG" in p and "9.0.0" in p for p in check.problems(f"v{v}", root))


def test_ci_runs_it_on_tag_push() -> None:
    ci = (REPO / ".github/workflows/ci.yml").read_text()
    assert "tags: ['v*']" in ci
    job = ci.split("release-consistency (I5)", 1)[1]
    assert "scripts/check-release.py" in job
    assert "merge-base --is-ancestor" in job
    assert "verify-tag" in job and "SHA256:H7P0E5VGLTFE3" in job

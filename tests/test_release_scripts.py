"""Release on main (review criteria R3/I5).

The public repo is published by snapshot. A parentless snapshot force-pushed over
main orphans every earlier release tag. These tests drive the real scripts
against a local stand-in for the public repo: a snapshot built with PUBLIC_URL
sits on top of public main (earlier tags stay ancestors), and tag-release.sh
refuses a commit that is not on origin/main. Nothing here signs or pushes to a
real remote; signing is disabled for every scratch commit.
"""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SNAPSHOT = ROOT / "scripts" / "make-public-snapshot.sh"
TAG = ROOT / "scripts" / "tag-release.sh"

pytestmark = pytest.mark.skipif(
    shutil.which("git") is None or not (ROOT / ".git").exists(),
    reason="needs git and a git checkout",
)

ENV = {
    **os.environ,
    "GIT_CONFIG_COUNT": "2",
    "GIT_CONFIG_KEY_0": "commit.gpgsign",
    "GIT_CONFIG_VALUE_0": "false",
    "GIT_CONFIG_KEY_1": "tag.gpgsign",
    "GIT_CONFIG_VALUE_1": "false",
    "GIT_AUTHOR_NAME": "test",
    "GIT_AUTHOR_EMAIL": "test@localhost",
    "GIT_COMMITTER_NAME": "test",
    "GIT_COMMITTER_EMAIL": "test@localhost",
    # assembled at runtime: the snapshot scans this (tracked) file too, so the
    # term must never appear here literally or the gate would block on itself
    "PUBLISH_DENYLIST": "-".join(["zz", "no", "such", "term", "zz"]),
}


def _git(*args: str, cwd: Path) -> str:
    return subprocess.run(
        ["git", *args], cwd=cwd, env=ENV, check=True, capture_output=True, text=True
    ).stdout.strip()


def _public(tmp: Path) -> Path:
    """A bare 'public' repo with one release commit tagged v0.0.1."""
    bare = tmp / "public.git"
    _git("init", "-q", "--bare", "-b", "main", str(bare), cwd=tmp)
    seed = tmp / "seed"
    seed.mkdir()
    _git("init", "-q", "-b", "main", cwd=seed)
    (seed / "README.md").write_text("old release\n")
    _git("add", "-A", cwd=seed)
    _git("commit", "-q", "-m", "old release", cwd=seed)
    _git("tag", "v0.0.1", cwd=seed)
    _git("push", "-q", str(bare), "main", "v0.0.1", cwd=seed)
    return bare


def _snapshot(out: Path, public: Path | None) -> subprocess.CompletedProcess[str]:
    env = dict(ENV)
    if public is not None:
        env["PUBLIC_URL"] = str(public)
    return subprocess.run(
        ["bash", str(SNAPSHOT), str(out)], cwd=ROOT, env=env, capture_output=True, text=True
    )


def test_snapshot_on_public_main_keeps_earlier_tags_reachable(tmp_path: Path) -> None:
    public = _public(tmp_path)
    out = tmp_path / "out"
    run = _snapshot(out, public)
    assert run.returncode == 0, run.stdout + run.stderr
    public_tip = _git("rev-parse", "refs/remotes/origin/main", cwd=out)
    assert _git("rev-parse", "HEAD^", cwd=out) == public_tip
    _git("merge-base", "--is-ancestor", "v0.0.1", "HEAD", cwd=out)  # raises if not
    assert "git push origin main" in run.stdout and "--force" not in run.stdout


def test_parentless_snapshot_warns_about_orphaned_tags(tmp_path: Path) -> None:
    run = _snapshot(tmp_path / "out", None)
    assert run.returncode == 0, run.stdout + run.stderr
    assert "orphans EVERY" in run.stdout


def test_tag_release_refuses_a_commit_not_on_origin_main(tmp_path: Path) -> None:
    public = _public(tmp_path)
    out = tmp_path / "out"
    assert _snapshot(out, public).returncode == 0
    version = _git("show", "HEAD:pyproject.toml", cwd=out).split('version = "')[1].split('"')[0]
    before = subprocess.run(
        ["bash", str(TAG), version], cwd=out, env=ENV, capture_output=True, text=True
    )
    assert before.returncode == 1 and "not on origin/main" in before.stdout
    _git("push", "-q", "origin", "main", cwd=out)  # the fast-forward publish
    after = subprocess.run(
        ["bash", str(TAG), version], cwd=out, env=ENV, capture_output=True, text=True
    )
    assert after.returncode == 0, after.stdout
    assert f"git tag -s v{version}" in after.stdout
    assert _git("tag", "-l", f"v{version}", cwd=out) == ""  # it tagged nothing


def test_tag_release_refuses_an_existing_tag(tmp_path: Path) -> None:
    public = _public(tmp_path)
    clone = tmp_path / "clone"
    _git("clone", "-q", str(public), str(clone), cwd=tmp_path)
    run = subprocess.run(
        ["bash", str(TAG), "0.0.1"], cwd=clone, env=ENV, capture_output=True, text=True
    )
    assert run.returncode == 1 and "already exists" in run.stdout

"""I5: no squash that orphans a released tag.

Runs the real ``scripts/make-public-snapshot.sh`` against throwaway git repos:
a "public" repo whose history was reset once (so an early release tag is not
an ancestor of main) and a "private" repo whose tree is being published.

* The snapshot joins the orphaned release back: its first parent is public
  main (a fast-forward push), its other parents are the orphaned release
  commits, and its tree is exactly the private tree. Every release tag is then
  an ancestor of main; no tag moves; no private commit enters the history.
* The NEXT snapshot, after that one is pushed and tagged, is a plain
  fast-forward on top of it with one parent, and every release stays
  reachable (the script keeps the previous release reachable by building on
  public main).
"""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
SCRIPT = REPO / "scripts" / "make-public-snapshot.sh"

pytestmark = pytest.mark.skipif(shutil.which("git") is None, reason="git not available")


def _env(tmp: Path) -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if not k.startswith(("GIT_", "PUBLIC_", "PUBLISH_"))}
    env.update(
        {
            "HOME": str(tmp),  # no user git config: no signing, no hooks
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_AUTHOR_NAME": "t",
            "GIT_AUTHOR_EMAIL": "t@example.test",
            "GIT_COMMITTER_NAME": "t",
            "GIT_COMMITTER_EMAIL": "t@example.test",
            "PUBLISH_MESSAGE": "Public release: test",
        }
    )
    return env


def _git(cwd: Path, env: dict[str, str], *args: str) -> str:
    return subprocess.run(
        ["git", *args], cwd=cwd, env=env, check=True, capture_output=True, text=True
    ).stdout.strip()


def _commit(repo: Path, env: dict[str, str], name: str, body: str) -> str:
    (repo / name).write_text(body)
    _git(repo, env, "add", "-A")
    _git(repo, env, "commit", "-q", "-m", f"add {name}")
    return _git(repo, env, "rev-parse", "HEAD")


def _ancestor(repo: Path, env: dict[str, str], a: str, b: str) -> bool:
    return (
        subprocess.run(
            ["git", "merge-base", "--is-ancestor", a, b], cwd=repo, env=env, capture_output=True
        ).returncode
        == 0
    )


def _snapshot(private: Path, out: Path, public_url: str, env: dict[str, str]) -> str:
    r = subprocess.run(
        ["bash", str(private / "scripts" / "make-public-snapshot.sh"), str(out)],
        cwd=private,
        env={**env, "PUBLIC_URL": public_url},
        capture_output=True,
        text=True,
    )
    assert r.returncode == 0, r.stdout + r.stderr
    return r.stdout


def _setup(tmp: Path) -> tuple[Path, Path, dict[str, str], dict[str, str]]:
    env = _env(tmp)
    # public: v0.1.0 on a root that a history reset later orphaned
    pub_work = tmp / "pub-work"
    pub_work.mkdir()
    _git(pub_work, env, "init", "-q", "-b", "main")
    old = _commit(pub_work, env, "a.txt", "release one")
    _git(pub_work, env, "tag", "-a", "v0.1.0", "-m", "v0.1.0")
    _git(pub_work, env, "checkout", "-q", "--orphan", "reset")
    v2 = _commit(pub_work, env, "a.txt", "release two")
    _git(pub_work, env, "tag", "-a", "v0.2.0", "-m", "v0.2.0")
    _git(pub_work, env, "branch", "-q", "-f", "main", "reset")
    _git(pub_work, env, "checkout", "-q", "main")
    bare = tmp / "public.git"
    _git(tmp, env, "clone", "-q", "--bare", str(pub_work), str(bare))
    assert not _ancestor(bare, env, "v0.1.0", "main")
    # private: some history, plus the script under test
    private = tmp / "private"
    private.mkdir()
    _git(private, env, "init", "-q", "-b", "main")
    _commit(private, env, "secret-history.txt", "private only")
    (private / "scripts").mkdir()
    shutil.copy(SCRIPT, private / "scripts" / "make-public-snapshot.sh")
    _commit(private, env, "a.txt", "release three")
    return private, bare, env, {"old": old, "v2": v2}


def test_snapshot_joins_orphaned_releases_and_fast_forwards(tmp_path: Path) -> None:
    private, bare, env, c = _setup(tmp_path)
    out = tmp_path / "snap"
    log = _snapshot(private, out, bare.as_uri(), env)
    assert "joined orphaned release tags onto main: v0.1.0" in log
    assert "every tag on the public repo is reachable" in log
    head = _git(out, env, "rev-parse", "main")
    parents = _git(out, env, "log", "-1", "--format=%P", head).split()
    public_main = _git(bare, env, "rev-parse", "main")
    assert parents == [public_main, c["old"]]  # first parent: public main
    assert _ancestor(out, env, public_main, head)  # a fast-forward push
    for tag in ("v0.1.0", "v0.2.0"):
        assert _ancestor(out, env, f"{tag}^{{commit}}", head)
    # the tree is exactly the private tree; no private commit is in the history
    assert _git(out, env, "rev-parse", f"{head}^{{tree}}") == _git(private, env, "rev-parse", "HEAD^{tree}")
    private_commits = set(_git(private, env, "rev-list", "HEAD").split())
    assert private_commits.isdisjoint(_git(out, env, "rev-list", head).split())
    # no tag was moved
    assert _git(out, env, "rev-parse", "v0.1.0^{commit}") == c["old"]
    assert _git(out, env, "rev-parse", "v0.2.0^{commit}") == c["v2"]


def test_next_snapshot_keeps_the_previous_release_reachable(tmp_path: Path) -> None:
    private, bare, env, _ = _setup(tmp_path)
    first = tmp_path / "snap1"
    _snapshot(private, first, bare.as_uri(), env)
    # publish it and tag the release, as the owner would
    _git(first, env, "push", "-q", "origin", "main")
    _git(first, env, "tag", "-a", "v0.3.0", "-m", "v0.3.0", "main")
    _git(first, env, "push", "-q", "origin", "v0.3.0")
    released = _git(first, env, "rev-parse", "main")
    # the next private change, the next snapshot
    _commit(private, env, "b.txt", "release four")
    second = tmp_path / "snap2"
    log = _snapshot(private, second, bare.as_uri(), env)
    assert "joined" not in log.split("clean-history snapshot ready")[0]
    head = _git(second, env, "rev-parse", "main")
    assert _git(second, env, "log", "-1", "--format=%P", head).split() == [released]
    for tag in ("v0.1.0", "v0.2.0", "v0.3.0"):
        assert _ancestor(second, env, f"{tag}^{{commit}}", head)


def test_join_can_be_switched_off(tmp_path: Path) -> None:
    private, bare, env, _ = _setup(tmp_path)
    out = tmp_path / "snap"
    log = _snapshot(private, out, bare.as_uri(), {**env, "JOIN_ORPHANED_RELEASES": "0"})
    assert "tags still NOT reachable" in log and "v0.1.0" in log
    assert len(_git(out, env, "log", "-1", "--format=%P").split()) == 1


def test_a_snapshot_that_stops_early_does_not_report_success(tmp_path: Path) -> None:
    """bash 3.2 exits 0 after an unbound variable; the script must not pass that on."""
    env = _env(tmp_path)
    script = SCRIPT.read_text()
    marker = "# ── HARD SAFETY GATE"
    assert script.count(marker) == 1
    private = tmp_path / "broken"
    (private / "scripts").mkdir(parents=True)
    broken = private / "scripts" / "make-public-snapshot.sh"
    broken.write_text(script.replace(marker, ': "$no_such_variable"\n' + marker))
    _git(private, env, "init", "-q", "-b", "main")
    _commit(private, env, "a.txt", "x")
    r = subprocess.run(
        ["bash", str(broken), str(tmp_path / "out")], cwd=private, env=env, capture_output=True
    )
    assert r.returncode != 0
    assert not (tmp_path / "out").exists()

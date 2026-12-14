#!/usr/bin/env bash
#
# tag-release.sh - check that a release may be tagged, then print the signing
# command for the owner. It never signs and never pushes.
#
# A release tag must sit on a commit that is ON public main (review criterion
# I5): a tag on a commit that a later force push orphans stops being an ancestor
# of main, and a reader can no longer tell which main a release came from.
#
# Usage (from the public snapshot clone, whose origin is the public repo):
#   scripts/tag-release.sh 0.3.0 [COMMIT]     # COMMIT defaults to HEAD
#
# Refuses (exit 1) when:
#   - the commit is not an ancestor of origin/main (after a fresh fetch)
#   - the tag already exists locally or on origin
#   - pyproject.toml at the commit does not carry the version
#
set -euo pipefail

VERSION="${1:?usage: tag-release.sh VERSION [COMMIT]}"
COMMIT="$(git rev-parse --verify "${2:-HEAD}^{commit}")"
TAG="v${VERSION#v}"
VERSION="${VERSION#v}"

fail() { printf '  ✗ REFUSED: %s\n' "$*"; exit 1; }

git fetch -q --tags origin main || fail "could not fetch origin main"
git merge-base --is-ancestor "$COMMIT" refs/remotes/origin/main \
  || fail "$(git rev-parse --short "$COMMIT") is not on origin/main; push the snapshot first, then tag the commit that main points at"
if git rev-parse -q --verify "refs/tags/$TAG" >/dev/null; then
  fail "tag $TAG already exists; never move a published tag, cut a new version"
fi
pyver="$(git show "$COMMIT:pyproject.toml" | sed -n 's/^version = "\(.*\)"/\1/p' | head -1)"
[[ "$pyver" == "$VERSION" ]] || fail "pyproject.toml at the commit says $pyver, not $VERSION"

printf '  ✓ %s is on origin/main, %s is free, pyproject says %s\n' \
  "$(git rev-parse --short "$COMMIT")" "$TAG" "$VERSION"
echo "  The OWNER signs and pushes the tag:"
echo
echo "    git tag -s $TAG -m \"Yukti $VERSION\" $COMMIT"
echo "    git push origin $TAG"
echo
echo "  This script signed and pushed NOTHING."

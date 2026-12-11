#!/usr/bin/env bash
#
# anchor-tip.sh - publish an evidence pack's ledger tip as an SSH-signed,
# append-only, out-of-band anchor.
#
# Review finding #1 (the out-of-band half). A hash chain is tamper-evident only
# against naive edits: a holder who rewrites the whole ledger recomputes every hash,
# the in-pack PUBLISHED_TIP.txt included, so that file proves nothing against a full
# re-stitch. This script signs the recomputed tip with a key the pack holder does not
# have, and publishes the signature to an append-only repo the holder cannot rewrite
# (default github.com/Jiten76/evidence-anchors). A verifier then cross-checks the
# pack's recomputed tip against that signed anchor:
#
#   yukti verify-anchor <pack> --allowed-signers <trusted-allowed-signers>
#
# or Pramana's own independent check. A rebuilt ledger has a different tip, which the
# holder cannot re-sign, so the anchor no longer verifies.
#
# This is operator-run and needs the private signing key. A governed run never does
# it for itself; publishing the anchor is a deliberate, separate step.
#
# Usage:
#   SIGNING_KEY=~/.ssh/<key> SIGNER_IDENTITY=anchor@your-org \
#   ANCHOR_REPO=~/code/evidence-anchors \
#   scripts/anchor-tip.sh <pack-dir> <run-id>
#
# It writes <pack-dir>/TIP_ANCHOR.json (the signed anchor, carried inside the pack)
# and, in ANCHOR_REPO, an immutable anchors/<run-id>.json plus an SSH-signed tag
# anchor-<run-id>. It PUSHES only when ANCHOR_PUSH_OK=1; otherwise it is a dry run
# that signs and stages locally and prints the push it would make.
set -euo pipefail

PACK_DIR="${1:?usage: anchor-tip.sh <pack-dir> <run-id>}"
RUN_ID="${2:?usage: anchor-tip.sh <pack-dir> <run-id>}"
SIG_NAMESPACE="yukti-evidence-tip"  # must match yukti.core.evidence.anchor.SIG_NAMESPACE
ANCHOR_REMOTE_NAME="${ANCHOR_REMOTE_NAME:-github.com/Jiten76/evidence-anchors}"

: "${SIGNING_KEY:?set SIGNING_KEY to the private signing key path}"
: "${SIGNER_IDENTITY:?set SIGNER_IDENTITY to the signer identity in allowed_signers}"

LEDGER="$PACK_DIR/ledger.jsonl"
[ -f "$LEDGER" ] || { echo "no ledger at $LEDGER" >&2; exit 1; }

# Recompute the tip from the ledger's current bytes (never trust an in-pack tip
# file), and confirm it matches PUBLISHED_TIP.txt if the pack ships one.
TIP="$(python -c 'import sys; from yukti.core.evidence.chain_file import tip_of; print(tip_of(sys.argv[1]))' "$LEDGER")"
if [ -f "$PACK_DIR/PUBLISHED_TIP.txt" ]; then
  PUBLISHED="$(tr -d '[:space:]' < "$PACK_DIR/PUBLISHED_TIP.txt")"
  if [ "$TIP" != "$PUBLISHED" ]; then
    echo "recomputed tip ${TIP:0:12}... != in-pack PUBLISHED_TIP.txt ${PUBLISHED:0:12}..." >&2
    echo "the ledger was edited after it was packed; refusing to anchor" >&2
    exit 1
  fi
fi

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
printf '%s' "$TIP" > "$WORK/tip"

echo "signing tip ${TIP:0:12}... as $SIGNER_IDENTITY"
ssh-keygen -Y sign -f "$SIGNING_KEY" -n "$SIG_NAMESPACE" "$WORK/tip" >/dev/null
SIGNATURE="$(cat "$WORK/tip.sig")"

# Carry the signed anchor inside the pack so an offline verifier has it to hand.
python - "$PACK_DIR/TIP_ANCHOR.json" "$TIP" "$SIGNER_IDENTITY" "$ANCHOR_REMOTE_NAME" "anchors/$RUN_ID.json" "$WORK/tip.sig" <<'PY'
import json, sys
out, tip, identity, repo, ref, sigfile = sys.argv[1:7]
with open(sigfile) as fh:
    signature = fh.read()
anchor = {"tip": tip, "identity": identity, "signature": signature,
          "anchor_repo": repo, "anchor_ref": ref}
with open(out, "w") as fh:
    json.dump(anchor, fh, indent=2, sort_keys=True)
    fh.write("\n")
print(f"wrote {out}")
PY

if [ -z "${ANCHOR_REPO:-}" ]; then
  echo
  echo "TIP_ANCHOR.json written into the pack. Set ANCHOR_REPO to also publish the"
  echo "signed tip to the append-only anchor repo (the out-of-band copy)."
  exit 0
fi

# --- publish to the append-only anchor repo ---
cd "$ANCHOR_REPO"
mkdir -p anchors
DEST="anchors/$RUN_ID.json"
if [ -e "$DEST" ]; then
  echo "$DEST already exists in the anchor repo; anchors are immutable per run - refusing to overwrite" >&2
  exit 1
fi
cp "$PACK_DIR/TIP_ANCHOR.json" "$DEST"
cp "$WORK/tip.sig" "anchors/$RUN_ID.sig"
git add "$DEST" "anchors/$RUN_ID.sig"

echo
echo "staged in $ANCHOR_REPO:"
git --no-pager diff --cached --stat

if [ "${ANCHOR_PUSH_OK:-0}" != "1" ]; then
  echo
  echo "DRY RUN (ANCHOR_PUSH_OK != 1). To publish, from $ANCHOR_REPO run:"
  echo "  git -c gpg.format=ssh -c user.signingkey='$SIGNING_KEY' commit -S -m 'anchor $RUN_ID'"
  echo "  git -c gpg.format=ssh -c user.signingkey='$SIGNING_KEY' tag -s 'anchor-$RUN_ID' -m 'tip ${TIP:0:12}...'"
  echo "  git push origin HEAD 'refs/tags/anchor-$RUN_ID'"
  exit 0
fi

git -c gpg.format=ssh -c user.signingkey="$SIGNING_KEY" commit -S -m "anchor $RUN_ID (tip ${TIP:0:12}...)"
git -c gpg.format=ssh -c user.signingkey="$SIGNING_KEY" tag -s "anchor-$RUN_ID" -m "tip ${TIP:0:12}..."
git push origin HEAD "refs/tags/anchor-$RUN_ID"
echo "published anchor-$RUN_ID to $ANCHOR_REMOTE_NAME"

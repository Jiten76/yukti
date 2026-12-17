# Evidence anchor format (cross-repo contract)

This is the authoritative, byte-level contract for the evidence ledger and its
out-of-band tip anchor. It exists so an **independent verifier can re-derive and
check an anchor without importing Yukti** - Pramana re-implements verification from
this spec (its self-attestation rule forbids importing the tool that wrote the
evidence), and Sakshi, which does import Yukti, uses the reference implementation.

Reference implementation (authoritative if this document and the code ever diverge,
report the divergence): [`anchor.py`](../src/yukti/core/evidence/anchor.py),
[`chain_file.py`](../src/yukti/core/evidence/chain_file.py), and the tests in
[`test_anchor.py`](../tests/test_anchor.py).

## 1. Why

A hash chain is tamper-evident only against naive edits. A holder who rewrites the
whole ledger recomputes every hash - the in-pack published tip included - so an
in-pack `PUBLISHED_TIP.txt` proves nothing against a full re-stitch. The defence is a
signature over the tip, made with a key the pack holder does not have and published
where the holder cannot rewrite it (an append-only anchor repo). A rebuilt ledger has
a different tip the holder cannot re-sign.

## 2. Ledger line format

The ledger is `ledger.jsonl`: one JSON object per non-blank line, written with
Python `json.dumps(obj, sort_keys=True)` (default separators `", "` / `": "`). A
same-language re-implementation matches byte-for-byte by using the same call.

```
{"record": <record-doc>, "prev_entry": <64-hex>, "entry_sha256": <64-hex>}
```

`<record-doc>` is the evidence record as a dict: fields `sha256`, `trace_id`,
`tier` (the enum **value**, e.g. `"decision_grade"`), `payload`, `timestamp`,
`source_query`, `parent_sha256s`, `do_not_claim`, `extra`. `payload` and `extra` are
canonicalised at write through a `json.dumps(…, sort_keys=True)` round-trip, so key
order in the stored record is already sorted.

## 3. Chain and tip

```
GENESIS = "0" * 64
entry_sha256(record_doc, prev_entry)
    = sha256( json.dumps({"record": record_doc, "prev_entry": prev_entry},
                         sort_keys=True).encode() ).hexdigest()
```

Walk the lines in order, starting from `prev = GENESIS`; for each line compute
`entry = entry_sha256(record_doc, prev)` and set `prev = entry`. The **tip** is the
final `prev`. Chain on the **recomputed** entry hashes, not the stored
`entry_sha256` values, so any edit to any record changes the tip (that is what the
anchor is checked against). A blank line is skipped; an unreadable line stops the
walk at the last chainable tip (and is a chain defect reported separately).

(Secondary, per-record integrity, not needed for the tip: `record.sha256` is the
content address - `sha256(json.dumps(identity, sort_keys=True).encode())` over
`identity = {trace_id, tier(value), timestamp, payload, source_query,
parent_sha256s(sorted), do_not_claim, extra}`, i.e. every identity field **except**
`sha256` itself.)

## 4. TIP_ANCHOR.json (in-pack anchor)

Written beside the ledger as `TIP_ANCHOR.json`, `json.dumps(…, indent=2,
sort_keys=True)` with a trailing newline:

```json
{
  "anchor_ref": "anchors/<run-id>.json",
  "anchor_repo": "github.com/Jiten76/evidence-anchors",
  "identity": "<signer identity>",
  "signature": "-----BEGIN SSH SIGNATURE-----\n…\n-----END SSH SIGNATURE-----\n",
  "tip": "<64-hex>"
}
```

`anchor_repo` / `anchor_ref` are optional provenance (where the signed tip is also
published). `tip` MUST equal the recomputed ledger tip; `signature` is a detached SSH
signature over that tip.

## 5. Signing and verification

The signed payload is the **raw tip hex, with no trailing newline**. Namespace is the
constant `SIG_NAMESPACE = "yukti-evidence-tip"`.

```
# sign (operator, holds the private key):
printf '%s' "<tip>" > tipfile
ssh-keygen -Y sign -f <private-key> -n yukti-evidence-tip tipfile   # -> tipfile.sig

# verify (anyone, offline):
ssh-keygen -Y verify -f <allowed_signers> -I <identity> \
           -n yukti-evidence-tip -s <sigfile>   # raw tip on stdin; exit 0 = good
```

A verifier reports three states: **verified** (an anchor is present, signs exactly
the recomputed tip, signer is trusted), **failed** (anchor present but the recomputed
tip differs - a re-stitch - or the signer is untrusted or the signature is bad), and
**unanchored** (no anchor present; only an in-pack tip, which is **not** out-of-band
evidence). A verifier that requires assurance treats `unanchored` as a failure.

## 6. Trust root (allowed_signers)

One `allowed_signers` line, format `"<identity> <keytype> <keybody>"` (a trailing
comment on the public key is dropped). It MUST come from outside the pack - the
published anchor repo or a pinned known-keys file - never from the pack itself. The
**canonical, ratified trust root** is this exact triple (byte-identical in every
caller - do not abbreviate the key):

```
identity : 34012423+Jiten76@users.noreply.github.com
pubkey   : ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDVBdvVtmxJx07KhoofhHmLBpndnRyOo7M2UPAXCZ/3B
fp       : SHA256:H7P0E5VGLTFE3/1sLrzFUiwXZ0q9FZ6Jyklpz0+xv3E
```

allowed_signers line:

```
34012423+Jiten76@users.noreply.github.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDVBdvVtmxJx07KhoofhHmLBpndnRyOo7M2UPAXCZ/3B
```

## 7. Two anchor surfaces (same key, different namespace)

1. **In-pack `TIP_ANCHOR.json`** - a detached signature over the raw tip, namespace
   `yukti-evidence-tip` (Sections 4–5). Verify with `yukti verify-anchor` or an
   independent reimpl.
2. **Signed git tag** - the tip recorded in an annotated, SSH-signed git tag in the
   append-only anchor repo (and the canonical breakout anchor,
   `live-agent-run-2026-12-02`, whose message records its chain tip). A git tag is
   signed under git's own namespace **`git`**, not `yukti-evidence-tip`. Verify with
   `git -c gpg.ssh.allowedSignersFile=<allowed_signers> verify-tag <tag>`.

Same signing key and trust root for both; a verifier picks the namespace by surface.

## 8. Regional chains and the daily cross-region root (criterion SC7)

Sections 2 to 7 are unchanged for a single-region ledger. A regional evidence root
(`YUKTI_EVIDENCE_DIR`) holds one chain per region:

```
<root>/<region>/ledger.jsonl            one chain per region, line format as in 2
<root>/<region>/TIP_ANCHOR.json         that chain's anchor, format as in 4
<root>/roots/<YYYY-MM-DD>.json          daily cross-region root
<root>/roots/<YYYY-MM-DD>.anchor.json   its anchor, format as in 4
```

A region name matches `^[a-z0-9][a-z0-9-]{0,62}$` and is never `roots`.

**Region genesis.** A regional chain starts from

```
REGION_GENESIS(region) = sha256_hex(utf8("yukti-region-genesis:" + region))
```

instead of `GENESIS`: the first line's `prev_entry` is that value, and the tip is
recomputed as in 3 starting from it. Every entry hash therefore commits to the region
name, so a line moved in from another region's chain breaks this one. A verifier
takes the region from the directory that holds the ledger, or from configuration; a
first `prev_entry` equal to `GENESIS` is a single-region ledger.

**Daily root.** `roots/<day>.json` is `{"day": <day>, "regions": {<region>: <tip>},
"root": <64-hex>}` with exactly those three keys, where

```
root = sha256_hex(utf8(json.dumps({"day": day, "regions": {r: tips[r] for r in sorted(tips)}},
                                  sort_keys=True, separators=(",", ":"))))
```

It commits to region tips (hashes) only: no record content leaves a region through
it. It verifies when `root` re-derives from the stored tips and every stored tip is
the recomputed entry hash of some line of that region's current chain (the chain only
grew since). Its anchor signs the `root` value, with the namespace of 5.

**Cadence.** A region is due when a record older than one hour (by the minimum
record timestamp after the anchored tip) is not covered by its anchor; once any
record predates the current UTC day, the previous day's root must exist and be
anchored. `yukti anchor-due <root>` reports both. Signing stays operator-run:
`scripts/anchor-tip.sh <root>/<region> <run-id>` hourly, and
`scripts/anchor-tip.sh <root>/roots/<day>.json <run-id>` daily.

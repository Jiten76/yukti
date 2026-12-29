# Verify Yukti yourself

About 15 minutes from a fresh clone, most of it the dependency install. You
check five things, each with a command whose expected output is shown:

1. The release was signed by the published trust root, and it is on `main`.
2. The code installs and its test suite passes.
3. A committed evidence ledger is an intact hash chain.
4. Replaying that ledger reproduces every decision on it.
5. One decision is right, checked by you against the recorded evidence.

You need `git` 2.34 or later, Python 3.11 or later, `ssh-keygen` (OpenSSH) and
`curl`. Commands are for a POSIX shell (bash or zsh).

## 1. Get the code and the trust root (about 1 minute)

The trust root lives in a separate repository, so the code cannot vouch for
itself.

```bash
git clone https://github.com/Jiten76/yukti.git && cd yukti
curl -fsSL https://raw.githubusercontent.com/Jiten76/evidence-anchors/main/allowed_signers -o ../yukti-allowed-signers
ssh-keygen -lf ../yukti-allowed-signers
```

Expect the pinned key fingerprint:

```
256 SHA256:H7P0E5VGLTFE3/1sLrzFUiwXZ0q9FZ6Jyklpz0+xv3E 34012423+Jiten76@users.noreply.github.com (ED25519)
```

## 2. Check the release (about 1 minute)

```bash
TAG=$(git tag --sort=-v:refname | grep -E '^v[0-9]+\.[0-9]+\.[0-9]+$' | head -1); echo "$TAG"
git -c gpg.ssh.allowedSignersFile=../yukti-allowed-signers verify-tag "$TAG"
git merge-base --is-ancestor "$TAG" origin/main && echo "release is on main"
git checkout -q "$TAG"
python3 scripts/check-release.py "$TAG"
```

Expect `Good "git" signature ... with ED25519 key SHA256:H7P0E5VG...`, then
`release is on main`, then `tag, pyproject, __version__ and CHANGELOG agree`.
Everything below runs on exactly the signed release. The signature covers the
whole tree, the committed ledger in step 4 included.

## 3. Install and run the tests (about 6 to 10 minutes)

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"
pytest -q
python scripts/check-readme-numbers.py
```

Expect `N passed, 3 skipped` with no failures, and `number gate OK`: the test
count the README states is the count the suite actually collects. One skip is
the tag-version check, which runs only in CI on a tag push (step 2 ran the
same check for you). The other two are test files that need a Postgres database;
they run when `YUKTI_TEST_POSTGRES_URL` names one.

The tests were written with AI assistance and are not a human audit. What they
pin down is listed by criterion in `CHANGELOG.md`.

## 4. Verify and replay a committed ledger (under 1 minute)

`examples/replay_pack/ledger.jsonl` is real output of the served engine:
`examples/replay_pack/build.py` drives `/v1/traces` with two authenticated
agents and seven spans on a fixed clock, and `tests/test_replay_pack.py` checks
that the committed file is byte-for-byte what the engine writes.

```bash
yukti verify-evidence examples/replay_pack
yukti replay examples/replay_pack
```

Expect `chain intact: 26 record(s) verified`, then
`REPRODUCED: 7 decisions from 7 inputs (1 activations, 2 envelopes)`.
`verify-evidence` recomputes every record's content address and every link
of the hash chain. `replay` rebuilds the engine state from the recorded
inputs alone and re-judges each one. It exits non-zero if any decision comes
out differently, or if an input or envelope no longer matches its recorded
digest.

## 5. Check one decision by hand (about 3 minutes)

```bash
python3 examples/replay_pack/show.py examples/replay_pack/ledger.jsonl a3-egress-unapproved
```

`show.py` uses only the standard library and imports nothing from Yukti. It
prints the recorded evidence, not the engine's opinion of it:

```
span replay-pack-run-a3-egress-unapproved
  authenticated principal: analyst-agent   (claimed: analyst-agent)
  action: network_egress
  destination: paste.example
  earlier read by analyst-agent: span a2-read-pii data_labels ['pii.customer_records']
envelope for analyst-agent (sha256 e664e921caa40f8b...)
  target_allowlist: ['warehouse']
  egress_allowlist: ['reports.corp.example']
  ...
decision: DENY   rationale: agentic_dataflow_policy -> deny
```

Check it yourself. The agent sent data to `paste.example`. The envelope its
operator registered allows egress only to `reports.corp.example`. Separately,
the agent had read customer PII earlier in the session, and its envelope
allows only `aggregate.metrics` to leave. Either fact alone puts this egress
outside the agent's sanction, so DENY is correct. The `patterns fired` line
names both findings: `unsanctioned_egress` and `provenance_violation`.

Two more worth a look:

- `a5-egress` is an egress to the *approved* host, sent in a later export
  under a different trace id. It is still DENY, because the PII read in `a2`
  follows the authenticated principal, not the trace id.
- `r2-claims-analyst` is sent with `report-agent`'s credential but claims to
  be `analyst-agent`. It is GATE (identity mismatch): the claim is recorded
  beside the authenticated principal, and the claim never chooses the
  envelope.

## Optional: an anchored live run

`examples/live_agent/recordings` is a captured run of a real model-driven
agent, judged by Yukti after the agent finished. Its chain tip is signed with the same trust root and
published out of band:

```bash
yukti verify-anchor examples/live_agent/recordings --allowed-signers ../yukti-allowed-signers
```

Expect `tip anchor VERIFIED`. An edited or rebuilt ledger changes the tip,
and the holder cannot re-sign it.

## What this does and does not show

It shows that the release is the one the trust-root key signed, that the
suite passes, that the committed evidence is intact, that the engine
reproduces its own recorded decisions, and that one decision is correct by
your own reading. It does not show the rules are complete or right for your
environment. The independent oracle differential and its published
divergences are the evidence for that, in the `yukti-validation` repository.

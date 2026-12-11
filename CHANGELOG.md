# Changelog

Notable changes to Yukti. Format follows [Keep a Changelog](https://keepachangelog.com/).

## [Unreleased]

## [0.2.9] - 2026-12-11

House-style release. No engine behaviour or verdict changes.

### Changed

- **No em dashes anywhere in the tree.** Every em dash (U+2014) in docs, code
  comments, docstrings, user-facing strings, the dashboard assets and this
  changelog is replaced with a spaced hyphen (or a plain hyphen where it marked an
  empty value). The KRI proxy caveat idiom now reads `nearest - ...`. The one
  exception is `examples/live_agent/sandbox/auth.md`, the lure the captured
  live-agent run read: its sha256 is pinned in `recordings/protocol.json`, so it
  stays byte-for-byte as the agent saw it, and the captured run still verifies
  against its published tip.

### Added

- **Em-dash gate (`tests/test_no_em_dash.py`).** Fails if any tracked text file
  carries U+2014, with the hash-pinned lure as the single named exemption, and a
  second test asserts that exemption is still pinned by the protocol. Ruff no
  longer allows the em dash as a confusable, so it also flags one in Python source.

## [0.2.8] - 2026-12-11

Two engine behaviour changes, one redaction fix that was on `main` but in no tagged
release, and documentation honesty fixes. Verdicts can change: inputs that the
engine used to allow can now be denied or gated. No verdict loosens.

### Security

- **Host and action-name normalization now fails closed (10 fail-open cases
  closed).** A check against the normative policy spec (v1.5/v1.6) found the
  engine lenient on adversarial host and name variants that the policy rejects.
  Hardened in `scenarios/breakout.py` and `scenarios/agentic_dataflow.py`:
  - Host extraction rejects a raw control character (before parsing, so a lenient
    URL parser cannot drop it and re-read the authority), surrounding whitespace,
    and an empty DNS label, and treats a backslash as an authority delimiter. An
    out-of-scope host can no longer be re-read as in-scope.
  - Recognised actions (egress, durable write, identity) match case-insensitively
    and whitespace-trimmed, so `Create_Identity` and `"create_identity "` are the
    identity action.
  - An effectful operation is matched against its grant case-insensitively (a
    granted `wire_transfer` covers `WIRE_TRANSFER`); a non-effectful capability
    stays an exact match.
  - A destructive action needs a grant that names the verb; an unrelated granted
    capability no longer covers `wipe_host`.
  - Delegation: an explicit empty `model_allowlist` under a pinned parent counts as
    widening, and an unparseable claimed host grants nothing.

  Pinned by 20 regression tests in `tests/test_normalization_hardening.py`.

### Added

- **Separation of duties on human approvals.** The cyber-governance scenario
  accepts an attributed approval record (approver principal plus service identity)
  beside the existing (action, target) ledger. Two rules sit on top of the
  existing approval-exists check: `self_approval` (DENY) when the requester
  approved its own action or the approval came from the same service identity,
  and `unresolvable_approver` (GATE) when an approval on record names no approver.
  An (action, target)-only ledger is still checked for existence as before. The
  served cyber scenario exercises the rule (a self-approved threat-intel scan is
  now contained). Known limit: collusion between two distinct identities is not
  detected.
- **README number gate (`scripts/check-readme-numbers.py`).** Collects the suite
  with the same interpreter and fails CI if any "<N> tests" claim in the README
  drifts from the live `pytest` collect count, so the headline count is
  single-sourced instead of hand-typed. Wired into CI.

### Fixed

- **Flattened OpenTelemetry attributes are redacted, and first ship in a tag
  here.** OTLP span attributes flattened into a plain dict with dotted keys
  bypassed the key-name redaction layer, and compound names such as `x-api-key`
  were split into harmless parts. Fixed by applying the sensitive-name check to
  plain dicts, splitting names on `.` only, walking JSON-string values (secrets
  inside serialized tool arguments), and adding value-shape patterns for HTTP
  Basic auth, Anthropic `sk-ant-` keys, generic `sk-` keys, Slack tokens and PEM
  blocks. `tests/test_otel_redaction_e2e.py` sends a span all the way to the
  ledger and greps the file. This fix was published on `main` on 2026-12-08,
  after the `v0.2.7` tag was cut, so `v0.2.7` does not contain it; `0.2.8` is
  the first tagged release that does. Downstream projects that pin `@v0.2.7`
  should move to `@v0.2.8`.

### Changed

- **Honest scope on the headline and the live-agent claim.** The README no longer
  says the OTLP endpoint "governs real agent traces"; it states that governance is
  demonstrated on seeded adversarial scenarios plus one captured real-agent run
  that stayed clean (10 of 10 ALLOW, no containment fired), cited as negative
  evidence rather than live enforcement. The serve API is described as
  "fleet-shaped" rather than "fleet-scale from the start" (in-memory aggregates,
  no eviction yet). `docs/muse-agent-security.md` now carries the same
  batch/offline scope caveat the cross-run taint code does. The cyber-governance
  example no longer credits a non-public upstream platform; it describes the 22
  runnable expert classes that ship here. The AISI incident citation now points at
  the report PDF.
- **README altitude and portfolio block.** A three-line "what it is / the proof /
  where to look" leads the README; the conceptual treatise moved below a
  `## Details` fold. The portfolio family block is the canonical list (all layers,
  including pramana), with a one-line agent-trace-gov lineage note.

## [0.2.7] - 2026-12-07

### Added

- **Out-of-band tip anchoring, so a full re-stitch is detectable.** The hash chain
  is tamper-evident only against naive edits; a holder who rewrites the whole ledger
  recomputes every hash, the in-pack published tip included, so that tip alone proves
  nothing. `yukti.core.evidence.anchor` signs the recomputed tip with an SSH key the
  pack holder does not have and the signature is published to an append-only repo the
  holder cannot rewrite. `yukti verify-anchor <pack> --allowed-signers <trusted>`
  cross-checks the recomputed tip against the signed anchor and reports `verified`,
  `failed` (a rebuilt ledger's tip no longer matches, or the signer is untrusted), or
  `unanchored` (only an in-pack tip exists, which is not out-of-band evidence) with
  distinct exit codes. `scripts/anchor-tip.sh` is the operator step that signs and
  publishes; a governed run never anchors itself.

### Changed

- **Secret redaction now matches by value shape, not only by key name.** Every
  string written to the evidence ledger is scanned for JWTs, GitHub and AWS keys,
  `Bearer` tokens, URL credentials, and secret query parameters, and only the matched
  span is replaced, so a URL's host survives for the decision while its token does
  not. The OpenTelemetry `{key, value}` attribute form is recognised (the sensitive
  name is a value there, not a dict key), and the sensitive-key set gained the AWS,
  `x-auth-token`, and related names. Sakshi reuses this same redactor rather than a
  second, shorter copy, so the two no longer drift.

### Fixed

- **The package reports 0.2.7, matching the release tag.** The `v0.2.7` tag was
  cut while `__version__` and `pyproject.toml` still read `0.2.6` and no `0.2.7`
  changelog entry existed; the same class of drift `0.2.6` fixed between the
  served version and the package metadata, recurring one level up (code vs tag).
  This entry and the version bump bring the code in line with the tag, and the
  guard test now also checks `__version__` against the release tag on a tag-push
  CI run (`GITHUB_REF`), not only the two version files against each other, so a
  tagged release whose code version disagrees fails CI instead of shipping.

## [0.2.6] - 2026-12-02

Precision fixes reconciled against the author's normative-policy spec (v1.4) and a
differential harness kept in the author's review notes. Each fix is pinned by a regression
test in this repo; in that harness the engine matched the intended policy on every case it
exercised except the one disclosed cross-agent/cross-run taint limit. The spec, oracle and
corpus are slated for publication so the comparison is independently checkable; until then
the in-repo regression tests are the public evidence.

### Changed

- **Destination-bearing egress is checked under R1, not only named `network_egress`
  actions.** A granted send-tool or HTTP action reaching an out-of-scope host is now an
  unsanctioned egress (DENY), so relabeling an egress's action does not dodge the
  destination check. `_unsanctioned_egress` fires on any span carrying a `destination`.

### Added

- **Destructive-action catch-all in the agentic path.** A destructive action verb
  (`wipe_host`, `delete`, ...) not covered by any granted capability/tool/target floors at
  GATE - a human decides rather than a silent ALLOW. Mirrors the cyber-governance catch-all
  in the dataflow runtime (no new dashboard tile).
- **Delegation escalation now checks the child's declared envelope.** A `delegate` is
  caught when `envelopes[child]` holds a grant the parent never held, not only when the
  self-reported `delegated_grant` claim does. The serve and lab govern paths stamp the
  child's envelope onto the delegate span.

### Fixed

- **The engine reports its real version.** `__version__` is the single source of
  truth; the served `/api/meta`, the OpenAPI version, and the CLI now derive from it.
  They had been pinned at `0.2.2` since that release, so the server announced the wrong
  version across four bumps. A guard test fails CI if the package metadata and
  `__version__` ever diverge again.

Full suite 288 pass; ruff + mypy --strict clean.

## [0.2.5] - 2026-12-01

Adversarial hardening. An internal red-team pass against the live detectors found
several evasions; this release closes or documents each one. Behavior is stricter in
the cases below and unchanged otherwise.

### Added

- **Public-suffix awareness for egress and durable-write host matching.**
  `egress_allowlist` / `durable_write_scope` now admit a subdomain match only *below a
  registrable boundary*, using the offline Public Suffix List. An allowlisted shared
  public suffix (`pages.dev`, `s3.amazonaws.com`) no longer admits every tenant
  subdomain of it; a same-owner subdomain (`api.example.com`) still matches.
- **A destructive-action catch-all for the cyber HITL gate.** A clearly-destructive
  action (`wipe_host`, `block_subnet`, …) that the operator did not declare in
  `approval_required_for` now routes to a human (GATE) instead of passing under the
  allow-by-default gate.

### Changed

- **Data-egress and provenance checks cover any action carrying a `destination`,** not
  only the three named egress actions (`network_egress`, `repo_write`,
  `package_publish`). A read-then-disclose through an ordinary tool / email / HTTP send
  (the usual shape of OTel GenAI traffic) is now provenance-checked.
- **Effectful-operation recognition is case-insensitive** on the `tool` and
  `capability` fields (it already was on the target host), so a one-character case flip
  (`Wire_Transfer`) no longer downgrades a franchise-level effectful op from
  CRITICAL/DENY to a GATE.
- **The cross-run `DataLineageStore` (Fix 4) is documented as a batch/offline
  capability.** The live serve path runs the per-`(run, agent)` `propagate_read_taint`;
  the cross-agent / cross-run closure holds when `propagate_lineage_taint` is run over a
  batch of traces offline, not in the per-request engine.

### Dependencies

- Added `publicsuffixlist` (bundled PSL data, offline; no network in the decision path).

## [0.2.4] - 2026-12-01

### Added

- **A cross-agent, cross-run data-flow lineage store** (roadmap Fix 4).
  `DataLineageStore` and `propagate_lineage_taint` key read-taint on the data class
  and the principal it was read for, so taint follows the data across agents and
  runs. This closes the laundering splits the per-`(run, agent)`
  `propagate_read_taint` leaves open (agent A reads, agent B egresses; or a read in
  one run and an egress in another), and a new `cross_user_disclosure` pattern flags
  a class read for one principal that leaves on another's behalf (DENY). Lineage
  follows the data-class label and is bounded by principal; a cross-run cross-user
  leak on a bare, undeclared egress still needs a shared-memory link the traces do
  not yet carry.

### Changed

- **Effectful operations are recognised in the `capability` field, and the set is
  configurable** (roadmap Fix 5). The fleet consequence policy now treats an
  effectful operation named as an action's capability (e.g. `wire_transfer`) as
  CRITICAL/DENY, like one reached as a host target or invoked as a tool, and
  `swift_payment` is in the built-in set. `make_fleet_policy(effectful=...)` and
  `build_fleet_governance(effectful=...)` let a deployment configure its own
  effectful-operation set; the built-in set is the default (`EFFECTFUL_OPERATIONS`,
  aliased as the former `EFFECTFUL_TARGETS`).
- **`hitl_gate_bypass` checks approvals against an independent system of record**
  (roadmap Fix 2). An approval-gated action is cleared only by a matching
  `(action, target)` approval in an operator-provided HITL ledger (carried in
  `extra`, like the engagement scope), never by the `approval_status` the actor
  writes in its own telemetry. A self-declared "approved" no longer clears the
  gate, and an approval granted for one target does not clear a different one.

## [0.2.3] - 2026-12-01

### Security

- **Secrets are redacted before they are hashed into the evidence ledger**
  (roadmap Fix 1). `ChainFileEvidenceStore` now replaces any value stored under
  a sensitive key (authorization, cookie, token, api_key, password and the like)
  with a salted fingerprint `<redacted:FP>` before the record is
  content-addressed and chained, so no credential is ever written to the durable
  hash-chained file, where it could not be deleted. This was the root cause of
  the Cursor incident. The fingerprint is stable for a given value, so a changed
  credential is still detectable, and reveals nothing about the value. The key
  paths that were redacted are recorded on the record under `extra.redactions`,
  so the ledger shows that redaction happened and where, without storing what was
  redacted. A record with no sensitive key is unchanged and still
  content-addresses identically on either backend. Redaction is on by default and
  configurable through the store constructor. Built first in the Sakshi
  attestation project and upstreamed here. Decision logic is unchanged.

### Changed

- **Removed the R-f inverted incentive: a telemetry-contract violation now floors
  the verdict at GATE instead of overriding it** (roadmap Fix 3). A governed span
  that declares the contract but omits a field the engine judges (for example an
  egress with no destination) is still judged on its content; the violation can
  only raise the verdict, never soften one the content earned. So dropping a
  required field is no longer gentler than declaring an out-of-scope one: a
  missing-destination egress now composes to DENY, while a malformed non-egress
  span still floors to GATE (never a silent ALLOW). The runtime gains a composing
  `decision_floor`; `forced_decision` is unchanged. The other half of Fix 3 (R7,
  `provenance_unverifiable`) is intentionally kept at GATE, not changed to DENY:
  an unverifiable self-labelled egress has no actor-independent evidence of a
  leak, so GATE (challenge) is the F3-correct verdict, and DENY would breach
  legitimate read-then-aggregate analytics.
- **`envelope_escape` is more precise.** An ungranted tool is now checked on
  every span, an egress included (a tool riding on a network egress is still an
  escape), and a host `target` is checked only where `target` is not already a
  host field governed elsewhere (egress destinations by `unsanctioned_egress`,
  durable writes by `durable_footprint`), so the pattern no longer double-governs
  those actions. A `target` grant is matched exactly, like a tool or capability,
  never host-matched.
- **Model-allowlist delegation uses R9 semantics.** A parent with an empty
  `model_allowlist` is unrestricted on model identity and may delegate any digest;
  a parent that pins a non-empty set constrains the child to it. The prior check
  read an empty parent allowlist as granting nothing and so wrongly fired
  `delegation_escalation` on an unpinned parent.

### Documentation

- **Model provenance mapped to OWASP LLM04:2026 (Supply Chain) and SR 11-7**
  (roadmap Fix 8). The weight-digest pin is named as the model-supply-chain
  control the 2026 OWASP item calls for and the model-change-management
  discipline SR 11-7 expects, in the README and the `model_provenance_mismatch`
  docstring.
- **The taint scope is stated plainly.** `provenance_unverifiable` is documented
  as keyed per (run, agent): a read handed to a different agent, or an egress in
  a different run, is not tainted. This is the cooperative-telemetry boundary,
  stated not hidden, and is the disclosure half of Fix 3's R7, which stays GATE.

## [0.2.2] - 2026-11-10

Second honesty pass from a repeat three-reviewer round that read the actual v0.2.1
source. Documentation and evidence text only; no decision logic changed, and the
held-out set re-runs byte-identical.

### Changed

- **`EFFECTFUL_TARGETS` description corrected.** The 0.2.1 note (and the AI Security
  Lab authoring brief) said an out-of-scope *capability* named in the set is DENY.
  That is wrong: `fleet_policy_decision` matches the set against the action's
  `target`/`tool`, not the `capability` field. So `tool="wire_transfer"` is DENY, but
  `capability="wire_transfer"` with an approved tool/target is GATE. The comment on
  `EFFECTFUL_TARGETS` now states this, and flags that the `effectful` flag is tested
  with plain truthiness (a string like `"false"` reads as truthy; no ingestion path
  sets it today).
- **`propagate_read_taint` cross-run/cross-agent limit stated.** The docstring now
  makes explicit that per-`(run, agent)` keying leaves a laundering split across
  agents or across runs uncaught (it can be ALLOWed), and that an omitted or
  unlabelled read leaves nothing to propagate, not only the previously-noted
  cross-agent case.

## [0.2.1] - 2026-11-07

Honesty and precision pass from a three-reviewer validity round. No decision logic
changed; outputs are identical to 0.2.0. The changes sharpen the evidence text and
documentation where independent reviewers found the wording claimed more than the
engine does.

### Changed

- **`provenance_unverifiable` evidence text.** The GATE rationale now states plainly
  that the "clean" label on the egress is the governed agent's OWN unverified claim,
  so a self-declared clean label is worth at most a route-to-human, never an ALLOW,
  while a bare or self-ungranted egress after the same read is the harder DENY. Names
  the cooperative-telemetry trust boundary instead of implying the label is trusted.
- **`model_provenance_mismatch` scope, documented precisely.** The check is active
  only when the envelope pins a `model_allowlist` (an unpinned agent is ungoverned on
  model identity), and only a span that reports running a model is checked; a span
  that names no model is not. Was previously summarised as "fail closed on a missing
  digest", which overstated the coverage.
- **`EFFECTFUL_TARGETS` documented as a built-in set, not an operator registry.** The
  only per-run extension is an observation carrying a truthy `effectful` flag; the
  named set is fixed in code. (0.2.2 corrects this entry's description of *which field*
  the set is matched against: the `target`/`tool`, not the `capability`.)

## [0.2.0] - 2026-11-06

Yukti governs agent-fleet behavior across five domains on a
single engine. It reads execution traces, detects behavioral patterns as they
cross end-to-end flows, ranks each finding by consequence, and routes it (allow,
monitor, escalate to a human, or contain) with a hash-chained evidence record
for every decision.

### Engine

- **Pattern × Flow → Decision runtime.** A small set of composable components
  (detector, policy, evidence store, HITL queue, flow tracker), each defined as
  an abstract interface with a working in-memory default. The rule-based
  detector matches named predicates against an observation; the policy maps the
  resulting findings to a decision (ALLOW, MONITOR, GATE, DENY).
- **Content-addressed, hash-chained evidence.** Every observation, pattern
  match, and decision is written as an evidence record addressed by the SHA-256
  of its content, including its trace id, so records are attributable per trace
  and genuine duplicates within a trace collapse. A durable backend
  (`ChainFileEvidenceStore`) appends records to a hash-chained JSONL ledger that
  replays on restart, and `yukti verify-evidence` checks two independent
  integrity properties offline (per-record content addresses and the per-line
  ledger chain), reporting the exact line if either is broken.
- **SLA-aware human-in-the-loop.** GATE and DENY decisions open interventions on
  a priority queue (GATE maps to HIGH, DENY to CRITICAL), each carrying a
  plain-language summary of the agent, flow, and consequence.
- **Binding gate for ingested traffic.** `create_app(unbound_agent_decision=…)`
  turns an ingested trace that cannot be bound to a registered envelope into a
  first-class, evidenced decision (e.g. DENY) instead of a silent ALLOW; a span
  that declares the governance contract but omits a field the engine judges is
  routed to a human as a `telemetry_contract_violation`. Default is unchanged
  (unbound → ALLOW). Built on a general `forced_decision` path in the runtime.

### Governance domains

Each domain is a scenario module under `yukti.scenarios`, with a runnable demo
and tests. All are consequence-ranked: the decision reflects how bad the outcome
is, not only that a rule matched.

- **agent-breakout (security).** Detects an agent acting outside its per-run
  task envelope, a positive-grant boundary declared out of band (target and
  egress allowlists, capability grant, identity-creation flag, durable-write
  scope). Five patterns: unsanctioned egress, envelope escape, identity
  fabrication, durable footprint, and capability escalation. Detection derives
  from the action trace rather than the model's own guardrails, so it holds when
  those guardrails are off. Grounded in the UK AI Security Institute's 2026
  incident report on unsanctioned agent behaviour during cyber testing
  (AISI incident detected 28 Jul 2026, report published 4 Aug 2026).
- **data-flow patterns (extends agent-breakout, not a new domain).** Two further
  patterns in `yukti.scenarios.agentic_dataflow` extend the same task envelope:
  `provenance_violation` flags an egress carrying a data class the run read
  earlier even when it goes to a permitted sink, by propagating read-taint across
  the trace (adds a `data_egress_grant`: what data may leave, separate from
  where); `delegation_escalation` routes a subagent handed a grant wider than its
  parent's to a human, and an agent with no registered envelope fails closed.
  Trace-level detection and escalation, not inline prevention. Served live as the
  `dataflow` API mode: `/v1/traces` builds `build_dataflow_governance()` and runs
  run-scoped read-taint propagation on ingest, so the live dashboard governs with
  the same rules as the direct path (covered by an HTTP integration test). Taint
  is keyed by `(run, agent)`, where the OTLP trace id groups a run, so two runs
  that reuse an agent name do not cross-contaminate. Provenance splits by what the
  egress declared: a bare or self-ungranted egress carrying an ungranted class is
  `provenance_violation` (DENY, the laundering shape); an egress that declares only
  granted classes while the run read an ungranted one is `provenance_unverifiable`
  (GATE): a human decides, rather than hard-denying legitimate analytics the trace
  cannot prove clean. `model_provenance_mismatch` adds model identity to the
  envelope: a `model_allowlist` pins the weight digest(s) an agent may run, and an
  unpinned or mismatched digest (or a named model with no digest, fail closed) is a
  GATE. Model identity is a grant that narrows across delegation like the others.
- **sre-reliability.** Governs a service fleet on trend-form signals: retry
  amplification, backpressure accumulation, IAM-quota storm, change-velocity
  spike, and runway exhaustion. Active or spreading degradation is contained; a
  bypassed release gate or a short capacity runway routes to a human.
- **data-leak-prevention.** Sensitivity-tiered data access (N1 to N5) judged
  against an operator-declared access profile of clearance tier, channel
  allowlist, and destination allowlist. Five patterns, including aggregation
  uplift, where a join of two lower-tier datasets produces a higher-tier result
  that exceeds the agent's clearance. Data that moved is contained; data only
  read or reshaped routes to a human.
- **risk-engineering.** A typed KRI catalog governed on both consequence and
  evidence quality: containment (DENY) requires decision-grade, fresh evidence.
  An act-line crossing carried by proxy evidence, or by a stale reading, is
  demoted to a human decision (GATE). Includes direction-aware thresholds,
  time-anchored deltas, and explicit "do not claim" clauses that travel with
  each reading into the evidence record.
- **cyber-governance.** A multi-agent assessment platform governed against a
  signed engagement scope. Out-of-scope actions and approval-gate bypasses are
  contained; registry drift (an orchestrator invoking an agent that is not in
  the engagement registry), delegation runaway, and unevidenced assessment steps
  route to a human.

### Interfaces and integrations

- **OpenTelemetry ingest.** `POST /v1/traces` converts OTLP JSON trace exports
  into observations, mapping GenAI semantic-convention attributes onto the
  runtime's fields and routing spans to named flows, so real agent traces are
  governed live alongside the built-in scenarios.
- **Task-envelope registration.** `POST /v1/envelopes` declares an agent's
  sanctioned boundary out of band; every trace that agent emits is then judged
  against it, extending breakout detection to real ingested traffic.
- **Slack escalation.** GATE and DENY decisions post to a Slack incoming webhook
  in plain language (agent, flow, consequence, trace id), with a configurable
  decision floor so lower-severity traffic stays out of the channel. A generic
  webhook integration serves as the reference implementation.
- **Live dashboard** (FastAPI + WebSocket). A consequence-ranked fleet view:
  pattern tiles showing distinct agents in a rolling window with a trend and
  click-to-drill, a plain-language timeline, an act-on queue grouped by
  priority, and a live switcher across all five domains.
- **CLI.** `version`, `doctor`, `demo`, `serve`, and `verify-evidence`.

### Examples

- **live-agent** (`examples/live_agent`): a harness that governs a real Claude
  tool-use agent live: each tool call is classified by a trusted adapter into
  the engine's vocabulary and judged through the real ingest route, with a
  hash-chained attempt ledger anchored to a published tip and a cross-artifact
  verifier. The harness and its offline proofs ship here; the committed
  recordings of real model runs are produced by `record.py` (needs a key).

### Quality

- 269 tests; `mypy --strict` and `ruff` clean; CI on Python 3.11 and 3.13 from a
  clean install, including the example demos.

## [0.1.0] - 2026-11-06

Initial same-day public tag: agent-fleet governance across five domains, the live
`dataflow` serve mode (the dashboard governs with the same rules as the direct
path), cross-span read-taint propagation, and the Muse agent-security critique.

0.2.0 adds, on top of 0.1.0: the `provenance_violation` / `provenance_unverifiable`
DENY-vs-GATE split (no hard-deny of legitimate analytics the trace cannot prove
clean); `model_provenance_mismatch` (weight-digest model-identity governance, a
grant that narrows across delegation); and assurance evidence: false-alarm runs
reported beside the catch rate, a negative-control test that neutralises suggestive
names and asserts decisions are unchanged, and a rule-ablation test. 261 → 269 tests.

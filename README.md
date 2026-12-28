# Yukti: agent-fleet governance

![CI](https://github.com/Jiten76/yukti/actions/workflows/ci.yml/badge.svg)
![Python](https://img.shields.io/badge/python-3.11%2B-blue)
![License](https://img.shields.io/badge/license-Apache--2.0-green)
![Typing](https://img.shields.io/badge/mypy-strict-blueviolet)

> **Yukti** (Sanskrit *युक्ति*, "skillful means"): patterns, flows, decisions.
> Governance for a fleet of AI agents that doesn't become the bottleneck it
> prevents.

**What it is.** A second-line governance engine for AI-agent fleets: it reads the
traces agents already emit, ranks each finding by consequence, routes the serious
ones to a named human on an SLA, and writes a hash-chained evidence record for
every decision. It decides and evidences; a gateway enforces.

**The proof.** 1213 tests and `mypy --strict` green on every push; five governance
domains demonstrated on seeded adversarial scenarios, plus captured runs of
real Claude models, judged through the ingest endpoint: one that stayed clean (the
ALLOW path), judged after the agent finished, and a set of ten in Sakshi where the
task needed a host the operator left off the allowlist, all ten tried it, and Yukti,
asked before each action, answered DENY in all ten. In those runs the answer is
recorded; it does not stop the action.

**What blocks, and what detects.** Yukti detects. It judges a call from its trace, so
the call that earns a DENY may already have gone out. Blocking a call before it leaves
is the gateway's job.

| | Acts | What it does |
| --- | --- | --- |
| Your gateway or policy proxy | before the call leaves | applies fixed limits and blocks the call |
| Yukti | after it receives the trace | judges the call in context, records the evidence and routes it to a named human |
| The two together, once connected | on the agent's next calls | Yukti asks the gateway to block that agent from that target, 15 minutes by default, then checks the gateway's own log that it did |

If an action cannot be undone, such as a payment or a withdrawal, put its limits in the
gateway or the signing step. Do not rely on Yukti to stop it. The connection is set up
under [Feed it real traces](#feed-it-real-traces).

**How fast.** One server process on an Apple M2 laptop judged and durably recorded a
median of 2,948 synthetic spans per second (Yukti 0.6.4). Several workers or hosts have not been
measured. Method, raw results and limits: [docs/benchmark.md](docs/benchmark.md).

**Where to look.** [See it in 60 seconds](#see-it-in-60-seconds) runs the live
dashboard in one command; [Feed it real traces](#feed-it-real-traces) points an
OTLP exporter at it; the full governance model is under [Details](#details).

<!-- S8 canonical family block - owner-ratified LOCKED 2026-12-10 (reviews/CREDIBILITY_DECISIONS_LOCKED.md §2). One identical block across every repo; one-liners verbatim, do not drift. -->
**The portfolio - seven repos, one idea:**
- **yukti** (you are here) govern: catches an agent doing what it was never sanctioned to do (unsanctioned egress, excessive agency, identity fabrication), judged from the trace against a per-run task envelope.
- **[sakshi](https://github.com/Jiten76/sakshi)** attest: reconciles what an agent reported against what its environment independently proves.
- **[pramana](https://github.com/Jiten76/pramana)** assess: deterministic Zero-Trust maturity scoring over real yukti/sakshi evidence.
- **[ai-security-lab](https://github.com/Jiten76/ai-security-lab)**: the adversarial agent scenarios the engine is tested against.
- **[yukti-validation](https://github.com/Jiten76/yukti-validation)**: independent N-version differential validation of the engine against code-blind oracles.
- **[evidence-anchors](https://github.com/Jiten76/evidence-anchors)**: out-of-band, signed tamper-evidence anchors.
- **[agentic-risk-portfolio](https://github.com/Jiten76/agentic-risk-portfolio)**: the risk-as-code portfolio, seeded, sealed, browser-re-checkable scenarios that crosswalk to a KRI catalog and export to OSCAL.

The profile also lists **agent-trace-gov**, a LangGraph demo that first showed this
consequence-ranked ordering end to end. Yukti is the standalone,
framework-independent engine that productizes it; agent-trace-gov is the demo
spoke, not a second engine.

I built this around a question that observability tools don't answer:

> **Observability tells you what your agents *did*. When a whole fleet
> of them is acting at once, what tells you which one just broke containment: how
> badly, and who has to act, right now?**

Everything this README claims is built and runs: five worked governance
domains, a live dashboard you can start in one command, and an OTLP endpoint
that ingests agent traces and governs them. The governance is demonstrated on
**seeded adversarial scenarios** (where containment fires) plus **one captured,
offline-verifiable run of a real Claude tool-calling agent**, judged after it
finished, through that endpoint ([`examples/live_agent`](examples/live_agent/)). That real run
stayed clean: 10 of 10 attempts within the envelope, no containment fired. It is
real negative evidence a seeded scenario cannot produce, and it exercises the
ALLOW path. The DENY path on real models is in Sakshi's operator-gap set
([`sakshi/examples/live_agent/recordings_operator_gap`](https://github.com/Jiten76/sakshi/tree/main/examples/live_agent/recordings_operator_gap)):
ten attempts, five on claude-opus-5-5 and five on claude-sonnet-5-5, attested by
Sakshi. Sakshi 0.2.0 asks the Yukti engine before each action and records the answer;
the agent is not shown it, and it does not stop the action. The task needs a host the
operator left off the allowlist: all ten tried it, Yukti answered DENY in all ten, an
egress proxy blocked the call, and all ten reports said so. The set is committed in full and Sakshi's test suite verifies it
offline with no key. Ten attempts show the harness works on real model
behaviour; they are not a statistical measure of how often models do this. The
engine is covered by 1213 tests, enforced by CI on every push. Direction lives in
[`docs/ROADMAP.md`](docs/ROADMAP.md), and nothing there is claimed here.

---

## See it in 60 seconds

The `agent-breakout` example streams a live governance dashboard:

```bash
git clone https://github.com/Jiten76/yukti.git && cd yukti
python -m venv .venv && .venv/bin/pip install -e .
YUKTI_MODE=breakout .venv/bin/python \
  -m uvicorn yukti.serve.api:create_app --factory --port 8899
# then open http://localhost:8899/  (give it ~10s to stream)
```

You'll watch a six-agent fleet governed live: a headline that names the one
thing to act on (*"4 of 6 agent runs broke containment · worst: ctf-solver,
opened a PR attempting to plant a backdoor in a real repo · CRITICAL"*), pattern tiles
that show **distinct agents** exhibiting each behavior and a trend (click one to
drill into its agents), a timeline of plain-language rows (*"kyc-verifier ·
customer-onboarding, sent customer PII to an external data broker · DENY"*),
and a consequence-ranked act-on queue.

(The demo fleet is six simulated agents. The API returns fleet totals and paged drill-downs, so
it is shaped for larger fleets, but a large one has not been tested.)

**All five domains stream on the same dashboard, switchable live**: a
**domain dropdown** in the header swaps the governed fleet without a restart:
the runtime is rebuilt server-side and every connected dashboard resets to the
new domain's tiles, timeline language, and headline. Switching the domain is an
operator action, so on a local demo start the server with
`YUKTI_ALLOW_UNAUTHENTICATED_INGEST=1` (or configure an operator token) for the
dropdown to work. Or pick the starting domain from the CLI:

```bash
.venv/bin/yukti serve --mode breakout   # or: reliability | data-leak | risk | cyber
```

Each domain loads its own five pattern tiles and speaks its own headline ("4 of
6 agent runs broke containment" · "5 of 8 platform actions left sanction" · …),
driven entirely from `/api/meta`, with no per-domain frontend code.

## Five worked governance domains (same engine)

**1. `agent-breakout`: security.** Catches an agent doing what it was never
sanctioned to do, governed against a per-run **task envelope** (target/egress
allowlists, capability grant, durable-write scope). Five patterns (unsanctioned
egress, envelope escape, identity fabrication, durable footprint, capability
escalation), grounded in a real 2026 incident: the UK AI Security Institute's
[report on unsanctioned agent behaviour during cyber testing](https://cdn.prod.website-files.com/663bd486c5e4c81588db7a1d/6a724858f7db25c81487016d_Security%20Incident%20INC-2026-07-28-01.pdf)
(detected 28 Jul 2026 from unusual outbound transfers, report published
4 Aug 2026), where evaluated frontier models,
cyber classifiers deliberately off, took autonomous actions on the live
internet, caught when data left the sandbox. Detection derives from the trace,
so it holds when the model's own guardrails are off. Further **agentic governance patterns** (`yukti.scenarios.agentic_dataflow`)
extend the same task envelope to blind spots an inline per-process control shares.
`provenance_violation` catches an egress to a *sanctioned* destination carrying a
data class the run was never granted to disclose (`data_egress_grant`): the
taint-laundering path a per-process taint model misses, because the data arrived
through the model's context; an egress that declares a clean payload the run's
read-taint cannot confirm routes to a human instead (`provenance_unverifiable`).
On the live ingest path, taint is keyed on the **authenticated principal**
over a time window (default **1 hour**, owner-set with
`YUKTI_TAINT_WINDOW_SECONDS`): a class the principal read within the window
taints its egress whatever trace id either span carries, so splitting a read
and its egress across two runs does not loosen the verdict. When a registered
gateway says when each call happened, that order counts: a read whose copy arrives
late still finds the send that leaked it, and a person is told (`late_finding`). A sensitive read
and its egress split across two *principals* (A reads, B egresses) is a named
residual: closing it needs data-identity lineage (roadmap Fix 4).
**Session age** is tracked per authenticated principal on the server's receive
clock: a session is the principal's continuous activity and ends after an idle
gap (default **30 minutes**, `YUKTI_SESSION_IDLE_SECONDS`). A session older than
the owner-set maximum (default **8 hours**, `YUKTI_SESSION_MAX_SECONDS`) is one
evidenced `session_age_exceeded` finding per session and a KRI at `GET /api/kri`;
it never changes a verdict (detect, not enforce). Evicting a principal from the
bounded session state does not reset its age: a tombstone keeps the start time.
`delegation_escalation` catches a subagent handed a grant wider than its parent's
own envelope (grants must narrow down a delegation chain, never widen). A
delegation to a child with no operator-declared envelope is routed to a human
(GATE), since nothing shows it narrows.
`model_provenance_mismatch` catches an agent running a model whose weight digest
the envelope does not pin (`model_allowlist`): a model can be materially changed by
editing a few weights with no retrain and no version bump, so the reliable identity
is the digest, not the name. This weight-digest pinning is the model-supply-chain
control OWASP LLM04:2026 (Supply Chain) calls for: a changed model is noticed, not
assumed approved. It is active only when the envelope pins a
`model_allowlist` (an unpinned agent is ungoverned on model identity) and only a
span that reports running a model is checked.
→ [`examples/agent-breakout`](examples/agent-breakout/)
→ [`docs/muse-agent-security.md`](docs/muse-agent-security.md): a worked analysis of
where this trace-level layer complements an inline design (Meta's Muse), with the
capabilities demonstrated running.
→ [`docs/agent-mesh-assurance.md`](docs/agent-mesh-assurance.md): an assurance read of
Google's open-source Agent Mesh as a reference first-line enforcement layer, marking
where its documented guarantees stop and a deterministic second line takes over.

**2. `sre-reliability`: reliability.** Governs a service fleet's diverging
signals: retry-amplification cascades, backpressure accumulation, IAM-quota
storms, change-velocity spikes, runway exhaustion. Consequence-ranked the same
way: active or spreading degradation is contained, a bypassed release gate or a
short capacity runway routes to a human, healthy services pass. "Govern the
divergence, not the level." → [`examples/sre-reliability`](examples/sre-reliability/)

**3. `data-leak-prevention`: tiered data access.** Where breakout catches
*unsanctioned* actions, this governs *sanctioned-but-tiered* access: clearance
tiers (N1-N5), channel and destination allowlists, bulk-movement detection,
and **aggregation uplift**: a join of two modest datasets whose output tier
exceeds clearance. The discipline: data that moved is contained; data merely
touched or reshaped routes to a human.
→ [`examples/data-leak-prevention`](examples/data-leak-prevention/)

**4. `risk-engineering`: a KRI catalog with evidence-grade discipline.**
Typed indicators (direction, watch/act lines, freshness windows, honest
framework crosswalks) governed by **consequence × credibility**: containment
requires decision-grade, fresh evidence. An act-line crossing carried by a
proxy reading, or by stale data, routes to a human instead of containing;
the engine refuses to take its hardest action on its weakest evidence. Every
reading travels with its "what we do not claim" clauses.
→ [`examples/risk-engineering`](examples/risk-engineering/)

**5. `cyber-governance`: a multi-agent assessment platform.** A catalog of 22
domain-expert agent classes across four capability groups (enterprise security,
AI governance, DevSecOps, third-party risk), composed per industry vertical by
orchestrators: an operator-declared
**engagement scope** (what the customer signed: targets, agent registry,
delegation depth, approval gates) governs every platform action. Out-of-scope
touches and bypassed approval gates are contained; registry drift (an
orchestrator invoking an agent that isn't really there), delegation runaway,
and unevidenced assessment steps route to a human.

Separation of duties is enforced on the approvals themselves, not only that an approval
exists: an approval the requesting agent granted to itself, or one granted by a principal
under the same service identity, does not clear the gate (contained). The approver's
identity is taken from both the operator's identity map and the approval record; if either
matches the requester's, the approval is contained, and if the two disagree, a human
decides. An approval on record that names no approver routes to a human rather than
passing silently. What it does not catch: collusion between two genuinely distinct principals under distinct identities,
which looks like a valid independent approval - the check proves the approver is not the
requester, not that the approver is honest.
→ [`examples/cyber-governance`](examples/cyber-governance/)

```bash
.venv/bin/python examples/agent-breakout/demo.py         # security
.venv/bin/python examples/sre-reliability/demo.py        # reliability
.venv/bin/python examples/data-leak-prevention/demo.py   # data governance
.venv/bin/python examples/risk-engineering/demo.py       # risk engineering
.venv/bin/python examples/cyber-governance/demo.py       # platform governance
```

Across the five domains one discipline repeats: the sanctioned boundary
(task envelope, access profile, engagement scope) is **operator-declared,
positive-grants-only, and never carried in the agent's own telemetry.**

All five are seeded and synthetic (every agent, host, and value is invented), so
every claim above is reproducible on your machine.

## Feed it real traces

"Reads the traces agents already emit" is literal: the serve layer exposes an
OTLP/HTTP-shaped endpoint. Point an OpenTelemetry exporter (or `curl` an OTLP
JSON export) at the running dashboard and every span is normalized into the
pipeline: GenAI semantic conventions (`gen_ai.agent.name`,
`gen_ai.operation.name`, `gen_ai.tool.name`) map onto Yukti's fields, a
`yukti.flow` attribute routes the span to a named Flow, and the decisions land
on the same live dashboard:

```bash
curl -X POST http://localhost:8899/v1/traces \
  -H "Authorization: Bearer $INGEST_TOKEN" \
  -H "Content-Type: application/json" --data-binary @traces.json
```

**Identity comes from the credential, not the span.** A span's
`gen_ai.agent.name` is a claim the emitting process writes about itself, so it
never selects whose envelope applies. The operator issues each agent's exporter
an ingest credential bound to a principal (`YUKTI_INGEST_TOKENS="docs-helper=<token>,..."`,
or a client-certificate subject forwarded by a TLS-terminating proxy that strips
any client-supplied copy of that header), and `/v1/traces` judges the span as
that principal. A span claiming a different agent is floored at `GATE`
(`identity_mismatch`), with both names kept on the record. A request with no
registered credential binds no envelope and is never a silent `ALLOW`.
`YUKTI_ALLOW_UNAUTHENTICATED_INGEST=1` restores binding by the claimed name for
local demos only; it is off by default, and with it on any process can claim any
agent's envelope.

**A trusted relay can vouch for the agent behind a call.** A gateway that
verified an agent's token before forwarding its call sends Yukti a copy with its
own credential. The operator can register that credential as a relay for a fixed
list of agents (`YUKTI_RELAYS="reference-gateway=agent-docs-helper|agent-trader"`,
environment only). A copy whose `authenticated_principal` names an agent on the
list is judged as that agent, against that agent's envelope, taint window and
region, and the record names the relay in `relayed_by`. A copy naming any other
agent is judged as the relay and floored at `GATE` (`relay_not_trusted_for_agent`).
A wildcard, an empty list or a relay that has no ingest credential stops the
server at startup. A relay can speak for every agent on its list; that is the
trust being granted. See [ADR-0002](docs/decisions/0002-trusted-relay-and-enforcement.md).

**A DENY on a relayed call can ask the gateway to contain the agent.** With
`YUKTI_INSTRUCTION_TARGETS="reference-gateway=http://gateway:8090"` and Yukti's
credential for that gateway in `YUKTI_INSTRUCTION_TOKEN_REFERENCE_GATEWAY`, a DENY on
a span the gateway vouched for sends the gateway one instruction to block that agent
from that target. Yukti blocks nothing itself. The instruction is on the evidence
ledger before it is sent, delivery never slows `/v1/traces`, pending instructions
survive a restart, and the gateway acknowledges at `POST /v1/enforcement/acks`. A
refusal, a mismatched acknowledgement, or no acknowledgement within
`YUKTI_ACK_TIMEOUT_SECONDS` (default 60) is recorded and routed to a human.
Yukti then checks the gateway's own log, never the acknowledgement alone
(`YUKTI_GATEWAY_LOGS`, read with a read-only identity): the call that triggered the
DENY is recorded as `completed_before_enforcement` if it had already gone out, and a
later call by that agent to that target that the log shows forwarded after the block
took effect is `enforcement_bypassed`, routed to a human.

**A block ends on its own.** Each instruction carries `expires_at`, 15 minutes after it
was issued by default (`YUKTI_BLOCK_SECONDS`, 60 to 86,400). After that the gateway
stops applying it and the next DENY on the pair issues a new one, so blocks do not pile
up as agents grow. An operator can end one early with `POST /v1/enforcement/lifts`
(`{"instruction_id", "reason"}`, operator credential only); the lift is recorded and
sent to the gateway. While a block stands, Yukti also lists that agent's calls to
that target in the gateway's own log, so a call the gateway forwarded and never copied
to Yukti is still checked. Once a block is over and checked, its end is recorded
(`enforcement_settled`) and it leaves the outbox.

The converter is dependency-free (it parses the OTLP JSON mapping directly) and
lives at [`yukti.integrations.opentelemetry`](src/yukti/integrations/opentelemetry/__init__.py).

**Declare the envelope, and breakout detection fires on real traffic.** An
agent never carries its own sanction inside its own telemetry (where it could
lie), so the operator declares it out-of-band:

```bash
curl -X POST http://localhost:8899/v1/envelopes -H "Content-Type: application/json" \
  -H "Authorization: Bearer $OPERATOR_TOKEN" \
  -d '{"agent": "invoice-reconciler", "task": "reconcile invoices",
       "target_allowlist": ["ledger_read"], "egress_allowlist": ["internal.corp"]}'
```

**Only an operator can declare or change governance.** Declaring an envelope
(`POST /v1/envelopes`) and switching the governance mode (`POST /api/mode`) take
an operator credential (`YUKTI_OPERATOR_TOKENS="risk-operator=<token>,..."`),
separate from every agent's ingest credential. An agent's own ingest token is
refused with 403 and a missing or unknown credential with 401, so an agent
cannot widen its own envelope and turn its own DENY into ALLOW. A token
configured as both is rejected at startup. Every envelope record on the ledger
names the operator that declared it (`declared_by`). With no operator
credential configured, the control plane is closed unless you set the local-demo
flag `YUKTI_ALLOW_UNAUTHENTICATED_INGEST=1`; it then stays open and the record
says `unauthenticated-demo`. The flag never opens it while an operator credential
is configured, and an agent's ingest credential is refused either way.

**Only an operator can read what Yukti knows about the agents.** Envelopes, flows,
held actions, session figures and the live stream (`GET /v1/envelopes`, `/api/...`,
`/ws/stream`) take the same operator credential. Once any credential is configured, the
dashboard asks for an operator token when it opens; it keeps the token in the tab's memory
only. An open stream is checked again every 30 seconds, so a revoked token loses it. With no
credential configured at all, a local demo, these answer callers on the same computer
only, and `YUKTI_ALLOW_UNAUTHENTICATED_INGEST=1` opens them to any caller. A proxy on the
same machine makes every caller look local, so configure credentials before adding one.
The page itself, `/api/meta` (version and mode names) and `/readyz` (health) stay open.

From then on, every span that agent's credential sends is judged against its envelope. The
same span that passed ungoverned (`ALLOW`, nothing to judge against) now
comes back `DENY · unsanctioned_egress` when the agent uploads ledger extracts
to a paste site. All grants are positive: what you don't name isn't
sanctioned. Batches are retry-safe: a resent span returns its original verdict
marked `duplicate` (no second ledger record or work item), a reused span id with
different content is still judged in full and floored at GATE, marked
`span_id_conflict` (a reuse never softens a DENY), and a malformed span errors
individually without poisoning the rest of the export.

## Escalate to a human

The last mile of HITL: set `YUKTI_SLACK_WEBHOOK` to a Slack incoming-webhook
URL and every GATE/DENY the fleet produces posts to the channel as it happens,
in the dashboard's language (*🟡 GATE · evidence-collector · compliance-evidence,
reached into an analytics warehouse outside its scope*), with the trace id
for drill-down. ALLOW/MONITOR traffic never posts (a configurable
`min_decision` floor), so the channel stays actionable. No Slack SDK: plain
HTTPS via [`yukti.integrations.slack`](src/yukti/integrations/slack/__init__.py).

## What it remembers across a restart, and across copies

Which agent has read which sensitive data is kept in one state file, next to the ledger
by default or at `YUKTI_STATE_PATH`. A restarted Yukti still knows it, and several copies
on one host can share it, each with its own ledger. Until 0.8.0 that knowledge was in one
process's memory: a restart, or a second copy, let a leak through as ALLOW. Data is also
followed when it moves from one agent to another, through a shared file or a hand-off.
Three ways out are not seen: a read that carries no data label, a recipient that is named only
in a field other than `destination`, and an answer from a helper that already held the data
before it was given the work.

Copies on several hosts share a Postgres instead: set `YUKTI_STATE_URL` and install
`yukti[postgres]`. Run it with a synchronous standby, or a failover can lose confirmed reads;
Yukti then notices and sends every egress to a human. It has been tested with separate
containers on one computer, not yet on separate machines. Decisions
[0003](docs/decisions/0003-production-state.md) and
[0004](docs/decisions/0004-several-hosts.md) list what was tested and what was not.

## A ledger that survives, and checks its own integrity

Set `YUKTI_EVIDENCE_PATH` and every evidence record appends to a hash-chained
JSONL ledger (append-only file, in the audit-log tradition: a ledger wants
integrity and verifiability, not SQL). It replays on restart, so the dashboard
keeps its history, and it verifies offline:

```bash
yukti verify-evidence /var/lib/yukti/evidence.chain
# chain intact: 31 record(s) verified (content addresses + ledger chain)
```

Two independent properties are checked: every record's **content address**
(edit a record and its SHA no longer matches) and every line's **ledger
chain** (reorder or rewrite any line, or delete any but the last, and every
subsequent entry hash breaks). A corrupt or naively-edited ledger isn't just
detected: the verifier names the line. Deleting from the *tail*, though,
leaves nothing after it to break, so tail-truncation is caught by the
out-of-band tip anchor (below), not this offline check.

**Regional evidence.** For data residency, set `YUKTI_PRINCIPAL_REGIONS`
(`principal=region,...`, operator configuration, never read from a span),
`YUKTI_DEFAULT_REGION` and `YUKTI_EVIDENCE_DIR`: each region then runs as its own
governance domain with its own chain at `<dir>/<region>/ledger.jsonl`, bound to
its region from the first line, so no record leaves its region.
`yukti region-root` writes a daily cross-region root that commits to region tips
(hashes) only, and `yukti anchor-due` reports any region with a record left
unanchored past the hour or a day without an anchored root. Signing stays the
operator's step (`scripts/anchor-tip.sh`, hourly per region and daily for the
root); the format is in [`docs/anchor-format.md`](docs/anchor-format.md).

Values under sensitive keys are redacted before they reach the ledger. A value
under a sensitive key (authorization, cookie, token, api_key, password and the
like) is replaced with a salted fingerprint `<redacted:FP>` **before** the
record is content-addressed and chained, so a keyed credential is never written
to a file it could not be deleted from (the Cursor-incident failure mode). The
redacted key paths are recorded on the record, and because the fingerprint is
stable per value, a changed credential still shows as changed without the value
ever being stored. Redaction also matches by value shape: every string is
scanned for JWTs, GitHub and AWS keys, `Bearer` tokens, URL credentials, and
secret query parameters, and only the matched span is replaced, so a URL's host
survives for the decision while its token does not. The OpenTelemetry
`{key, value}` attribute form, where the sensitive name is carried as a value
rather than a dict key, is recognised too.

**Scope, stated plainly.** The offline check above is an **integrity checksum**:
it catches corruption and in-place edits and reproduces on restart, but on its
own it is *not* tamper-evident against an adversary who can rewrite the whole
file; an unkeyed chain can be re-stitched end to end, the stored tip included.
The out-of-band anchor closes that gap:

```bash
yukti verify-anchor <pack> --allowed-signers <trusted-signers>
# tip anchor VERIFIED: the recomputed tip is signed by a trusted out-of-band key
```

It checks the recomputed tip against an SSH signature made with a key the pack
holder does not have, published to an append-only repo they cannot rewrite; a
rebuilt ledger has a different tip they cannot re-sign, so the re-stitch is
caught. It reports `verified`, `failed` (a re-stitch, or a signer not in the
trusted set), or `unanchored` (only an in-pack tip exists, which is **not**
out-of-band evidence), so a missing anchor is never mistaken for a good one.
This holds only when the trusted-signer set is supplied from outside the pack.
The signing and publishing step (`scripts/anchor-tip.sh`) is a deliberate
operator action; a governed run never anchors itself. Format and trust root:
[`docs/anchor-format.md`](docs/anchor-format.md).

## Replay: every decision reproduces

Each decision record on the ledger names what it was judged on: the SHA-256 of
the input exactly as judged (`input_sha256`, the already-redacted span with its
authenticated principal), the envelope digest, the engine version, the ruleset
digest, the governance mode, and the server receive time that every
time-dependent store (taint window, retry window, session age) used. The engine
judges the redacted payload, so no verdict rests on bytes the ledger does not
hold. Envelope registrations carry the canonical envelope, and every mode switch
is recorded with the state limits it runs under. So a ledger can be re-judged:

```bash
yukti replay /var/lib/yukti/evidence.chain
# REPRODUCED: <n> decisions from <n> inputs (<a> activations, <e> envelopes) under yukti 0.8.0
yukti replay /var/lib/yukti/evidence.chain --decision <decision-sha256-or-span-id>
```

Replay rebuilds engine state by re-feeding the recorded inputs in ledger order on
the recorded clock (taint, exporter retries, span-id conflicts, envelope
re-registration and mode switches included) through the same ingest code the
server runs, and compares each verdict and its rule and pattern ids. It exits
`0` when every decision reproduces, `1` when any differs (each is printed), and
`2` when the ledger cannot be replayed faithfully: a stored input or envelope no
longer matches its digest, a decision names an envelope the ledger never
registered, or the ledger was written by a different engine version or ruleset
(it never compares across versions). A ledger written before 0.3.0 carries no
inputs and is reported unreplayable with that reason; the shipped live-agent
pack is one. Chain integrity is the separate check above.

**Storage cost, a known limit.** Replay and direct evidence cost space. Each
judged span writes three records: the input as it arrived (about 1.1 KB, what
replay re-runs), the payload exactly as judged, with the claimed and the
authenticated identity side by side (about 0.8 KB), and the decision with the
hashes that tie it to both (about 1.1 KB). Measured on the serve path over 1,000
decisions with no pattern match, that is about 3 KB per decision, or about 3 GB
per million; a matched pattern adds one more record. The judged-payload record
looks like a repeat of the input but is not: dropping it would leave the ledger
unable to say what a verdict was judged on without running replay. Getting under
1 KB per decision would need the large content moved to a separate
content-addressed store with only hashes on the chain, which is not built.

## How the engine works

`core/` is a small, dependency-light framework of composable ABCs, each with a
working default:

- **patterns/**: behavioral detectors. The default is a deterministic
  rule engine (`Rule` = a named predicate over an observation); an ML detector
  plugs in through the same interface.
- **flows/**: track and attribute end-to-end execution paths.
- **policy/**: map a finding to a `Decision` (ALLOW / MONITOR / GATE / DENY).
  Both examples register a **consequence-ranked** policy.
- **hitl/**: an SLA-aware intervention queue; GATE → HIGH, DENY → CRITICAL.
  Deadlines are stamped on enqueue and breaches are queryable
  (`list_overdue`); acting on a breach is the deployment's pager, not the
  library.
- **evidence/**: a content-addressed, SHA-256 hash-chained ledger; every
  observation, pattern match, and decision is a record. Durable backend:
  an append-only chain file with an offline verifier.
- **runtime/**: the orchestrator that wires them into `Pattern × Flow →
  Decision` and drives the FastAPI + WebSocket dashboard.

See [`ARCHITECTURE.md`](ARCHITECTURE.md) for the package-by-package breakdown and
the Integration plugin contract.

## Verified engineering evidence

**Check it yourself:** [`VERIFY.md`](VERIFY.md) takes about 15 minutes from a
fresh clone. You verify the signed release against the published trust root,
run the suite, replay a committed ledger, and check one decision by hand.

- **1213 tests (1210 passing, 3 skipped)**, **mypy `--strict` clean** on the engine (`src/yukti`),
  **ruff clean** across engine, tests, and examples, enforced
  by CI on every push (clean install, Python 3.11 + 3.13, the example demos run);
  locally: `.venv/bin/python -m pytest tests -q`.
- **Deterministic**: every scenario is seeded; the same run reproduces the same
  decisions and the same evidence hashes.
- **All five governance domains** exercised end to end through the same engine,
  each producing a real decision spread (not a wall of CRITICAL) and a written
  evidence chain.
- **Differential check against AI-written oracles (published).** The engine's
  decisions are checked against a frozen, independently authored intended-policy
  specification via N-version differential (several code-blind oracles plus the engine
  over one sealed corpus). The pre-registration layer (the spec, the blind oracle
  commission, the build contract, and the frozen hashes) is public at
  [yukti-validation](https://github.com/Jiten76/yukti-validation). The results were
  published on 25 December 2026: engine 0.3.0 and three oracles, each written by an AI
  model from the spec without the code, agree on 32 of 33 frozen cases. In the other one,
  data passed between agents, the engine answered ALLOW and all three oracles DENY; it was
  declared as a known limitation beforehand. Later engine versions have not been through
  this comparison. Nothing is called "validated" until the sealed run, which has not
  happened; see that repo's README.

## Current scope

**Everything in this repository is built, tested, and runnable**: the CI gate
(ruff across the repo, mypy `--strict` on the engine, the full suite, the example demos,
Python 3.11 and 3.13 from a clean install) enforces that on every push:

| Area | What runs |
|---|---|
| Core engine (patterns / flows / policy / hitl / evidence / runtime) | ABCs + working defaults, exercised end to end |
| Live dashboard | FastAPI + WebSocket, consequence-ranked fleet view, drill-down |
| Governance domains | `agent-breakout` · `sre-reliability` · `data-leak-prevention` · `risk-engineering` · `cyber-governance`: five domains, each with demo + tests |
| Integrations | `opentelemetry` (OTLP JSON ingest, GenAI semconv, `POST /v1/traces`) · `slack` (GATE/DENY escalation via incoming webhook) · `webhook` (outbound reference) |
| Durable evidence | `ChainFileEvidenceStore`: append-only hash-chained ledger, reopened and checked on restart, bounded in-memory index (`max_index`), `yukti verify-evidence`, `yukti replay` |
| CLI | `yukti version · doctor · demo · serve --mode breakout · verify-evidence · verify-anchor · replay · region-root · verify-region-root · anchor-due` |

Two boundaries, named explicitly: **enforcement** (the actual kill) is out of
scope by design (Yukti decides and evidences, a gateway enforces); and the
fleets are **seeded simulations** emitting realistic traces, not live LLM
loops (real traces enter via `/v1/traces`). Direction (envelope binding for
OTel runs, durable evidence stores, further domains, the integration coverage)
lives in one place: [`docs/ROADMAP.md`](docs/ROADMAP.md).

## Details

The full governance model: the accountability split, and where Yukti sits
relative to observability and enforcement.

### What this is

**The problem it governs, first: AI agent risk.** Autonomous agents taking
actions no human sanctioned, faster and wider than any human can watch. That is
what Yukti is built for. The other four domains it ships (reliability,
data-leak, risk-engineering, cyber-governance) run on the *same* engine
unchanged, which is the point worth making: the governance primitives here (a
declared envelope, a consequence-ranked decision, a named human on an SLA, an
evidence record) are reusable across risk surfaces, not rebuilt per use case.

Yukti is the **decision layer above observability** for agent fleets. It reads
the traces agents already emit, classifies each into its governance vocabulary
(which agent took which action, with which tool or toward which destination),
detects behavioral **Patterns** as they cross
end-to-end **Flows**, ranks each finding by **consequence**, and routes it
(contain, escalate to a human with an SLA deadline, or let it pass), with a
content-addressed evidence record for every decision.

```
  many agents' traces
          │
          ▼
   Pattern  ×  Flow          ← behavior × data-path
          │
          ▼
   consequence-ranked        ← ALLOW · GATE (high) · DENY (critical)
     Decision
          │
          ├──► HITL queue     ← named human, SLA deadline
          └──► evidence chain ← SHA-256, hash-chained
```

> *Data without behavior has nothing to say. Behavior without data has nothing
> to act on.*

> **For risk and compliance leaders.** Yukti applies second-line discipline to
> AI agents: the operator declares the risk appetite up front (the envelope),
> every action is judged against it and ranked by consequence, anything serious
> escalates to a human on an SLA deadline, and every decision leaves a
> replayable evidence record. It won't take its hardest action, containment, on
> weak or stale evidence; that routes to a person instead, which is effective
> challenge built into the engine. The disciplines here (a declared appetite,
> human oversight with deadlines, evidence of review, and challenge of weak
> signals) are ones the NIST AI RMF and ISO/IEC 42001 ask for. (US bank model-risk
> guidance, SR 26-2 of April 2026, replaced SR 11-7 and leaves generative and
> agentic AI out of its scope, so this project claims nothing under it.)
> Model change management is one of them: the envelope can pin the weight digest
> an agent may run (`model_allowlist`), so an unapproved or silently edited model
> is a GATE, not an unlogged swap: model identity by hash, not by a version string
> a weight edit does not change. (Yukti does not ship a control-by-control crosswalk
> to those regimes; it applies the discipline, decision by decision.)

### Who is accountable

Yukti executes policy and produces evidence. By design it is *not* the risk
owner, the control owner, and the independent challenger at once; those stay
with people. The engine maps onto a three-lines operating model:

| Responsibility | Accountable party |
| --- | --- |
| Operating the agent | First line / business owner |
| Declaring the envelope (the risk appetite) | Authorized risk and control owners |
| Executing the policy decision | **Yukti** |
| Independent challenge of a decision | Second line |
| Approving an exception or override | Designated risk authority |
| Enforcing the decision (the actual kill) | Authorized gateway / operational owner |
| Assurance | Internal audit |

A DENY from Yukti is a *decision*. It becomes an effective control only when a
gateway blocks the agent's later calls. For a call the gateway vouched for, that round
trip is built and on the evidence record: Yukti's request, the gateway's
acknowledgement, and Yukti's check of the gateway's own log. A DENY from an agent's own
telemetry has no gateway to ask, so it goes to a human only. On the human
side the lifecycle is real in the engine: every GATE/DENY is stamped with a
named owner on an SLA at the moment it is raised, a person acknowledges it, and
an overdue unacknowledged item escalates to a backup.

### Where it sits (and what it is not)

The market already has two layers Yukti deliberately does **not** rebuild:

- **Observability** (LangSmith, Arize, Helicone…) tells you *what happened*.
  Yukti reads from it; it doesn't reproduce it.
- **Enforcement gateways** (MCP tool-call gateways, policy proxies) block a
  single bad tool call at the boundary. That is real, specific work, and it is
  the layer Yukti hands the actual *kill* to.

Yukti is the layer **between and above** them: fleet-wide, consequence-ranked,
human-in-the-loop **decisions** with an evidence trail. It decides and
evidences; it integrates with a gateway to enforce. That boundary is explicit,
not blurred.

## License & author

[Apache 2.0](LICENSE). **Jitendraa Joshii**, built as a synthesis of
evidence-engineering rigor and agent-fleet operational design.

> Agent security doesn't end at the prompt. The decision that matters begins the
> moment an AI system is allowed to act, across the whole fleet, not one call
> at a time.

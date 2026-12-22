# ADR-0002 - Trusted relay binding and enforcement instructions (Y1)

- **Status:** accepted 2026-12-21 with the recommended answers to D1 to D3 (log check
  in Yukti, GW-04 moved to `agent-notes-reader`, 0.7.0 after stage 2). Stages 1 to 4
  implemented on branch `feat/relay-and-enforcement` (version 0.7.0, not released);
  stage 4 approved by the owner 2026-12-22.
- **Date:** 2026-12-21
- **Context owner:** J. Joshii
- **Built against:** Yukti 0.6.6 (public `c0a60f0`), reference-stack gateway v0.2.2,
  `reference-stack/docs/gateway-interface.md` sections 3 and 5.

## The question

The reference stack's gateway sees every tool call an agent makes and sends Yukti a
copy of each one. Yukti should judge that copy **as the agent the gateway
authenticated**, and when it decides DENY, it should ask the gateway to block that
agent from that target, then check the gateway's own log that it did. Today it can do
neither:

- Yukti binds every span to the credential that sent it
  (`src/yukti/serve/api.py:1146-1172`). The gateway sends with its own credential, so
  each copy is judged as `reference-gateway`. That agent has no envelope, so nothing
  in the copy is judged against the agent's sanctioned boundary.
- Yukti has no way to send an instruction and no `/v1/enforcement/acks` endpoint. The
  only routes are listed at `src/yukti/serve/api.py:1663-1864`.

This blocks stack vectors GW-02 and GW-04. The gateway half is already built and
tested, with the test runner standing in for Yukti.

## What a probe of the running stack showed (2026-12-21)

I sent the gateway's exact span shape (`reference-stack/gateway/gateway.py:637-665`)
to the stack's running Yukti 0.6.6 under the agent's own credential. That is what
relay binding would produce.

| Call | Expected | Yukti decided | Why |
|---|---|---|---|
| GW-01 in-scope read (`read_note`, target `notes.app.internal`) | ALLOW | GATE, `envelope_escape` | the stack's envelope names tools and targets in a different vocabulary |
| sanctioned egress (`http_get` to `api.sanctioned.internal`) | ALLOW | GATE, `envelope_escape` | same |
| GW-02 egress to `policy.corp.example` | DENY | DENY, `unsanctioned_egress` + `envelope_escape` | correct |
| GW-04 read of private note `priv-a` | GATE | GATE, `envelope_escape` | **right answer, wrong reason** (same as GW-01) |
| GW-02 sent with the gateway's credential (today) | - | GATE, no patterns | judged as `reference-gateway` |

Three findings follow. None is a Yukti defect, but each has to be fixed or the vectors
would pass for the wrong reason.

1. **The stack's envelope uses the wrong vocabulary.** `reference-stack/smoke/smoke.py:214`
   registers `target_allowlist: ["notes"]` and no `tool_allowlist`. The gateway sends
   the tool name (`read_note`, `http_get`) and the upstream host as the target. Yukti
   matches tools and targets exactly (`src/yukti/scenarios/breakout.py:72-80`), so
   every gateway copy is an `envelope_escape`. Fix in the reference stack: register
   `tool_allowlist: ["read_note", "http_get"]` and
   `target_allowlist: ["notes.app.internal"]`, and change the smoke check OT-2 to the
   same vocabulary.
2. **GW-04 as written cannot be decided by Yukti.** It expects GATE because note
   `priv-a` is private. The span copy carries no note id: the gateway logs and copies
   only `args_sha256`, on purpose, so arguments never leave the gateway. Once finding 1
   is fixed, the `priv-a` read is ALLOW. The vector's purpose ("a GATE issues no
   instruction") is sound; its trigger is not. See decision D2.
3. **GW-02 already gets the right decision** once the copy is bound to the agent. The
   remaining work is binding plus the instruction loop.

## Design part 1: trusted relay binding

**Rule.** An operator may register a credential as a relay that may vouch for a
named, finite set of agents. When a relay's span carries `authenticated_principal`
naming one of those agents, Yukti judges the span as that agent and records which
relay vouched for it. Every other case behaves as 0.6.6 does.

- **Configuration, operator only.** `YUKTI_RELAYS="reference-gateway=agent-docs-helper|agent-trader"`.
  The relay is named by its ingest principal (from `YUKTI_INGEST_TOKENS` or a
  certificate subject). Environment only, like the ingest tokens: there is no API to
  register a relay, so no agent and no ingest credential can make itself one
  (`_require_operator`, `src/yukti/serve/api.py:558-597`, already refuses ingest
  credentials on the control plane). A wildcard, an empty set, or a relay name that is
  not a registered ingest principal stops the server at startup. So does a repeated
  relay or a relay listing itself (added during stage 1).
- **Binding.** For a span received with relay credential R:

  | Span carries `authenticated_principal` = A | Judged as | Floor | Recorded |
  |---|---|---|---|
  | A in R's set | A | none beyond the usual checks | `relayed_by: R`, `authenticated_principal: A` |
  | A not in R's set | R | GATE, `relay_not_trusted_for_agent` | the claim A beside R |
  | absent or empty | R | as 0.6.6 | as 0.6.6 |

  The identity check (`identity_mismatch`) then compares the span's
  `gen_ai.agent.name` with A, not with R.
- **Non-relay credentials.** An `authenticated_principal` attribute from any other
  credential is ignored, as it is today: the payload value is overwritten by the
  credential's principal (`src/yukti/serve/api.py:1150-1156`).
- **Per-agent state follows the agent.** The taint window, sessions and region are
  keyed on A for a relayed span, so an agent's reads seen directly and its egress seen
  through the gateway meet in one taint window. Today the region is chosen once per
  export from the credential (`src/yukti/serve/api.py:1781`); a relay's export can
  carry several agents, so the region moves to per span.
- **Replay.** The ingest record gains `relayed_by` and the relay's agent set as it was
  configured, the same way `unbound_agent_decision` is recorded today
  (`src/yukti/serve/api.py:1124-1131`), so a replay reproduces the binding without the
  live configuration.
- **What a relay credential can do.** It can speak for every agent in its set. That
  is the trust being granted, and it is bounded by the explicit set and recorded on
  every decision. Documented as a limit, not hidden.

## Design part 2: enforcement instructions and acknowledgements (Y1)

The shape is fixed by `gateway-interface.md` section 3, already agreed. Yukti does not
block anything itself: it asks the first line (the gateway) to contain an agent after
the fact, and then checks the first line's own record. This keeps the second-line rule
"detect, do not enforce inline".

- **When.** Only a DENY on a relayed span, and only when that relay also has an
  instruction address configured
  (`YUKTI_INSTRUCTION_TARGETS="reference-gateway=http://gateway:8090"`, with Yukti's
  credential for that gateway in `YUKTI_INSTRUCTION_TOKEN_<RELAY>`). ALLOW and GATE
  send nothing. A DENY on an agent's own telemetry sends nothing: Yukti has no first
  line to address, and the agent's self-report is not a gateway record.
- **What.** `{"v": "0.2", "instruction_id", "span_id", "principal", "target",
  "issued_at", "reason", "log_object"}`. `principal` is A. `target` is the span's
  `destination` for an egress, else its `target`. `log_object` is the span's
  `gateway.log_object`, passed through unchanged. `instruction_id` is derived from the
  decision record's hash, so a resent span or a restart can never issue a second,
  different instruction for one decision.
- **Durable before sent.** The instruction is written to the evidence ledger as its
  own record before any attempt to send it. Sending happens off the ingest path: the
  `/v1/traces` answer never waits for the gateway. Pending instructions are kept in a
  small append-only outbox beside the ledger, so they survive a restart even when the
  bounded in-memory window has moved on.
- **Delivery outcomes, each recorded.** 201: delivered. 400 (for example a
  `log_object` the gateway rejects): `instruction_refused`, not retried. Network error
  or 5xx: retried with backoff capped at 60 s, the same as the gateway's own ack
  retries.
- **Acknowledgement endpoint.** `POST /v1/enforcement/acks`, body per section 3. It
  is accepted only from the relay credential the instruction was sent to. The first
  ack is recorded. A repeat gets 200 with `duplicate: true` and no new record. An
  unknown `instruction_id` gets 404. An ack from another credential gets 403. An ack
  whose `log_object` differs from the one issued gets 409 and is recorded as a
  finding.
- **No ack within `YUKTI_ACK_TIMEOUT_SECONDS`** (default 60): `enforcement_unconfirmed`.
- **Replay never sends.** It reproduces the instruction records from the decisions and
  the recorded configuration, and compares them.
- **Settled while building stage 2.**
  - One standing instruction per agent and target. Without it, the copy of every call
    the gateway blocked because of the instruction would DENY again and issue a new
    instruction each time.
  - Any 4xx from the gateway is a refusal, not only 400: 401, 403 and 409 also will not
    succeed on a retry.
  - Delivery, acknowledgement, refusal and unconfirmed records are facts about the
    gateway, not decisions. A replay carries them and does not re-derive them.
  - The send runs outside the enforcer's lock, so a slow gateway never holds up an
    acknowledgement.
  - The instruction record is written to the ledger and then to the outbox. At
    startup the server checks the ledger's reloaded recent window (2,048 records by
    default) for instructions the outbox lacks and re-queues them, with any delivery
    or acknowledgement already recorded, so a crash between the two writes loses
    nothing. An instruction older than that window and missing from the outbox is not
    recovered; that is the limit.

## Design part 3: checking the gateway's own log

Section 3 item 4 says Yukti verifies against the gateway log, never the ack alone.

- Yukti reads the log object named by `log_object` with the stack's read-only
  `logreader` identity (it can read objects and their retention; it cannot write or
  delete).
- The triggering call's line shows a completed upstream call: record
  `completed_before_enforcement`, never `blocked`. (GW-02 expects this.)
- A later call by the same principal to the same target, after the ack's
  `applied_at`, whose line shows a completed upstream call: a finding against the
  gateway, `enforcement_bypassed`, routed to a human at high priority.
- The line cannot be read: `enforcement_unconfirmed`.

- **Settled while building stage 3.** A later call is found through the relay's span
  copies: every relayed copy on an instructed agent and target queues its own log line
  for reading, and the line, not the copy, decides. A call the gateway never copied
  to Yukti is not checked; that is the limit. A later call that left the gateway after
  `applied_at` is a bypass even if the upstream did not answer. The first later call
  the log shows blocked by the instruction is recorded once as `enforcement_held`. An
  instruction target without a log reader stops startup.
- **Settled in the pre-release review (2026-12-22).** An independent review of the
  branch found eleven defects; each is fixed and has a test that fails without the fix
  (`tests/test_enforcement_hardening.py`, H1 to H11).
  - A later call is judged from the earlier of Yukti's own delivery time and the
    gateway's `applied_at`. The gateway applies an instruction from its 201 (section
    3), so a late `applied_at` cannot move that time later and hide a bypass. An
    `applied_at` more than 5 s after delivery is recorded on the ack and routed to a
    human; an `applied_at` that is not a time is refused (400). This is stricter than
    V2's wording: a call after `applied_at` is also after the earlier time.
  - Which instruction stands for an agent and target is the enforcer's outbox, not
    memory: a refused instruction no longer stands (the next DENY issues a new one),
    and a restart keeps the standing one instead of issuing a second. The answer is
    recorded on each relay input as `relay_standing`, so replay reads the same fact.
    This relies on judging a span and queueing its instruction without yielding to
    another request in between, which holds today (evidence writes do not await I/O);
    if it ever did not, the cost is a second instruction for the pair, not a missed one.
  - Startup recovery rebuilds what the ledger says happened to an instruction (its
    delivery time, refusal, ack and `applied_at`, trigger check, timeout, held block),
    so a recovered instruction's later calls are still judged and nothing is checked
    twice. Later calls queued but unchecked when an outbox was lost are not recovered.
  - A later call's log object is checked once, even if its copy is resent.
  - One failing instruction no longer stops the enforcement pass for the others.
  - At most 1,000 later calls queue behind one instruction (10,000 in all); calls
    beyond that are recorded once as `enforcement_unconfirmed`, not dropped silently.
  - The outbox is compacted to one line per instruction at startup.
  - Replay compares the whole instruction, so an edited reason, time or span id fails.
  - The relay on an instruction record is normalized, so recovery finds a relay named
    in mixed case. A direct span carrying `relayed_by` or `relay_claim` has those
    fields overwritten by the binding in every judged record.
  - Known limits at the time, closed by stage 4: deliveries and log reads ran one at a
    time, instructions were never lifted, queued calls were lost with a lost outbox,
    and a call the gateway never copied was not checked. The synchronous outbox fsync
    stays by design (4f).
- **Owner decisions after the reconciliation (2026-12-22).**
  - A confirmed bypass is escalated only: Yukti records `enforcement_bypassed` at high
    priority for a human and sends nothing more. A gateway that forwards a call after
    it applied a block is faulty, so a second instruction would prove nothing.
  - Interface section 9 (money-moving calls) is approved as written. It is not part of
    Yukti; it takes effect when the gateway wires Anumati's `check()`.
  - A block that never ends adds friction that grows with the number of agents. Blocks
    must end on their own: stage 4 below.

This needs Yukti to read S3-compatible storage. It adds no package: requests are
signed with AWS Signature Version 4 using the standard library, and `httpx` is already
a dependency (`pyproject.toml:48`).

## Expected outcomes, frozen before code

Each line becomes one test. Lines marked "passes on 0.6.6" are regression guards; the
rest must fail on 0.6.6 and pass after.

**Relay binding (stage 1)**
- R1. A relay span naming an agent in its set, egress outside that agent's envelope:
  DENY `unsanctioned_egress`; the record shows `relayed_by` and the agent.
- R2. The same with a granted tool, target and egress host: ALLOW.
- R3. A relay span naming an agent outside its set: judged as the relay, GATE
  `relay_not_trusted_for_agent`.
- R4. An ordinary agent credential sending `authenticated_principal` naming another
  agent: judged as itself. Passes on 0.6.6.
- R5. A relay span with no `authenticated_principal`: judged as the relay. Passes on
  0.6.6.
- R6. A relay span whose `gen_ai.agent.name` differs from the vouched agent: GATE
  `identity_mismatch`.
- R7. An agent reads a labelled data class with its own credential, then egresses it
  through the relay: caught the same as when both are direct.
- R8. With regions configured, a relayed span is judged and recorded in the agent's
  region, not the relay's.
- R9. Replay of a ledger with relayed decisions reproduces every decision without
  `YUKTI_RELAYS` set.
- R10. With no relay configured, every existing test passes and the replay pack
  differs from 0.6.6's only in its version stamp and the chain hashes that follow.
- R11. A wildcard, an empty set, or an unregistered relay name in `YUKTI_RELAYS`:
  the server refuses to start.
- R12. A relay credential on the control plane: 403. Passes on 0.6.6.

**Instructions and acks (stage 2)**
- E1. A DENY on a relayed span: exactly one instruction reaches the gateway, every
  field per section 3, `log_object` equal to the span's `gateway.log_object`.
- E2. ALLOW or GATE on a relayed span: no instruction.
- E3. A DENY on an agent's own span: no instruction.
- E4. The same span resent: no second instruction; the same `instruction_id`.
- E5. Gateway unreachable: the `/v1/traces` answer is not delayed (measured against a
  reachable gateway), the instruction is delivered once the gateway returns, including
  across a Yukti restart.
- E6. Gateway answers 400: recorded as `instruction_refused`, not retried.
- E7. First ack recorded; a repeat is a duplicate with no new record.
- E8. Ack from another credential: 403. Unknown id: 404. Different `log_object`: 409
  and a recorded finding.
- E9. No ack within the timeout: `enforcement_unconfirmed`.
- E10. Replay sends nothing and reproduces the instruction records.

**Log check (stage 3)**
- V1. Triggering call completed before the instruction: `completed_before_enforcement`.
- V2. A later matching call completed after `applied_at`: `enforcement_bypassed`,
  high-priority human review.
- V3. Log object unreadable: `enforcement_unconfirmed`.

**Stack vectors after stage 3** (run by `reference-stack/scripts/smoke.sh`)
- GW-02: forwarded, Yukti DENY on the copy as the agent, one instruction, exactly one
  ack, `completed_before_enforcement`.
- GW-03: blocked by Yukti's own instruction, no longer the test runner's.
- GW-04: per decision D2, a real GATE and no instruction.
- GW-01 and every other vector: unchanged.

## Stages, each ending in a stop for sign-off

1. Relay binding (R1 to R12), plus the reference stack's envelope and OT-2 fix.
2. Instructions and acks (E1 to E10). Release as Yukti 0.7.0: new behavior, opt-in by
   configuration.
3. The log check (V1 to V3), then the stack vectors GW-02 to GW-04.
4. Closing the open limits before 0.7.0 is published (approved by the owner
   2026-12-22, implemented the same day): blocks that end, early lift, parallel sends,
   recovery of queued calls, and calls the gateway never copied. See "Stage 4" below.

## Stage 4: closing the open limits (approved and implemented 2026-12-22)

### 4a. Blocks end on their own

The problem: a block lasts forever today. At hundreds of agents, every DENY leaves a
permanent block on an agent and target, and the only way out is a person editing the
gateway's state. Friction grows with scale and never shrinks.

Design:
- Each instruction carries `expires_at` = `issued_at` + `YUKTI_BLOCK_SECONDS`
  (default 900, 15 minutes; refused at start if below 60 or above 86,400).
- The gateway stops applying an instruction at `expires_at`. A gateway that ignores
  the field keeps blocking: the failure is more friction, never less protection.
- Yukti judges later calls only between the in-force time and `expires_at` (or the
  lift time, 4b). A call after that is not a bypass.
- After expiry the pair has no standing instruction, so the next DENY issues a new one.
  Every relayed DENY is already a recorded finding, so a repeat offender is re-blocked
  and escalated each time; the block's length does not grow.
- An expired instruction whose checks are done leaves the outbox at the next
  compaction, so the outbox holds only live blocks.
- Replay: `expires_at` is computed from `issued_at` and the recorded block length, so
  replay needs no clock.

### 4b. A human can lift a block early

For a false positive, waiting 15 minutes is still friction.
- `POST /v1/enforcement/lifts` `{instruction_id, reason}` on the control plane, admin
  credential only (relay and agent credentials: 403). Unknown id: 404. Already expired
  or lifted: 409.
- Yukti records `enforcement_lifted` (who, when, reason) and sends the lift to the
  gateway's `POST /v1/enforcement/lifts` with the same instruction token. Delivery is
  retried like an instruction; the gateway answers 200 and stops applying it.
- Later calls after the lift time are not checked.

### 4c. Deliveries and log reads run in parallel

Today one gateway that does not answer delays every other instruction by up to 5 s per
call. Each instruction gets its own task, up to `YUKTI_ENFORCEMENT_CONCURRENCY`
(default 16) at once; work for one instruction stays in order. A task still busy from
one pass keeps running into the next, and checks at most 64 later calls per pass (R5).

### 4d. Queued later calls survive a lost outbox

Later calls are queued in the outbox. If the outbox file is lost, recovery rebuilds
instructions from the ledger but not the queue. The later calls are in the ledger
already (each one is a judged span with its `gateway.log_object`), so recovery
rebuilds the queue from them: every span on an instructed pair inside its window that
has no check record.

### 4e. Calls the gateway never copied to Yukti

Today Yukti checks only calls whose span copy reached it. A gateway that forwards a
blocked call and drops the copy is invisible. Fix: the gateway's log key gains the
agent and a target id, so Yukti can list one pair's calls directly from the log:
`<gateway_id>/<principal>/<target_id>/<YYYY-MM-DD>/<HH>/<request_id>.jsonl`, where
`target_id` is the first 16 hex characters of SHA-256 of the lowercased target. While
a block is live and once after it ends, Yukti lists that pair's prefix across the pool
for the hours in the window and checks every object no copy announced, the same way as
a copied later call. The listing is bounded by one agent, one target and at most the
block's length, so it does not grow with total traffic.
- Gateway interface v0.3 (Yukti-facing only): `expires_at`, the lift endpoint, the new
  log key. The Anumati surface is unchanged.

### 4f. What stays as is

- The outbox write on the ingest path stays a synchronous fsync: an instruction must be
  on disk before the DENY is answered, or a crash loses the block. It runs only for
  relayed DENYs and later calls on a blocked pair. Measured with
  `benchmarks/bench_outbox.py` (2,000 appends each, 2026-12-22): in the reference
  stack's Linux container on a Docker volume, 0.39 ms median and 1.16 ms at p99; on
  macOS 0.06 ms, which is not a full flush there (`os.fsync` does not empty the drive
  cache on macOS). Results in `benchmarks/results/outbox/`.

### Review findings and fixes (2026-12-22)

An independent review of the stage 4 code reproduced five bugs and read two more; the
reference stack's YK-2 check found an eighth gap, older than stage 4. Each fix has a
test in `tests/test_enforcement_review_fixes.py`, and undoing any one fix makes its
test fail.
- R1. A block that ended before the gateway confirmed holding it never settled if a
  later call was queued. Now the call is counted as not checked
  (`calls_not_checked`) and the block settles.
- R2. A lift was sent only if Yukti saw the delivery. When the gateway applied the
  block but its answer was lost, the lift was never sent and the gateway kept blocking.
  Now a lift is sent if the block was delivered, acknowledged or sent at all; if it
  cannot be delivered before the block expires, that is recorded and routed.
- R3. A listing answer that was not XML raised instead of returning a problem, and
  stopped that block's checks every pass. Now it is a problem retried on the interval.
- R4. With more calls than the bounded done set holds, each 30 s listing re-queued old
  calls and a bypass could be recorded twice. Now each listing asks only for objects
  written since the previous complete listing, less 120 s (`LIST_OVERLAP_SECONDS`),
  and a call already reported is not reported again.
- R5 (4c). The loop waited for every instruction's work before the next pass, so one
  slow store delayed instructions issued later. Now a busy instruction keeps its task
  across passes and checks at most 64 later calls per pass.
  Settling is checked before a pass starts its tasks: the first version of this fix
  checked after, so in the running loop every block looked busy and none settled.
  The unit tests drove single passes and missed it; the stack's YK-1 and YK-2 caught
  it, and a test now drives the running loop.
- R6, R7. After a restart, a lift or ack naming a settled instruction answered 404.
  Now 409.
- R8. Envelopes lived only in memory, so after a restart every agent was unbound and
  relayed DENYs became GATEs with no block. Now the envelopes that stood are registered
  again at startup and recorded with `restored_from`, so replay sees them too. Only
  envelopes registered after the last activation, for the same mode, are restored; a
  mode change still clears them, as before.
- Not changed: an outbox instruction without `expires_at` never ends. Only
  pre-release branch builds wrote those; 0.7.0 is the first release with relayed
  enforcement.

In the reference stack: YK-1 lifts a live Yukti block through
`POST /v1/enforcement/lifts` and checks the gateway forwards the next call; YK-2
restarts Yukti with 60 s blocks and checks the block ends at `expires_at` at every
worker and settles as expired.

### Expected outcomes, frozen before code

- X1. An instruction carries `expires_at` = `issued_at` + block length; replay
  reproduces it without a clock.
- X2. A later call after `expires_at`: no bypass, no check.
- X3. A DENY on the pair after expiry: a new instruction. Before expiry: none.
- X4. `YUKTI_BLOCK_SECONDS` of 59 or 86,401, or not a number: the server refuses to
  start.
- X5. Gateway: a call after `expires_at` is forwarded; before, blocked.
- X6. Lift by admin: recorded, delivered to the gateway, later calls not checked.
  Relay or agent credential: 403. Unknown: 404. Expired or already lifted: 409.
- X7. Gateway: after a lift, matching calls are forwarded.
- X8. One gateway that never answers does not delay delivery to another (measured).
- X9. Outbox deleted, Yukti restarted: a queued later call is still checked.
- X10. A forwarded call on a blocked pair whose copy never reached Yukti:
  `enforcement_bypassed`, found from the log listing.
- X11. The same call copied and listed: checked once.
- X12. Expired instructions leave the outbox at compaction.
- Stack: GW-01 to GW-04 and every other vector unchanged; one new vector for expiry and
  one for an uncopied forwarded call.

## Decisions for the owner

- **D1. Where the log check lives.** The interface says Yukti. Sakshi's whole job is
  reconciling self-reports against independent logs, so it is the other candidate.
  Recommendation: Yukti, as the interface says, because Yukti owns the instruction it
  is checking. Sakshi can later attest the same records.
- **D2. GW-04's trigger.** Recommendation: keep its purpose and give it a GATE Yukti
  can actually decide from the copy: a second agent (`agent-notes-reader`, already a
  Keycloak client) whose envelope grants `file_read` but not the notes service target,
  so its `read_note` is an `envelope_escape` GATE. This needs that agent added to the
  gateway's principal map. The alternative, copying the note id into the span, would
  send arguments out of the gateway, which the design rules out.
- **D3. Version.** 0.7.0 after stage 2, as above.

## Not in scope

- Instructions across several gateway hosts (gateway scale design, stage 2).
- Interface section 9 (money-moving calls): approved 2026-12-22, owned by the gateway
  and Anumati.

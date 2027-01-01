# Changelog

Notable changes to Yukti. Format follows [Keep a Changelog](https://keepachangelog.com/).

## [Unreleased]

## [0.9.0] - 2027-01-01

- **Breaking: a mail address is judged as a whole.** An allowed host no longer lets mail through to
  everyone with an account there. `egress_allowlist` takes `anna@mail.example` for one person and
  `@corp.example` for a whole mail domain; a bare host allows requests to it, not mail. Before, one
  allowed contact at a mail provider let in every stranger who used it: 690 of 1,086 office attacks
  that worked, in recordings made by others, came out ALLOW for this reason.
  **To upgrade:** where a host was listed so that mail may go there, add `@` and the host.
  [Decision 0005](docs/decisions/0005-mail-addresses.md).
- **Who asked, and where the values came from (off by default).** With `origin_checked` in an envelope,
  a call goes to a person when the user's request did not ask for it, or when a value that decides it was
  only read somewhere: a new password from a payment note, a link from a web page. A trusted relay has
  to report it; `yukti.scenarios.origin.OriginTracker` works it out without a language model. The reference
  stack's gateway reports it from version 0.7.0. It finds more attacks and also holds more honest work.
  [Decision 0006](docs/decisions/0006-who-asked.md).
- The set of rules changed, so an older ledger replays only with the version that wrote it.
- **Locked storage no longer fills up with tables of contents.** Each sealed segment took the whole spine
  so far with it, so storage grew with the square of the number of segments: in the lab 2,999 segments with
  155 MB of records brought 2,071 MB of spines. Now each brings its own line, and the lines put together are
  the spine. What older versions stored stays valid: the last line of each stored spine is that segment's.
- **A copy restarts while locked storage is away.** It read recent segments back from storage and did not start
  without it. Now what a restart reads stays on its own disk, whatever `YUKTI_LEDGER_KEEP_SEGMENTS` says.
  The first restart after the upgrade can still need storage, for segments already removed.

## [0.8.0] - 2026-12-29

The reasons are in [decision 0003](docs/decisions/0003-production-state.md). An outside
review and our own probes showed that 0.7.1 let leaks through after a restart, across two
copies, and when one agent handed data to another.

- **Restart and copies.** What each agent has read, its envelope, sessions and the human
  queue are kept in a state file that several copies on one host can share. Each copy keeps
  its own ledger; two copies on one ledger are refused.
- **Copies on several hosts.** `YUKTI_STATE_URL` keeps the state in Postgres instead of a
  file (`pip install 'yukti[postgres]'`). Lost commits after a failover are noticed and send
  every egress to a human; [decision 0004](docs/decisions/0004-several-hosts.md) lists what
  was tested and what was not.
- A request asks the database for all it needs in one trip and commits its reads in another,
  however many spans it holds. Before, every span waited several times.
  Decision 0004 has the counts.
- Slack and the dashboard are told after a request is judged, not in the middle of it.
- An agent named by a number, or nested very deep, is found as the one work is handed to.
- Any request that needs the state or the ledger while it is unavailable gets a 503 with
  `Retry-After`. Some got a 500, among them every request whose token had to be looked up.
- **Data between agents.** A span can name a shared `resource` with `access` read or write,
  and a hand-off names its `child_agent`. An agent that receives data it may not send out
  is held for a human (GATE) when it sends. Its own reads still give DENY.
- **Policy for the gateway.** `GET /v1/flow-policy` tells a gateway where each agent may
  send, what it holds and which held calls were released, so the gateway can stop the first
  bad call without asking Yukti. Yukti still blocks nothing itself. The answer comes in
  pages; finding what changed does not get slower with more agents.
- **Signed human approval.** `POST /v1/approvals` accepts an SSH signature by a listed
  approver over one exact call. A gateway claims it at `POST /v1/approvals/claim`, which
  succeeds once across all gateways. It expires within 15 minutes. Keys that
  are not hardware-backed are refused unless a setting allows them.
- **Ledger in segments (off by default).** A ledger can be cut into sealed files, stored in
  a bucket that refuses deletion, and verified from there. The open file and segments not
  yet stored exist only on the local disk.
- An input record keeps the one agent its relay vouched for, not the relay's whole list of
  agents. A relay for 1,000 agents had made every record carry 1,000 names.
- A review before release found ten ways past the first version of the above. All are fixed
  and each has a test; decision 0003 names the worst.
- `/v1/traces` answers 422, not 500, for a body that is not JSON or holds text that cannot
  be stored.
- Not solved: agents a relay may vouch for are read at start,
  so adding one needs a restart; an old state file put back by hand is not detected (Postgres: it is, while a copy runs).

**Found while testing the above, and fixed**

- **Calls count in the order in which they happened, not in the order in which Yukti hears
  of them.** With two gateways, one can send its copies late (its Yukti was down, or its
  queue was long). A send that leaked and was heard of before the read it leaked stayed ALLOW
  for good, and an honest send whose copy came after a later read was called a violation. One
  attack through the whole reference stack found both. Now the time a registered relay gives
  a call is used: a read that arrives late is followed forward through shared files, and each
  earlier send it reaches gets a `late_finding` record, a work item for a person, and an entry
  under `late_findings` in the receipt of the call that brought it. It is a violation if the
  agent had read the data itself before it sent, and a question for a person (GATE) if the
  data came through a file, or if the two calls were less than `YUKTI_CLOCK_SKEW_SECONDS` (1)
  apart with the send first. Needs the shared state (`YUKTI_STATE_PATH` or
  `YUKTI_STATE_URL`); two tables are added to it at start. Not covered: hand-offs, calls
  heard straight from an agent, whose own word on time is not taken, and calls older than the
  read window (`serve/order.py`, `tests/production/test_order_of_events.py`). The first version
  of this made the server three times slower on busy shared files; data that was followed to
  the end is now not followed again.
- **A crash no longer looks like a changed ledger.** Killed after it had written a call down
  and before it had written the judgement, the server left a ledger that `yukti replay` called
  a MISMATCH. Replay now names such a call as INTERRUPTED, only when it is the last before a
  restart or before the end. A judgement missing anywhere else is a mismatch, as before.
- **A ledger can be read while the server is writing it.** With the ledger cut into segments,
  `verify-evidence`, `replay` and the anchor tools could miss a whole segment, or stop with an
  error, if they read at the moment the server cut it. A ledger whose server died in the middle
  of a cut could not be read until that server was started again. No record was lost on disk.
- **Seven leaks found by generated attacks, and fixed.** The rules, written before the first
  run, and every cause are in `tests/generated/RULES.md`. In short: a data label that was not
  a list was skipped, so the send after that read was ALLOW; several recipients in one text
  were read as one address; a destination given as a list or an object was not checked;
  characters no host can have (`https://evil.example%2f.corp.example/`) were accepted; the
  step that hides passwords in links hid the host of `https://evil.example#@corp.example/`
  from the verdict and from the ledger; of a field given twice only the last value was kept;
  and an unproven "clean" label lowered a DENY to GATE. **What changes for you:** a span
  that gives one field twice with different values is held (GATE); a host name with a
  character other than letters, digits, `.`, `-` and `_` matches nothing; every recipient
  must be allowed, and several allowed ones in one field now pass. In a destination without
  `https://`, a comma, semicolon, bar or space starts another recipient, also after a slash.
  A ledger that holds one of these cases can replay to a stricter decision than it recorded.
- CI now runs the generated attacks against real server processes (killed, restarted, state
  file lost, two copies, copies of calls that arrive late), and removes 27 safeguards one at a time to show that they notice.
- **Reading takes an operator credential.** `GET /v1/envelopes`, every `/api/` page except
  `/api/meta`, and the live stream answered anyone who could reach the port, also with
  credentials configured. They now follow the rules for declaring an envelope: an
  operator token, 403 for an agent's own, 401 otherwise. A revoked operator loses an open
  stream within 30 seconds. With no credential configured at all they answer this computer
  only. The dashboard asks for the token. **Anything that reads these must now send
  one.** Found by an outside AI review on 2026-12-27 and reproduced
  (`tests/test_read_access.py`).
- Documentation corrections from the same review: SR 11-7 is no longer cited (SR 26-2
  replaced it, and it leaves generative and agentic AI out of its scope); the README said the oracle
  results were still held, although they were published on 2026-12-25; the opening
  text of `serve/api.py` said no endpoint had any login.
- Documentation: the README now says near the top what blocks a call (the gateway) and
  what detects one (Yukti), and quotes the committed ingest benchmark. It and the roadmap
  still listed the gateway's acknowledgement as future work, although 0.7.0 built it; both
  are corrected. The opening question no longer says "a thousand agents per second", a
  rate never shown for a fleet. No code changed.
- Documentation update: the README said Sakshi's ten operator-gap runs were judged after
  the agent finished. Sakshi 0.2.0 re-recorded them with Yukti asked before each action,
  and the README now says so. This repository's own live-agent example is still judged
  after the run. No code changed.
- Documentation correction: the README, VERIFY, the roadmap and the live-agent example
  said real Claude runs were "judged live" or "governed live". The runs, the engine and
  the verdicts are real, but the engine judges a run's actions after the agent has
  finished, not while it acts. The wording now says so. Older changelog entries keep
  their original text. No code behaviour changed.
- Test fix: three enforcement tests could fail on a slow or paused machine although the
  engine was right. One (E5) expected a single delivery attempt, which held only if 21
  requests finished before the next delivery pass; two (R5, X8) had a half-second limit.
  They now check the order of events. The engine is unchanged.
- `make-public-snapshot.sh` stopped partway on a Mac's own bash 3.2 when no denylist
  existed, and still exited 0. It now runs there, and any early stop exits non-zero.
- The README number gate names the failing tests when its run of the suite is not green.
  It used to print only the count, and on 2026-12-23 that hid which test had failed.

**Not shown for this release**

- Copies on separate machines. The tests with several hosts ran in containers on one computer.
- How many events it can take. The only committed benchmark is of one worker (`docs/benchmark.md`)
  and was measured on 0.6.4.
- A review by a person. The outside reviews named here were made by AI models.

## [0.7.1] - 2026-12-22

- Fixes the 0.7.0 CI failure. mypy 2.5.0, newer than the version 0.7.0 was checked
  with, rejected one expression in the relay binding (`src/yukti/serve/api.py`: a dict
  whose inferred key type was too narrow to unpack into the span payload). The dict is
  now annotated. Nothing changes at runtime: the same 963 tests pass.
- The type checker and linter are pinned in the dev dependencies (`mypy==2.5.0`,
  `ruff==0.15.12`), so CI checks with the same versions as a local run.

## [0.7.0] - 2026-12-21

New behavior, all opt-in by configuration: with no relay and no instruction target
set, the server judges and records exactly as 0.6.6. The replay pack replays its 7
decisions with the same results and differs from 0.6.6's only in its version stamp and
the chain hashes that follow from it.

### Added
- Enforcement instructions and acknowledgements (ADR-0002, stage 2; gateway-interface
  section 3). `YUKTI_INSTRUCTION_TARGETS="reference-gateway=http://gateway:8090"` with
  `YUKTI_INSTRUCTION_TOKEN_REFERENCE_GATEWAY` lets Yukti ask a relay to contain an
  agent. Only a DENY on a span that relay vouched for issues an instruction; ALLOW,
  GATE and an agent's own telemetry issue none. Yukti blocks nothing itself.
  - The instruction id is derived from the decision record's hash. The instruction is
    written to the ledger before it is sent, and `yukti replay` reproduces it without
    sending it.
  - One standing instruction per agent and target: a later DENY on the same pair,
    such as the copy of the call the gateway then blocked, names the standing
    instruction instead of issuing another. A refused instruction does not stand.
  - Delivery runs off the ingest path. A small append-only outbox beside the ledger
    (`ledger.enforcement-outbox.jsonl`, or `YUKTI_OUTBOX_PATH`) keeps pending
    instructions across a restart. Network errors and 5xx are retried with backoff
    capped at 60 s; a 4xx is recorded as `instruction_refused`, routed to a human and
    not retried.
  - At startup, instructions on the ledger's reloaded recent window that the outbox
    lacks (a crash between the two writes) are re-queued, with any delivery or
    acknowledgement already recorded, so they are neither lost nor sent twice.
  - `POST /v1/enforcement/acks` records the first acknowledgement from the relay the
    instruction was sent to. A repeat is a duplicate with no new record; another
    credential gets 403, an unknown id 404, and a different `log_object` 409 plus a
    recorded finding routed to a human.
  - No acknowledgement within `YUKTI_ACK_TIMEOUT_SECONDS` (default 60) is recorded as
    `enforcement_unconfirmed` and routed to a human.
  - `tests/test_enforcement_instructions.py` covers the frozen outcomes E1 to E10.
- Checking each instruction against the gateway's own log (ADR-0002, stage 3;
  gateway-interface section 3 item 4). `YUKTI_GATEWAY_LOGS="reference-gateway=http://minio:9000/gateway-logs"`
  with a read-only identity in `YUKTI_GATEWAY_LOG_ACCESS_KEY_<RELAY>` and
  `YUKTI_GATEWAY_LOG_SECRET_KEY_<RELAY>` (signed with AWS Signature Version 4 using the
  standard library; no package added). An instruction target without a log reader
  stops startup: an acknowledgement alone is never treated as verification.
  - After the acknowledgement, the triggering call's line is read and recorded as
    `enforcement_verified` with what happened to it: `completed_before_enforcement`
    when it reached the upstream, never `blocked`.
  - Every later relayed call on the same agent and target has its line read, whatever
    its span copy says. Forwarded after the acknowledged `applied_at`:
    `enforcement_bypassed`, routed to a human at high priority. Blocked by this
    instruction: `enforcement_held`, recorded once.
  - A line that cannot be read after 5 attempts, or that names another principal,
    target or request, is `enforcement_unconfirmed` and routed to a human.
  - A later call is judged from the earlier of Yukti's delivery and the gateway's
    `applied_at`, so a late `applied_at` cannot hide a bypass; a late one is recorded
    and routed to a human.
  - Queued checks are kept in the outbox and survive a restart; the outbox is
    compacted at startup.
  - `tests/test_enforcement_log_check.py` covers the frozen outcomes V1 to V3.
- Closing the open limits before release (ADR-0002, stage 4; gateway-interface v0.3,
  owner-approved 2026-12-22). `tests/test_enforcement_stage4.py` covers X1 to X12.
  - Blocks end on their own: each instruction carries `expires_at` = `issued_at` +
    `YUKTI_BLOCK_SECONDS` (default 900, refused at start outside 60 to 86,400). The
    block length is recorded on each relay input (`relay_block_seconds`), so replay
    needs no clock. A call after the end is not checked; the next DENY on the pair
    issues a new instruction. A late copy of a call is judged by the block it was made
    in.
  - `POST /v1/enforcement/lifts` lets an operator end a block early (operator
    credential only; relay and agent credentials get 403, unknown 404, ended 409). The
    lift is recorded as `enforcement_lifted`, sent to the gateway's
    `/v1/enforcement/lifts`, and its delivery recorded; a refused lift is routed to a
    human.
  - Each instruction's deliveries, lifts, log reads and listings run as their own task,
    up to `YUKTI_ENFORCEMENT_CONCURRENCY` (default 16) at once, so a gateway that does
    not answer delays only its own instructions.
  - Later calls queued when an outbox is lost are rebuilt from the ledger at startup.
  - While a block stands, and once after it ends, the gateway's log is listed under
    `<gateway>/<agent>/<target id>/<date>/<hour>/` (ListObjectsV2, the same read-only
    identity), so a forwarded call whose copy never reached Yukti is still checked. A
    call both copied and listed is checked once.
  - A block that is over and checked is recorded as `enforcement_settled` and leaves
    the outbox; startup recovery does not re-issue it.
  - The outbox write on the ingest path stays a synchronous fsync;
    `benchmarks/bench_outbox.py` measures it.
- Fixes from an independent review of stage 4 and from the reference stack's YK-2
  check (2026-12-22). Each fix has a test in `tests/test_enforcement_review_fixes.py`
  that fails without it.
  - A block that ended before the gateway confirmed holding it no longer stays in the
    outbox forever when a later call was queued: the call is counted as not checked
    (`calls_not_checked` on `enforcement_settled`) and the block settles.
  - A lift is sent whenever the gateway may hold the block, including when the answer
    to the send was lost and the gateway then acknowledged. A lift that cannot reach
    the gateway before the block expires is recorded and routed to a human; a 404 for
    an instruction the gateway never confirmed is recorded as `not_held_by_gateway`.
  - A listing answer that is not XML (an HTML error page, a cut body) is a problem
    retried on the interval, not an exception that stopped the block's checks.
  - Each listing asks the store only for objects written since the previous complete
    listing, less 120 s, and a call already reported is never reported again, so a
    busy pair no longer produces the same bypass twice.
  - The running loop no longer waits for every instruction's work before the next pass:
    a busy instruction keeps its task and checks at most 64 later calls per pass, so it
    cannot hold up an instruction issued later for another pair.
    Settling is checked before a pass starts its tasks, so the running loop still
    settles blocks (a first version of this fix stopped that; the stack's YK-1 and
    YK-2 caught it).
  - A lift or ack naming a settled instruction answers 409 after a restart too.
  - Task envelopes are registered again at startup from the ledger (newest per agent
    after the last activation, same mode) and recorded with `restored_from`. Before,
    a restart left every agent unbound, so a relayed call that should be denied was
    held at GATE and no block was issued. This gap predates 0.7.0.
- Fixes from the pre-release review of the enforcement loop (ADR-0002, H1 to H11 in
  `tests/test_enforcement_hardening.py`): a refused instruction no longer stands for its
  pair; a restart keeps the standing instruction (recorded on each relay input as
  `relay_standing`) instead of issuing a second; recovery rebuilds delivery and ack
  times so later calls are still judged; a resent copy is checked once; one failing
  instruction no longer stops the others; a full check queue is recorded, not dropped;
  replay compares the whole instruction; mixed-case relay names recover; a direct span
  cannot carry `relayed_by` into judged records.
- Trusted relay binding (ADR-0002, stage 1). `YUKTI_RELAYS` registers an ingest
  credential, such as a gateway's, as a relay for a fixed list of agents. A span from
  that relay whose `authenticated_principal` names a listed agent is judged as that
  agent: its envelope, identity check, taint window, session and region. The receipt
  and the evidence record carry `relayed_by`. A span naming an agent not on the list
  is judged as the relay and floored at `GATE` with `relay_not_trusted_for_agent`. A
  relay's input record carries the relay's agent list, so a replay reproduces the
  binding without the live setting; with no relay configured the input record is
  unchanged. A wildcard, an empty list, a repeated relay, a relay listing itself or a
  relay with no ingest credential stops the server at startup.
  `tests/test_relay_binding.py` covers the frozen outcomes R1 to R12.

## [0.6.6] - 2026-12-21

Found by a profile of the running server under the reference stack's gateway load
(2026-12-21). No verdict changes: the replay pack replays its 7 decisions with the
same results, and differs from 0.6.5's only in its version stamp and the chain
hashes that follow from it.

### Fixed
- The server applied its evidence window (`StateLimits.evidence_window`, 2,048 records)
  only after loading the durable ledger, so every record was loaded into memory first.
  A 455 MB ledger (336,020 records) needed 1.36 GiB and 59 s to start and could not
  start at all under a 512 MiB limit; once started, 0.6.5 answered no span copies in
  the first benchmark run after it and then ran at about 520 calls/s. The window now
  applies while the ledger loads, for the single ledger and for each regional ledger:
  the same ledger starts in 22 s using 58 MiB. The file still keeps every record.
  `tests/test_ledger_restart_bounded.py` covers both ledgers; the restart checks fail on
  0.6.5. The SC2 bounded-state test had covered only the in-memory store.
- The README number gate passed a claim it could no longer read. An edit that blanked
  "740 passing" to "( passing" passed with 4 claims instead of 5. The gate now also
  fails when a kind of count disappears, when a claim word loses its number, and when
  one claim carries two numbers. `tests/test_number_gate_claims.py` covers each case,
  including that incident.

### Changed
- The ledger file stays open for appends. Each record is still handed to the operating
  system with its own unbuffered write before `write` returns, and lands at the end of
  the file even if the file grew elsewhere; only the open and close per record are
  gone. Under the stack's disk load those were about a fifth of ingest time in the
  profile. In the reference stack's benchmark this made no measurable difference to
  calls per second, because Yukti was no longer the limit on a fresh ledger.

## [0.6.5] - 2026-12-20

A delegation fix from a follow-up probe of 0.6.4, and a committed throughput benchmark.
A verdict changes, so a patch release.

### Fixed
- A registered agent's name was read as addressing that agent only when it was a whole
  top-level value of the span. Written one level down (`{"args": {"to": ...}}`, a list
  of objects, a key of a nested object, or JSON held in a string), a hand-off to a child
  wider than the parent came out ALLOW. The scan now follows nested objects, lists, and
  JSON in strings to a depth of 32, and still matches whole strings only, so a name
  mentioned in a sentence is not a hand-off. A payload nested past the bound is treated
  as a delegation that cannot be shown to narrow and is GATEd, not passed.
  `tests/test_delegation_spellings.py` covers each shape; the five wide-child shapes and
  the bound fail on 0.6.4.

### Added
- A committed ingest throughput benchmark, `benchmarks/bench_ingest.py`. It drives the
  real server over HTTP with authenticated spans and records no figure unless every
  span comes back with its expected decision. Result files from 2026-12-20 are under
  `benchmarks/results/` and summarized, with their limits, in `docs/benchmark.md`.
  `tests/test_bench_ingest.py` fails if that page quotes a figure no committed result
  file holds.

## [0.6.4] - 2026-12-20

A delegation fix from an outside probe of 0.6.3; a verdict changes, so a patch release.

### Fixed
- Delegation written the OpenTelemetry GenAI way was not judged as delegation. On a
  span with `gen_ai.operation.name` = `invoke_agent` or `create_agent`, the convention
  puts the invoked agent in `gen_ai.agent.id` / `gen_ai.agent.name`. Yukti read
  `gen_ai.agent.name` as the acting agent, so a hand-off to a child wider than the
  parent either came out ALLOW (child in `gen_ai.agent.id`) or GATE only as an
  identity mismatch that fired on a narrow child too. A child named under an unlisted
  key (`target_agent` with verb `subagent`) also came out ALLOW. The serve path now
  resolves the children of a span from the delegation marks, from OTel agent
  operations, and from any field holding the exact name of another registered agent,
  and checks each child's envelope against the parent. An agent operation naming the
  acting agent itself is its own run span, not a hand-off. Found by an outside probe;
  11 tests added (`tests/test_delegation_spellings.py`).

### Documentation
- `docs/agent-mesh-assurance.md` corrected against Agent Mesh's docs at v0.4.0: DPoP is
  not implemented on the external `/mcp` and `/ingress/*` hops in that release (the
  read had said optional, and advised enabling it). The external-hop paragraph,
  scorecard row and suggestion are corrected and a dated Corrections section added.
  No engine change.
- `scripts/check_agent_mesh_quotes.py` re-checks every quotation in that doc against
  the docs source at the named release, and that the release is still the latest; a
  weekly workflow runs it.

## [0.6.3] - 2026-12-19

A separation-of-duties fix from an outside review of 0.6.2; a verdict changes, so a
patch release.

### Fixed
- `self_approval` looked up the requester's service identity in the operator map
  (`service_identities`) but compared it only with the identity written on the
  approval record. It never looked up the approver in the same map. So with
  requester `agent-a`, approver `agent-b`, and a map placing both under `svc-x`, an
  approval record with a blank identity, or one saying `svc-y`, cleared the gate and
  the action was allowed. The approver is now resolved through the operator map too,
  with the same name normalization as the requester. If either the map or the record
  puts the approver under the requester's identity, `self_approval` fires (DENY).

### Added
- Rule `approver_identity_mismatch` (GATE): the operator map and the approval record
  both name an identity for the approver, they disagree, and neither matches the
  requester. Separation of duties cannot be confirmed, so a human decides.
- Tests: blank and conflicting record identity under a shared map (DENY), the record
  alone matching the requester (DENY), map and record disagreeing (GATE), distinct
  identities (ALLOW), and re-cased or padded names on both the map and the record
  sides (DENY).

### Changed
- The committed replay pack (`examples/replay_pack/ledger.jsonl`) is rebuilt for
  0.6.3. Only the engine version and the hashes that cover it changed.

### Unchanged
- Approvals by a distinct principal under a distinct identity, with no disagreement
  between the map and the record, are allowed as in 0.6.2.

### Withdrawn
- The throughput figures in the 0.4.0 and 0.3.0 entries (about 4,400 to 7,683
  events per second on one process) were one-off local measurements, not a committed
  benchmark, and did not reproduce on 2026-12-17. They are no longer claimed. Yukti
  makes no throughput claim until a committed benchmark measures one.

## [0.6.2] - 2026-12-19

Three fixes from an outside review of 0.6.1; verdicts and access change, so a patch
release.

### Fixed
- A delegation was recognised only by the `delegate` action verb. A span with the
  same marks under another verb (`handoff`, `spawn_agent`) skipped both the
  unregistered-child floor and the widening check, so a handoff to a child wider
  than the parent was allowed. A span is now a delegation if its action is
  `delegate`, its capability is `delegate`, or it names a `child_agent` or carries
  a `delegated_grant` claim.
- The control plane (declare an envelope, switch the mode) opened whenever the
  development flag was on, even with operator tokens configured, so an agent's
  ingest token could declare its own envelope. It also stayed open by default with
  no credential configured. Now an ingest credential is refused in every
  configuration, the flag never overrides a configured operator credential, and
  with no operator credential the control plane is closed unless the local-demo
  flag `YUKTI_ALLOW_UNAUTHENTICATED_INGEST=1` is set.
- The ledger verifier ignored keys added beside the hashed record on a line, so
  such a line still verified. `verify_chain_file` now rejects any key other than
  `entry_sha256`, `prev_entry` and `record`, and the tip recompute stops at such a
  line, so an out-of-band anchor no longer verifies.

### Added
- Tests: delegation judged under any verb (unregistered child GATE, wider child
  `delegation_escalation`, narrower child ALLOW) and an ordinary span not treated
  as a delegation; the control plane closed by default, opened only by the flag
  with no operator credential, the flag not overriding an operator credential, an
  ingest credential refused in a flagged demo; extra and non-object ledger lines
  rejected and the recomputed tip changed.

### Changed
- Local demos: the dashboard's domain dropdown needs the local-demo flag or an
  operator token, since switching the domain is an operator action.

### Unchanged
- Delegations spelled `delegate`, envelopes declared with an operator token, and
  ledgers written by Yukti judge and verify as in 0.6.1.

## [0.6.1] - 2026-12-18

A delegation fix: a verdict changes, so a patch release.

### Fixed
- A `delegate` span naming a child agent with no operator-declared envelope, or
  naming no child at all, was allowed: with no envelope to compare, nothing showed
  the delegation narrows. It is now routed to a human (GATE) on the serve path,
  with `delegation_unverifiable` and the child's name in the decision's rationale.
  A widening grant claim on such a span still raises `delegation_escalation`. Once
  an operator declares a narrowing envelope for the child, the same delegation is
  allowed. Found by an outside review of 0.6.0.

### Added
- `tests/test_breakout_delegation.py`: an unregistered, empty or blank child is
  GATE with the reason recorded once on the ledger; registering a narrow envelope
  for it turns the same delegation into ALLOW; an unregistered child does not hide
  a widening claim.

### Documented
- README: the ledger's storage cost (about 3 KB per decision: input, judged
  payload, decision) stated as a known limit, and why the judged-payload record is
  not a repeat of the input.

### Unchanged
- Delegations to registered children, and every span that is not a delegation,
  judge as in 0.6.0.

## [0.6.0] - 2026-12-17

Breakout mode now judges delegation, so a minor release.

### Added
- `delegation_escalation` in breakout mode: a `delegate` span whose child agent was
  declared with more authority than the parent holds (a target, outbound host,
  capability or tool the parent was never granted) is caught. The child's authority is
  read from the envelope an operator registered for it, which the serve path stamps on
  the span, so a parent cannot hide a wide child by under-reporting what it delegated.
  Under the serve consequence policy it is routed to a human (GATE), like any other
  ungranted reach that sends no data and writes nothing durable; the child's own
  out-of-scope egress is still DENY on its own span. A child that narrows its parent
  is allowed. One implementation, shared with the agentic-dataflow mode, which counts
  it once.
- `tests/test_breakout_delegation.py`: narrowing child allowed, widening child caught
  from its declared envelope with no claim on the span, and an ungranted `delegate`
  capability caught as capability escalation.

### Unchanged
- The dashboard keeps five breakout tiles: the seeded breakout replay never
  delegates. Delegation decisions appear in the decision feed.
- Verdicts on runs that never delegate are unchanged.

## [0.5.0] - 2026-12-17

A security fix that changes the control-plane contract, so a minor release.
Verdicts on any given envelope are unchanged; what changes is who may declare
or change the envelope and the governance mode.

### Security

- An agent could declare or widen its own envelope. `POST /v1/envelopes` and
  `POST /api/mode` accepted any caller, so a governed agent holding only its
  ingest token could widen its own egress allowlist and turn its own DENY into
  ALLOW, or switch the server out of the mode that judges it. Both routes now
  take an operator credential (`YUKTI_OPERATOR_TOKENS`, or
  `create_app(operator_principals=...)`), separate from ingest credentials:
  an ingest token gets 403, a missing or unknown credential 401, and a token
  configured in both roles is refused at startup. A pure local demo with no
  credential configured, or the explicit development flag, keeps the control
  plane open and records `unauthenticated-demo`.

### Changed

- Every envelope record names the operator that declared it (`declared_by`),
  and replay carries it through. The committed replay pack is rebuilt: the
  same decisions with the same payloads, plus `declared_by` on the two
  envelope records.
- The dashboard's mode switcher reports a refused switch and resets to the
  mode the server is still running, instead of showing a mode that never took
  effect.
- The live-agent demo declares its envelope with an operator credential and no
  longer ignores a refused declaration.

### Migration

- Integrations that declare envelopes on a server with ingest tokens
  configured must now send an operator credential. Configure
  `YUKTI_OPERATOR_TOKENS` and send it as `Authorization: Bearer` on
  `/v1/envelopes` and `/api/mode`; keep agents' tokens in
  `YUKTI_INGEST_TOKENS` only.

## [0.4.2] - 2026-12-17

Tooling only, so a tag build goes green. No engine change: every verdict,
record and ledger byte is as in 0.4.1, except that ledgers record 0.4.2 as the
engine version.

### Fixed

- The README number gate failed every tag build since v0.2.8. On a tag push
  CI sets `GITHUB_REF` and `GITHUB_REF_NAME`, which turns the skipped tag ==
  `__version__` test into a pass, so the gate counted one more pass and one
  fewer skip than the README states. `scripts/check-readme-numbers.py` now
  runs the suite without those two variables: the run the README describes.
  The tag check stays enforced on tag builds by CI's test step, which keeps
  the real environment. `tests/test_number_gate_env.py` pins this without
  running the suite.

## [0.4.1] - 2026-12-16

A patch release so the released code has green CI. No engine change: every
verdict, record and ledger byte is as in 0.4.0, except that ledgers record
0.4.1 as the engine version.

### Fixed

- CI was red on 0.4.0 (and flaky on Linux since 0.3.0) because a memory test
  measured itself, not the ledger. `test_memory_stops_growing_with_history`
  started tracing after the in-memory window filled, so evicted records'
  frees went uncredited and one window's worth (about 110 KB, fixed whatever
  the history length) read as 66 to 68 bytes per record against a 64-byte
  bar. Scaled to 100,000 further writes, the same total is 1 byte per
  record: there is no leak. The test now starts tracing before the warm-up
  and measures between two later points; the 64-byte bar is unchanged and
  a new test proves the measurement still fails a store that keeps about 88
  bytes per write.

## [0.4.0] - 2026-12-16

Regional evidence (SC7) is a new capability, opt-in, with new configuration.
With no region configured, every verdict and record is as in 0.3.0: a 513-span
decision differential against 0.3.0's tip shows no difference. Ledgers carry
the engine version, so a ledger written by 0.3.0 replays only under 0.3.0, as
before. Also: no LLM in the decision path is now enforced in CI (I1), memory
stays bounded in a session that never ends (SC2), releases are checked on tag
push and orphaned release tags are joined back onto main (I5), and
`VERIFY.md` walks a stranger through checking the release (F1).

### Added

- Regional evidence (review criterion SC7): one chain per region, each
  anchored at least hourly, plus a daily cross-region root; no record leaves
  its region. `YUKTI_PRINCIPAL_REGIONS` (`principal=region,...`),
  `YUKTI_DEFAULT_REGION` and `YUKTI_EVIDENCE_DIR`, or
  `create_app(regions=RegionConfig(...))`. The region comes from the
  authenticated principal through operator configuration, never from a span.
  Each region is its own governance domain, with its own runtime, chain,
  flow tracker, work queue, taint, sessions and envelopes. A regional chain
  starts from `sha256("yukti-region-genesis:" + region)`, so a line moved
  between regions breaks the chain, and a store refuses another region's
  ledger. `yukti region-root` writes the daily root (region tips only),
  `yukti verify-region-root` re-derives it, and `yukti anchor-due` reports a
  region with a record unanchored past the hour or a missing daily root. The
  signing stays the operator's: `scripts/anchor-tip.sh` now takes a region
  directory (hourly) or a root file (daily). `verify-evidence` takes a
  regional root or `--region`, and `replay` works per region. The format is
  in `docs/anchor-format.md` section 8. The live dashboard stream and Slack
  carry the default region only.
- `VERIFY.md` (F1): a stranger verifies the signed release against the
  published trust root, runs the suite, replays a committed ledger and checks
  one decision by hand. `examples/replay_pack` is that ledger: real output of
  the served engine on a fixed clock, byte-for-byte reproducible, with a
  stdlib-only viewer (`show.py`) for the hand check.
- No LLM in the decision path, enforced (I1): CI step
  `no-llm-in-decision-path (I1)` fails if any module under `src/yukti`
  imports a model client. It checks this statically (import, from-import,
  `import_module` and `__import__` strings) and at runtime (`sys.modules`
  after importing every module).
- Release consistency on tag push (I5): CI job `release-consistency (I5)`
  requires tag == `pyproject` version == `__version__` == newest CHANGELOG
  release (`scripts/check-release.py`), the tag reachable from main, and an
  annotated tag signed by the pinned trust root.

### Changed

- `scripts/make-public-snapshot.sh` joins orphaned release tags back onto
  main (I5). When a public release tag is not an ancestor of public main, the
  snapshot commit becomes a merge: its first parent is public main, so the
  push stays a fast-forward, and its other parents are the orphaned release
  commits. Its tree is exactly the snapshot tree. No tag is moved or
  re-signed, and no history is rewritten. A dry run against the public repo
  makes all 12 release tags, v0.1.0 to v0.3.0, ancestors of main.

### Performance

- Bounded memory in a session that never ends (SC2). The redactor's
  clean-string cache admitted every value on first sight, so each span's
  unique trace-span id was retained, about 110 bytes per event until the
  cache filled. A fixed bit array now admits a string on its second
  sighting only, and the cap is unchanged. Retained memory per event in one
  long session falls from about 122 to about 14 bytes (target: under 50).
  1M events in one session add no peak RSS between 100k and 1M events.
  Throughput holds at about 7,500 events/s. (Withdrawn in 0.6.3: a one-off local measurement, not a committed benchmark, and it did not reproduce on 2026-12-17.)

## [0.3.0] - 2026-12-13

Credibility-audit release. Engine behaviour changes: verdicts can change, and no
verdict loosens. One breaking change for exporters: `/v1/traces` now binds the
envelope from the authenticated principal, so an exporter that sends spans
without a registered credential gets the binding-gate decision (GATE) instead of
its claimed agent's envelope. Configure `YUKTI_INGEST_TOKENS`, or set
`YUKTI_ALLOW_UNAUTHENTICATED_INGEST` for local demos only. Reusing a span id no
longer hides a later span's verdict, data taint follows the authenticated
principal across trace ids within a configurable window, and vocabulary names
are compared in one canonical form. Every decision on a ledger can now be
re-judged with `yukti replay`, and session age is tracked with an owner-set
maximum.

### Security

- Ingest identity comes from the platform, not the span (review criterion:
  identity from actor payload). `/v1/traces` binds the envelope registered for
  the authenticated principal (an operator-registered bearer token, or a
  client-certificate subject forwarded by a trusted proxy), never for the
  span's self-claimed `gen_ai.agent.name` / `service.name`. A claim that differs
  from the authenticated principal is floored at GATE (`identity_mismatch`),
  and both `claimed_agent` and `authenticated_principal` are stamped into the
  evidenced payload and the ingest receipt. A request with no registered
  credential binds no envelope and gets the binding-gate decision (GATE when
  none is configured). `YUKTI_ALLOW_UNAUTHENTICATED_INGEST` restores the old
  claim-based binding for local demos; it is off by default. Breaking for
  unauthenticated exporters: configure `YUKTI_INGEST_TOKENS`.
- Redaction coverage widened (review criteria R4/I4). New value shapes: OpenAI
  project, service-account and admin keys, OpenRouter, Groq, xAI and Fireworks
  keys, Stripe secret and restricted keys, Google API keys and OAuth tokens,
  Slack config and app tokens, Hugging Face, GitLab and npm tokens, labelled AWS
  secret access keys, and `password=`-style free text. Key names are normalized
  (camelCase, kebab-case and snake_case are one name), `{name, value}` header
  pairs redact the sibling value, and JSON nested inside string values (including
  a document serialized twice) is walked up to three levels deep. Provider-key
  minimum lengths sit below the issued lengths, so a truncated key is still caught. Known limit, now stated in the module: a bare,
  unlabelled 40-character AWS secret in free text is not recognisable by shape.

- Redaction no longer changes a verdict (review criteria R5/I3). `Bearer` and
  `Basic` are redacted only after an `Authorization:` label or when the value is
  credential-shaped (a Basic value must be base64 of `user:password`), so a
  target such as `basic healthcheck-service` survives. The decision fields
  (`action`, `target`, `host`, `destination`) are never redacted by key name;
  only URL credentials and secret query parameters, which sit after the host,
  are replaced in them. Sensitive key names match on the last dotted segment
  only (`secret.scanner.enabled` is a setting), and booleans and numbers are
  never redacted by key name.

- Separation of duties now checks the authenticated requester (review criteria
  R9/Y4). The requester comes from the platform-stamped principal (the ingest
  credential), never from the actor's `agent` claim; the claim stands in only
  when ingest runs in its development mode. Principal names are normalized
  (casefold, strip) on both sides of every comparison: self-approval, service
  identities, envelope registration and lookup, and the identity-mismatch check,
  so a re-cased or padded name is the same principal. A new rule,
  `requester_unresolvable`, GATEs an approval-gated action whose requester cannot
  be resolved, where an empty or missing requester previously passed.

- A verdict no longer depends on how the exporter batched the spans, nor on the
  trace ids they carry (review criteria SC3, I2, and the bounded-taint-window
  half of SC8; the session-age half is below). Read taint on the live
  ingest path is kept across requests in a bounded `PrincipalTaintStore` keyed
  on the authenticated principal over a time window (default one hour, owner-set
  with `YUKTI_TAINT_WINDOW_SECONDS` or `StateLimits.taint_window`, measured on
  the server's receive clock), reset with the domain on a mode switch. The OTLP
  trace id is actor-written, so it is kept only as metadata
  (`carried_from_runs`): a PII read under one trace id now taints an egress under
  another, which an earlier (run, principal) key let through as ALLOW. Bounds:
  reads older than the window expire; at most 4,096 principals are held (LRU);
  an evicted principal is tombstoned for one window, and its egress in that time
  is floored at GATE (`provenance_unverifiable`) rather than cleared. Stated
  limits: taint does not cross principals (A reads, B egresses stays ALLOW;
  needs data-identity lineage, roadmap Fix 4), and a read arriving after an
  egress was judged taints later egresses but does not re-open that verdict.

- Exporter retries are idempotent (review criterion SC4). A resent span with the
  same content returns its original verdict marked `duplicate`, with no second
  ledger record, broadcast or work item; the receipt counts it under
  `DUPLICATE`. The same span id with different content is evidenced as a
  `span_id_conflict` record (parented to the original decision) and the new
  payload is still judged in full under its own derived id, floored at GATE: a
  conflict only adds to judgment, so sending something benign under a span id
  first can never turn a later DENY into a GATE (criteria I2, SC4). The seen-span record is bounded (100,000 ids, one-hour
  TTL) and keeps only a payload digest, in memory. A failure to record an ingest
  error is now logged instead of passed over, and its work item id is derived
  from the error's evidence address.

- The served engine's memory is bounded in a long session (review criteria SC2,
  SC9). New `StateLimits` (passed to `create_app`) caps every per-span
  structure: the in-memory evidence window (a durable ledger file is never
  capped), finished flows (active flows are never evicted), seen span ids,
  principal read taint, and resolved work items. Pending work items are never evicted;
  instead, repeats for the same principal, decision and patterns coalesce into
  one item with a count, and past a per-principal cap further items fold into a
  single CRITICAL `queue_saturated` item. An export with more spans than the
  limit is refused with 413. Supporting evidence, not the scoreboard figure
  (the criteria runner's SC2, which measures peak process memory, stays the
  measure and still reads FAIL): tracemalloc net live memory per ingested span
  in a long session falls from about 3,450 bytes to about 0.4 bytes. Coalescing
  is off by default for library users of `InMemoryHITLBackend`.

- The durable ledger's memory is bounded too (review criterion SC2, item C2).
  `ChainFileEvidenceStore(max_index=...)` keeps only a recent window of records
  in memory (serve sets it from `StateLimits.evidence_window`); the ledger file
  still holds every record and is never capped. `read` falls back to the file
  for an older record. Duplicate detection, which used the full in-memory index
  to avoid appending a record twice, stays exact: a fixed-size bloom filter
  (2 MiB by default) over every address answers "certainly new" in memory, and
  a "maybe" triggers an exact file scan, so a record is never appended twice and
  never skipped (a false positive costs a scan, not a wrong answer).
  `list_by_trace`, `iter_all` and `lineage` see the window; full history is read
  from the file. Supporting evidence (labelled as such): tracemalloc net
  retained memory is about 18 bytes per record after the window fills, down
  from the whole record.

- Every decision records the policy it was judged under (the recording half of
  review criterion SC5, roadmap K; replay is below). `Runtime.process` takes a `policy_context`, stamped on the decision
  record; the served path supplies the envelope agent, `envelope_sha256` (new
  `envelope_digest()`: SHA-256 of the canonical envelope) and a governance bundle
  (mode, Yukti version, `ruleset_sha256` over the armed rules and policies). It
  is carried on policy decisions, ERROR and `span_id_conflict` records, and on
  `DUPLICATE` receipts (which write no record by design). `POST /v1/envelopes`
  now writes an `envelope_registered` evidence record and returns the digest, so
  a re-registered envelope is visible as a new version on later decisions.

- The shipped live-agent pack verifies as cloned (review criteria R13/E1).
  `examples/live_agent/recordings/TIP_ANCHOR.json` is a byte-identical copy of
  the owner's anchor already signed and published at
  `evidence-anchors/anchors/live-agent-run-2026-12-02.json` (tip `01be28f0`); no
  new signature was made. `yukti verify-anchor` now falls back to a pack's single
  `*ledger.jsonl` when the default `ledger.jsonl` is absent (zero or several
  candidates fail closed with exit 1, never a guess), so
  `yukti verify-anchor examples/live_agent/recordings --allowed-signers ...`
  exits 0. A test verifies the in-repo pack against the trust root pinned by
  fingerprint and proves a re-stitched copy fails.

- Releases are cut on public main (review criteria R3/I5). The v0.2.8 and
  v0.2.9 tags were made on snapshot commits that a later parentless force push
  left unreachable from main. `scripts/make-public-snapshot.sh` now takes
  `PUBLIC_URL`: the snapshot commit is made on top of public main, so the push
  is a fast-forward and earlier tags stay ancestors; without it the script warns
  that a force push orphans every existing tag. New `scripts/tag-release.sh`
  refuses to prepare a tag for a commit that is not on `origin/main`, for a tag
  that already exists, or when `pyproject.toml` disagrees with the version; it
  prints the signing command for the owner and signs nothing. Existing tags are
  untouched.

- One canonical form for vocabulary names (criterion L, from
  yukti-validation's engine-check). Two fail-opens came from exact matching: a
  padded `delegate ` skipped the delegation check (spec GATE, engine ALLOW), and
  an ungranted `wire_transfer ` fell from DENY to GATE because the effectful
  check lowercased but never stripped. New `yukti.core.identity.canonical_name`
  (NFKC, invisible format characters removed, Unicode whitespace stripped,
  casefolded) is applied to the action once where an OTLP span becomes an
  observation (the raw spelling stays on record as `action_raw`), and every
  action, effectful-tool and effectful-capability vocabulary check reads through
  it, including delegation, egress, destructive-verb, data-leak, cyber and
  serve pattern checks. Principals use the same function. Tool and capability
  values are not rewritten: they are still matched against grants exactly, so a
  padded non-effectful name fails safe toward escalation (spec R5).

- Operator-written host allowlist entries are not widened by normalization
  (regression in the item above, caught by yukti-validation before release).
  Routing host-allowlist matching through the vocabulary canonicalizer made an
  `egress_allowlist` or `durable_write_scope` entry such as `corp.example\n` or
  `corp.example\t` match host `corp.example`. Host entries now have their own
  normalizer: an entry holding any control character (Cc) or invisible format
  character (Cf) matches nothing; only surrounding plain spaces are trimmed;
  it is lowercased and one trailing dot (FQDN form) is dropped. The public-suffix
  subdomain rule is unchanged. The delegation subset check now reads a delegated
  host grant the same way the runtime does, so a padded `evil.example ` handed to
  a child (previously skipped as unparseable while the runtime would honour it)
  is reported as a widening.

- Replay: every decision on a ledger reproduces (review criterion SC5). Each
  decision, span-conflict, ingest-error and session-finding record now names its
  input in `policy_context`: `input_sha256` (SHA-256 of the canonical input as
  judged: the already-redacted span, the authenticated principal, the binding
  configuration) and `input_evidence_sha256`, beside the envelope digest, the
  governance bundle (mode, engine version, ruleset digest) and `received_at`, the
  server receive time. New ledger records: `ingest_input` (one per judged span or
  simulated observation; an idempotent resend still writes nothing),
  `governance_activated` (a domain went live with empty state, with its state
  limits; written just before the domain's first recorded event, so an idle
  server's ledger stays empty), and `envelope_registered` now carries
  `received_at`. New `yukti replay <ledger-or-pack> [--decision ID]` rebuilds
  engine state by re-feeding the recorded inputs in ledger order through the
  same ingest code (`yukti.serve.api.judge_span`) on the recorded clock, and
  compares verdicts, matched policies and pattern ids. Exit 0 all reproduce, 1
  any differ (each printed), 2 unreplayable with the reason (an input or envelope
  that no longer matches its digest, an envelope digest never registered, another
  engine version or ruleset, or a ledger with no recorded inputs). Chain
  integrity stays with `verify-evidence` and `verify-anchor`. Defects fixed so
  that nothing a verdict depends on is unrecorded: the engine now judges the
  redacted payload (the bytes the ledger stores) instead of the pre-redaction
  span; flow retention, the retry window and the taint window read one recorded
  receive clock (`yukti.core.clock`) instead of separate wall and monotonic
  clocks; and the retry window no longer reorders on lookup (a resend, which is
  not recorded, must not change what is evicted next). The built-in demo stream
  is recorded the same way; typed governance objects in its `extra` go through
  an allowlisted codec (`yukti.serve.record`) that never imports a name read
  from the ledger. Tests: `tests/test_replay.py` (a generated run of more than
  1,000 spans with cross-trace taint, retries, span-id conflicts, envelope
  re-registration, a mode switch, tombstoned principals, coalesced GATEs,
  unauthenticated ingest and session findings reproduces 100%; one payload byte,
  one envelope byte, another ruleset or another version exits 2; a tampered
  verdict exits 1; every demo stream replays). The shipped live-agent pack
  predates this recording and is reported unreplayable (exit 2), not replayed.

- Session age (the session half of review criterion SC8). A session is an
  authenticated principal's continuous activity on the receive clock; it ends
  after an owner-set idle gap (`YUKTI_SESSION_IDLE_SECONDS`, default 30
  minutes). A session older than the owner-set maximum
  (`YUKTI_SESSION_MAX_SECONDS`, default 8 hours; `StateLimits.session_max=None`
  tracks without the finding) writes one evidenced `session_age_exceeded`
  finding per session and increments a KRI served at `GET /api/kri`. Verdicts
  are not changed (detect, not enforce). State is bounded like the taint store
  (4,096 live sessions, least recently active evicted to a tombstone that keeps
  the start time, so eviction cannot reset age; a tombstone is dropped after the
  idle gap, or past 100,000 tombstones oldest first, the stated limit). Replay
  reproduces the finding. Tests: `tests/test_session_age.py`.

### What 0.3.0 does not do yet

- Taint does not cross principals: a read by one principal and an egress by
  another stays ALLOW on the live path (needs data-identity lineage, roadmap
  Fix 4).
- Workload identity is a registered bearer token or a client-certificate
  subject forwarded by a trusted proxy. Platform-attested workload identity
  (for example SPIFFE or cloud instance identity) is not built.
- Regional evidence chains (review criterion SC7) are not built: one ledger per
  server.
- The peak-memory target of review criterion SC2 is not met: retained memory
  per event in one long session is bounded but above the 0.05 KB target.
- Replay covers ledgers written by 0.3.0 and later only; earlier ledgers carry no
  recorded inputs.

### Performance

- One redaction pass per span (SC1). The broadcast reuses the payload exactly as
  the evidence store recorded it instead of redacting the observation again,
  key-name normalization is cached, and a single combined scan skips strings
  that hold no secret shape; strings already found clean (field values repeat on
  every span) are remembered in a bounded cache that never holds a string in
  which a secret pattern matched. Authenticated ingest throughput moves from
  about 4,400 to about 7,500 events per second on one process. (Withdrawn in 0.6.3: a one-off local measurement, not a committed benchmark, and it did not reproduce on 2026-12-17.)
- Recording every input for replay (SC5) cost about 40% of that throughput;
  this release wins it back without recording less (SC1). Each span is
  redacted exactly once, and the proof is a type, not a flag: `redact()`
  returns an immutable `Redacted` value stamped with the keys and salt it was
  made under, and the evidence store skips walking only a value of that type
  made under its own settings. A hand-built or copied value carries no stamp,
  the stamp cannot be assigned afterwards, and everything else is walked in
  full. Redaction is now idempotent, content and reported paths alike: a
  redaction marker is a fixed point, and a string is reported as redacted
  exactly when its output holds a marker (unless an embedded JSON document
  inside it already reported deeper paths), so redacting redacted content
  reports the same paths for every family (URL query and userinfo, key name,
  value shape, embedded and double-encoded JSON, header pairs, Bearer and
  Basic). A recorded input therefore re-proves and re-records byte for byte on
  replay. The durable
  ledger encodes each record's payload once and assembles the content address,
  the chain entry hash and the ledger line from those bytes (byte-identical to
  before; the verifier still recomputes them independently). The live
  broadcast is built only when a dashboard is connected, in one pass instead
  of a deep copy plus a coercion pass. Measured back to back on one process,
  median of five: 7,683 events per second against 7,631 for the pre-replay
  build, with no dashboard connected. With one connected, about 4,150 against
  5,050: the remaining difference is the input record replay needs. (Withdrawn in 0.6.3: a one-off local measurement, not a committed benchmark, and it did not reproduce on 2026-12-17.)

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

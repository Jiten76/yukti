# 0003: State that survives, data between agents, and stopping the first call

Status: built 2026-12-24, released in 0.8.0 on 2026-12-29.

## Why

Measured on 0.7.1 with real server processes: a sensitive read followed by a send gave
DENY in one process. After a restart it gave ALLOW. With the read on one copy and the send
on another it gave ALLOW. Two copies on one ledger broke its chain. After 105,000 other
agents had read something, the first read was forgotten without a flag. The test suite was
green throughout.

An outside review added: the DENY came after the call had left, data handed to another
agent was lost, and one growing file would not scale.

## Decisions

1. **State in one SQLite file, shared by copies on one host.** A read is on disk before its
   answer is given. Evidence stays in a separate ledger for each copy. SQLite needs no new
   dependency; it cannot be shared between hosts.
2. **Unknown is not clean.** When the state cannot be read, or its history has a gap, a send
   is held, never allowed.
3. **Data follows files and hand-offs.** The holder of data it did not read itself is held
   for a human (GATE). DENY stays for an agent's own read, where the evidence is direct.
4. **The gateway stops the call, Yukti does not.** The gateway writes a labelled read to its
   own disk before forwarding it and compares each send with that record and its copy of
   Yukti's policy. Yukti judges every call afterwards and is on no call's path.
5. **A person releases one call by signing it.** The signature covers agent, tool, target,
   the hash of the arguments and an expiry. It never stands in for the money check.
   The gateway claims it from Yukti before the call leaves, so it works once across all
   gateways. That rare call is the only one that waits for Yukti.
6. **The ledger can be cut into segments** kept in storage that refuses deletion, with one
   chain of hashes across the cuts.

## What was tested, and how

In `prodlab/` of the reference stack: three copies of Yukti, two gateway pools and an object
store in containers. The proof that a call was stopped is the destination's own record of
what arrived. With the guard on nothing that should be stopped arrived, including when a
gateway and a copy of Yukti were killed under load. With the guard off the leaks arrived,
which shows that the tests can fail.

## What a review found before release

A reviewer who had not written the code found ten ways past the first version. All ten were
confirmed and fixed. `tests/production/test_review_findings.py` holds Yukti's half and the
gateway's unit tests the other. The worst: one malformed request could stop a pool's copies
for ever; a hand-off expired before the data that came back through it; a file written while
another agent was reading it passed its data on unseen; one signature worked once at each
gateway instead of once.

## Limits

- **A shared file stays marked.** Once sensitive data was written to it, whoever reads it is
  held when sending. There is no way yet to declare a file clean; use a new name.
- **A hand-off counts for 24 read windows** (24 hours by default) after it was last made, so
  an agent that delegated is also held for what its helper reads later on other work.
- **More than 2,000 agents below one are not followed.** Such an agent is held when it sends.
- **One host**, for the state file. For several see [0004](0004-several-hosts.md).
- **The order of calls rests on the gateways' clocks.** A gateway whose clock is wrong by more
  than `YUKTI_CLOCK_SKEW_SECONDS` can hide a leak or accuse an honest send. If its clock says
  that a read came first, that is believed, however close the two are.
- **A late copy is put in order only if it is not older than the read window, and a hand-off
  never is**: hand-offs count from when Yukti hears of them, for sends judged after that.
- **After the state is lost, earlier sends are not looked at again** except those in the
  server's own ledger.
- **A copy that lost its disk, or that meets an empty database, needs the locked storage to start**
  if its ledger is cut: then it reads its whole history. A plain restart does not: since 2026-12-30
  the segments with its most recent records always stay on its disk, whatever
  `YUKTI_LEDGER_KEEP_SEGMENTS` says. Before, it read them from the storage and could not start
  while that was away.
- **A second gateway pool learns of a read when it next copies the policy**, about a second
  later. A leak there before that is detected, not stopped.
- **What a helper already held is not followed.** If B read sensitive data before A gave it
  work, and B's answer carries it, A's send is ALLOW. This keeps A from being held for
  unrelated work of B, and it is a real way out for data. The generated attacks measure it.
- **A recipient is read only from `destination`** (or `target`, for a write to a repository or
  package index). One that appears only in `url.full`, `server.address` or the tool's
  arguments is not seen. Whoever produces the spans must copy it.
- **Only declared data is followed.** A tool whose table entry has no data label, or that
  writes to a place no `resource` names, is invisible to this.
- **Agents a relay may vouch for are listed at start.** Adding one needs a restart.
- **Instruction lookups by span are in memory** and are lost on restart.
- **An old state file put back by hand is not detected.**
- **Hardware keys**: the tests show that a software key is refused by default. No approval
  was signed with a real security key.
- **No throughput is claimed.** The load tests ran on one laptop that also ran the load
  generator, and there is no committed benchmark of this version.

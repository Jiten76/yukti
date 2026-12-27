# 0004: Yukti copies on several hosts

Status: built 2026-12-24, not released, awaiting the owner.

## Why

Decision 0003 keeps what each agent has read in one SQLite file, which works for copies on
one host. If that host or its disk is lost, so is the state, and copies on other hosts
cannot see it.

## Decisions

1. **Postgres, with the same tables and statements.** `YUKTI_STATE_URL` selects it. The file
   stays the default. The driver is an extra (`pip install 'yukti[postgres]'`). Each copy
   still keeps its own ledger on its own disk.
2. **A read is confirmed only when it is committed.** With synchronous replication it is then
   also on a standby, and a failover loses nothing that was confirmed.
3. **Lost history is noticed.** Each copy keeps a counter in the database and looks for its
   last confirmed value on every new connection. If it is missing, or the database was
   promoted or restored and nothing shows that all was kept, every send goes to a human for
   one read window. A copy can only miss what it wrote itself: see the limits.
4. **No answer is no permission.** A database that is silent for 5 seconds is given up and
   the request gets a 503. The gateway goes on deciding from its own copy meanwhile.
5. **Clocks are measured, not trusted.** Whether a read came before or after a hand-off
   decides what is held. Each copy measures its distance to the database's clock and stores
   that clock's time. More than 2 seconds away, it refuses to judge.
6. **An old primary is not believed**, if commits wait for a standby. It still answers
   look-ups, but with no standby left it cannot finish a commit. So the
   look-ups of a request and a commit are sent together, on one connection, and nothing is
   judged on them unless the commit succeeds. The gateway's copy is given out under the same
   rule. If the connection changed since the request began, the request is refused. An idle
   copy commits about every 2 seconds.
7. **A database on another host must prove who it is** (`sslmode=verify-full`). Whoever can
   change this traffic can hide a read.
8. **A request waits for the database a fixed number of times, not once per event.** One trip
   asks for everything up to 500 events need, including who the caller is and what every
   agent below theirs has read. A second commits their reads and hand-offs, if there are
   any, before one of them is recorded or answered. A last one stores span ids and session
   ages. Within the request each event counts for the ones after it. An item for a human
   takes two more trips each.

## What was tested, and how

`tests/production/test_postgres_state.py` and, on Postgres, every other test in that
folder. Each safeguard above was also removed in turn to see a test fail.

`prodlab/hosts.py` in the reference stack runs three copies, each with its own disk, and
three Postgres servers with a synchronous standby and verified TLS. It destroys a copy with
its disk, cuts one off the network, freezes the primary, kills it under load and promotes a
standby, and brings the old primary back. It also freezes a copy while the database changes
hands, with sends waiting for it. With the check of decision 6 taken out (and the idle
commits off, which usually hide the gap) all 24 waiting sends were allowed for an agent
whose read was confirmed elsewhere; with it all 24 were refused. Every read confirmed before the failover was known
to every copy after it. A control switches synchronous replication off: reads are then lost,
and every agent concerned was held.

The reference stack also runs all of this on six machines made out of containers, with
Patroni and etcd choosing the primary and nobody stepping in (`prodlab/failures.py`): power
loss, lost disks, cut-off primaries, a hung Patroni whose Postgres runs on, delay and loss,
a full disk, and etcd without a majority.

## What a review found before release

A reviewer who had not written the code found eight problems. The worst: a copy still
connected to a replaced primary could allow a send for about 2.5 seconds; hand-offs and
marks on files were not rebuilt from the ledger, so the hold for lost history ended before
they were known again; a loss was forgotten if the database came back empty; and the gateway
stored incomplete history before noting that it was incomplete. These and three smaller ones
are changed in the code. The eighth, a disk put back, is a limit below. Testing the first
showed one more: a copy could return to the old primary many times in a row by chance. It
now tries the other servers first.

A second reviewer, given only the code, found the check of decision 6 too narrow. It covered
sends and the gateway's copy. A file written through a copy still on the old primary was
not marked, for good, and whoever read it could send. The check could also have been made on
a different connection from the look-up. Both were reproduced in tests, then changed.

## Fewer trips (2026-12-25)

The first version asked for one thing at a time: 13 trips for a send, 10 for a read, 107 for
50 events by 50 agents, counted on the wire. Now it is 2, 3 and 2. An event on a shared file
and a hand-off take one more, to look again before they store what is passed on
(`tests/production/test_database_trips.py` fails if these grow).

A reviewer who had not written this change found eight faults in it, before it was
committed. In three of them a send was allowed that the first version held: a read confirmed
while a batch was being prepared never reached the file or agent it was passed on to; agents
named by a number or nested very deep were not found; and a slow dashboard let another
request in between looking up and judging, after which the ledger did not replay. A slow
Slack webhook did the same. Each now has a test that fails without its fix. A copy judges
one request at a time, and messages are sent when it is done.

The old and the new code were given the same random requests with files, hand-offs, repeats,
changed envelopes, and agents named by number or nested deep. With a file as the shared state
every decision was the same. On Postgres one decision differed in six runs: the first version
held a hand-off to the registered agent "7" because it did not find it by number, and the new
one allows it. In another run the gateway's feed now names data an agent holds that the first
version had missed, because a name was nested deep. With only its look-up of such names
corrected, the first version gives the same decisions, feed and data held in both runs.

## Limits

- **The failover setup decides what is safe.** The old primary must not find a standby that
  still confirms its commits. With Patroni use `synchronous_mode: on`, which names the one
  standby that confirms and is the only one promoted. With "any one of two" the other
  standby can confirm for the old primary until it is told to follow the new one.
- **If confirmed commits are lost after all, only a copy that wrote one of them notices**, and
  only when it reconnects. Until then, or for ever if that copy is lost too, other copies
  can allow a send. This needs a failover without a synchronous standby.
- **A copy answers one request at a time and waits for the standby's disk in each.** On the
  laptop's containers that wait was about 10 ms, and it now limits single events more than
  the network does. Events sent in batches share it. The gateway sends up to 100 together.
- **A request is judged as things stood when it was looked up.** A read that another copy
  confirms while the request is being handled counts from the next request on. What is
  passed on through a file or a hand-off is worked out again in the transaction that stores
  it. On Postgres a read confirmed during that one trip can still be missing from it.
- **A database disk put back to an earlier state while every copy is stopped is not
  noticed.** A copy that is running does notice.
- **The database servers' clocks must agree.** After a failover to a server whose clock is
  behind, a copy waits until it has caught up.
- **The hosts were containers on one computer.** Separate disks and addresses, but one
  kernel. No test ran on separate machines or across data centres.
- **Yukti does not manage Postgres.** Choosing a new primary, and making sure there is only
  one, is the job of a failover tool. `/readyz` reports
  `state_replicated`: false means a failover can lose confirmed reads.
- **After a real loss, not everything heals.** Envelopes, revoked tokens, used releases,
  hand-offs and marks on shared files changed in the lost moments must be checked by hand;
  the log says so. The hold of one read window only covers reads.
- **One database takes all writes.** It is the ceiling for one deployment. Regions can each
  have their own (`{region}` in the URL).
- **Events closer together than the clocks can tell apart are held.** A read and a hand-off
  within a few milliseconds of each other, more on a slow network, cannot be put in order for
  certain, so the hand-off counts as first and the send goes to a human.
- **A connection pooler in transaction mode will not work**: settings are made per
  connection.
- **Moving from the file to Postgres** rebuilds reads, envelopes, hand-offs and marks on
  files from each copy's own ledger and sends every egress to a human for one window. What
  passed between agents of different copies, and the human queue, are not moved.
- **No throughput is claimed.**

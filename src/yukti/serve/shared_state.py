"""State that decides verdicts, kept outside any one process.

Until 0.7.1 the read history, task envelopes, judged span ids, session ages and the
human queue lived in one process's memory. A restart, or a second copy of the server,
forgot them, and forgetting a sensitive read turns a DENY into an ALLOW (measured
2026-12-24). :class:`SharedState` keeps them in one transactional database that every
copy reads before it decides and commits to before it answers.

Rules:

* A read of labelled data is committed, and flushed to disk, before the span is
  recorded or answered. A crash can therefore leave a read that was never answered
  (more friction), never an answered read that was lost.
* If the database cannot be read or written, :class:`StateUnavailable` is raised and
  the request gets a 503. Nothing is judged on state the server could not see.
* If the database is new but the ledger beside it is not, history is known to be
  missing. Reads and envelopes are rebuilt from that ledger, and because other copies
  may have held more, every egress goes to a human for one full window.

The backend here is SQLite in WAL mode: safe for several processes on ONE host. It must
not be put on a network filesystem, and it is not replication: losing that disk loses
the state (the rule above then applies). For copies on several hosts,
:class:`~yukti.serve.postgres_state.PostgresState` keeps the same tables in Postgres. Both
run the SQL below, so it is written in what the two have in common.
"""

from __future__ import annotations

import json
import logging
import os
import sqlite3
import time
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from contextlib import contextmanager, nullcontext
from contextvars import ContextVar
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Protocol

from yukti.core.hitl.base import HITLBackend, Intervention, InterventionType, Priority
from yukti.core.hitl.in_memory import _PRIORITY_ORDER, _coalesce_key

SCHEMA = """
CREATE TABLE IF NOT EXISTS scopes (scope TEXT PRIMARY KEY, gap_until REAL NOT NULL);
CREATE TABLE IF NOT EXISTS ledgers (
  scope TEXT, ledger TEXT, PRIMARY KEY (scope, ledger)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS reads (
  scope TEXT, principal TEXT, cls TEXT, own INTEGER, at REAL NOT NULL, run TEXT NOT NULL,
  PRIMARY KEY (scope, principal, cls, own)) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS reads_at ON reads (at);
-- when a holder first had a class: a gateway's time, or 0 when only an agent says so.
-- followed: from when on all it did with the class is known and answered (order.py)
CREATE TABLE IF NOT EXISTS firsts (
  scope TEXT, principal TEXT, cls TEXT, own INTEGER, first REAL NOT NULL, at REAL NOT NULL,
  followed REAL,
  PRIMARY KEY (scope, principal, cls, own)) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS firsts_at ON firsts (at);
-- calls gateways saw, by when they happened (order.py)
CREATE TABLE IF NOT EXISTS moves (
  scope TEXT, span TEXT, who TEXT NOT NULL, kind TEXT, place TEXT NOT NULL, at REAL NOT NULL,
  answered TEXT NOT NULL, PRIMARY KEY (scope, span, kind)) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS moves_who ON moves (scope, who, at);
CREATE INDEX IF NOT EXISTS moves_place ON moves (scope, place, at);
CREATE INDEX IF NOT EXISTS moves_at ON moves (at);
CREATE TABLE IF NOT EXISTS handoffs (
  scope TEXT, parent TEXT, child TEXT, at REAL NOT NULL, last REAL NOT NULL,
  PRIMARY KEY (scope, parent, child)) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS handoffs_child ON handoffs (scope, child);
CREATE TABLE IF NOT EXISTS envelopes (
  scope TEXT, agent TEXT, digest TEXT NOT NULL, doc TEXT NOT NULL,
  declared_by TEXT, evidence TEXT, at REAL NOT NULL,
  PRIMARY KEY (scope, agent)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS releases (
  scope TEXT, id TEXT, agent TEXT NOT NULL, doc TEXT NOT NULL, expires REAL NOT NULL,
  at REAL NOT NULL, used_by TEXT, PRIMARY KEY (scope, id)) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS releases_agent ON releases (scope, agent);
CREATE TABLE IF NOT EXISTS changes (
  scope TEXT, agent TEXT, n INTEGER NOT NULL, PRIMARY KEY (scope, agent)) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS changes_n ON changes (n);
CREATE TABLE IF NOT EXISTS spans (
  scope TEXT, span TEXT, digest TEXT NOT NULL, decision TEXT NOT NULL,
  patterns TEXT NOT NULL, evidence TEXT, at REAL NOT NULL,
  PRIMARY KEY (scope, span)) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS spans_at ON spans (at);
CREATE TABLE IF NOT EXISTS sessions (
  scope TEXT, principal TEXT, started REAL NOT NULL, last REAL NOT NULL,
  reported INTEGER NOT NULL, PRIMARY KEY (scope, principal)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS work (
  scope TEXT, id TEXT, state TEXT NOT NULL, ckey TEXT, principal TEXT NOT NULL,
  counted INTEGER NOT NULL, rank INTEGER NOT NULL, created REAL NOT NULL,
  resolved REAL, doc TEXT NOT NULL, PRIMARY KEY (scope, id)) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS work_key ON work (scope, state, ckey);
CREATE INDEX IF NOT EXISTS work_principal ON work (scope, state, principal);
CREATE TABLE IF NOT EXISTS work_alias (
  scope TEXT, id TEXT, target TEXT NOT NULL, PRIMARY KEY (scope, id)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS credentials (
  token_sha256 TEXT PRIMARY KEY, principal TEXT NOT NULL, created REAL NOT NULL,
  created_by TEXT NOT NULL, revoked REAL, revoked_by TEXT) WITHOUT ROWID;
"""

_PRUNE_EVERY = 2_000


_logger = logging.getLogger(__name__)


def resource_holder(resource: str) -> str:
    """The key a shared resource holds data under. It starts with a separator that no
    normalized agent name can start with, so a resource can never pose as an agent."""
    return _RESOURCE + resource


_RESOURCE = "\x1f"
#: a hand-off is forgotten this many read windows after it was last made. The agent may
#: still be at work and send its answer back long after it was given the task.
_HANDOFF_WINDOWS = 24
#: past this many agents below one, its hand-offs are not followed and it holds UNFOLLOWED
_MAX_BELOW = 2000
#: a data class no envelope grants, so whoever holds it is held for a human when it sends
UNFOLLOWED = "unknown.too_many_hand_offs"


class StateUnavailable(RuntimeError):
    """The shared state could not be read or written; nothing may be judged."""


class Doc(str):
    """Text that is stored and never compared or indexed, so it may be of any length."""


#: a statement and its values
Ask = tuple[str, tuple[Any, ...]]
#: spans of one request that are looked up, and whose reads are committed, together
SPANS_TOGETHER = 500


def _parts(names: Iterable[str]) -> list[list[str]]:
    """Names in groups small enough for one statement."""
    todo = sorted(set(names))
    return [todo[i : i + 500] for i in range(0, len(todo), 500)]


class Tx(Protocol):
    """What the statements below need from a transaction, on either database."""

    def execute(self, sql: str, args: Sequence[Any] = ..., /) -> Any: ...
    def executemany(self, sql: str, rows: list[tuple[Any, ...]], /) -> Any: ...


class _Request:
    """What one request has looked up, so that a batch of spans asks once.

    Envelopes, span ids, session ages and whether history is known to be missing are
    taken as they were when the request began. What agents hold is looked up again for
    each ``SPANS_TOGETHER`` spans, and what those spans add to it counts for the ones
    after them at once."""

    def __init__(self) -> None:
        self.known: dict[tuple[Any, ...], Any] = {}
        #: what is written when the request ends: judged span ids, and session ages
        self.spans: dict[tuple[SharedState, str], dict[str, tuple[Any, ...]]] = {}
        self.sessions: dict[tuple[SharedState, str], dict[str, tuple[Any, ...]]] = {}
        #: sessions with a finding that is not on the ledger yet: not to be stored as reported
        self.unreported: set[tuple[SharedState, str, str]] = set()
        #: what the agents of the spans now being prepared hold (:meth:`SharedState.look_up`)
        self.held: dict[tuple[SharedState, str], _Held] = {}
        #: the connection each database was asked on: one for the whole request
        self.epochs: dict[SharedState, int] = {}


_REQUEST: ContextVar[_Request | None] = ContextVar("yukti_request", default=None)


@contextmanager
def one_request() -> Iterator[None]:
    """Keep look-ups for the length of a request, and store its span ids at its end."""
    request = _Request()
    token = _REQUEST.set(request)
    try:
        yield
    finally:
        _REQUEST.reset(token)
        for db, scope in {**request.spans, **request.sessions}:
            with _logged("span ids not remembered; a retry would be judged again"):
                db.finish(scope, request.spans.get((db, scope), {}),
                          {who: row for who, row in request.sessions.get((db, scope), {}).items()
                           if (db, scope, who) not in request.unreported})


class _Held:
    """What agents and shared resources hold, as looked up at one moment, plus what the
    spans judged on it have added since. Every answer about inherited data comes from
    here, whether one agent was asked for or a batch."""

    def __init__(self, db: SharedState, scope: str, since: float,
                 ask: Callable[[Sequence[Ask]], list[list[Any]]] | None = None) -> None:
        self.db, self.scope, self.since = db, scope, since
        self.ask = ask or db.ask
        self.known: set[str] = set()
        #: holder -> (class, read by itself) -> (at, run)
        self.reads: dict[str, dict[tuple[str, int], tuple[float, str]]] = {}
        #: giver -> agent it handed work to -> when first
        self.below: dict[str, dict[str, float]] = {}
        #: added and not yet committed
        self.new_reads: dict[tuple[str, str, int], tuple[float, str]] = {}
        #: when each was first held, if a gateway says so
        self.new_firsts: dict[tuple[str, str, int], float] = {}
        self.new_hand_offs: dict[tuple[str, str], tuple[float, float]] = {}
        #: what was added, in order, and who passed on what it holds
        self.log: list[tuple[str, tuple[Any, ...]]] = []
        self.givers: set[str] = set()

    # -- looking up ----------------------------------------------------------------
    def asks(self, names: Iterable[str]) -> list[Ask]:
        """The statements for these names and every agent below them, however deep."""
        out: list[Ask] = []
        until = (self.since, _RESOURCE, " ")
        for part in _parts(names):
            marks = ",".join("?" * len(part))
            below = (
                "WITH RECURSIVE below(agent) AS (SELECT parent FROM handoffs WHERE scope=? AND "
                # CROSS JOIN: SQLite must go from an agent to its hand-offs, by index
                f"parent IN ({marks}) UNION SELECT h.child FROM below b CROSS JOIN handoffs h "
                "WHERE h.scope=? AND h.parent=b.agent) ")
            some = "(SELECT agent FROM below LIMIT {})"
            # hand-offs first: one made between the statements then brings its reads along
            out += [
                (f"{below}SELECT b.agent, h.child, h.at FROM {some.format(_MAX_BELOW * 2)} b "
                 "LEFT JOIN handoffs h ON h.scope=? AND h.parent=b.agent", (self.scope, *part, self.scope, self.scope)),
                (f"{below}SELECT principal, cls, own, at, run FROM reads WHERE scope=? AND at>=? "
                 # not reached unless the first answer was cut, and then it is not used
                 f"AND principal IN {some.format(_MAX_BELOW * 4)}",
                 (self.scope, *part, self.scope, self.scope, self.since)),
                # what is on a shared resource does not expire
                ("SELECT principal, cls, own, at, run FROM reads WHERE scope=? AND "
                 f"(at>=? OR (principal>=? AND principal<?)) AND principal IN ({marks})",
                 (self.scope, *until, *part)),
            ]
        return out

    def learn(self, names: Iterable[str], answers: list[list[Any]]) -> None:
        self.known |= set(names)
        for edges, below, own in zip(*(iter(answers),) * 3, strict=True):
            self._add_reads(own)
            if len({agent for agent, _, _ in edges}) >= _MAX_BELOW * 2:
                continue  # cut short: hand-offs are then looked up level by level
            self._add_reads(below)
            for agent, child, at in edges:
                self.known.add(agent)
                self.below.setdefault(agent, {})
                if child is not None:
                    self.below[agent][child] = at
        # without a row in the answer it handed nothing on, unless the answer was cut
        for edges, part in zip(answers[::3], _parts(names), strict=True):
            if len({agent for agent, _, _ in edges}) < _MAX_BELOW * 2:
                for name in part:
                    self.below.setdefault(name, {})

    def _add_reads(self, rows: list[Any]) -> None:
        for who, cls, own, at, run in rows:
            self.reads.setdefault(who, {})[cls, int(own)] = (at, run)

    def need(self, names: Iterable[str]) -> None:
        missing = [n for n in names if n not in self.known]
        if missing:
            self.learn(missing, self.ask(self.asks(missing)))
            self._replay()
        if flat := [n for n in names if n not in self.below]:
            answers = self.ask([ask for part in _parts(flat) for ask in (
                ("SELECT parent, child, at FROM handoffs WHERE scope=? AND parent IN "
                 f"({','.join('?' * len(part))})", (self.scope, *part)),
                ("SELECT principal, cls, own, at, run FROM reads WHERE scope=? AND at>=? AND "
                 f"principal IN ({','.join('?' * len(part))})", (self.scope, self.since, *part)),
            )])
            self.below.update({n: {} for n in flat})
            for edges, reads in zip(answers[::2], answers[1::2], strict=True):
                self._add_reads(reads)
                for parent, child, at in edges:
                    self.below[parent][child] = at
            self._replay()

    def _replay(self) -> None:
        """What was looked up now does not have what these spans added before."""
        for (who, cls, own), (at, run) in self.new_reads.items():
            self._read(who, cls, own, at, run)
        for (parent, child), (at, _) in self.new_hand_offs.items():
            self._hand(parent, child, at)

    # -- adding --------------------------------------------------------------------
    def do(self, what: str, *args: Any) -> None:
        """Add something, and remember it so that :meth:`again` can."""
        self.log.append((what, args))
        getattr(self, what)(*args)

    def again(self, ask: Callable[[Sequence[Ask]], list[list[Any]]]) -> _Held:
        """The same added to what the givers hold NOW. What is passed on is copied once
        and never corrected, so a read that was confirmed since the look-up must be in it."""
        fresh = _Held(self.db, self.scope, self.since, ask)
        fresh.learn(self.givers, ask(fresh.asks(self.givers)))
        for what, args in self.log:
            getattr(fresh, what)(*args)
        return fresh

    def pass_on(self, giver: str, taker: str, how: str, at: float, start: float) -> None:
        self.givers.add(self.db.stored(giver))
        for c in sorted({*self.own(giver, start), *self.inherited(giver, start)}):
            self.add_read(taker, c, 0, at, how)

    def _read(self, who: str, cls: str, own: int, at: float, run: str) -> bool:
        mine = self.reads.setdefault(who, {})
        if (cls, own) in mine and at < mine[cls, own][0]:
            return False  # a newer time never moves back
        mine[cls, own] = (at, run)
        return True

    def _hand(self, parent: str, child: str, at: float) -> None:
        if parent in self.below:
            self.below[parent][child] = min(at, self.below[parent].get(child, at))

    def add_read(self, who: str, cls: str, own: int, at: float, run: str,
                 first: float = 0.0) -> None:
        who, cls, run = (self.db.stored(v) for v in (who, cls, run))
        self.new_firsts[who, cls, own] = min(first, self.new_firsts.get((who, cls, own), first))
        before = self.new_reads.get((who, cls, own))
        if before is None or at >= before[0]:
            self.new_reads[who, cls, own] = (at, run)
        self._read(who, cls, own, at, run)

    def add_hand_off(self, parent: str, child: str, at: float) -> None:
        parent, child = self.db.stored(parent), self.db.stored(child)
        first, last = self.new_hand_offs.get((parent, child), (at, at))
        self.new_hand_offs[parent, child] = (min(first, at), max(last, at))
        self._hand(parent, child, at)

    # -- answers -------------------------------------------------------------------
    def own(self, who: str, since: float) -> dict[str, tuple[float, str]]:
        who = self.db.stored(who)
        self.need([who])
        return {c: got for (c, own), got in self.reads.get(who, {}).items()
                if own and got[0] >= since}

    def inherited(self, holder: str, since: float) -> dict[str, tuple[float, str]]:
        """See :meth:`SharedState.inherited`."""
        holder = self.db.stored(holder)
        self.need([holder])
        out = {c: got for (c, own), got in self.reads.get(holder, {}).items()
               if not own and got[0] >= since}
        # agent below the holder -> from when on its reads count (the earliest of all routes)
        start = {holder: float("-inf")}
        frontier = {holder}
        while frontier:
            self.need(sorted(frontier))
            later: set[str] = set()
            for agent in frontier:
                for child, at in self.below[agent].items():
                    begins = max(at, start[agent])
                    if begins < start.get(child, float("inf")):
                        start[child] = begins
                        later.add(child)
            frontier = later
            if len(start) > _MAX_BELOW:
                out[UNFOLLOWED] = (time.time(), f"more than {_MAX_BELOW} agents below it")
                break
        self.need(sorted(start))
        del start[holder]
        for agent, begins in sorted(start.items()):  # of two at one time, always the same
            for (cls, _), (at, _) in sorted(self.reads.get(agent, {}).items()):
                if at >= max(begins, since) and (cls not in out or at > out[cls][0]):
                    out[cls] = (at, f"from agent {agent}")
        return dict(sorted(out.items()))


_ENVELOPES = ("SELECT agent, digest, doc, declared_by, evidence FROM envelopes WHERE scope=? "
              "AND agent IN ({})")
_SPANS = ("SELECT span, digest, decision, patterns, evidence, at FROM spans "
          "WHERE scope=? AND at>=? AND span IN ({})")
_SESSIONS = ("SELECT principal, started, last, reported FROM sessions WHERE scope=? "
             "AND principal IN ({})")
_RELEASES = ("SELECT agent, doc FROM releases WHERE scope=? AND expires>? AND used_by IS NULL "
             "AND agent IN ({})")
_GAP = "SELECT gap_until FROM scopes WHERE scope=?"
_CREDENTIAL = "SELECT principal, revoked FROM credentials WHERE token_sha256=?"
#: who changed after a change; a child's new read also changes what those above it hold
_CHANGED = (
    "WITH RECURSIVE up(agent) AS (SELECT agent FROM changes WHERE n>? AND scope=? UNION "
    "SELECT h.parent FROM up CROSS JOIN handoffs h WHERE h.child=up.agent AND h.scope=?) "
    "SELECT agent FROM up")


def _is_position(text: str) -> bool:
    """Whether a database can count this far: it comes from whoever reads the feed."""
    return text.isdecimal() and len(text) <= 18 and int(text) > 0


class SharedState:
    """One database, any number of server processes on this host."""

    #: changes when the database behind the connection may be another one
    epoch = 0

    #: appended to a SELECT whose rows the same transaction goes on to change
    for_update = ""

    def __init__(self, path: str | Path, *, busy_seconds: float = 5.0,
                 durable: bool = True) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        # it names agents and holds token hashes: readable by the server's user only
        os.close(os.open(self.path, os.O_RDWR | os.O_CREAT, 0o600))
        try:
            # two connections to one database: ``_safe`` flushes to disk on every
            # commit (reads, envelopes, credentials, human work); ``_fast`` does not
            # (span ids, sessions), where losing the last moments in a power cut only
            # means a retry is judged again. Both survive a process kill.
            self._safe = self._connect("FULL" if durable else "OFF", busy_seconds)
            self._fast = self._connect("NORMAL" if durable else "OFF", busy_seconds)
        except sqlite3.Error as exc:
            raise StateUnavailable(f"{self.path}: {exc}") from exc
        self._ops = 0

    def ask(self, asks: Sequence[Ask], /) -> list[list[Any]]:
        """Answer several look-ups, and make sure that the answers came from the database
        in charge. A file on this host has no rival; one on another host may, and there
        this takes one trip however many look-ups there are."""
        return [self.query(sql, args) for sql, args in asks]

    def prove(self) -> None:
        """Make sure that the database this copy is connected to is the one in charge."""
        self.ask([])

    def stored(self, key: str) -> str:
        """How the database writes this key."""
        return key

    def _floor_gap(self, db: Tx, scope: str) -> None:
        """Extend a scope's gap by what is known to be missing from the whole database."""

    def ledger_id(self, path: Path) -> str:
        """What tells one ledger from every other that uses this database."""
        return str(path.resolve())

    def _connect(self, synchronous: str, busy: float) -> sqlite3.Connection:
        db = sqlite3.connect(
            self.path, timeout=busy, isolation_level=None, check_same_thread=False
        )
        db.execute("PRAGMA journal_mode=WAL")
        db.execute(f"PRAGMA synchronous={synchronous}")
        db.executescript(SCHEMA)
        return db

    def close(self) -> None:
        self._safe.close()
        self._fast.close()

    # -- plumbing ----------------------------------------------------------------
    def query(self, sql: str, args: Iterable[Any] = ()) -> list[Any]:
        try:
            return self._fast.execute(sql, tuple(args)).fetchall()
        except sqlite3.Error as exc:
            raise StateUnavailable(str(exc)) from exc

    @contextmanager
    def transaction(self, *, flush: bool = True, lock: str = "") -> Iterator[Tx]:
        """A write transaction, taken before the first read inside it so two copies
        cannot both decide on the same stale rows. No ``await`` may run inside.
        ``lock`` names what must not be decided twice at once, for a database that lets
        several transactions write together; here there is only ever one."""
        db = self._safe if flush else self._fast
        try:
            db.execute("BEGIN IMMEDIATE")
            try:
                yield db
            except BaseException:
                db.execute("ROLLBACK")
                raise
            db.execute("COMMIT")
        except sqlite3.Error as exc:
            if db.in_transaction:
                db.execute("ROLLBACK")
            raise StateUnavailable(str(exc)) from exc

    def _among(self, sql: str, args: tuple[Any, ...], names: Iterable[str]) -> list[Any]:
        """Run ``sql``, whose last condition is ``IN ({})``, for any number of names."""
        asks = [(sql.format(",".join("?" * len(p))), (*args, *p)) for p in _parts(names)]
        return [row for rows in self.ask(asks) for row in rows] if asks else []

    def _key(self, what: str, *rest: Any) -> tuple[Any, ...]:
        return (what, self, self.epoch, *rest)

    def _missing(self, what: str, scope: str, names: Iterable[str]) -> list[str]:
        request = _REQUEST.get()
        return sorted({n for n in names
                       if request is None or self._key(what, scope, n) not in request.known})

    def _learn(self, what: str, scope: str, names: Iterable[str], rows: list[Any]) -> None:
        """Keep rows that begin with their name, and that the other names have none."""
        if (request := _REQUEST.get()) is not None:
            got = {row[0]: row for row in rows}
            for name in names:
                row = got.get(self.stored(name))
                request.known[self._key(what, scope, name)] = \
                    None if row is None else (name, *row[1:])

    def _once(self, what: str, sql: str, args: tuple[Any, ...], names: Iterable[str]
              ) -> list[Any]:
        """:meth:`_among` for rows that begin with their name, asked once per request."""
        names, scope = list(names), args[0]
        if (request := _REQUEST.get()) is None:
            return self._among(sql, args, names)
        if missing := self._missing(what, scope, names):
            self._learn(what, scope, missing, self._among(sql, args, missing))
        return [row for name in dict.fromkeys(names)
                if (row := request.known[self._key(what, scope, name)]) is not None]

    def look_up(
        self, scope: str, *, since: float, names: Iterable[str], resources: Iterable[str],
        spans: Iterable[str], spans_since: float, sessions: Iterable[str],
        credential: str | None,
    ) -> None:
        """Ask at once for all that preparing some spans of a request needs: the envelopes
        of ``names`` and what they hold, what is on ``resources``, span ids already judged,
        session ages, whether history is missing, and whom ``credential`` belongs to. What
        is not found here is looked up when it is asked for. Until :meth:`store`, reads and
        hand-offs are kept in memory, where the spans after them see them."""
        request = _REQUEST.get()
        assert request is not None
        names = set(names)
        held = _Held(self, scope, since)
        holders = {self.stored(n) for n in (*names, *resources)}
        asks: list[Ask] = []
        lists = []
        for what, sql, args, wanted in (
            ("envelope", _ENVELOPES, (scope,), names), ("span", _SPANS, (scope, spans_since), spans),
            ("session", _SESSIONS, (scope,), sessions),
        ):
            missing = self._missing(what, scope, wanted)
            parts = [(sql.format(",".join("?" * len(p))), (*args, *p)) for p in _parts(missing)]
            lists.append((what, missing, len(parts)))
            asks += parts
        asks.append((_GAP, (scope,)))
        if credential is not None:
            asks.append((_CREDENTIAL, (credential,)))
        asks += held.asks(holders)
        answers = iter(self.ask(asks))
        for what, missing, n in lists:
            self._learn(what, scope, missing, [row for _ in range(n) for row in next(answers)])
        # one answer about missing history for the whole request
        request.known.setdefault(self._key("gap", scope), next(answers))
        if credential is not None:
            request.known[self._key("credential", credential)] = next(answers)
        held.learn(holders, list(answers))
        request.held[self, scope] = held

    def _held(self, scope: str) -> _Held | None:
        request = _REQUEST.get()
        return request.held.get((self, scope)) if request is not None else None

    def store(self, scope: str) -> None:
        """Commit, and flush, the reads and hand-offs added since :meth:`look_up`."""
        request = _REQUEST.get()
        held = request.held.pop((self, scope), None) if request is not None else None
        if held is not None and held.log:
            self._commit(scope, held)

    def _commit(self, scope: str, held: _Held) -> None:
        with self.transaction() as db:
            if held.givers:
                def ask(asks: Sequence[Ask]) -> list[list[Any]]:
                    results = [db.execute(sql, args) for sql, args in asks]
                    return [r.fetchall() for r in results]

                held = held.again(ask)
            self._write(
                scope, [(*key, *got) for key, got in held.new_reads.items()],
                [(*pair, *times) for pair, times in held.new_hand_offs.items()], db, held.new_firsts)

    def _write(self, scope: str, reads: list[tuple[str, str, int, float, str]],
               hand_offs: list[tuple[str, str, float, float]], inside: Tx | None = None,
               firsts: Mapping[tuple[str, str, int], float] | None = None) -> None:
        """``firsts``: when a gateway says a read happened. Without it, it always was there."""
        # one order everywhere, so two copies never wait for each other
        with self.transaction() if inside is None else nullcontext(inside) as db:
            if reads:
                db.executemany(
                    "INSERT INTO reads VALUES (?,?,?,?,?,?) ON CONFLICT (scope, principal, cls, own) "
                    "DO UPDATE SET run=excluded.run, at=excluded.at WHERE excluded.at >= reads.at",
                    [(scope, *row) for row in sorted(reads)],
                )
                db.executemany(
                    "INSERT INTO firsts VALUES (?,?,?,?,?,?,NULL) ON CONFLICT (scope, principal, cls, own) "
                    "DO UPDATE SET first = CASE WHEN excluded.first < firsts.first THEN excluded.first "
                    "ELSE firsts.first END, at = CASE WHEN excluded.at > firsts.at THEN excluded.at "
                    "ELSE firsts.at END",
                    [(scope, who, cls, own, (firsts or {}).get((who, cls, own), 0.0), at)
                     for who, cls, own, at, _ in sorted(reads)],
                )
            if hand_offs:
                # the FIRST hand-off stands: everything the child reads after it counts
                db.executemany(
                    "INSERT INTO handoffs VALUES (?,?,?,?,?) ON CONFLICT (scope, parent, child) "
                    "DO UPDATE SET at = CASE WHEN excluded.at < handoffs.at THEN excluded.at "
                    "ELSE handoffs.at END, last = CASE WHEN excluded.last > handoffs.last "
                    "THEN excluded.last ELSE handoffs.last END",
                    [(scope, *row) for row in sorted(hand_offs)],
                )
            who = {row[0] for row in reads} | {row[0] for row in hand_offs}
            self._changed(db, scope, {w for w in who if not w.startswith(_RESOURCE)})

    def finish(self, scope: str, spans: dict[str, tuple[Any, ...]],
               sessions: dict[str, tuple[Any, ...]]) -> None:
        """Store judged span ids and session ages, without waiting for the disk."""
        with self.transaction(flush=False) as db:
            # another copy may have seen the same agent since the row was read
            db.executemany(
                "INSERT INTO sessions VALUES (?,?,?,?,?) ON CONFLICT (scope, principal) DO UPDATE SET "
                "started = CASE WHEN excluded.last - sessions.last > ? OR excluded.started < "
                "sessions.started THEN excluded.started ELSE sessions.started END, "
                "reported = CASE WHEN excluded.last - sessions.last > ? OR excluded.reported > "
                "sessions.reported THEN excluded.reported ELSE sessions.reported END, "
                "last = CASE WHEN excluded.last > sessions.last THEN excluded.last "
                "ELSE sessions.last END",
                [(scope, who, started, last, reported, idle, idle)
                 for who, (started, last, reported, idle) in sorted(sessions.items())],
            )
            db.executemany(
                "INSERT INTO spans VALUES (?,?,?,?,?,?,?) ON CONFLICT (scope, span) DO UPDATE SET "
                "digest=excluded.digest, decision=excluded.decision, patterns=excluded.patterns, "
                "evidence=excluded.evidence, at=excluded.at",
                [(scope, span, *rest) for span, rest in sorted(spans.items())],
            )

    def _changed(self, db: Tx, scope: str, agents: Iterable[str]) -> None:
        """Number a change to each agent, inside the transaction that makes it."""
        for agent in sorted(agents):
            db.execute(
                "INSERT INTO changes VALUES (?, ?, (SELECT COALESCE(MAX(n), 1) + 1 FROM changes)) "
                "ON CONFLICT (scope, agent) DO UPDATE SET n=excluded.n", (scope, agent))

    def prune(self, now: float, *, window: float, span_ttl: float, ops: int = 1) -> None:
        """Drop rows that can no longer change a verdict (every ``_PRUNE_EVERY`` calls)."""
        before, self._ops = self._ops, self._ops + ops
        if before // _PRUNE_EVERY == self._ops // _PRUNE_EVERY:
            return
        with self.transaction(flush=False) as db:
            # a minute of slack, for copies whose clocks differ slightly
            # what is on a shared resource stays there: a file does not forget
            db.execute("DELETE FROM reads WHERE at < ? AND NOT (principal >= ? AND principal < ?)",
                       (now - window - 60, _RESOURCE, " "))
            db.execute("DELETE FROM firsts WHERE at < ? AND NOT (principal >= ? AND principal < ?)",
                       (now - window - 60, _RESOURCE, " "))
            db.execute("DELETE FROM moves WHERE at < ?", (now - window - 60,))
            db.execute("DELETE FROM spans WHERE at < ?", (now - span_ttl - 60,))
            db.execute("DELETE FROM handoffs WHERE last < ?",
                       (now - _HANDOFF_WINDOWS * window - 60,))
            db.execute("DELETE FROM releases WHERE expires < ?", (now - 60,))

    # -- scope: one governance domain (region and mode) -----------------------------
    def open_scope(self, scope: str, ledger: str, *, gap_until: float) -> bool:
        """Register a ledger in a scope. Returns True the first time this database sees
        that ledger; ``gap_until`` is then the time before which read history is known
        to be incomplete (0 for a ledger with nothing on it). Per ledger, not per
        database: a new copy starting first must not hide that an older one's history
        was lost."""
        with self.transaction() as db:
            new = db.execute(
                "INSERT INTO ledgers VALUES (?, ?) ON CONFLICT DO NOTHING", (scope, ledger)
            ).rowcount == 1
            db.execute(
                "INSERT INTO scopes VALUES (?, ?) ON CONFLICT (scope) DO UPDATE SET gap_until = CASE WHEN "
                "excluded.gap_until > scopes.gap_until THEN excluded.gap_until ELSE scopes.gap_until END",
                (scope, gap_until if new else 0.0),
            )
            self._floor_gap(db, scope)
            return bool(new)

    # -- read history ----------------------------------------------------------------
    def reads(self, scope: str, principal: str, since: float) -> dict[str, tuple[float, str]]:
        """What ``principal`` itself read: ``class -> (read at, run)``."""
        return (self._held(scope) or _Held(self, scope, since)).own(principal, since)

    def inherited(self, scope: str, holder: str, since: float) -> dict[str, tuple[float, str]]:
        """What reached ``holder`` through others: ``class -> (at, how)``.

        Two routes. Data already copied to it (a shared resource it read, an agent that
        handed it work). And what the agents it handed work to have read or inherited
        SINCE it did so, at any depth: their answers come back to it. The age that counts
        is that of the read, not of the hand-off."""
        return (self._held(scope) or _Held(self, scope, since)).inherited(holder, since)

    def pass_on(self, scope: str, giver: str, taker: str, how: str, at: float,
                since: float) -> None:
        """``taker`` now holds every class ``giver`` holds (its own and inherited). What
        is on a shared resource never expires, so for one as giver no age limit applies."""
        start = float("-inf") if giver.startswith(_RESOURCE) else since
        mine = self._held(scope)
        held = mine or _Held(self, scope, since)
        held.do("pass_on", giver, taker, how, self._read_at(at), start)
        if mine is None and held.new_reads:
            self._commit(scope, held)

    def hand_off(self, scope: str, parent: str, children: Iterable[str], at: float,
                 since: float) -> None:
        for child in children:
            self.pass_on(scope, parent, child, f"from agent {parent}", at, since)
            self._record_hand_off(scope, parent, child, at)

    def _read_at(self, at: float) -> float:
        """When a read counts as made, on the clock that all copies share."""
        return at

    def _handed_at(self, at: float) -> float:
        return at

    def _record_hand_off(self, scope: str, parent: str, child: str, at: float) -> None:
        at = self._handed_at(at)
        if (held := self._held(scope)) is not None:
            held.do("add_hand_off", parent, child, at)
        else:
            self._write(scope, [], [(parent, child, at, at)])

    def copy_reads(self, scope: str, to: SharedState, since: float) -> None:
        """Give another database every read and every move that can still count."""
        kept = "(at>=? OR (principal >= ? AND principal < ?))"
        args = (scope, since, _RESOURCE, " ")
        first = {(p, c, own): at for p, c, own, at in self.query(
            f"SELECT principal, cls, own, first FROM firsts WHERE scope=? AND {kept}", args)}
        rows = [(to.stored(p), to.stored(c), int(own), to._read_at(at), to.stored(run))
                for p, c, own, at, run in self.query(
                    f"SELECT principal, cls, own, at, run FROM reads WHERE scope=? AND {kept}", args)]
        moves = self.query("SELECT * FROM moves WHERE scope=? AND at>=?", (scope, since))
        if rows:
            to._write(scope, rows, [], firsts={
                (to.stored(p), to.stored(c), int(own)): at for (p, c, own), at in first.items()})
        if moves:
            with to.transaction() as db:
                db.executemany("INSERT INTO moves VALUES (?,?,?,?,?,?,?) ON CONFLICT DO NOTHING",
                               [tuple(m) for m in moves])

    def all_handoffs(self, scope: str) -> list[tuple[str, str, float, float]]:
        return [(p, c, at, last) for p, c, at, last in self.query(
            "SELECT parent, child, at, last FROM handoffs WHERE scope=?", (scope,))]

    def in_gap(self, scope: str, now: float) -> bool:
        request, key = _REQUEST.get(), self._key("gap", scope)
        if request is not None and key in request.known:
            rows = request.known[key]
        else:
            [rows] = self.ask([(_GAP, (scope,))])
            if request is not None:
                request.known[key] = rows
        return bool(now < (rows[0][0] if rows else float("inf")))

    def add_reads(
        self, scope: str, rows: Iterable[tuple[str, str, float, str]], *, own: bool = True,
        first: float = 0.0,
    ) -> None:
        """Commit ``(principal, class, at, run)`` rows; a newer time never moves back.
        ``first`` is when it happened, if a gateway says so."""
        rows = [(p, c, self._read_at(at), run) for p, c, at, run in rows]
        if (held := self._held(scope)) is not None:
            for p, c, at, run in rows:
                held.do("add_read", p, c, int(own), at, run, first)
        else:
            self._write(scope, [(p, c, int(own), at, run) for p, c, at, run in rows], [],
                        firsts={(p, c, int(own)): first for p, c, _, _ in rows})

    def add_passed(self, scope: str, rows: Iterable[tuple[str, str, float, str, float]]) -> None:
        """Commit ``(holder, class, at, how, first)`` for classes that others passed on."""
        rows = [(self.stored(h), self.stored(c), at, how, first) for h, c, at, how, first in rows]
        self._write(scope, [(h, c, 0, self._read_at(at), self.stored(how)) for h, c, at, how, _ in rows], [],
                    firsts={(h, c, 0): first for h, c, _, _, first in rows})

    # -- envelopes ---------------------------------------------------------------------
    def put_envelope(
        self, scope: str, agent: str, digest: str, doc: dict[str, Any],
        declared_by: str | None, evidence: str, at: float,
    ) -> None:
        with self.transaction() as db:
            db.execute(
                "INSERT INTO envelopes VALUES (?,?,?,?,?,?,?) ON CONFLICT (scope, agent) DO UPDATE SET "
                "digest=excluded.digest, doc=excluded.doc, "
                "declared_by=excluded.declared_by, evidence=excluded.evidence, at=excluded.at",
                (scope, agent, digest, Doc(json.dumps(doc, sort_keys=True)), declared_by, evidence,
                 at),
            )
            self._changed(db, scope, [agent])

    def envelopes(
        self, scope: str, agents: Iterable[str] | None = None
    ) -> dict[str, tuple[str, dict[str, Any], str | None, str | None]]:
        """``agent -> (digest, envelope, declared_by, evidence address)``."""
        rows: list[Any] = []
        if agents is None:
            rows = self.query(_ENVELOPES.partition(" AND agent")[0], (scope,))
        else:
            rows = self._once("envelope", _ENVELOPES, (scope,), agents)
        return {a: (dig, json.loads(doc), by, ev) for a, dig, doc, by, ev in rows}

    # -- the gateway's feed --------------------------------------------------------------
    #: The number of the latest change. Changes are numbered as they are committed, so one
    #: that took long to commit is not behind a reader that has moved on.
    position_sql = "SELECT COALESCE(MAX(n), 1) FROM changes"
    #: how many numbers up to a mark may still have been invisible when it was given out
    position_slack = 0

    def cursor(self) -> int:
        return int(self.query(self.position_sql)[0][0])

    def mark(self) -> str:
        """Where a reader of the feed is now, as text only this database reads."""
        return self._mark(self.cursor())

    def position(self, mark: str) -> int | None:
        """The change a :meth:`mark` stands for, or None when it is not one this
        database gave out: the reader must then start again."""
        n = self._after(mark)
        return n - self.position_slack if n is not None and n <= self.cursor() else None

    def changed_agents(self, scope: str, after: int) -> set[str]:
        """Agents whose envelope, history or releases changed after change ``after``."""
        return {r[0] for r in self.ask([(_CHANGED, (after, scope, scope))])[0]}

    def _after(self, mark: str) -> int | None:
        """The change a mark stands for, if this database can have given it out."""
        return int(mark) if _is_position(mark) else None

    def poll(self, scopes: Sequence[str], mark: str, now: float, credential: str | None
             ) -> tuple[str, list[bool], list[set[str]] | None]:
        """What a reader of the feed asks each time: where the feed is now, and for each
        scope whether history is missing and who changed since ``mark`` (None: it is not a
        mark of this database, start again)."""
        after = self._after(mark)
        asks: list[Ask] = [(self.position_sql, ())]  # first: a change after it is sent again
        asks += [(_GAP, (s,)) for s in scopes]
        if credential is not None:
            asks.append((_CREDENTIAL, (credential,)))
        if after is not None:
            asks += [(_CHANGED, (after - self.position_slack, s, s)) for s in scopes]
        [[(n,)], *answers] = self.ask(asks)
        gaps = answers[: len(scopes)]
        rest = answers[len(scopes):]
        if credential is not None and (request := _REQUEST.get()) is not None:
            request.known[self._key("credential", credential)] = rest.pop(0)
        changed = [{r[0] for r in rows} for rows in rest] \
            if after is not None and after <= int(n) else None
        return self._mark(int(n)), [not g or now < g[0][0] for g in gaps], changed

    def _mark(self, n: int) -> str:
        return str(n)

    def held_by(self, scope: str, agents: Iterable[str], now: float, since: float
                ) -> dict[str, dict[str, Any]]:
        """For each agent what a gateway needs besides its envelope. The same as asking
        :meth:`reads`, :meth:`inherited` and :meth:`releases` for each, in a few queries
        for all of them, because a database on another host takes time for each."""
        agents = list(agents)
        given = {self.stored(a): a for a in agents}
        held = _Held(self, scope, since)
        releases = [(_RELEASES.format(",".join("?" * len(p))), (scope, now, *p))
                    for p in _parts(given)]
        # their envelopes come along, for a request that asks for those next
        wanted = self._missing("envelope", scope, agents) if _REQUEST.get() else []
        envelopes = [(_ENVELOPES.format(",".join("?" * len(p))), (scope, *p))
                     for p in _parts(wanted)]
        answers = self.ask([*releases, *envelopes, *held.asks(given)])
        n = len(releases) + len(envelopes)
        self._learn("envelope", scope, wanted,
                    [row for rows in answers[len(releases) : n] for row in rows])
        held.learn(given, answers[n:])
        out: dict[str, dict[str, Any]] = {name: {
            "reads": {c: at for c, (at, _) in held.own(a, since).items()},
            "inherited": {c: at for c, (at, _) in held.inherited(a, since).items()},
            "releases": [],
        } for a, name in given.items()}
        for rows in answers[: len(releases)]:
            for agent, doc in rows:
                out[given[agent]]["releases"].append(json.loads(doc))
        return out

    def add_release(self, scope: str, rid: str, agent: str, doc: dict[str, Any],
                    expires: float, at: float) -> bool:
        with self.transaction() as db:
            new = db.execute(
                "INSERT INTO releases VALUES (?,?,?,?,?,?,NULL) ON CONFLICT DO NOTHING",
                (scope, rid, agent, Doc(json.dumps(doc, sort_keys=True)), expires, at),
            ).rowcount == 1
            self._changed(db, scope, [agent])
            return bool(new)

    def releases(self, scope: str, agent: str, now: float) -> list[dict[str, Any]]:
        rows = self.query(
            "SELECT doc FROM releases WHERE scope=? AND agent=? AND expires>? AND used_by IS NULL",
            (scope, agent, now),
        )
        return [json.loads(r[0]) for r in rows]

    def claim_release(self, scope: str, rid: str, agent: str, request_id: str,
                      now: float) -> bool:
        """Use a release for one request: True for the first to ask, at any gateway."""
        with self.transaction() as db:
            won = db.execute(
                "UPDATE releases SET used_by=? WHERE scope=? AND id=? AND agent=? AND expires>? "
                "AND used_by IS NULL", (request_id, scope, rid, agent, now),
            ).rowcount == 1
            if won:
                self._changed(db, scope, [agent])
            return bool(won)

    def released_to(self, scope: str, rid: str, agent: str, request_id: str) -> bool:
        return bool(self.ask([(
            "SELECT 1 FROM releases WHERE scope=? AND id=? AND agent=? AND used_by=?",
            (scope, rid, agent, request_id))])[0])

    # -- credentials ---------------------------------------------------------------------
    def add_credential(self, token_sha256: str, principal: str, by: str, now: float) -> bool:
        """Register a token by its SHA-256. A revoked or existing token is never
        re-pointed: returns False."""
        with self.transaction() as db:
            cur = db.execute(
                "INSERT INTO credentials VALUES (?,?,?,?,NULL,NULL) ON CONFLICT DO NOTHING",
                (token_sha256, principal, now, by),
            )
            return bool(cur.rowcount == 1)

    def revoke_credential(self, token_sha256: str, by: str, now: float) -> bool:
        """Revoke a token, also one the server was started with (it is then recorded
        here as revoked). Returns False when it was already revoked."""
        with self.transaction() as db:
            cur = db.execute(
                "INSERT INTO credentials VALUES (?, '', ?, ?, ?, ?) ON CONFLICT (token_sha256) "
                "DO UPDATE SET revoked=excluded.revoked, revoked_by=excluded.revoked_by "
                "WHERE credentials.revoked IS NULL",
                (token_sha256, now, by, now, by),
            )
            return bool(cur.rowcount == 1)

    def credential(self, token_sha256: str) -> tuple[str, bool] | None:
        """``(principal, revoked)`` for a token's hash, or None when unknown."""
        request, key = _REQUEST.get(), self._key("credential", token_sha256)
        rows = request.known[key] if request is not None and key in request.known \
            else self.ask([(_CREDENTIAL, (token_sha256,))])[0]
        return (rows[0][0], rows[0][1] is not None) if rows else None


@contextmanager
def _logged(what: str) -> Iterator[None]:
    try:
        yield
    except StateUnavailable as exc:
        _logger.error("%s: %s", what, exc)


@dataclass(frozen=True)
class SharedDomain:
    """One governance domain's place in the shared database."""

    db: SharedState
    scope: str
    window: float
    #: how far apart the clocks of two gateways may be, in seconds
    skew: float = 1.0


# ── the engine's per-span stores, over the shared database ──────────────────────────


class SharedSeenSpans:
    """:class:`~yukti.serve.dedupe.SeenSpans` over the shared database: a retry that
    reaches another copy, or arrives after a restart, is still a duplicate."""

    def __init__(self, db: SharedState, scope: str, ttl: float, clock: Callable[[], float]):
        self.db, self.scope, self.ttl, self._clock = db, scope, ttl, clock

    def __len__(self) -> int:
        return int(self.db.query("SELECT COUNT(*) FROM spans WHERE scope=?", (self.scope,))[0][0])

    def get(self, span_key: str) -> Any:
        from yukti.serve.dedupe import SeenSpan

        request = _REQUEST.get()
        rows = self.load([span_key])
        row = request.spans.get((self.db, self.scope), {}).get(span_key) if request else None
        if row is None:
            if not rows:
                return None
            row = rows[0][1:]
        digest, decision, patterns, evidence, at = row
        return SeenSpan(digest, decision, tuple(json.loads(patterns)), evidence, at)

    def load(self, span_keys: Iterable[str]) -> list[Any]:
        """Look span ids up together, before a batch asks for each."""
        return self.db._once(
            "span", _SPANS, (self.scope, self._clock() - self.ttl), span_keys,
        )

    def remember(
        self, span_key: str, digest: str, decision: str, patterns: list[str],
        evidence_sha256: str | None,
    ) -> None:
        row = (digest, decision, Doc(json.dumps(patterns)), evidence_sha256, self._clock())
        request = _REQUEST.get()
        if request is not None:
            request.spans.setdefault((self.db, self.scope), {})[span_key] = row
            return
        with _logged("span id not remembered; a retry would be judged again"):
            self.db.finish(self.scope, {span_key: row}, {})


class SharedSessions:
    """:class:`~yukti.serve.sessions.SessionTracker` over the shared database."""

    def __init__(self, db: SharedState, scope: str, *, idle: float, max_age: float | None,
                 clock: Callable[[], float]):
        self.db, self.scope, self.idle, self.max_age = db, scope, idle, max_age
        self._clock = clock

    def observe(self, principal: str) -> dict[str, Any] | None:
        now = self._clock()
        request = _REQUEST.get()
        if request is not None:
            # every span of a request has one receive time: the first settles the session,
            # and the row is written when the request ends
            ours = request.sessions.setdefault((self.db, self.scope), {})
            if principal in ours:
                return None
            rows = self.db._once("session", _SESSIONS, (self.scope,), [principal])
            started, reported, over = self._age(rows[0][1:] if rows else None, now)
            ours[principal] = (started, now, reported, self.idle)
        else:
            with self.db.transaction(flush=False) as db:
                started, reported, over = self._age(db.execute(
                    "SELECT started, last, reported FROM sessions WHERE scope=? AND principal=?"
                    + self.db.for_update,
                    (self.scope, principal),
                ).fetchone(), now)
                db.execute(
                    "INSERT INTO sessions VALUES (?,?,?,?,?) ON CONFLICT (scope, principal) DO UPDATE SET "
                    "started=excluded.started, last=CASE WHEN excluded.last > sessions.last THEN "
                    "excluded.last ELSE sessions.last END, reported=excluded.reported",
                    (self.scope, principal, started, now, reported),
                )
        if not over:
            return None
        if request is not None:
            request.unreported.add((self.db, self.scope, principal))
        return {
            "finding": "session_age_exceeded",
            "principal": principal,
            "session_started_at": started,
            "age_seconds": now - started,
            "max_seconds": self.max_age,
            "idle_seconds": self.idle,
        }

    def recorded(self, principal: str) -> None:
        """The finding is on the ledger, so the session may be stored as reported."""
        if (request := _REQUEST.get()) is not None:
            request.unreported.discard((self.db, self.scope, principal))

    def _age(self, row: Any, now: float) -> tuple[float, int, bool]:
        """``(started, reported, to be reported now)`` for a session that goes on now."""
        started, last, reported = row if row else (now, now, 0)
        if now - last > self.idle:
            started, reported = now, 0
        over = self.max_age is not None and now - started > self.max_age and not reported
        return started, int(over or reported), over

    def kri(self) -> dict[str, Any]:
        now = self._clock()
        n, oldest, exceeded = self.db.query(
            "SELECT SUM(CASE WHEN last>=? THEN 1 ELSE 0 END), MIN(CASE WHEN last>=? THEN started END), SUM(reported) "
            "FROM sessions WHERE scope=?",
            (now - self.idle, now - self.idle, self.scope),
        )[0]
        return {
            "session_age_exceeded_total": int(exceeded or 0),
            "sessions_active": int(n or 0),
            "oldest_active_session_age_seconds": max(now - oldest, 0.0) if oldest else 0.0,
            "session_max_seconds": self.max_age,
            "session_idle_seconds": self.idle,
        }


def _dump(iv: Intervention) -> Doc:
    return Doc(json.dumps(asdict(iv), default=str))


def _load(doc: str) -> Intervention:
    d = json.loads(doc)
    d["intervention_type"] = InterventionType(d["intervention_type"])
    d["priority"] = Priority(d["priority"])
    return Intervention(**d)


class SharedHITL(HITLBackend):
    """The human queue in the shared database: one queue for every copy, and nothing
    waiting for a human is lost when a server stops. Same folding rules as
    :class:`~yukti.core.hitl.in_memory.InMemoryHITLBackend`."""

    def __init__(self, db: SharedState, scope: str, *, max_pending_per_principal: int,
                 max_resolved: int):
        self.db, self.scope = db, scope
        self.cap, self.max_resolved = max_pending_per_principal, max_resolved
        #: items decided while the database could not be written; stored on the next call
        self._waiting: list[Intervention] = []

    def _ask(self, db: Tx, where: str, *args: Any) -> Any:
        return db.execute(
            f"SELECT id, doc FROM work WHERE scope=? AND {where} LIMIT 1{self.db.for_update}",
            (self.scope, *args),
        )

    def _one(self, db: Tx, where: str, *args: Any) -> Any:
        return self._ask(db, where, *args).fetchone()

    def _insert(self, db: Tx, iv: Intervention, ckey: str | None,
                counted: bool) -> None:
        db.execute(
            "INSERT INTO work VALUES (?,?,'pending',?,?,?,?,?,NULL,?)",
            (self.scope, iv.intervention_id, ckey, str(iv.payload.get("agent") or ""),
             int(counted), _PRIORITY_ORDER[iv.priority], iv.created_at, _dump(iv)),
        )

    def _fold(self, db: Tx, row: Any, iid: str) -> None:
        iv = _load(row[1])
        iv.extra = {
            **iv.extra,
            "coalesced_count": int(iv.extra.get("coalesced_count", 1)) + 1,
            "coalesced_ids": [*list(iv.extra.get("coalesced_ids", []))[-49:], iid],
        }
        db.execute("UPDATE work SET doc=? WHERE scope=? AND id=?", (_dump(iv), self.scope, row[0]))
        db.execute("INSERT INTO work_alias VALUES (?,?,?)", (self.scope, iid, row[0]))

    async def enqueue(self, intervention: Intervention) -> None:
        """Queue work for a human. The decision is already on the ledger by now, so if
        the database cannot take the item it waits here and is stored by the next call
        that can, instead of turning a made decision into an error."""
        for iv in [*self._waiting, intervention]:
            try:
                self._store(iv)
            except StateUnavailable as exc:
                if iv is intervention:
                    self._waiting.append(iv)
                _logger.error("human work item %s not stored yet: %s", iv.intervention_id, exc)
            except ValueError:
                if iv is intervention:
                    raise
                self._waiting.remove(iv)
            else:
                if iv is not intervention:
                    self._waiting.remove(iv)

    def _store(self, intervention: Intervention) -> None:
        iid = intervention.intervention_id
        key = _coalesce_key(intervention)
        ckey = json.dumps(key) if key is not None else None
        principal = str(intervention.payload.get("agent") or "")
        with self.db.transaction(lock=f"queue {self.scope} {principal}") as db:
            # all asked before the first answer is waited for
            item = self._ask(db, "id=?", iid)
            alias = db.execute(
                "SELECT 1 FROM work_alias WHERE scope=? AND id=?", (self.scope, iid))
            same = self._ask(db, "state='pending' AND ckey=?", ckey)  # no row for None
            count = db.execute(
                "SELECT COUNT(*) FROM work WHERE scope=? AND state='pending' "
                "AND principal=? AND counted=1", (self.scope, principal))
            if item.fetchone() or alias.fetchone():
                raise ValueError(f"intervention {iid!r} already exists")
            if row := same.fetchone():
                self._fold(db, row, iid)
                return
            (n,) = count.fetchone()
            if n >= self.cap:
                sat = f"queue-saturated-{principal or 'unknown'}"
                if not self._one(db, "id=? AND state='pending'", sat):
                    db.execute("DELETE FROM work WHERE scope=? AND id=?", (self.scope, sat))
                    self._insert(db, Intervention(
                        intervention_id=sat,
                        flow_id=intervention.flow_id,
                        intervention_type=intervention.intervention_type,
                        priority=Priority.CRITICAL,
                        payload={
                            "decision": "GATE",
                            "rationale": (
                                f"queue_saturated: principal {principal!r} has {self.cap} "
                                "open work items; further items are folded here"
                            ),
                            "agent": principal,
                            "patterns": ["queue_saturated"],
                        },
                        created_at=intervention.created_at,
                        sla_deadline=intervention.created_at,
                        assigned_to=intervention.assigned_to,
                    ), None, False)
                self._fold(db, self._one(db, "id=?", sat), iid)
                return
            self._insert(db, intervention, ckey, True)

    def _pending(self, priority: Priority | None = None) -> list[Intervention]:
        sql = "SELECT doc FROM work WHERE scope=? AND state='pending'"
        args: tuple[Any, ...] = (self.scope,)
        if priority is not None:
            sql, args = sql + " AND rank=?", (*args, _PRIORITY_ORDER[priority])
        return [_load(r[0]) for r in self.db.query(sql + " ORDER BY rank, created", args)]

    async def dequeue(self, priority: Priority | None = None) -> Intervention | None:
        items = self._pending(priority)
        return items[0] if items else None

    async def list_pending(self, priority: Priority | None = None) -> list[Intervention]:
        return self._pending(priority)

    async def iter_all_pending(self) -> list[Intervention]:
        return self._pending()

    async def iter_all_resolved(self) -> list[Intervention]:
        rows = self.db.query(
            "SELECT doc FROM work WHERE scope=? AND state='resolved' ORDER BY resolved",
            (self.scope,),
        )
        return [_load(r[0]) for r in rows]

    async def list_overdue(self) -> list[Intervention]:
        now = time.time()
        return [i for i in self._pending() if i.sla_deadline < now]

    def _update(self, db: Tx, iid: str) -> Intervention:
        row = self._one(db, "id=? AND state='pending'", iid)
        if row is None:
            raise KeyError(f"unknown or already-resolved intervention {iid!r}")
        return _load(row[1])

    async def resolve(
        self, intervention_id: str, resolution: dict[str, Any], resolved_by: str
    ) -> None:
        with self.db.transaction(lock=f"resolve {self.scope}") as db:
            iv = self._update(db, intervention_id)
            iv.resolved_at = time.time()
            iv.resolution = {**resolution, "resolved_by": resolved_by}
            db.execute(
                "UPDATE work SET state='resolved', resolved=?, doc=? WHERE scope=? AND id=?",
                (iv.resolved_at, _dump(iv), self.scope, intervention_id),
            )
            db.execute(
                "DELETE FROM work WHERE scope=? AND state='resolved' AND id NOT IN (SELECT id "
                "FROM work WHERE scope=? AND state='resolved' ORDER BY resolved DESC LIMIT ?)",
                (self.scope, self.scope, self.max_resolved),
            )

    async def acknowledge(self, intervention_id: str, by: str) -> None:
        with self.db.transaction() as db:
            iv = self._update(db, intervention_id)
            iv.acknowledged_at, iv.assigned_to = time.time(), by
            db.execute("UPDATE work SET doc=? WHERE scope=? AND id=?",
                       (_dump(iv), self.scope, intervention_id))

    async def escalate_overdue(
        self, *, backup_owner: str, now: float | None = None
    ) -> list[Intervention]:
        ts = time.time() if now is None else now
        out: list[Intervention] = []
        with self.db.transaction() as db:
            for (doc,) in db.execute(
                "SELECT doc FROM work WHERE scope=? AND state='pending' ORDER BY id"
                + self.db.for_update, (self.scope,)
            ).fetchall():
                iv = _load(doc)
                if iv.acknowledged_at is None and iv.sla_deadline < ts:
                    iv.assigned_to, iv.priority = backup_owner, Priority.CRITICAL
                    iv.extra = {**iv.extra, "escalated_at": ts,
                                "escalated_from_sla": iv.sla_deadline}
                    db.execute("UPDATE work SET doc=?, rank=0 WHERE scope=? AND id=?",
                               (_dump(iv), self.scope, iv.intervention_id))
                    out.append(iv)
        return out

    @property
    def pending_count(self) -> int:
        return int(self.db.query(
            "SELECT COUNT(*) FROM work WHERE scope=? AND state='pending'", (self.scope,))[0][0])

    @property
    def resolved_count(self) -> int:
        return int(self.db.query(
            "SELECT COUNT(*) FROM work WHERE scope=? AND state='resolved'", (self.scope,))[0][0])

    async def get(self, intervention_id: str) -> Intervention | None:
        alias = self.db.query("SELECT target FROM work_alias WHERE scope=? AND id=?",
                              (self.scope, intervention_id))
        iid = alias[0][0] if alias else intervention_id
        rows = self.db.query("SELECT doc FROM work WHERE scope=? AND id=?", (self.scope, iid))
        return _load(rows[0][0]) if rows else None

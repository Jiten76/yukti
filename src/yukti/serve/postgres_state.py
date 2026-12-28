"""The shared state in Postgres, for copies of the server on several hosts.

The tables and statements are :mod:`yukti.serve.shared_state`'s. This module holds what
changes when the copies no longer share one machine:

* **Several transactions write at once.** SQLite lets one in at a time. Here a change to a
  row waits for that row, and what must be decided once (one work item per open question)
  takes a named lock.
* **Changes are numbered by transaction id, and a reader's place is the oldest transaction
  still open.** A change that takes long to commit can therefore be sent twice, never
  skipped, and no lock is held to keep the numbers in order.
* **Clocks differ.** A hand-off timed by one copy is compared with a read timed by another,
  so each copy measures how far it is from the database's clock and stores that clock's
  time: a read at the latest it can have been, a hand-off at the earliest. A copy more than
  ``MAX_SKEW`` seconds away refuses to judge.
* **A failover can lose the last commits** if the standby had not confirmed them. Each copy
  keeps a counter in the database and looks for its last confirmed value on every new
  connection. If it is not there, or the database was promoted or restored and was not
  replicating synchronously, history is known to be missing: every egress goes to a human
  for one window, as after a lost state file.
* **An old primary can come back** and still think it is in charge. If commits wait for a
  standby, it cannot finish one. So nothing is judged, and the gateway's copy not given
  out, before a commit that follows the look-ups has succeeded, all of it on one
  connection: once for what a request looks up at its start, and again for a send, a
  shared file and a hand-off. An idle copy commits every
  ``_PROOF_EVERY`` seconds, and leaves when that fails. The hosts are tried in random order,
  so it finds the right one. Without a synchronous standby only the tool that manages the
  database can prevent this.
* **A database can stop answering without closing the connection.** Every operation has a
  time limit after which the connection is cut and the request gets a 503. Reconnecting
  happens in the background, so requests in between are refused at once.

``YUKTI_STATE_URL`` is a libpq URL and may name several hosts
(``postgresql://yukti@db1,db2/yukti``); the one that accepts writes is used. Which one that
is, and that there is only one, is the job of the tool that manages the database.
"""

from __future__ import annotations

import hashlib
import logging
import os
import re
import socket
import threading
import time
import uuid
from collections.abc import Iterable, Iterator, Sequence
from contextlib import contextmanager, suppress
from functools import lru_cache
from pathlib import Path
from typing import Any

import psycopg
from psycopg.conninfo import conninfo_to_dict, make_conninfo

from yukti.serve.shared_state import (
    _HANDOFF_WINDOWS,
    _PRUNE_EVERY,
    _REQUEST,
    _RESOURCE,
    SCHEMA,
    Ask,
    Doc,
    SharedState,
    StateUnavailable,
    Tx,
    _is_position,
)

_logger = logging.getLogger(__name__)

#: seconds a copy's clock may be from the database's before it stops judging
MAX_SKEW = 2.0
_CLOCK_EVERY = 15.0
_RETRY_EVERY = 0.5
_PROOF_EVERY = 2.0
#: a value that is indexed is kept in full up to this many bytes; Postgres cannot index
#: more than about 2,700 for all columns of an index together
_KEY_BYTES = 500
_ALLOW_UNVERIFIED_ENV = "YUKTI_STATE_ALLOW_UNVERIFIED_TLS"
_VERSION = 1

_PG_SCHEMA = (
    SCHEMA.replace(" WITHOUT ROWID", "").replace(" REAL", " DOUBLE PRECISION")
    .replace("n INTEGER", "n BIGINT")
    # compare bytes, whatever language the database was created for
    .replace(" TEXT", ' TEXT COLLATE "C"')
) + """
CREATE TABLE IF NOT EXISTS copies (
  id TEXT PRIMARY KEY, n BIGINT NOT NULL, at DOUBLE PRECISION NOT NULL);
CREATE TABLE IF NOT EXISTS meta (
  one INTEGER PRIMARY KEY CHECK (one = 1), version INTEGER NOT NULL, history TEXT NOT NULL,
  synchronous BOOLEAN NOT NULL, gap_until DOUBLE PRECISION NOT NULL);
"""


@lru_cache(maxsize=512)
def _translate(sql: str) -> str:
    if "%" in sql:
        raise ValueError("a statement for both databases may not contain a percent sign")
    return re.sub(r"\?", "%s", sql)


def _arg(value: Any) -> Any:
    """A value Postgres can store and index. Text cannot hold a NUL, and a very long key is
    kept as its start and its hash, the same way each time it is written or looked up."""
    if not isinstance(value, str):
        return value
    value = value if "\x00" not in value else type(value)(value.replace("\x00", "\u2400"))
    if isinstance(value, Doc):
        return str(value)
    if len(value) * 4 > _KEY_BYTES and len(raw := value.encode()) > _KEY_BYTES:
        return f"{value[:60]}...sha256:{hashlib.sha256(raw).hexdigest()}"
    return value


class _Result:
    """What a statement returned. Inside a transaction statements are sent without waiting
    for each other; asking for a result is what waits."""

    def __init__(self, db: _Db, cur: psycopg.Cursor[Any]) -> None:
        self._db, self._cur = db, cur

    def fetchone(self) -> Any:
        return self._cur.fetchone()

    def fetchall(self) -> list[Any]:
        return self._cur.fetchall()

    @property
    def rowcount(self) -> int:
        if self._db.pipeline is not None:
            self._db.pipeline.sync()
        return self._cur.rowcount


class _Db:
    """One connection, taking the statements of :mod:`yukti.serve.shared_state`."""

    def __init__(self, conn: psycopg.Connection[Any]) -> None:
        self.conn = conn
        #: kept, because a closed connection no longer says where it went
        self.where = f"{conn.info.host}:{conn.info.port}"
        self.warned = ""
        self.pipeline: psycopg.Pipeline | None = None
        conn.add_notice_handler(self._notice)

    def _notice(self, diag: psycopg.errors.Diagnostic) -> None:
        if diag.severity_nonlocalized == "WARNING":
            self.warned = str(diag.message_primary)

    def execute(self, sql: str, args: Sequence[Any] = (), /) -> Any:
        # the text is this package's own, never built from input
        return _Result(self, self.conn.execute(_translate(sql), [_arg(a) for a in args]))

    def executemany(self, sql: str, rows: list[tuple[Any, ...]], /) -> None:
        for row in rows:
            self.execute(sql, row)


def _check_transport(url: str) -> None:
    """Who can change this traffic can hide a sensitive read, so a database on another
    host must prove who it is. libpq's own default falls back to no encryption."""
    try:
        params = conninfo_to_dict(url)
    except psycopg.Error as exc:
        raise ValueError("YUKTI_STATE_URL is not a Postgres URL") from exc
    if params.get("service") or os.environ.get("PGSERVICE"):
        raise ValueError("YUKTI_STATE_URL must name its hosts, not a service")
    hosts = str(params.get("hostaddr") or os.environ.get("PGHOSTADDR")
                or params.get("host") or os.environ.get("PGHOST", ""))
    local = all(
        h == "" or h.startswith("/") or h in ("localhost", "::1") or h.startswith("127.")
        for h in hosts.split(",")
    )
    allowed = os.environ.get(_ALLOW_UNVERIFIED_ENV, "").strip().lower() in {"1", "true", "yes", "on"}
    if not local and params.get("sslmode") != "verify-full" and not allowed:
        raise ValueError(
            "YUKTI_STATE_URL names another host without sslmode=verify-full (and sslrootcert): "
            f"whoever is in between could change the state. {_ALLOW_UNVERIFIED_ENV}=1 permits it"
        )


class PostgresState(SharedState):
    """One Postgres, any number of server processes on any number of hosts."""

    for_update = " FOR UPDATE"

    def __init__(self, url: str, *, window: float, limit_seconds: float = 5.0) -> None:
        _check_transport(url)
        self._url, self.window, self.limit = url, window, limit_seconds
        self._id = uuid.uuid4().hex
        self._n = 0  # this copy's last confirmed flushed commit
        self._ops = 0
        self._history = ""
        self._synchronous = False
        self._lock = threading.RLock()
        self._dbs: dict[bool, _Db | None] = {True: None, False: None}
        self._busy: dict[bool, tuple[float, _Db]] = {}
        self._why = "not connected yet"
        #: the database's time less this process's monotonic time, and how wrong it may be
        self._clock = (0.0, 0.0)
        self._clock_checked = 0.0
        self._proved = 0.0  # when a flushed commit last succeeded
        self._seen = 0.0  # the latest database time this copy has used
        #: hosts that took a connection and then could not be used, e.g. an old primary
        self._failed: set[str] = set()
        self._stop = threading.Event()
        threading.Thread(target=self._watch, name="yukti-state-limit", daemon=True).start()
        try:
            tries = max(1, len(self._hosts()))
            while True:
                tries -= 1
                try:
                    self._reconnect()
                    break
                except StateUnavailable:
                    if not tries:
                        raise
        except BaseException:
            self.close()
            raise
        threading.Thread(target=self._tend, name="yukti-state-tend", daemon=True).start()

    def close(self) -> None:
        self._stop.set()
        with self._lock:
            for flush, db in self._dbs.items():
                if db is not None:
                    db.conn.close()
                self._dbs[flush] = None

    @property
    def synchronous(self) -> bool:
        """Whether a commit waits for a standby, so a failover loses nothing."""
        return self._synchronous

    # -- connections ---------------------------------------------------------------
    def _hosts(self) -> list[tuple[str, str]]:
        """Each host and port of the URL, when there are several to choose from."""
        params = conninfo_to_dict(self._url)
        hosts = str(params.get("host") or "").split(",")
        if len(hosts) < 2 or params.get("hostaddr"):
            return []
        ports = [p or "5432" for p in str(params.get("port") or "").split(",")]
        return list(zip(hosts, ports * len(hosts) if len(ports) == 1 else ports, strict=False))

    def _open(self, flush: bool, beside: _Db | None = None) -> _Db:
        params = conninfo_to_dict(self._url)
        extra: dict[str, str | int] = {
            "connect_timeout": 2, "load_balance_hosts": "random",
            "target_session_attrs": "read-write", "application_name": "yukti"}
        use = {k: v for k, v in extra.items() if k not in params}
        if beside is not None:  # the same server as that connection
            info = beside.conn.info
            use |= {"host": info.host, "hostaddr": "" if info.host.startswith("/")
                    else info.hostaddr, "port": info.port}
        elif self._failed:
            # by chance alone it could be the same one many times in a row
            others = [(h, p) for h, p in self._hosts() if f"{h}:{p}" not in self._failed]
            if others:
                use |= {"host": ",".join(h for h, _ in others),
                        "port": ",".join(p for _, p in others)}
            else:
                self._failed.clear()
        conn: psycopg.Connection[Any] = psycopg.connect(
            make_conninfo(self._url, **use),
            autocommit=True,
        )
        db = _Db(conn)
        try:
            with self._limited(flush, db):
                # A flushed commit is on disk, and on the standby if there is one, before it
                # is answered. The other connection (span ids, sessions) does not wait. A
                # copy that freezes inside a transaction must not hold its locks for ever.
                conn.execute(
                    f"SET synchronous_commit TO {'on' if flush else 'off'}; "
                    "SET idle_in_transaction_session_timeout TO '10s'; "
                    f"SET statement_timeout TO '{int(self.limit * 800)}ms'"
                )
        except BaseException:
            conn.close()
            raise
        return db

    def _reconnect(self) -> None:
        """Open what is closed. Nothing is judged on a new connection before it is known
        what history the database behind it has."""
        try:
            with self._lock:
                if None not in self._dbs.values():
                    return
            fresh: dict[bool, _Db] = {}
            try:
                fresh[True] = self._open(True)
                fresh[False] = self._open(False, beside=fresh[True])
                with self._limited(True, fresh[True]):
                    self._check(fresh[True])
                with self._limited(False, fresh[False]):
                    if self._history_of(fresh[False]) != self._history:
                        raise StateUnavailable("two databases accept writes")
            except BaseException:
                if True in fresh:
                    self._failed.add(fresh[True].where)
                else:  # none of those left could be reached: all are worth a try again
                    self._failed.clear()
                for db in fresh.values():
                    db.conn.close()
                raise
            self._failed.clear()
            with self._lock:
                if self._stop.is_set():
                    for db in fresh.values():
                        db.conn.close()
                    return
                self._dbs.update(fresh)
                self.epoch += 1
            _logger.warning("shared state connected (%s)", "synchronous standby"
                            if self._synchronous else "no synchronous standby: a failover "
                            "can lose the last commits")
        except (psycopg.Error, OSError) as exc:
            _logger.warning("shared database: %s", str(exc).strip()[:500])
            self._why = f"the shared database cannot be reached ({type(exc).__name__})"
            raise StateUnavailable(self._why) from exc

    @staticmethod
    def _history_of(db: _Db) -> str:
        """Names one unbroken history: a promoted or restored database goes on under a new
        timeline of the same system."""
        [(system, timeline)] = db.conn.execute(
            "SELECT (SELECT system_identifier FROM pg_control_system()), "
            "substr(pg_walfile_name(pg_current_wal_lsn()), 1, 8)").fetchall()
        return hashlib.sha256(f"{system}/{timeline}".encode()).hexdigest()[:12]

    def _check(self, db: _Db) -> None:
        conn = db.conn
        self._measure_clock(db)
        self._offset()
        [(fsync, encoding, standbys)] = conn.execute(
            "SELECT current_setting('fsync'), current_setting('server_encoding'), "
            "current_setting('synchronous_standby_names')"
        ).fetchall()
        if fsync != "on" or encoding != "UTF8":
            raise StateUnavailable(f"the database has fsync={fsync} and encoding {encoding}; "
                                   "it needs fsync=on and UTF8")
        history = self._history_of(db)
        synchronous = bool(standbys.strip())
        conn.execute("BEGIN")
        try:
            conn.execute("SELECT pg_advisory_xact_lock(hashtextextended("
                         "current_schema() || ' yukti schema', 0))")
            if conn.execute("SELECT to_regclass(format('%I.meta', current_schema()))").fetchone() == (None,):
                conn.execute(_PG_SCHEMA.encode())
                conn.execute("INSERT INTO meta VALUES (1, %s, %s, %s, 0)",
                             (_VERSION, history, synchronous))
            version, before, was_synchronous = conn.execute(
                "SELECT version, history, synchronous FROM meta").fetchone() or (0, "", False)
            if version != _VERSION:
                raise StateUnavailable(f"the database holds state version {version}, "
                                       f"this server uses {_VERSION}")
            row = conn.execute("SELECT n FROM copies WHERE id=%s", (self._id,)).fetchone()
            lost = self._n > (row[0] if row else 0)
            # only a copy that finds its own last commit can tell a clean failover from a
            # restored backup
            if lost or (before != history and not (was_synchronous and self._n)):
                _logger.error(
                    "the shared database lost commits (%s): every egress goes to a human for "
                    "%.0f s. What changed just before it and is not a read must be checked by "
                    "hand: envelopes, revoked tokens, used releases, hand-offs, shared files",
                    "this copy's last one is missing" if lost else
                    "it was promoted or restored, and nothing shows that all was kept",
                    self.window)
                # in meta too, for a scope this database has not met yet
                for table in ("scopes", "meta"):
                    conn.execute(f"UPDATE {table} SET gap_until=GREATEST(gap_until, %s)",
                                 (time.time() + self.window,))
            if (before, was_synchronous) != (history, synchronous):
                conn.execute("UPDATE meta SET history=%s, synchronous=%s", (history, synchronous))
            conn.execute("INSERT INTO copies VALUES (%s, %s, %s) ON CONFLICT (id) DO UPDATE SET "
                         "n=excluded.n, at=excluded.at", (self._id, self._n, time.time()))
            db.warned = ""
            self._committed(db, conn.execute("COMMIT").statusmessage)
        except BaseException:
            with suppress(psycopg.Error):
                conn.execute("ROLLBACK")
            raise
        self._history, self._synchronous = history, synchronous

    def _measure_clock(self, db: _Db) -> None:
        best = (0.0, float("inf"))
        for _ in range(5):
            start = time.monotonic()
            [(there,)] = db.conn.execute(
                "SELECT extract(epoch FROM clock_timestamp())::float8").fetchall()
            end = time.monotonic()
            # it was that time at some moment between the two
            if (half := (end - start) / 2) < best[1]:
                best = (there - (start + end) / 2, half)
        # and clocks drift a little until the next measurement
        self._clock = (best[0], best[1] + _CLOCK_EVERY * 2e-4)
        self._clock_checked = time.monotonic()

    def _offset(self) -> float:
        """What to add to this host's time to get the database's."""
        there = self._clock[0] + time.monotonic()
        if there + self._clock[1] < self._seen:
            # another database took over, or its clock was set back: what is stored now
            # must not look older than what was stored before
            raise StateUnavailable("the database's clock is behind where it was; waiting for it")
        self._seen = max(self._seen, there - self._clock[1])
        off = there - time.time()
        if abs(off) > MAX_SKEW:
            raise StateUnavailable(f"this server's clock is {abs(off):.1f} s from the "
                                   f"database's; {MAX_SKEW:.0f} s is allowed")
        return off

    def _read_at(self, at: float) -> float:
        return at + self._offset() + self._clock[1]

    def _handed_at(self, at: float) -> float:
        return at + self._offset() - self._clock[1]

    def _watch(self) -> None:
        """Cut a connection whose operation is past its limit. The server may be gone
        without a word, or waiting for a standby that is: neither ends by itself."""
        while not self._stop.wait(0.1):
            for until, db in list(self._busy.values()):
                if time.monotonic() > until:
                    with (
                        suppress(OSError, psycopg.Error),
                        socket.socket(fileno=os.dup(db.conn.fileno())) as s,
                    ):
                        s.shutdown(socket.SHUT_RDWR)

    def _tend(self) -> None:
        while not self._stop.wait(_RETRY_EVERY):
            try:
                self._reconnect()
                if time.monotonic() - self._proved > _PROOF_EVERY:
                    self.prove()
                    self._watch_replication()
                away = abs(self._clock[0] + time.monotonic() - time.time()) > MAX_SKEW
                if away or time.monotonic() - self._clock_checked > _CLOCK_EVERY:
                    with self._using(False, clock=False) as db:
                        self._measure_clock(db)
                    self._offset()
            except StateUnavailable as exc:
                _logger.warning("%s", exc)
            except Exception:  # this thread is what brings the state back
                _logger.exception("tending the shared database connection")

    def _watch_replication(self) -> None:
        """Waiting for a standby can be switched off without a reconnect."""
        [(names,)] = self.query("SELECT current_setting('synchronous_standby_names')")
        if bool(names.strip()) != self._synchronous:
            with self.transaction() as db:
                db.execute("UPDATE meta SET synchronous=(? = 1)", (int(not self._synchronous),))
            self._synchronous = not self._synchronous
            _logger.warning("commits %s for a standby now",
                            "wait" if self._synchronous else "no longer wait")

    def ask(self, asks: Sequence[Ask], /) -> list[list[Any]]:
        """The look-ups and a flushed commit behind them, sent together. A primary that was
        replaced while commits wait for a standby cannot finish it, so what it answered is
        not used. The look-ups of one request share one connection (see ``_using``)."""
        with self.transaction() as db:
            results = [db.execute(sql, args) for sql, args in asks]
        return [r.fetchall() for r in results]

    def stored(self, key: str) -> str:
        return str(_arg(key))

    def _floor_gap(self, db: Tx, scope: str) -> None:
        db.execute("UPDATE scopes SET gap_until=GREATEST(scopes.gap_until, meta.gap_until) "
                   "FROM meta WHERE scope=?", (scope,))

    @contextmanager
    def _limited(self, flush: bool, db: _Db) -> Iterator[None]:
        self._busy[flush] = (time.monotonic() + self.limit, db)
        try:
            yield
        finally:
            self._busy.pop(flush, None)

    @contextmanager
    def _using(self, flush: bool, *, clock: bool = True) -> Iterator[_Db]:
        with self._lock:
            db = self._dbs[flush]
            if db is None:
                raise StateUnavailable(self._why)
            request = _REQUEST.get()
            if request is not None and request.epochs.setdefault(self, self.epoch) != self.epoch:
                # what was looked up before may come from a server that is no longer in charge,
                # and nothing done on this connection can tell
                raise StateUnavailable("this request began on another connection")
            if clock:
                self._offset()
            try:
                with self._limited(flush, db):
                    yield db
            except (psycopg.Error, OSError) as exc:
                # who asks learns that it failed, the log says where and why
                _logger.warning("shared database: %s", str(exc).strip()[:500])
                raise StateUnavailable(f"shared database: {type(exc).__name__}") from exc
            finally:
                if db.conn.broken or db.conn.closed:
                    self._why = "the shared database connection was lost; reconnecting"
                    self._failed.add(db.where)  # try the others first
                    # both, or one could stay with a database that is no longer in charge
                    for other, each in self._dbs.items():
                        if each is not None:
                            each.conn.close()
                        self._dbs[other] = None

    # -- plumbing ------------------------------------------------------------------
    def query(self, sql: str, args: Iterable[Any] = ()) -> list[Any]:
        with self._using(False) as db:
            return list(db.execute(sql, tuple(args)).fetchall())

    @staticmethod
    def _committed(db: _Db, done: str | None) -> None:
        """A COMMIT that is answered is not always a commit."""
        if done != "COMMIT":
            raise StateUnavailable(f"the transaction was not committed ({done})")
        if db.warned:
            # e.g. the wait for the standby was cancelled: committed here, perhaps not there
            db.conn.close()
            raise StateUnavailable(f"the commit is not safely replicated: {db.warned}")

    @contextmanager
    def transaction(self, *, flush: bool = True, lock: str = "") -> Iterator[Tx]:
        with self._using(flush) as db:
            db.warned = ""
            try:
                with db.conn.pipeline() as pipeline:
                    db.pipeline = pipeline
                    db.conn.execute("BEGIN")
                    if lock:
                        db.conn.execute("SELECT pg_advisory_xact_lock(hashtextextended("
                                        "current_schema() || %s, 0))", (_arg(lock),))
                    yield db
                    if flush:
                        db.conn.execute("UPDATE copies SET n=%s, at=%s WHERE id=%s",
                                        (self._n + 1, time.time(), self._id))
                    # if anything before it failed, the server skips this too
                    end = db.conn.execute("COMMIT")
                self._committed(db, end.statusmessage)
            except BaseException:
                db.pipeline = None
                if not db.conn.closed:
                    with suppress(psycopg.Error):
                        db.conn.execute("ROLLBACK")
                raise
            finally:
                db.pipeline = None
            if flush:
                self._n += 1
                self._proved = time.monotonic()

    def ledger_id(self, path: Path) -> str:
        """An id kept in a file beside the ledger: two hosts may well use the same path."""
        beside = path.with_name(path.name + ".id")
        with suppress(FileExistsError):
            fd = os.open(beside, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "w") as f:
                f.write(uuid.uuid4().hex)
                f.flush()
                os.fsync(f.fileno())
        if not (known := beside.read_text().strip()):
            raise ValueError(f"{beside} is empty: remove it, and this ledger is read in again")
        return known

    # -- the gateway's feed --------------------------------------------------------
    def _changed(self, db: Tx, scope: str, agents: Iterable[str]) -> None:
        for agent in sorted(agents):
            db.execute(
                "INSERT INTO changes VALUES (?, ?, pg_current_xact_id()::text::bigint) "
                "ON CONFLICT (scope, agent) DO UPDATE SET n=excluded.n", (scope, agent))

    #: every change by a transaction with a lower number is visible or was undone
    position_sql = "SELECT pg_snapshot_xmin(pg_current_snapshot())::text::bigint"
    position_slack = 1  # a change with a mark's very number may not have been visible yet

    def _mark(self, n: int) -> str:
        return f"{self._history}-{n}"

    def _after(self, mark: str) -> int | None:
        history, _, n = mark.partition("-")
        return int(n) if history == self._history and _is_position(n) else None

    def _tied(self) -> None:
        """Fail if this request began on another connection than there is now."""
        with self._using(False):
            pass

    def poll(self, scopes: Sequence[str], mark: str, now: float, credential: str | None
             ) -> tuple[str, list[bool], list[set[str]] | None]:
        # a mark names the history it belongs to, so the database behind the connection
        # may not change between reading the old mark, the answers and the new mark
        self._tied()
        out = super().poll(scopes, mark, now, credential)
        self._tied()
        return out

    # -- upkeep --------------------------------------------------------------------
    def prune(self, now: float, *, window: float, span_ttl: float, ops: int = 1) -> None:
        before, self._ops = self._ops, self._ops + ops
        if before // _PRUNE_EVERY == self._ops // _PRUNE_EVERY:
            return
        with self.transaction(flush=False) as db:
            if not db.execute("SELECT pg_try_advisory_xact_lock(hashtextextended("
                              "current_schema() || ' prune', 0))").fetchone()[0]:
                return  # another copy is at it
            for table, where, args in (
                ("reads", "at < ? AND NOT (principal >= ? AND principal < ?)",
                 (now - window - 60, _RESOURCE, " ")),
                ("firsts", "at < ? AND NOT (principal >= ? AND principal < ?)",
                 (now - window - 60, _RESOURCE, " ")),
                ("moves", "at < ?", (now - window - 60,)),
                ("spans", "at < ?", (now - span_ttl - 60,)),
                ("handoffs", "last < ?", (now - _HANDOFF_WINDOWS * window - 60,)),
                ("releases", "expires < ?", (now - 60,)),
                ("copies", "at < ?", (now - 7 * 86400,)),
            ):
                # never waits for a row another copy is changing: that one is not old
                db.execute(f"DELETE FROM {table} WHERE ctid = ANY(ARRAY(SELECT ctid FROM {table} "
                           f"WHERE {where} LIMIT 20000 FOR UPDATE SKIP LOCKED))", args)

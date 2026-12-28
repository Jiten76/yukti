"""Copies on several hosts: what only happens once they no longer share one machine.

Needs a real Postgres: ``YUKTI_TEST_POSTGRES_URL=postgresql://...``. With it set, every
other test in this folder also runs on Postgres instead of a file. A primary that dies, a
standby that takes over and a network that is cut are tested with real servers in the
reference stack's production lab; here they are reduced to one database."""

from __future__ import annotations

import asyncio
import contextlib
import json
import random
import selectors
import socket
import threading
import time
from collections.abc import Callable, Iterator
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import pytest

from tests.production.harness import OPERATOR, POSTGRES, Node, export, postgres_url
from yukti.core.hitl.base import Intervention, InterventionType, Priority
from yukti.serve.shared_state import SharedHITL, SharedSeenSpans, StateUnavailable, one_request

if not POSTGRES:
    pytest.skip("set YUKTI_TEST_POSTGRES_URL to test on Postgres", allow_module_level=True)

import psycopg
from psycopg.conninfo import conninfo_to_dict, make_conninfo

from yukti.serve import postgres_state
from yukti.serve.postgres_state import PostgresState, _check_transport

HOUR = 3600.0
Open = Callable[..., PostgresState]


@pytest.fixture
def url(tmp_path: Path) -> str:
    return postgres_url(tmp_path / "s")


@pytest.fixture
def copy(url: str) -> Iterator[Open]:
    """Open the database as one more copy of the server would."""
    made: list[PostgresState] = []

    def make(where: str = url, **kw: Any) -> PostgresState:
        made.append(PostgresState(where, window=HOUR, **kw))
        made[-1].open_scope("s", f"ledger-{len(made)}", gap_until=0.0)
        return made[-1]

    yield make
    for state in made:
        state.close()


def _until(what: Callable[[], Any], seconds: float = 8.0) -> Any:
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        with contextlib.suppress(StateUnavailable):
            if got := what():
                return got
        time.sleep(0.05)
    raise AssertionError("not in time")


def test_one_release_is_used_once_by_eight_copies(copy: Open) -> None:
    copies = [copy() for _ in range(8)]
    now = time.time()
    for round_ in range(20):
        rid = f"r{round_}"
        copies[0].add_release("s", rid, "a", {}, now + 60, now)
        with ThreadPoolExecutor(8) as pool:
            won = list(pool.map(
                lambda i, rid=rid: copies[i].claim_release("s", rid, "a", f"q{i}", now), range(8)))
        assert sum(won) == 1


def test_one_question_asked_at_eight_copies_is_one_work_item(copy: Open) -> None:
    queues = [SharedHITL(copy(), "s", max_pending_per_principal=5, max_resolved=10)
              for _ in range(8)]

    def ask(i: int, kind: int) -> None:
        item = Intervention(
            intervention_id=f"i{kind}-{i}", flow_id="f", priority=Priority.HIGH,
            intervention_type=InterventionType.APPROVAL, created_at=time.time(),
            sla_deadline=time.time(), payload={"agent": "a", "decision": "GATE",
                                               "patterns": [f"p{kind}"]})
        asyncio.run(queues[i % 8].enqueue(item))

    with ThreadPoolExecutor(8) as pool:
        list(pool.map(lambda n: ask(n % 16, n // 16), range(16 * 8)))
    items = asyncio.run(queues[0].iter_all_pending())
    # five distinct questions per agent, and the rest folded into one item: none lost
    assert len(items) == 6
    assert sum(int(i.extra.get("coalesced_count", 1)) for i in items) == 16 * 8 + 1


def test_what_two_copies_change_on_one_work_item_is_both_kept(copy: Open) -> None:
    fold, take = (SharedHITL(copy(), "s", max_pending_per_principal=5, max_resolved=10)
                  for _ in range(2))

    def item(n: int) -> Intervention:
        return Intervention(
            intervention_id=f"i{n}", flow_id="f", priority=Priority.HIGH,
            intervention_type=InterventionType.APPROVAL, created_at=time.time(),
            sla_deadline=time.time(), payload={"agent": "a", "decision": "GATE",
                                               "patterns": ["p"]})

    asyncio.run(fold.enqueue(item(0)))
    with ThreadPoolExecutor(2) as pool:
        folding = pool.submit(lambda: [asyncio.run(fold.enqueue(item(n))) for n in range(1, 101)])
        pool.submit(lambda: [asyncio.run(take.acknowledge("i0", f"person-{n}"))
                             for n in range(100)]).result()
        folding.result()
    (left,) = asyncio.run(fold.iter_all_pending())
    assert left.extra["coalesced_count"] == 101 and left.assigned_to == "person-99"


def test_many_copies_write_the_same_rows_without_a_deadlock(copy: Open) -> None:
    copies = [copy() for _ in range(6)]
    now = time.time()

    def work(i: int) -> None:
        order = random.Random(i)
        for n in range(15):
            rows = [(f"a{k}", "c", now + n, "r") for k in range(40)]
            order.shuffle(rows)
            copies[i].add_reads("s", rows)
            copies[i].hand_off("s", f"a{n % 7}", [f"a{(n + i) % 7}"], now, now - HOUR)

    with ThreadPoolExecutor(6) as pool:
        list(pool.map(work, range(6)))


@pytest.mark.parametrize("lock", ["", "x"])
@pytest.mark.parametrize("flush", [True, False])
def test_a_failed_statement_is_never_taken_for_a_commit(
    copy: Open, lock: str, flush: bool
) -> None:
    """Statements are sent before the earlier ones are answered."""
    state = copy()
    before = state._n
    with pytest.raises(StateUnavailable), state.transaction(flush=flush, lock=lock) as db:
        db.execute("INSERT INTO reads VALUES (?,?,?,?,?,?)", ("s", "a", "c", 1, 1.0, "r"))
        db.execute("INSERT INTO reads VALUES (?,?,?,?,?,?)", ("s", "a", "c", 1, 1.0, "r"))
        db.execute("INSERT INTO changes VALUES (?,?,?)", ("s", "a", 5))
    assert state._n == before and state.reads("s", "a", 0) == {}
    state.add_reads("s", [("a", "c", time.time(), "r")])
    assert set(state.reads("s", "a", 0)) == {"c"}


def test_a_slow_commit_is_not_missed_by_the_feed(copy: Open) -> None:
    slow, fast = copy(), copy()
    with slow.transaction() as db:
        slow._changed(db, "s", ["slow"])  # has its number, is not committed
        fast.add_reads("s", [("fast", "c", time.time(), "r")])
        first = fast.mark()
        assert "slow" not in fast.changed_agents("s", 0)
    after = fast.position(first)
    assert after is not None and "slow" in fast.changed_agents("s", after)
    after = fast.position(fast.mark())
    assert after is not None and fast.changed_agents("s", after) == set()


def test_a_mark_of_another_history_starts_again(copy: Open) -> None:
    state = copy()
    n = state.mark().partition("-")[2]
    assert state.position(f"000000000000-{n}") is None
    assert state.position("0") is None and state.position("7") is None
    assert state.position(state.mark() + "00") is None


def _wrong_clock(monkeypatch: pytest.MonkeyPatch, by: float) -> None:
    real = time.time
    monkeypatch.setattr(postgres_state.time, "time", lambda: real() + by)


@pytest.mark.parametrize("parent_off,child_off", [(1.5, -1.5), (-1.5, 1.5)])
def test_order_holds_when_clocks_differ(
    copy: Open, monkeypatch: pytest.MonkeyPatch, parent_off: float, child_off: float
) -> None:
    """A read 50 ms after a hand-off counts, one 50 ms before it does not, though the two
    servers' clocks are three seconds apart, either way round."""
    one, two = copy(), copy()

    def at(off: float) -> float:
        with monkeypatch.context() as m:
            _wrong_clock(m, off)
            return time.time()

    def read(cls: str) -> None:
        with monkeypatch.context() as m:
            _wrong_clock(m, child_off)
            two.add_reads("s", [("child", cls, time.time(), "r")])

    assert abs(at(1.5) - at(0) - 1.5) < 0.2
    read("before")
    time.sleep(0.05)
    with monkeypatch.context() as m:
        _wrong_clock(m, parent_off)
        one.hand_off("s", "boss", ["child"], time.time(), 0.0)
    time.sleep(0.05)
    read("after")
    assert set(one.inherited("s", "boss", 0.0)) == {"after"}


def test_a_clock_too_far_off_stops_judging_and_recovers(
    copy: Open, monkeypatch: pytest.MonkeyPatch
) -> None:
    state = copy()
    with monkeypatch.context() as m:
        _wrong_clock(m, 30)
        with pytest.raises(StateUnavailable, match="clock is"):
            state.in_gap("s", 0.0)
        with pytest.raises(StateUnavailable, match="clock is"):
            copy()
    assert state.in_gap("s", time.time()) is False


def test_keys_postgres_cannot_hold_as_they_are(copy: Open) -> None:
    state = copy()
    now = time.time()
    long, nul = random.Random(1).randbytes(10_000).hex(), "a\x00b"  # does not compress
    state.add_reads("s", [("a", long, now, long), ("a", nul, now, nul)])
    state.pass_on("s", "a", postgres_state._RESOURCE + long, "how", now, now - HOUR)
    state.pass_on("s", postgres_state._RESOURCE + long, "b", "how", now, now - HOUR)
    assert len(state.reads("s", "a", 0)) == 2 and len(state.inherited("s", "b", 0)) == 2
    state.put_envelope("s", "a", "d", {"task": long + nul}, None, "e", now)
    assert state.envelopes("s")["a"][1] == {"task": long + nul}


def test_a_dropped_connection_refuses_then_comes_back(copy: Open, url: str) -> None:
    state = copy()
    state.add_reads("s", [("a", "c", time.time(), "r")])
    pids = [db.conn.info.backend_pid for db in state._dbs.values() if db is not None]
    with psycopg.connect(url, autocommit=True) as admin:
        for pid in pids:
            admin.execute("SELECT pg_terminate_backend(%s)", (pid,))
    with pytest.raises(StateUnavailable):
        state.add_reads("s", [("b", "c", time.time(), "r")])
    assert set(_until(lambda: state.reads("s", "a", 0))) == {"c"}
    assert state.in_gap("s", time.time()) is False, "nothing was lost, so nothing is held for it"


class Pipe:
    """A TCP proxy that can stop passing bytes without closing anything."""

    def __init__(self, host: str, port: int) -> None:
        self.to = (host, port)
        self.frozen = False
        self.server = socket.create_server(("127.0.0.1", 0))
        self.port = self.server.getsockname()[1]
        self.alive = True
        threading.Thread(target=self._run, daemon=True).start()

    def _run(self) -> None:
        sel = selectors.DefaultSelector()
        sel.register(self.server, selectors.EVENT_READ)
        while self.alive:
            if self.frozen:
                time.sleep(0.05)
                continue
            for key, _ in sel.select(0.05):
                if key.data is None:
                    a, _ = self.server.accept()
                    b = socket.create_connection(self.to)
                    sel.register(a, selectors.EVENT_READ, b)
                    sel.register(b, selectors.EVENT_READ, a)
                    continue
                here: Any = key.fileobj
                try:
                    if data := here.recv(65536):
                        key.data.sendall(data)
                        continue
                except OSError:
                    pass
                for end in (here, key.data):
                    with contextlib.suppress(KeyError, ValueError):
                        sel.unregister(end)
                    end.close()


def test_a_database_that_goes_silent_is_given_up_in_time(copy: Open, url: str) -> None:
    parts = urlsplit(url)
    pipe = Pipe(str(parts.hostname), parts.port or 5432)
    state = copy(url.replace(f"{parts.hostname}:{parts.port}", f"127.0.0.1:{pipe.port}"),
                 limit_seconds=1.0)
    state.add_reads("s", [("a", "c", time.time(), "r")])
    pipe.frozen = True
    start = time.monotonic()
    with pytest.raises(StateUnavailable):
        state.add_reads("s", [("a", "d", time.time(), "r")])
    assert time.monotonic() - start < 2.0
    start = time.monotonic()
    with pytest.raises(StateUnavailable):
        state.in_gap("s", 0.0)
    assert time.monotonic() - start < 0.2, "while it reconnects, requests are refused at once"
    pipe.frozen = False
    assert "c" in _until(lambda: state.reads("s", "a", 0))
    pipe.alive = False


def _break(state: PostgresState) -> None:
    """Drop the connections, as a failover does, and wait for the new ones."""
    old = dict(state._dbs)
    for db in old.values():
        assert db is not None
        db.conn.close()
    with contextlib.suppress(StateUnavailable):
        state.in_gap("s", 0.0)
    _until(lambda: all(d is not None and d is not old[k] for k, d in state._dbs.items()))


@pytest.mark.parametrize("change,held", [
    ("SELECT 1", False),
    # a standby took over that had not yet received this copy's last commit
    ("UPDATE copies SET n = n - 1", True),
    ("DELETE FROM copies", True),
    # it was promoted, and nothing had made commits wait for it
    ("UPDATE meta SET history='another'", True),
    # it was promoted and commits had waited for it: nothing is missing
    ("UPDATE meta SET history='another', synchronous=true", False),
    ("UPDATE meta SET history='another', synchronous=true; UPDATE copies SET n = n - 1", True),
])
def test_lost_commits_are_noticed(copy: Open, url: str, change: str, held: bool) -> None:
    state = copy()
    state.add_reads("s", [("a", "c", time.time(), "r")])
    with psycopg.connect(url, autocommit=True) as admin:
        admin.execute(change)  # type: ignore[arg-type]
    _break(state)
    assert _until(lambda: [state.in_gap("s", time.time() + 5)]) == [held]


def test_a_server_that_starts_on_a_restored_database_does_not_trust_it(
    copy: Open, url: str
) -> None:
    copy().close()
    with psycopg.connect(url, autocommit=True) as admin:
        admin.execute("UPDATE meta SET history='another', synchronous=true")
    assert copy().in_gap("s", time.time() + 5) is True


def test_a_state_version_it_does_not_know_is_refused(copy: Open, url: str) -> None:
    copy()
    with psycopg.connect(url, autocommit=True) as admin:
        admin.execute("UPDATE meta SET version=99")
    with pytest.raises(StateUnavailable, match="version 99"):
        copy()


def test_ten_copies_can_start_on_an_empty_database_together(copy: Open) -> None:
    with ThreadPoolExecutor(10) as pool:
        assert all(s.in_gap("s", time.time()) is False
                   for s in pool.map(lambda _: copy(), range(10)))


def test_the_same_path_on_two_hosts_is_two_ledgers(copy: Open, tmp_path: Path) -> None:
    state = copy()
    (tmp_path / "host1").mkdir()
    (tmp_path / "host2").mkdir()
    one, two = (state.ledger_id(tmp_path / h / "ledger.jsonl") for h in ("host1", "host2"))
    assert one != two and one == state.ledger_id(tmp_path / "host1" / "ledger.jsonl")


@pytest.mark.parametrize("bad", [
    "postgresql://db.example/yukti", "postgresql://db.example/yukti?sslmode=require",
    "postgresql://localhost,db.example/yukti", "service=prod", "not a url",
    "postgresql://localhost/yukti?hostaddr=10.0.0.5",
])
def test_an_unverified_database_on_another_host_is_refused(bad: str) -> None:
    with pytest.raises(ValueError, match="YUKTI_STATE_URL"):
        _check_transport(bad)


def test_a_verified_one_is_accepted(monkeypatch: pytest.MonkeyPatch) -> None:
    _check_transport("postgresql://db1.example,db2.example/yukti?sslmode=verify-full")
    monkeypatch.setenv("PGHOST", "db.example")
    with pytest.raises(ValueError, match="verify-full"):
        _check_transport("dbname=yukti")


def test_the_feed_is_the_same_whether_asked_for_one_or_many(copy: Open) -> None:
    state = copy()
    now = time.time()
    for i in range(12):
        state.add_reads("s", [(f"a{i}", f"c{i}", now, "r")], own=i % 2 == 0)
        state.hand_off("s", f"a{i}", [f"a{(i * 5 + 1) % 12}"], now, now - HOUR)
        state.add_release("s", f"r{i}", f"a{i}", {"n": i}, now + 60, now)
    agents = [f"a{i}" for i in range(12)] + ["nobody"]
    many = state.held_by("s", agents, now, now - HOUR)
    for a in agents:
        assert json.dumps(many[a], sort_keys=True) == json.dumps({
            "reads": {c: t for c, (t, _) in state.reads("s", a, now - HOUR).items()},
            "inherited": {c: t for c, (t, _) in state.inherited("s", a, now - HOUR).items()},
            "releases": state.releases("s", a, now)}, sort_keys=True)


def test_regions_need_a_database_each(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from yukti.serve.api import _state_url

    monkeypatch.setenv("YUKTI_STATE_URL", "postgresql://localhost/yukti")
    assert _state_url(None) == "postgresql://localhost/yukti"
    with pytest.raises(ValueError, match="region"):
        _state_url("eu")
    monkeypatch.setenv("YUKTI_STATE_URL", "postgresql://localhost/yukti_{region}")
    assert _state_url("eu") == "postgresql://localhost/yukti_eu"
    monkeypatch.setenv("YUKTI_STATE_PATH", str(tmp_path / "s.db"))
    with pytest.raises(ValueError, match="not both"):
        _state_url("eu")


def test_a_server_says_whether_its_state_is_replicated(tmp_path: Path) -> None:
    node = Node(tmp_path / "a.jsonl", tmp_path / "state.db").start()
    try:
        assert node.http is not None
        assert node.http.get("/readyz").json()["state_replicated"] is False
    finally:
        node.stop()


def test_every_request_is_refused_and_none_breaks_while_the_database_is_gone(
    tmp_path: Path, url: str
) -> None:
    parts = urlsplit(url)
    pipe = Pipe(str(parts.hostname), parts.port or 5432)
    node = Node(tmp_path / "a.jsonl", tmp_path / "s", YUKTI_STATE_URL=url.replace(
        f"{parts.hostname}:{parts.port}", f"127.0.0.1:{pipe.port}")).start()
    try:
        assert node.http is not None
        node.declare("agent-0")
        node.read(0)
        pipe.frozen = True
        body = export("agent-0", action="network_egress", destination="reports.corp.example")
        agent = {"Authorization": "Bearer tok-0"}
        for method, path, headers, doc in (
            ("POST", "/v1/traces", agent, body), ("POST", "/v1/envelopes", OPERATOR, {"agent": "x"}),
            ("GET", "/v1/flow-policy", agent, None), ("GET", "/api/actions/pending", OPERATOR, None),
            ("GET", "/readyz", {}, None),
        ):
            r = node.http.request(method, path, headers=headers, json=doc)
            assert (r.status_code, r.headers.get("retry-after")) == (503, "1"), path
            assert "127.0.0.1" not in r.text
        pipe.frozen = False
        _until(lambda: node.http and node.http.get("/readyz").status_code == 200)
        assert node.egress(0)["decision"] == "DENY"
    finally:
        pipe.alive = False
        node.stop()


def test_an_idle_copy_keeps_proving_that_it_can_commit(copy: Open) -> None:
    """The heartbeat that makes a copy leave a primary whose standby is gone."""
    state = copy()
    n = state._n
    _until(lambda: state._n >= n + 2)


def test_a_loss_is_remembered_for_a_scope_that_opens_later(copy: Open, url: str) -> None:
    state = copy()
    state.add_reads("s", [("a", "c", time.time(), "r")])
    schema = url.rpartition("%3D")[2]
    with psycopg.connect(url, autocommit=True) as admin:  # replaced by an empty one
        admin.execute(f"DROP SCHEMA {schema} CASCADE")  # type: ignore[arg-type]
        admin.execute(f"CREATE SCHEMA {schema}")  # type: ignore[arg-type]
    _break(state)
    assert state.in_gap("s", time.time() + 5)
    fresh = copy()  # its own ledger is empty, so by itself it knows of nothing missing
    assert fresh.in_gap("s", time.time() + 5) and state.in_gap("s", time.time() + 5)


def test_long_names_are_found_again_within_a_request(copy: Open) -> None:
    state = copy()
    for key in (random.Random(2).randbytes(600).hex(), "a\x00b"):
        seen = SharedSeenSpans(state, "s", 60, time.time)
        with one_request():
            assert seen.get(key) is None
            seen.remember(key, "digest", "ALLOW", [], None)
            assert seen.get(key) is not None
        with one_request():
            again = seen.get(key)
            assert again is not None and again.digest == "digest"
            state.put_envelope("s", key, "d", {"task": "t"}, None, "e", 1.0)
            assert list(state.envelopes("s", [key])) == [key]
        now = time.time()
        state.add_reads("s", [("kid", "c", now + 1, "r")])
        state.hand_off("s", key, ["kid"], now, 0.0)
        assert set(state.held_by("s", [key], now, 0.0)[key]["inherited"]) == {"c"}


def test_replication_switched_off_is_noticed_without_a_reconnect(
    copy: Open, url: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    state = copy()
    state._synchronous = True
    with psycopg.connect(url, autocommit=True) as admin:
        admin.execute("UPDATE meta SET synchronous=true")
        _until(lambda: not state.synchronous)
        assert admin.execute("SELECT synchronous FROM meta").fetchone() == (False,)


def test_a_database_whose_clock_is_behind_the_last_one_is_waited_for(copy: Open) -> None:
    state = copy()
    base, wrong = state._clock
    state._clock = (base - 1.0, wrong)
    with pytest.raises(StateUnavailable, match="behind"):
        state.add_reads("s", [("a", "c", time.time(), "r")])
    _until(lambda: state.add_reads("s", [("a", "c", time.time(), "r")]) is None, 3)


def test_a_send_is_not_judged_if_the_commit_after_the_look_up_fails(
    tmp_path: Path, url: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    from fastapi.testclient import TestClient

    from yukti.serve.api import create_app

    for k, v in {"YUKTI_MODE": "dataflow", "YUKTI_STATE_URL": url,
                 "YUKTI_EVIDENCE_PATH": str(tmp_path / "l.jsonl"),
                 "YUKTI_INGEST_TOKENS": "agent-0=tok-0,gw=tok-gw",
                 "YUKTI_RELAYS": "gw=agent-0"}.items():
        monkeypatch.setenv(k, v)

    def gone(db: Any, done: str | None) -> None:
        raise StateUnavailable("replaced")

    with TestClient(create_app(run_simulator=False)) as c:
        def post(**attrs: Any) -> int:
            return int(c.post("/v1/traces", headers={"Authorization": "Bearer tok-0"},
                              json=export("agent-0", **attrs)).status_code)

        def feed() -> int:
            return int(c.get("/v1/flow-policy", headers={"Authorization": "Bearer tok-gw"}).status_code)

        assert (post(action="network_egress", destination="r.example"), feed()) == (200, 200)
        monkeypatch.setattr(PostgresState, "_committed", staticmethod(gone))
        assert (post(action="network_egress", destination="r.example"), feed()) == (503, 503)


@pytest.mark.parametrize("attrs", [
    {"action": "network_egress", "destination": "r.example"},
    {"action": "tool_call", "target": "files", "resource": "report.csv", "access": "write"},
    {"action": "tool_call", "target": "files", "resource": "report.csv", "access": "read"},
    {"action": "tool_call", "target": "files", "child_agent": "agent-1"},
    {"action": "tool_call", "target": "files"},
], ids=["send", "file written", "file read", "hand-off", "other"])
def test_nothing_is_judged_on_look_ups_from_a_replaced_primary(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, attrs: dict[str, Any]
) -> None:
    """A replaced primary still answers look-ups and finishes no flushed commit. It does not
    know what was read, or which agents were registered, since. A file written or work
    handed over on its word would stay unmarked for ever, and whoever holds it could send."""
    from fastapi.testclient import TestClient

    from yukti.serve.api import create_app

    where = postgres_url(tmp_path / "s")
    monkeypatch.setenv("YUKTI_STATE_URL", where)
    monkeypatch.setenv("YUKTI_EVIDENCE_PATH", str(tmp_path / "l.jsonl"))
    monkeypatch.setenv("YUKTI_MODE", "dataflow")
    monkeypatch.setattr(postgres_state, "_PROOF_EVERY", 3600)  # only the request commits
    committed, execute = PostgresState._committed, postgres_state._Db.execute
    #: how many flushed commits still work; look-ups since the last one that did
    left, open_asks, unproved = [10**6], [0], []

    def counted(self: Any, sql: str, args: Any = (), /) -> Any:
        open_asks[0] += sql.startswith(("SELECT", "WITH"))
        return execute(self, sql, args)

    def replaced(db: Any, done: str | None) -> None:
        if db.conn.execute("SHOW synchronous_commit").fetchone() == ("on",):
            left[0] -= 1
            if left[0] < 0:
                raise StateUnavailable("no standby answers")
            open_asks[0] = 0
        elif open_asks[0]:
            unproved.append(done)
        committed(db, done)

    with TestClient(create_app(
        run_simulator=False, ingest_principals={"t": "agent-0"}, operator_principals={"o": "op"},
    )) as c:
        def post(body: Any = None) -> int:
            return int(c.post("/v1/traces", json=body or export("agent-0", **attrs),
                              headers={"Authorization": "Bearer t"}).status_code)

        def known() -> int:
            with psycopg.connect(where) as db:
                [(n,)] = db.execute("SELECT count(*) FROM spans").fetchall()
            return int(n)

        for a in ("agent-0", "agent-1"):
            c.post("/v1/envelopes", headers={"Authorization": "Bearer o"}, json={
                "agent": a, "task": "t", "target_allowlist": ["files"],
                "egress_allowlist": ["r.example"]}).raise_for_status()
        assert post() == 200
        monkeypatch.setattr(PostgresState, "_committed", staticmethod(replaced))
        monkeypatch.setattr(postgres_state._Db, "execute", counted)
        ledger = tmp_path / "l.jsonl"
        before, spans, body = ledger.read_bytes(), known(), export("agent-0", **attrs)
        left[0] = 0
        assert post() == 503
        assert ledger.read_bytes() == before
        # replaced later, after the look-ups were proved. What a file or a hand-off passes on
        # is written with a second look-up, that commit fails, and nothing may be judged
        left[0] = 1
        passes_on = "resource" in attrs or "child_agent" in attrs
        assert post(body) == (503 if passes_on else 200)
        assert left[0] == (-1 if passes_on else 0)
        if passes_on:
            assert ledger.read_bytes() == before and known() == spans
            # and sent again it is judged, not taken for one that was
            left[0] = 10**6
            assert post(body) == 200 and ledger.read_bytes() != before and known() == spans + 1
        else:  # what is answered rests only on look-ups that were proved
            assert open_asks[0] == 0 and not unproved and ledger.read_bytes() != before


@pytest.mark.parametrize("when", ["before", "after"])
def test_a_mark_is_never_read_with_the_answers_of_another_history(
    copy: Open, monkeypatch: pytest.MonkeyPatch, when: str
) -> None:
    """The database is replaced between reading a mark and the look-ups, or between the
    look-ups and the new mark. A partial answer would then hide what was lost."""
    state = copy()
    mark, _, _ = state.poll(["s"], "", time.time(), None)
    real, name = getattr(state, "_after" if when == "before" else "_mark"), \
        "_after" if when == "before" else "_mark"

    def replaced(arg: Any) -> Any:
        out = real(arg) if when == "before" else None
        for db in state._dbs.values():
            assert db is not None
            db.conn.close()
        state._dbs = {True: None, False: None}
        monkeypatch.setattr(state, "_history_of", lambda _: "another")
        state._reconnect()
        return out if when == "before" else real(arg)

    monkeypatch.setattr(state, name, replaced)
    with pytest.raises(StateUnavailable), one_request():
        state.poll(["s"], mark, time.time(), None)


def test_one_request_never_mixes_two_connections(copy: Open) -> None:
    """Looked up at the old primary, proved at the new one: that proves nothing."""
    state = copy()
    with one_request():
        assert state.reads("s", "a", 0) == {}
        _break(state)
        _until(lambda: state._dbs[True] is not None and state.epoch > 1)
        with pytest.raises(StateUnavailable, match="another connection"):
            state.prove()
    with one_request():
        state.prove()


def test_a_server_that_answers_but_cannot_be_used_is_not_tried_again_first(
    copy: Open, url: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An old primary takes connections and cannot commit. Choosing at random, a copy could
    return to it many times in a row."""
    check, asked = PostgresState._check, []

    def picky(self: PostgresState, db: Any) -> None:
        asked.append(db.conn.info.host)
        if db.conn.info.host == "localhost":
            raise psycopg.OperationalError("cannot commit")
        check(self, db)

    monkeypatch.setattr(PostgresState, "_check", picky)
    port = str(conninfo_to_dict(url)["port"])
    both = make_conninfo(url, host="localhost,127.0.0.1", port=f"{port},{port}")
    seen = set()
    for _ in range(12):
        asked.clear()
        copy(both)
        assert asked in (["127.0.0.1"], ["localhost", "127.0.0.1"])
        seen.add(len(asked))
    assert seen == {1, 2}, "both were chosen first at some time"


def test_hosts_without_a_port_are_known_by_the_port_they_get() -> None:
    state = object.__new__(PostgresState)
    for where, want in (("a,b", ["a:5432", "b:5432"]), ("a,b:7", ["a:5432", "b:7"]),
                        ("a:6,b:7", ["a:6", "b:7"]), ("a", [])):
        state._url = f"postgresql://u@{where}/d"
        assert [f"{h}:{p}" for h, p in state._hosts()] == want

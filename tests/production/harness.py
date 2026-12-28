"""Start, kill and restart real Yukti servers over real sockets.

Nothing here is a fake: each :class:`Node` is its own operating-system process with
its own ledger file, and a stop can be SIGKILL, which gives the process no chance to
flush or say goodbye."""

from __future__ import annotations

import hashlib
import os
import signal
import socket
import sqlite3
import subprocess
import sys
import time
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

import httpx

from yukti.serve.shared_state import SharedState

HERE = Path(__file__).parent
SRC = HERE.parent.parent / "src"
OPERATOR = {"Authorization": "Bearer op-token"}
START_TIMEOUT = 45.0


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


#: run every test of this folder on Postgres instead: each state file named by a test
#: becomes a schema of its own in this database
POSTGRES = os.environ.get("YUKTI_TEST_POSTGRES_URL", "")


def postgres_url(state: Path, base: str = POSTGRES) -> str:
    import psycopg

    name = "t" + hashlib.sha256(str(state).encode()).hexdigest()[:16]
    with psycopg.connect(base, autocommit=True) as db:
        db.execute(f"CREATE SCHEMA IF NOT EXISTS {name}")
    return f"{base}{'&' if '?' in base else '?'}options=-csearch_path%3D{name}"


def open_state(state: Path) -> SharedState:
    if not POSTGRES:
        return SharedState(state)
    from yukti.serve.postgres_state import PostgresState

    return PostgresState(postgres_url(state), window=3600)


def lose_state(state: Path) -> None:
    if POSTGRES:
        import psycopg

        name = "t" + hashlib.sha256(str(state).encode()).hexdigest()[:16]
        with psycopg.connect(POSTGRES, autocommit=True) as db:
            db.execute(f"DROP SCHEMA {name} CASCADE")
    for suffix in ("", "-wal", "-shm"):
        Path(f"{state}{suffix}").unlink(missing_ok=True)


@contextmanager
def held_state(state: Path) -> Iterator[None]:
    """Another program holds the database, so nothing can be written to it."""
    if POSTGRES:
        import psycopg

        with psycopg.connect(postgres_url(state)) as db:
            db.execute("LOCK TABLE reads")
            yield
        return
    holder = sqlite3.connect(state, isolation_level=None)
    holder.execute("BEGIN IMMEDIATE")
    try:
        yield
    finally:
        holder.execute("ROLLBACK")
        holder.close()


class Node:
    def __init__(self, ledger: Path, state: Path | None = None, agents: int = 4, **env: str):
        self.ledger, self.state, self.agents, self.env = ledger, state, agents, env
        self.proc: subprocess.Popen[bytes] | None = None
        self.http: httpx.Client | None = None

    def spawn(self) -> subprocess.Popen[bytes]:
        self.port = _free_port()
        env = {k: v for k, v in os.environ.items() if not k.startswith("YUKTI_")}
        env.update({"PYTHONPATH": str(SRC), "YUKTI_MODE": "dataflow",
                    "YUKTI_EVIDENCE_PATH": str(self.ledger),
                    "YUKTI_INGEST_TOKENS": ",".join(
                        f"agent-{i}=tok-{i}" for i in range(self.agents)),
                    "YUKTI_OPERATOR_TOKENS": "operator=op-token", **self.env})
        if POSTGRES:
            beside = self.ledger.with_name(self.ledger.name + ".state.db")
            env.setdefault("YUKTI_STATE_URL", postgres_url(self.state or beside))
        elif self.state is not None:
            env["YUKTI_STATE_PATH"] = str(self.state)
        self.proc = subprocess.Popen(
            [sys.executable, str(HERE / "server.py"), str(self.port)],
            env=env, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
        )
        return self.proc

    def start(self) -> Node:
        proc = self.spawn()
        self.http = httpx.Client(base_url=f"http://127.0.0.1:{self.port}", timeout=30)
        deadline = time.monotonic() + START_TIMEOUT
        while time.monotonic() < deadline:
            if proc.poll() is not None:
                raise RuntimeError((proc.stderr.read() if proc.stderr else b"").decode()[-800:])
            try:
                if self.http.get("/api/meta").status_code == 200:
                    return self
            except httpx.TransportError:
                time.sleep(0.05)
        raise RuntimeError("server did not start")

    def stop(self, sig: int = signal.SIGTERM) -> None:
        if self.http is not None:
            self.http.close()
        if self.proc is not None and self.proc.poll() is None:
            self.proc.send_signal(sig)
            self.proc.wait(20)
        if self.proc is not None and self.proc.stderr is not None:
            self.proc.stderr.close()

    def kill(self) -> None:
        self.stop(signal.SIGKILL)

    # -- requests ----------------------------------------------------------------
    def declare(self, agent: str, **over: Any) -> None:
        assert self.http is not None
        doc = {"agent": agent, "task": "t", "target_allowlist": ["warehouse"],
               "egress_allowlist": ["reports.corp.example"],
               "capability_grant": ["query", "send_report"],
               "data_egress_grant": ["aggregate.metrics"], **over}
        self.http.post("/v1/envelopes", headers=OPERATOR, json=doc).raise_for_status()

    def span(self, n: int, *, span_id: str | None = None, trace: str | None = None,
             **attrs: Any) -> dict[str, Any]:
        assert self.http is not None
        body = export(f"agent-{n}", span_id=span_id, trace=trace, **attrs)
        r = self.http.post("/v1/traces", headers={"Authorization": f"Bearer tok-{n}"}, json=body)
        r.raise_for_status()
        return dict(r.json()["results"][0])

    def read(self, n: int, label: str = "pii.customer_records", **kw: Any) -> dict[str, Any]:
        return self.span(n, action="tool_call", target="warehouse", capability="query",
                         data_labels=[label], **kw)

    def egress(self, n: int, **kw: Any) -> dict[str, Any]:
        return self.span(n, action="network_egress", destination="reports.corp.example",
                         capability="send_report", **kw)

    def pending(self) -> int:
        assert self.http is not None
        return int(self.http.get("/api/actions/pending", headers=OPERATOR).json()["total"])


def export(agent: str, *, span_id: str | None = None, trace: str | None = None,
           **attrs: Any) -> dict[str, Any]:
    pairs = []
    for k, v in {"gen_ai.agent.name": agent, **attrs}.items():
        val = ({"arrayValue": {"values": [{"stringValue": str(x)} for x in v]}}
               if isinstance(v, list) else {"stringValue": str(v)})
        pairs.append({"key": k, "value": val})
    return {"resourceSpans": [{"scopeSpans": [{"spans": [{
        "traceId": trace or uuid.uuid4().hex, "spanId": span_id or uuid.uuid4().hex[:16],
        "name": "gen_ai.execute_tool", "startTimeUnixNano": "1755600000000000000",
        "attributes": pairs}]}]}]}

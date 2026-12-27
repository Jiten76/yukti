"""How often a request waits for the database. On one computer a trip costs nothing that
shows; between hosts it is most of the time a request takes. Counted on the wire."""

from __future__ import annotations

import socket
import threading
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import pytest

from tests.production.harness import POSTGRES, export, postgres_url

if not POSTGRES:
    pytest.skip("set YUKTI_TEST_POSTGRES_URL to test on Postgres", allow_module_level=True)

from fastapi.testclient import TestClient

from yukti.serve import postgres_state
from yukti.serve.api import create_app

SEND = {"action": "network_egress", "destination": "r.example"}
READ = {"action": "tool_call", "target": "files", "data_labels": ["pii.x"]}
WORK = {"action": "tool_call", "target": "files"}


class Far:
    """The database as if it were ``delay`` seconds away. A trip is counted when the client
    sends something after it has received something."""

    def __init__(self, host: str, port: int, delay: float = 0.004) -> None:
        self.to, self.delay, self.trips = (host, port), delay, 0
        self.server = socket.create_server(("127.0.0.1", 0))
        self.port = self.server.getsockname()[1]
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self) -> None:
        while True:
            try:
                near, _ = self.server.accept()
            except OSError:
                return
            far = socket.create_connection(self.to)
            for s in (near, far):
                s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            answered = threading.Event()
            answered.set()
            threading.Thread(target=self._pass, args=(near, far, answered, True), daemon=True).start()
            threading.Thread(target=self._pass, args=(far, near, answered, False), daemon=True).start()

    def _pass(self, a: socket.socket, b: socket.socket, answered: threading.Event,
              asks: bool) -> None:
        try:
            while data := a.recv(1 << 20):
                if asks and answered.is_set():
                    answered.clear()
                    self.trips += 1
                time.sleep(self.delay)
                b.sendall(data)
                if not asks:
                    answered.set()
        except OSError:
            pass
        for s in (a, b):
            s.close()


class World:
    def __init__(self, client: TestClient, far: Far) -> None:
        self.client, self.far = client, far

    def post(self, body: dict[str, Any], token: str = "gw") -> tuple[int, list[str]]:
        self.far.trips = 0
        r = self.client.post("/v1/traces", headers={"Authorization": f"Bearer {token}"}, json=body)
        assert r.status_code == 200, r.text
        return self.far.trips, [x["decision"] for x in r.json()["results"]]

    def feed(self, since: str) -> tuple[int, dict[str, Any]]:
        self.far.trips = 0
        r = self.client.get("/v1/flow-policy", params={"since": since},
                            headers={"Authorization": "Bearer gw"})
        assert r.status_code == 200, r.text
        return self.far.trips, r.json()


def span(agent: int, **attrs: Any) -> dict[str, Any]:
    name = f"agent-{agent}"
    return export(name, authenticated_principal=name, capability="work", **attrs)


def batch(*bodies: dict[str, Any]) -> dict[str, Any]:
    first, *rest = bodies
    for body in rest:
        first["resourceSpans"] += body["resourceSpans"]
    return first


@pytest.fixture
def world(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[World]:
    url = postgres_url(tmp_path / "s")
    parts = urlsplit(url)
    far = Far(str(parts.hostname), parts.port or 5432)
    monkeypatch.setenv("YUKTI_STATE_URL", url.replace(
        f"{parts.hostname}:{parts.port}", f"127.0.0.1:{far.port}"))
    monkeypatch.setenv("YUKTI_EVIDENCE_PATH", str(tmp_path / "l.jsonl"))
    monkeypatch.setenv("YUKTI_MODE", "dataflow")
    monkeypatch.setattr(postgres_state, "_PROOF_EVERY", 3600)  # only requests are counted
    monkeypatch.setattr(postgres_state, "_CLOCK_EVERY", 3600)
    agents = [f"agent-{i}" for i in range(120)]
    with TestClient(create_app(
        run_simulator=False, ingest_principals={"gw": "gw"}, operator_principals={"o": "op"},
        relays={"gw": agents},
    )) as c:
        for a in agents[:60]:
            c.post("/v1/envelopes", headers={"Authorization": "Bearer o"}, json={
                "agent": a, "task": "t", "target_allowlist": ["files"],
                "egress_allowlist": ["r.example"], "capability_grant": ["work"],
            }).raise_for_status()
        w = World(c, far)
        w.post(span(59, **WORK))  # the gateway's credential is known from here on
        yield w
    far.server.close()


def test_a_send_waits_twice(world: World) -> None:
    assert world.post(span(0, **SEND)) == (2, ["ALLOW"])


def test_a_read_waits_three_times(world: World) -> None:
    assert world.post(span(0, **READ)) == (3, ["ALLOW"])
    assert world.post(span(0, **SEND)) == (4, ["DENY"]), "two of them store the work item"


def test_a_file_and_a_hand_off_wait_four_times(world: World) -> None:
    world.post(span(0, **READ))
    for more in ({"resource": "f", "access": "write"}, {"child_agent": "agent-1"}):
        trips, _ = world.post(span(0, **WORK, **more))
        assert trips <= 4, more


def test_a_batch_waits_no_more_than_one_event(world: World) -> None:
    assert world.post(batch(*(span(i, **WORK) for i in range(50)))) == (2, ["ALLOW"] * 50)
    assert world.post(batch(*(span(i, **SEND) for i in range(50)))) == (2, ["ALLOW"] * 50)
    mixed = batch(*(span(i % 50, **(READ if i % 3 else SEND)) for i in range(100)))
    assert world.post(mixed)[0] <= 3 + 2 * 50, "held work items are stored one by one"


def test_a_chain_of_agents_is_followed_in_one_trip(world: World) -> None:
    for i in range(12):
        world.post(span(i, **WORK, child_agent=f"agent-{i + 1}"))
    world.post(span(12, **READ))
    trips, said = world.post(span(0, **SEND))
    assert said == ["GATE"] and trips <= 4, "two of them store the work item"


def test_the_feed_waits_once_when_nothing_changed(world: World) -> None:
    _, first = world.feed("0")
    trips, again = world.feed(first["as_of"])
    assert trips == 1 and not again["full"] and again["agents"] == {}
    world.post(span(0, **READ))
    trips, then = world.feed(again["as_of"])
    assert trips <= 2 and set(then["agents"]) == {"agent-0"}

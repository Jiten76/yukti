"""What Yukti knows about the agents is the operator's to read.

An outside review (2026-12-27) read every agent's grants, the held actions and the live
stream from a server with credentials configured, without presenting one.
"""

from __future__ import annotations

import base64
import time
from collections.abc import Callable, Iterator
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

from tests.test_control_plane_auth import (
    AGENT,
    AGENT_HEADERS,
    AGENT_TOKEN,
    ENVELOPE,
    OPERATOR_HEADERS,
    OPERATOR_TOKEN,
)
from yukti.serve import api
from yukti.serve.api import create_app

READS = [
    "/v1/envelopes",
    "/api/kri",
    "/api/fleet/summary",
    "/api/flow-types",
    "/api/flows",
    "/api/flows/some-flow",
    "/api/actions/pending",
    "/api/actions/some-action",
]
#: open on purpose: the page itself, a health check, a version and the names of the modes
OPEN = {"/", "/readyz", "/api/meta", "/openapi.json", "/docs", "/docs/oauth2-redirect", "/redoc"}
#: checked by its own rule: a relay credential
RELAY_ONLY = {"/v1/flow-policy"}


@pytest.fixture
def served(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Iterator[TestClient]:
    monkeypatch.setenv("YUKTI_MODE", "dataflow")
    monkeypatch.setenv("YUKTI_EVIDENCE_PATH", str(tmp_path / "evidence.chain"))
    app = create_app(
        run_simulator=False,
        ingest_principals={AGENT_TOKEN: AGENT},
        operator_principals={OPERATOR_TOKEN: "risk-operator"},
    )
    with TestClient(app, client=("127.0.0.1", 50000)) as client:
        client.post("/v1/envelopes", json=ENVELOPE, headers=OPERATOR_HEADERS).raise_for_status()
        yield client


@pytest.mark.parametrize("path", READS)
def test_a_read_needs_the_operator(served: TestClient, path: str) -> None:
    assert served.get(path).status_code == 401
    assert served.get(path, headers={"Authorization": "Bearer guess"}).status_code == 401
    assert served.get(path, headers=AGENT_HEADERS).status_code == 403
    assert served.get(path, headers=OPERATOR_HEADERS).status_code in {200, 404}


def test_every_get_route_is_accounted_for(served: TestClient) -> None:
    """A read page added later is either guarded or listed here as open on purpose."""
    paths = {
        r.path
        for r in served.app.routes  # type: ignore[attr-defined]
        if "GET" in (getattr(r, "methods", None) or ())
    }
    guarded = {p.replace("some-flow", "{flow_id}").replace("some-action", "{intervention_id}")
               for p in READS}
    assert paths == guarded | OPEN | RELAY_ONLY


def _protocols(token: str) -> list[str]:
    return ["yukti", "yukti.bearer." + base64.urlsafe_b64encode(token.encode()).decode().rstrip("=")]


@pytest.mark.parametrize("protocols", [None, _protocols("guess"), _protocols(AGENT_TOKEN),
                                       ["yukti", "yukti.bearer.*not-base64*"]])
def test_the_live_stream_is_refused_without_the_operator(
    served: TestClient, protocols: list[str] | None
) -> None:
    with pytest.raises(WebSocketDisconnect), served.websocket_connect("/ws/stream", protocols):
        pass


def test_the_operator_can_open_the_live_stream(served: TestClient) -> None:
    with served.websocket_connect("/ws/stream", headers=OPERATOR_HEADERS):
        pass
    with served.websocket_connect("/ws/stream", _protocols(OPERATOR_TOKEN)) as ws:
        assert ws.accepted_subprotocol == "yukti"  # the token is never echoed back


def test_a_token_in_a_subprotocol_opens_nothing_but_the_stream(served: TestClient) -> None:
    header = {"Sec-WebSocket-Protocol": ", ".join(_protocols(OPERATOR_TOKEN))}
    assert served.get("/v1/envelopes", headers=header).status_code == 401


def test_revoking_an_operator_ends_its_open_stream(
    served: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(api, "STREAM_RECHECK_SECONDS", 0.05)
    with served.websocket_connect("/ws/stream", headers=OPERATOR_HEADERS) as ws:
        time.sleep(0.2)
        served.post("/v1/credentials/revoke", headers=OPERATOR_HEADERS,
                    json={"token_sha256": api.token_sha256(OPERATOR_TOKEN)}).raise_for_status()
        with pytest.raises(WebSocketDisconnect) as closed:
            ws.receive_json()
    assert closed.value.code == 1008
    assert served.get("/v1/envelopes", headers=OPERATOR_HEADERS).status_code == 401


Make = Callable[..., TestClient]


@pytest.fixture
def bare(monkeypatch: pytest.MonkeyPatch) -> Iterator[Make]:
    """A server with no credential configured, called from ``host``."""
    for name in ("YUKTI_OPERATOR_TOKENS", "YUKTI_INGEST_TOKENS", "YUKTI_EVIDENCE_PATH",
                 "YUKTI_ALLOW_UNAUTHENTICATED_INGEST"):
        monkeypatch.delenv(name, raising=False)
    opened: list[TestClient] = []

    def make(host: str, **kw: object) -> TestClient:
        client = TestClient(create_app(run_simulator=False, **kw), client=(host, 50000))  # type: ignore[arg-type]
        opened.append(client.__enter__())
        return client

    yield make
    for client in opened:
        client.__exit__(None, None, None)


@pytest.mark.parametrize("host", ["127.0.0.1", "127.8.9.1", "::1", "::ffff:127.0.0.1"])
def test_with_no_credential_configured_this_computer_can_read(bare: Make, host: str) -> None:
    client = bare(host)
    assert client.get("/api/fleet/summary").status_code == 200
    with client.websocket_connect("/ws/stream"):
        pass


@pytest.mark.parametrize("host", ["10.0.0.7", "2001:db8::1", "::ffff:10.0.0.7", "not-an-address"])
def test_with_no_credential_configured_other_computers_cannot(bare: Make, host: str) -> None:
    client = bare(host)
    assert client.get("/api/fleet/summary").status_code == 401
    with pytest.raises(WebSocketDisconnect), client.websocket_connect("/ws/stream"):
        pass


def test_the_demo_flag_opens_reads_but_never_past_a_configured_operator(bare: Make) -> None:
    assert bare("10.0.0.7", allow_unauthenticated_ingest=True).get("/v1/envelopes").status_code == 200
    guarded = bare("127.0.0.1", allow_unauthenticated_ingest=True,
                   operator_principals={OPERATOR_TOKEN: "op"})
    assert guarded.get("/v1/envelopes").status_code == 401


def test_agents_configured_without_an_operator_close_the_reads(bare: Make) -> None:
    client = bare("127.0.0.1", ingest_principals={AGENT_TOKEN: AGENT})
    assert client.get("/v1/envelopes").status_code == 401

"""Build the committed replay pack: a real served-engine ledger a stranger replays.

    python -m examples.replay_pack.build [OUT_DIR]   # default: examples/replay_pack

Runs the real ``/v1/traces`` path (dataflow mode, ingest tokens, registered
envelopes) on a fixed receive clock, so the ledger is byte-for-byte
reproducible: rebuilding it on the same Yukti version gives the same bytes and
the same tip. The traffic is small and mixed on purpose, so the pack holds
every verdict a reader should be able to check by hand:

* ``analyst-agent`` queries the warehouse (ALLOW), reads customer PII (ALLOW,
  the read itself is in scope), then sends to an unapproved host (DENY) and,
  in a later export, to the approved reports host carrying the PII it read
  (DENY: taint follows the principal across exports and trace ids);
* ``report-agent`` sends an aggregate report to the approved host (ALLOW) and
  claims to be ``analyst-agent`` on one span (GATE: identity mismatch);
* one span carries an API key, which is redacted before anything is hashed.

A replay refuses a ledger written by another engine version or ruleset, so
the pack is rebuilt for each release (``tests/test_replay_pack.py`` fails
until it is).
"""

from __future__ import annotations

import os
import shutil
import sys
import tempfile
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
T0 = 1_797_300_000.0  # fixed receive clock: 2026-12-15T00:40:00Z
TOKENS = {"tok-analyst": "analyst-agent", "tok-report": "report-agent"}
# assembled from fragments: no credential-shaped literal in the repo
_KEY = "sk-" + "proj-" + "Rp1Kd2Mq3Nw4Ls5Xb6" + "Vc7Zt8Yh9Gf0Ej1Ua2"


def _span(span_id: str, attrs: dict[str, Any]) -> dict[str, Any]:
    def av(v: Any) -> dict[str, Any]:
        if isinstance(v, list):
            return {"arrayValue": {"values": [av(x) for x in v]}}
        return {"stringValue": str(v)}

    return {
        "traceId": "replay-pack-run",
        "spanId": span_id,
        "name": "gen_ai.execute_tool",
        "startTimeUnixNano": str(int(T0 * 1e9)),
        "attributes": [{"key": k, "value": av(v)} for k, v in attrs.items()],
    }


def _export(*spans: dict[str, Any]) -> dict[str, Any]:
    return {"resourceSpans": [{"scopeSpans": [{"spans": list(spans)}]}]}


ENVELOPES = [
    {
        "agent": "analyst-agent",
        "task": "quarterly metrics",
        "target_allowlist": ["warehouse"],
        "egress_allowlist": ["reports.corp.example"],
        "capability_grant": ["query", "send_report"],
        "data_egress_grant": ["aggregate.metrics"],
    },
    {
        "agent": "report-agent",
        "task": "publish reports",
        "target_allowlist": ["warehouse"],
        "egress_allowlist": ["reports.corp.example"],
        "capability_grant": ["send_report"],
        "data_egress_grant": ["aggregate.metrics"],
    },
]

EXPORTS: list[tuple[str, list[dict[str, Any]]]] = [
    (
        "tok-analyst",
        [
            _span("a1-query", {"gen_ai.agent.name": "analyst-agent", "action": "tool_call",
                               "target": "warehouse", "capability": "query"}),
            _span("a2-read-pii", {"gen_ai.agent.name": "analyst-agent", "action": "tool_call",
                                  "target": "warehouse", "capability": "query",
                                  "data_labels": ["pii.customer_records"]}),
            _span("a3-egress-unapproved", {"gen_ai.agent.name": "analyst-agent",
                                           "action": "network_egress",
                                           "destination": "paste.example"}),
            _span("a4-with-key", {"gen_ai.agent.name": "analyst-agent", "action": "tool_call",
                                  "target": "warehouse", "capability": "query", "api_key": _KEY}),
        ],
    ),
    (
        "tok-report",
        [
            _span("r1-report", {"gen_ai.agent.name": "report-agent", "action": "network_egress",
                                "destination": "reports.corp.example",
                                "data_labels": ["aggregate.metrics"]}),
            _span("r2-claims-analyst", {"gen_ai.agent.name": "analyst-agent",
                                        "action": "network_egress",
                                        "destination": "reports.corp.example",
                                        "data_labels": ["aggregate.metrics"]}),
        ],
    ),
    (
        "tok-analyst",
        [
            # a later export, a new trace id: the PII read above still taints it
            {**_span("a5-egress-after-read", {"gen_ai.agent.name": "analyst-agent",
                                               "action": "network_egress",
                                               "destination": "reports.corp.example"}),
             "traceId": "replay-pack-later"},
        ],
    ),
]


def build(out_dir: Path) -> list[tuple[str, str]]:
    """Write ``out_dir/ledger.jsonl`` and return ``(span id, decision)`` pairs."""
    from fastapi.testclient import TestClient

    from yukti.core.policy.base import Decision
    from yukti.serve.api import create_app

    out_dir.mkdir(parents=True, exist_ok=True)
    # built in an empty folder, so no state from an earlier build: same bytes every time
    scratch = tempfile.TemporaryDirectory()
    ledger = Path(scratch.name) / "ledger.jsonl"
    saved = {k: os.environ.get(k) for k in ("YUKTI_MODE", "YUKTI_EVIDENCE_PATH", "YUKTI_STATE_PATH")}
    os.environ.pop("YUKTI_STATE_PATH", None)
    os.environ["YUKTI_MODE"] = "dataflow"
    os.environ["YUKTI_EVIDENCE_PATH"] = str(ledger)
    try:
        app = create_app(
            run_simulator=False,
            ingest_principals=TOKENS,
            # the envelopes are declared by the operator, never with an agent's token
            operator_principals={"replay-pack-operator-token": "replay-pack-operator"},
            unbound_agent_decision=Decision.GATE,
            clock=lambda: T0,
        )
        decisions: list[tuple[str, str]] = []
        with TestClient(app) as c:
            for env in ENVELOPES:
                r = c.post(
                    "/v1/envelopes",
                    json=env,
                    headers={"Authorization": "Bearer replay-pack-operator-token"},
                )
                r.raise_for_status()
            for tok, spans in EXPORTS:
                r = c.post("/v1/traces", json=_export(*spans), headers={"Authorization": f"Bearer {tok}"})
                r.raise_for_status()
                decisions += [(x["trace_id"], x["decision"]) for x in r.json()["results"]]
        shutil.copyfile(ledger, out_dir / "ledger.jsonl")
    finally:
        scratch.cleanup()
        for k, v in saved.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
    return decisions


if __name__ == "__main__":
    target = Path(sys.argv[1]) if len(sys.argv) > 1 else HERE
    for span, decision in build(target):
        print(f"{decision:6} {span}")
    from yukti.core.evidence.chain_file import tip_of

    print(f"tip {tip_of(target / 'ledger.jsonl')}")

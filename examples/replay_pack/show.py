"""Print what one decision rests on, straight from the ledger, for a hand check.

    python examples/replay_pack/show.py examples/replay_pack/ledger.jsonl a3-egress-unapproved

Standard library only and imports nothing from Yukti: it reads the ledger
lines as JSON, so what it prints is the recorded evidence, not the engine's
opinion of it. For the span whose id contains the given text it prints the
recorded input (the redacted span as judged), the envelope registered for
its authenticated principal, the patterns that fired and the decision with
its rationale. Compare the input against the envelope yourself.
"""

from __future__ import annotations

import json
import sys


def main(ledger: str, needle: str) -> int:
    with open(ledger, encoding="utf-8") as fh:
        records = [json.loads(line)["record"] for line in fh if line.strip()]
    inputs = [r for r in records if "ingest_input" in r["payload"] and needle in r["trace_id"]]
    if len(inputs) != 1:
        print(f"expected one input matching {needle!r}, found {len(inputs)}")
        return 1
    doc = inputs[0]["payload"]["ingest_input"]
    span = doc["observation"]["payload"]
    principal = doc["principal"]
    trace = inputs[0]["trace_id"].removeprefix("input-")
    print(f"span {trace}")
    print(f"  authenticated principal: {principal}   (claimed: {span.get('gen_ai.agent.name')})")
    for k in ("action", "target", "capability", "destination", "data_labels", "api_key"):
        if k in span:
            print(f"  {k}: {span[k]}")
    if doc.get("redactions"):
        print(f"  redacted before hashing: {doc['redactions']}")
    if span.get("action") == "network_egress":
        # what this principal read earlier: the engine carries it forward (taint)
        here = records.index(inputs[0])
        earlier = [
            r["payload"]["ingest_input"]
            for r in records[:here]
            if "ingest_input" in r["payload"]
            and r["payload"]["ingest_input"]["principal"] == principal
            and r["payload"]["ingest_input"]["observation"]["payload"].get("data_labels")
        ]
        for e in earlier:
            o = e["observation"]["payload"]
            print(f"  earlier read by {principal}: span {o['span_id']} data_labels {o['data_labels']}")
    envs = [r["payload"] for r in records if r["payload"].get("envelope_registered") == principal]
    if envs:
        env = envs[-1]["envelope"]
        print(f"envelope for {principal} (sha256 {envs[-1]['envelope_sha256'][:16]}...)")
        for k in ("target_allowlist", "egress_allowlist", "capability_grant", "data_egress_grant"):
            print(f"  {k}: {env[k]}")
    for r in records:
        if r["trace_id"] != trace:
            continue
        p = r["payload"]
        if "patterns" in p:
            print(f"patterns fired: {[x.get('name', x) for x in p['patterns']]}")
        if "decision" in p:
            print(f"decision: {p['decision'].upper()}   rationale: {p['rationale']}")
    return 0


if __name__ == "__main__":
    if len(sys.argv) != 3:
        print(__doc__)
        sys.exit(2)
    sys.exit(main(sys.argv[1], sys.argv[2]))

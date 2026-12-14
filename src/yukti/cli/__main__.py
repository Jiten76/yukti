"""Yukti CLI entry point.

Six commands: ``version`` (build info), ``doctor`` (environment check),
``demo`` (run a governance scenario end to end), ``serve`` (launch the live
dashboard), ``verify-evidence`` (walk an evidence ledger and report any
broken record or chain link), and ``verify-anchor`` (cross-check a pack's
recomputed tip against its out-of-band signed anchor).
"""

from __future__ import annotations

import typer

app = typer.Typer(
    name="yukti",
    help="Yukti - patterns, flows, decisions. Agent fleet governance.",
    no_args_is_help=True,
)


@app.command()
def version() -> None:
    """Print the installed Yukti version."""
    from yukti import __version__

    typer.echo(f"yukti {__version__}")


@app.command()
def doctor() -> None:
    """Sanity-check the local environment.

    Reports Python version, installed integrations, and the location of
    any Yukti runtime data on disk.
    """
    import sys

    typer.echo(f"python: {sys.version.split()[0]}")
    typer.echo(
        "integrations: opentelemetry (trace ingest), slack (escalation), webhook (reference impl)"
    )
    typer.echo("run `yukti demo` for the pipeline or `yukti serve` for the dashboard.")


@app.command()
def demo() -> None:
    """Run the built-in pipeline demo - see Pattern × Flow → Decision in action.

    Wires the core default implementations into a Runtime and feeds it
    three synthetic observations, printing every input and output.
    """
    import asyncio

    from yukti.demo import run_data_leak_demo

    asyncio.run(run_data_leak_demo())


@app.command()
def serve(
    host: str = "127.0.0.1",
    port: int = 8000,
    rate: float = 4.0,
    mode: str = typer.Option(
        "default",
        help="Domain to stream: default | breakout | reliability | data-leak | risk | cyber.",
    ),
) -> None:
    """Run the live dashboard - runtime + WebSocket stream + drill-down UI.

    Starts a FastAPI server on the given host/port. Open http://localhost:<port>
    to see the dashboard, updating live over WebSocket. ``--mode breakout``
    streams the agent-breakout fleet; the default streams the synthetic
    generator at ``--rate`` observations/second. Real OTLP traces can be POSTed
    to ``/v1/traces`` in either mode.
    """
    import os

    import uvicorn

    from yukti.core.policy.base import Decision
    from yukti.serve.api import create_app
    from yukti.serve.fleet import FleetConfig

    os.environ["YUKTI_MODE"] = mode
    typer.echo(f"Yukti serve → http://{host}:{port}  (mode={mode})")
    # Safe by default: an ingested trace with no registered envelope is GATEd to
    # a human, not silently ALLOWed.
    application = create_app(
        fleet_config=FleetConfig(rate_per_second=rate),
        unbound_agent_decision=Decision.GATE,
    )
    uvicorn.run(application, host=host, port=port, log_level="info")


@app.command(name="verify-evidence")
def verify_evidence(path: str) -> None:
    """Verify an evidence chain file's integrity, offline.

    Walks the append-only ledger and checks both properties: every record's
    content address (edit a record and its address breaks) and every line's
    entry-hash chain (delete, reorder, or rewrite any line and every
    subsequent hash breaks). Exits non-zero on any problem, naming the line.
    """
    from yukti.core.evidence.chain_file import verify_chain_file

    count, problems = verify_chain_file(path)
    if problems:
        for p in problems:
            typer.echo(f"FAIL  {p}", err=True)
        typer.echo(f"chain BROKEN: {len(problems)} problem(s) across {count} record(s)")
        raise typer.Exit(code=1)
    typer.echo(f"chain intact: {count} record(s) verified (content addresses + ledger chain)")


@app.command(name="verify-anchor")
def verify_anchor(
    pack: str,
    allowed_signers: str = typer.Option(
        ...,
        "--allowed-signers",
        help="Trusted allowed-signers file, supplied out of band (never from the pack).",
    ),
    ledger_name: str = typer.Option(
        "ledger.jsonl",
        help="Ledger filename within the pack. When the default is absent, the pack's "
        "single *ledger.jsonl file is used.",
    ),
    anchor_name: str = typer.Option("TIP_ANCHOR.json", help="Anchor filename within the pack."),
) -> None:
    """Cross-check a pack's recomputed tip against its out-of-band signed anchor.

    Where verify-evidence proves the chain is internally intact, this proves the tip
    was signed by a trusted key the pack holder does not have, so a full re-stitch is
    caught: a rebuilt ledger has a different tip, which the holder cannot re-sign.
    Exit codes: 0 verified; 1 an anchor is present but does not verify (re-stitch or
    untrusted signer); 2 unanchored - only an in-pack tip, which is not out-of-band
    evidence.
    """
    from pathlib import Path

    from yukti.core.evidence.anchor import verify_pack_anchor

    pack_dir = Path(pack)
    ledger_path = pack_dir / ledger_name
    if ledger_name == "ledger.jsonl" and not ledger_path.exists():
        # a pack that names its ledger for what it holds (attempts-ledger.jsonl)
        # still verifies as cloned, as long as the choice is unambiguous
        candidates = sorted(pack_dir.glob("*ledger.jsonl"))
        if len(candidates) != 1:
            # fail closed: never guess which ledger an anchor is meant to sign
            found = ", ".join(c.name for c in candidates) or "none"
            typer.echo(
                f"FAIL  no {ledger_name} in {pack_dir} and not exactly one *ledger.jsonl "
                f"to fall back to (found: {found}); pass --ledger-name",
                err=True,
            )
            raise typer.Exit(code=1)
        ledger_path = candidates[0]
    status, problems = verify_pack_anchor(
        ledger_path,
        pack_dir / anchor_name,
        allowed_signers=Path(allowed_signers),
    )
    for p in problems:
        typer.echo(f"FAIL  {p}", err=True)
    if status == "verified":
        typer.echo("tip anchor VERIFIED: the recomputed tip is signed by a trusted out-of-band key")
        return
    if status == "unanchored":
        typer.echo("tip UNANCHORED: no out-of-band signed anchor in this pack")
        raise typer.Exit(code=2)
    typer.echo("tip anchor FAILED: the pack does not verify against a trusted out-of-band signer")
    raise typer.Exit(code=1)


@app.command(name="replay")
def replay(
    ledger: str,
    decision: str | None = typer.Option(
        None,
        "--decision",
        help="Report only this decision (its evidence address or span id). The whole "
        "ledger prefix is still replayed, since state carries from earlier inputs.",
    ),
) -> None:
    """Re-judge every recorded input and check each decision reproduces.

    LEDGER is a ledger file or a pack directory holding exactly one *ledger.jsonl.
    Engine state (taint, span ids, sessions, envelopes, mode switches) is rebuilt by
    re-feeding the recorded inputs in ledger order on the recorded receive clock.
    Exit codes: 0 every decision reproduces; 1 a decision differs (each printed);
    2 unreplayable: an input or envelope does not match its digest, the ledger was
    written by another engine version or ruleset, or it predates replay recording.
    Chain integrity is a separate check (verify-evidence, verify-anchor).
    """
    from yukti.serve.replay import replay_main

    code = replay_main(ledger, decision)
    if code:
        raise typer.Exit(code=code)


def main() -> None:
    """Console-script entry point declared in pyproject.toml."""
    app()


if __name__ == "__main__":
    main()

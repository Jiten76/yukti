"""Yukti CLI entry point.

Commands: ``version`` (build info), ``doctor`` (environment check),
``demo`` (run a governance scenario end to end), ``serve`` (launch the live
dashboard), ``verify-evidence`` (walk an evidence ledger, or every regional
chain under an evidence root, and report any broken record or chain link),
``verify-anchor`` (cross-check a pack's recomputed tip against its
out-of-band signed anchor), ``replay`` (re-judge a ledger), and for regional
evidence (criterion SC7) ``region-root`` (write the daily cross-region
root), ``verify-region-root`` and ``anchor-due`` (report any region or daily
root past its anchoring cadence).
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
def verify_evidence(
    path: str,
    region: str | None = typer.Option(
        None,
        "--region",
        help="Verify PATH as this region's chain (default: the directory name of a "
        "regional ledger; the all-zero genesis for a single-region ledger).",
    ),
) -> None:
    """Verify an evidence chain file's integrity, offline.

    Walks the append-only ledger and checks both properties: every record's
    content address (edit a record and its address breaks) and every line's
    entry-hash chain (delete, reorder, or rewrite any line and every
    subsequent hash breaks). Exits non-zero on any problem, naming the line.

    PATH may also be a regional evidence root (``<root>/<region>/ledger.jsonl``,
    criterion SC7): every region's chain is verified against its own region
    genesis, so a line moved in from another region breaks the chain.
    """
    from pathlib import Path

    from yukti.core.evidence.chain_file import tip_of, verify_chain_file
    from yukti.core.evidence.regional import LEDGER_NAME, regional_ledgers

    target = Path(path)
    if target.is_dir() and (target / LEDGER_NAME).exists():
        target = target / LEDGER_NAME
    if target.is_dir():
        ledgers = regional_ledgers(target)
        if not ledgers:
            typer.echo(f"FAIL  no ledger and no regional ledgers under {target}", err=True)
            raise typer.Exit(code=1)
        broken = 0
        for name, ledger in ledgers.items():
            count, problems = verify_chain_file(ledger, name)
            for p in problems:
                typer.echo(f"FAIL  {name}: {p}", err=True)
            state = "BROKEN" if problems else "intact"
            typer.echo(f"{name}: chain {state}, {count} record(s), tip {tip_of(ledger, name)[:16]}")
            broken += bool(problems)
        if broken:
            typer.echo(f"{broken} of {len(ledgers)} regional chain(s) BROKEN")
            raise typer.Exit(code=1)
        typer.echo(f"all {len(ledgers)} regional chain(s) intact")
        return
    count, problems = verify_chain_file(target, region)
    if problems:
        for p in problems:
            typer.echo(f"FAIL  {p}", err=True)
        typer.echo(f"chain BROKEN: {len(problems)} problem(s) across {count} record(s)")
        raise typer.Exit(code=1)
    typer.echo(f"chain intact: {count} record(s) verified (content addresses + ledger chain)")


def _utc_day(offset_days: int = 0) -> str:
    from datetime import UTC, datetime, timedelta

    return (datetime.now(UTC).date() + timedelta(days=offset_days)).isoformat()


@app.command(name="region-root")
def region_root(
    root: str,
    day: str | None = typer.Option(
        None, "--day", help="UTC day the root closes (YYYY-MM-DD); default yesterday."
    ),
) -> None:
    """Write the daily cross-region root for an evidence root (criterion SC7).

    Commits to each region's recomputed chain tip (a hash) and nothing else, at
    ``<root>/roots/<day>.json``; a root is written once. Signing it is the
    operator's step: ``scripts/anchor-tip.sh <root>/roots/<day>.json <run-id>``.
    """
    from yukti.core.evidence.regional import RegionError, write_daily_root

    try:
        out = write_daily_root(root, day or _utc_day(-1))
    except RegionError as exc:
        typer.echo(f"FAIL  {exc}", err=True)
        raise typer.Exit(code=1) from exc
    typer.echo(f"wrote {out}")


@app.command(name="verify-region-root")
def verify_region_root(
    root: str,
    day: str,
    allowed_signers: str | None = typer.Option(
        None,
        "--allowed-signers",
        help="Also require the root's signed anchor, against this trusted file.",
    ),
) -> None:
    """Verify a daily cross-region root: its hash re-derives from the committed
    tips, every tip lies on that region's chain, and (with --allowed-signers) its
    anchor signs exactly that root. Exit 1 on any problem."""
    from pathlib import Path

    from yukti.core.evidence.regional import verify_daily_root

    problems = verify_daily_root(
        root, day, allowed_signers=Path(allowed_signers) if allowed_signers else None
    )
    for p in problems:
        typer.echo(f"FAIL  {p}", err=True)
    if problems:
        raise typer.Exit(code=1)
    typer.echo(f"daily root {day} verified")


@app.command(name="anchor-due")
def anchor_due_cmd(
    root: str,
    cadence: float = typer.Option(
        3600.0, "--cadence", help="Seconds a record may stay unanchored (criterion: one hour)."
    ),
    allowed_signers: str | None = typer.Option(
        None, "--allowed-signers", help="Also verify each anchor against this trusted file."
    ),
    now: float | None = typer.Option(None, "--now", help="Evaluate at this UNIX time (default now)."),
) -> None:
    """Report every anchoring obligation past due (criterion SC7).

    A region is due when a record older than the cadence is not covered by its
    signed anchor; an anchor that is not on its region's chain fails; once any
    record predates today (UTC), yesterday's cross-region root must exist and be
    anchored. Exit 0 nothing due; 1 something due or failed. Meant for a
    scheduler or monitor: the signing itself stays the operator's.
    """
    import time
    from pathlib import Path

    from yukti.core.evidence.regional import anchor_due

    report = anchor_due(
        root,
        now=now if now is not None else time.time(),
        cadence=cadence,
        allowed_signers=Path(allowed_signers) if allowed_signers else None,
    )
    for region, state in sorted(report.regions.items()):
        typer.echo(f"{region}: {state}")
    for d in report.due:
        typer.echo(f"DUE   {d}", err=True)
    if not report.ok:
        raise typer.Exit(code=1)
    typer.echo("nothing due")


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

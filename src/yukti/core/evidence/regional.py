"""Regional evidence (review criterion SC7).

One hash chain per region, each anchored at least hourly, plus a daily
cross-region root; no record leaves its region.

Layout of a regional evidence root (``YUKTI_EVIDENCE_DIR``)::

    <root>/<region>/ledger.jsonl        one chain per region
    <root>/<region>/TIP_ANCHOR.json     latest signed anchor of that chain
    <root>/roots/<YYYY-MM-DD>.json      daily cross-region root (tips only)
    <root>/roots/<YYYY-MM-DD>.anchor.json   signed anchor of that root

What makes each property real:

* **Region from configuration.** The serving layer maps an AUTHENTICATED
  principal to a region through operator configuration
  (``YUKTI_PRINCIPAL_REGIONS``); a span's own fields never choose its region.
  Each region is a separate governance domain (its own runtime, chain file,
  flow tracker, work queue, taint, sessions and envelopes), so a record is
  only ever written by its own region's store: there is no shared index or
  state a record could cross through.
* **The chain is bound to its region.** A regional chain starts from
  ``region_genesis(region)`` instead of the all-zero genesis, and every entry
  hash commits to its predecessor, so every line transitively commits to the
  region name. A line moved into another region's file breaks that file's
  chain. A single-region ledger keeps the all-zero genesis, so every ledger
  written before this verifies unchanged.
* **The daily root holds hashes only.** :func:`build_daily_root` commits to
  each region's recomputed tip (a hash) and nothing else: no record, no
  payload, no count leaves a region through it.
  :func:`verify_daily_root` re-derives the root and checks every committed
  tip lies on that region's current chain (its history only grew since).
* **Anchor cadence is checked, not assumed.** :func:`anchor_due` reports
  every region holding a record older than the cadence (one hour) that no
  anchor covers, a region whose anchor does not lie on its chain, and a
  missing daily root or root anchor.

What stays operator-run: signing. ``scripts/anchor-tip.sh`` signs a region
directory's tip (hourly) or a daily root file (daily) with the owner's key
and publishes it to the append-only anchor repo. Nothing here holds a key;
``yukti anchor-due`` is what a scheduler or monitor runs to catch a missed
signing.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Mapping
from contextlib import suppress
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from yukti.core.evidence.anchor import load_anchor

LEDGER_NAME = "ledger.jsonl"
ANCHOR_NAME = "TIP_ANCHOR.json"
ROOTS_DIR = "roots"
#: anchoring cadence the criterion sets: every region at least hourly
ANCHOR_CADENCE_SECONDS = 3600.0

_REGION_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,62}$")
_DAY_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_ZERO = "0" * 64


class RegionError(ValueError):
    """A region name or regional configuration is invalid."""


def check_region(name: str) -> str:
    """Return ``name`` if it is a valid region name (it becomes a directory)."""
    if not _REGION_RE.fullmatch(name) or name == ROOTS_DIR:
        raise RegionError(
            f"invalid region {name!r}: lowercase letters, digits and '-', "
            f"at most 63 characters, not {ROOTS_DIR!r}"
        )
    return name


def region_genesis(region: str) -> str:
    """The first ``prev_entry`` of a regional chain: binds every line to ``region``."""
    check_region(region)
    return hashlib.sha256(f"yukti-region-genesis:{region}".encode()).hexdigest()


def genesis_for(path: str | Path, region: str | None = None) -> tuple[str, str | None]:
    """The genesis a ledger file must start from, and its region (or ``None``).

    With ``region`` given, that region's genesis. Otherwise a ledger whose first
    line starts from the all-zero genesis is single-region; any other ledger is
    regional and its region is the name of the directory that holds it
    (``<root>/<region>/ledger.jsonl``). A first line that starts from neither
    is reported by the verifier, never accepted.
    """
    if region is not None:
        return region_genesis(region), region
    path = Path(path)
    first = _first_prev(path)
    if first is None or first == _ZERO:
        return _ZERO, None
    name = path.parent.name
    if _REGION_RE.fullmatch(name) and region_genesis(name) == first:
        return first, name
    # unknown genesis: chain from zero, so the verifier reports line 1
    return _ZERO, None


def _first_prev(path: Path) -> str | None:
    from yukti.core.evidence.segments import read_spine

    if spine := read_spine(path):
        return str(spine[0]["from"])
    first: str | None = None
    with suppress(FileNotFoundError), path.open() as fh:
        for line in fh:
            if line.strip():
                with suppress(KeyError, ValueError):
                    first = str(json.loads(line)["prev_entry"])
                break
    # cut for the first time meanwhile: that file was not where the ledger begins
    return str(spine[0]["from"]) if (spine := read_spine(path)) else first


def parse_principal_regions(raw: str) -> dict[str, str]:
    """Parse ``principal=region,principal2=region2`` (``YUKTI_PRINCIPAL_REGIONS``)."""
    out: dict[str, str] = {}
    for entry in raw.split(","):
        entry = entry.strip()
        if not entry:
            continue
        principal, sep, region = entry.partition("=")
        if not sep or not principal.strip():
            raise RegionError(f"bad YUKTI_PRINCIPAL_REGIONS entry {entry!r}; want principal=region")
        out[principal.strip()] = check_region(region.strip())
    return out


def regional_ledgers(root: str | Path) -> dict[str, Path]:
    """Every ``<root>/<region>/ledger.jsonl``, by region name."""
    from yukti.core.evidence.segments import spine_path

    root = Path(root)
    out: dict[str, Path] = {}
    if not root.is_dir():
        return out
    for d in sorted(root.iterdir()):
        if d.is_dir() and d.name != ROOTS_DIR and (
            (d / LEDGER_NAME).exists() or spine_path(d / LEDGER_NAME).exists()
        ):
            out[check_region(d.name)] = d / LEDGER_NAME
    return out


def _entry_hashes(path: Path) -> list[tuple[str, float]]:
    """Recomputed entry hash and record timestamp of every line, in order."""
    from yukti.core.evidence.chain_file import _entry_sha
    from yukti.core.evidence.segments import ledger_lines

    prev, _ = genesis_for(path)
    out: list[tuple[str, float]] = []
    for _, line in ledger_lines(path):
        if not line.strip():
            continue
        try:
            doc = json.loads(line)["record"]
        except (KeyError, ValueError):
            break
        prev = _entry_sha(doc, prev)
        out.append((prev, float(doc.get("timestamp", 0.0))))
    return out


# ── daily cross-region root ────────────────────────────────────────────────


def root_hash(day: str, tips: Mapping[str, str]) -> str:
    """SHA-256 over the day and the sorted region -> tip map (hashes only)."""
    doc = {"day": day, "regions": {r: tips[r] for r in sorted(tips)}}
    return hashlib.sha256(json.dumps(doc, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def build_daily_root(root: str | Path, day: str) -> dict[str, Any]:
    """The cross-region root for ``day``: each region's recomputed tip and the
    hash over them. Commits to tips only; no record content."""
    from yukti.core.evidence.chain_file import tip_of

    if not _DAY_RE.fullmatch(day):
        raise RegionError(f"day must be YYYY-MM-DD, got {day!r}")
    ledgers = regional_ledgers(root)
    if not ledgers:
        raise RegionError(f"no regional ledgers under {root}")
    tips = {r: tip_of(p) for r, p in ledgers.items()}
    return {"day": day, "regions": tips, "root": root_hash(day, tips)}


def write_daily_root(root: str | Path, day: str) -> Path:
    """Write ``roots/<day>.json`` once (roots are immutable) and return its path."""
    doc = build_daily_root(root, day)
    out = Path(root) / ROOTS_DIR / f"{day}.json"
    if out.exists():
        raise RegionError(f"{out} already exists; a daily root is written once")
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return out


def verify_daily_root(
    root: str | Path, day: str, *, allowed_signers: Path | None = None
) -> list[str]:
    """Problems with ``roots/<day>.json`` (empty list when it verifies).

    Checks the stored root hash re-derives from the stored tips, that every
    committed tip lies on that region's current chain, and (with
    ``allowed_signers``) that the root's anchor signs exactly that root.
    """
    root = Path(root)
    f = root / ROOTS_DIR / f"{day}.json"
    if not f.exists():
        return [f"no daily root for {day}"]
    doc = json.loads(f.read_text(encoding="utf-8"))
    problems: list[str] = []
    tips = {str(k): str(v) for k, v in dict(doc.get("regions") or {}).items()}
    if set(doc) != {"day", "regions", "root"}:
        problems.append(f"root file carries fields beyond day/regions/root: {sorted(doc)}")
    if doc.get("day") != day:
        problems.append(f"root file is for {doc.get('day')!r}, not {day!r}")
    if root_hash(day, tips) != doc.get("root"):
        problems.append("root hash does not re-derive from the committed tips")
    ledgers = regional_ledgers(root)
    for region, tip in sorted(tips.items()):
        if region not in ledgers:
            problems.append(f"{region}: committed in the root but no ledger exists")
            continue
        if tip != _ZERO and tip not in {h for h, _ in _entry_hashes(ledgers[region])}:
            problems.append(f"{region}: committed tip {tip[:12]}... is not on the region's chain")
    if allowed_signers is not None:
        anchor = load_anchor(f.with_suffix(".anchor.json"))
        if anchor is None:
            problems.append(f"daily root {day} is not anchored")
        elif not anchor.verify(expected_tip=str(doc.get("root")), allowed_signers=allowed_signers):
            problems.append(f"daily root {day} anchor does not verify against the trusted signers")
    return problems


def anchor_target(path: str | Path) -> str:
    """The value an out-of-band anchor signs for ``path``: a ledger's (or a
    region directory's) recomputed tip, or a daily root file's root hash."""
    from yukti.core.evidence.chain_file import tip_of

    p = Path(path)
    if p.is_file() and p.parent.name == ROOTS_DIR and p.suffix == ".json":
        doc = json.loads(p.read_text(encoding="utf-8"))
        tips = {str(k): str(v) for k, v in dict(doc["regions"]).items()}
        if root_hash(str(doc["day"]), tips) != doc["root"]:
            raise RegionError(f"{p}: root hash does not re-derive; refusing to anchor it")
        return str(doc["root"])
    if p.is_dir():
        p = p / LEDGER_NAME
    return tip_of(p)


# ── anchoring cadence ──────────────────────────────────────────────────────


@dataclass
class AnchorDue:
    """What :func:`anchor_due` found. ``due`` is empty when nothing is owed."""

    regions: dict[str, str] = field(default_factory=dict)
    due: list[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return not self.due


def anchor_due(
    root: str | Path,
    *,
    now: float,
    cadence: float = ANCHOR_CADENCE_SECONDS,
    allowed_signers: Path | None = None,
) -> AnchorDue:
    """Report every anchoring obligation that is past due at ``now``.

    Per region: the records after the anchored tip are unanchored; if the
    oldest of them is older than ``cadence``, the region is due. An anchor
    whose tip is not on the region's chain (the ledger was rebuilt), or whose
    signature does not verify against ``allowed_signers`` when given, is a
    failure. Daily: once any record predates today (UTC), yesterday's root
    must exist and be anchored.
    """
    root = Path(root)
    report = AnchorDue()
    ledgers = regional_ledgers(root)
    if not ledgers:
        report.due.append(f"no regional ledgers under {root}")
        return report
    oldest = float("inf")
    for region, ledger in ledgers.items():
        entries = _entry_hashes(ledger)
        oldest = min((t for _, t in entries), default=oldest)
        anchor = load_anchor(ledger.parent / ANCHOR_NAME)
        covered = 0
        if anchor is not None:
            positions = {h: i for i, (h, _) in enumerate(entries)}
            if anchor.tip not in positions:
                report.due.append(f"{region}: anchored tip {anchor.tip[:12]}... is not on the chain")
                report.regions[region] = "FAILED"
                continue
            if allowed_signers is not None and not anchor.verify(
                expected_tip=anchor.tip, allowed_signers=allowed_signers
            ):
                report.due.append(f"{region}: anchor signature does not verify")
                report.regions[region] = "FAILED"
                continue
            covered = positions[anchor.tip] + 1
        pending = entries[covered:]
        # the oldest pending record, by minimum: engine records carry the
        # span's own (actor-written) timestamp, so a forged future time on one
        # line can never hide an older record, and a forged old one only makes
        # the region due early
        oldest_pending = min((t for _, t in pending), default=now)
        if pending and now - oldest_pending > cadence:
            age = now - oldest_pending
            report.due.append(
                f"{region}: {len(pending)} record(s) unanchored, oldest {age / 60:.0f} min old "
                f"(cadence {cadence / 60:.0f} min)"
            )
            report.regions[region] = "DUE"
        else:
            report.regions[region] = f"ok ({len(pending)} pending)"
    today = datetime.fromtimestamp(now, UTC).date()
    if oldest < datetime(today.year, today.month, today.day, tzinfo=UTC).timestamp():
        day = (today - timedelta(days=1)).isoformat()
        rf = root / ROOTS_DIR / f"{day}.json"
        if not rf.exists():
            report.due.append(f"daily root for {day} is missing")
        elif load_anchor(rf.with_suffix(".anchor.json")) is None:
            report.due.append(f"daily root for {day} is not anchored")
        else:
            report.due.extend(
                p for p in verify_daily_root(root, day, allowed_signers=allowed_signers)
            )
    return report

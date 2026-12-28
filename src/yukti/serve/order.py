"""What happened first, when the copies of calls arrive in another order.

A gateway keeps working while Yukti is away and sends its copies later. With two gateways,
the send that leaked can be heard of before the read it leaked. Until 2026-12-28 Yukti went
by when it heard of a call: that send stayed ALLOW for good, and an honest send whose copy
came late was called a violation.

A gateway the operator registered as a relay says when each call happened, and that time is
used. Every such call is kept as a *move* for one read window: data that came in (``read``),
a shared resource read (``take``) or written (``put``), and data that left (``send``). When a
move arrives, data is followed forward from it in the order in which things happened, through
moves already here, and each send it reaches that was judged without it is a late finding.

Rules:

* Only a relay's time counts. An agent writes its own spans and could put a read after the
  send. What came straight from an agent is held from the beginning of time.
* Clocks of two gateways differ. Within ``skew`` seconds the order is not known, and a person
  decides.
* A class that was followed from an earlier time on is not followed again. That is noted only
  when nothing was found, or all that was found is on the ledger: after a crash in between, the
  call is sent again and the leak is found again.
* Both sides look after they have committed: a move, then what its agent holds; a read, then
  the moves after it. So of two copies of Yukti at work at once, one sees the other.
"""

from __future__ import annotations

import json
from collections import defaultdict
from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Any

from yukti.serve.shared_state import SharedState, _Held, _parts, resource_holder

_MOVES = "SELECT span, who, kind, place, at, answered FROM moves WHERE scope=? AND at>=? AND "


@dataclass
class Move:
    """One call of an agent, as a gateway saw it."""

    span: str
    who: str
    kind: str  # read, take, put or send
    at: float
    #: the resource taken from or put into, or where it was sent
    place: str = ""
    #: the classes that came in with it, as the gateway labelled them
    classes: list[str] = field(default_factory=list)


@dataclass
class Holding:
    """One class an agent or a resource holds."""

    own: int
    at: float
    how: str
    #: when it first held it; 0 when nobody trusted says
    first: float


@dataclass
class Settled:
    #: a send of this request -> what its agent held, by class
    held: dict[str, list[tuple[str, Holding]]] = field(default_factory=dict)
    #: a move of this request -> sends judged earlier that it changes
    late: dict[str, list[dict[str, Any]]] = field(default_factory=lambda: defaultdict(list))


def _holdings(db: SharedState, scope: str, names: Iterable[str], since: float
              ) -> dict[str, list[tuple[str, Holding]]]:
    """What each holds now, own reads and inherited, as committed."""
    given = {db.stored(n): n for n in names}
    if not given:
        return {}
    held = _Held(db, scope, since)
    asks = held.asks(given)
    answers = db.ask([*asks, *(
        (f"SELECT principal, cls, own, first FROM firsts WHERE scope=? AND principal IN ({','.join('?' * len(p))})",
         (scope, *p)) for p in _parts(given))])
    held.learn(given, answers[: len(asks)])
    first = {(who, cls, int(own)): at for rows in answers[len(asks) :] for who, cls, own, at in rows}
    out: dict[str, list[tuple[str, Holding]]] = {}
    for who, name in given.items():
        # what is on a shared resource does not expire
        start = float("-inf") if name.startswith(resource_holder("")) else since
        out[name] = [(c, Holding(1, at, run, first.get((who, c, 1), 0.0)))
                     for c, (at, run) in held.own(who, start).items()]
        # what agents below it read counts too, and those times are not kept
        straight = not held.below.get(who)
        out[name] += [(c, Holding(0, at, how, first.get((who, c, 0), 0.0) if straight else 0.0))
                      for c, (at, how) in held.inherited(who, start).items()]
    return out


def settle(db: SharedState, scope: str, moves: list[Move], *, now: float, window: float,
           skew: float) -> Settled:
    """Keep these moves and follow data through all that are kept. The reads among them are
    committed already."""
    out = Settled()
    if not moves:
        return out
    with db.transaction() as tx:
        tx.executemany(
            "INSERT INTO moves VALUES (?,?,?,?,?,?,'{}') ON CONFLICT DO NOTHING",
            [(scope, m.span, m.who, m.kind, m.place, m.at) for m in moves])
    since = now - window
    mine = {db.stored(m.span) for m in moves if m.kind == "send"}
    sources = {resource_holder(m.place) if m.kind == "take" else m.who for m in moves if m.kind != "read"}
    held = _holdings(db, scope, sources, since)

    #: (from when, holder, class, read by itself, how, the move that brought it)
    todo: list[tuple[float, str, str, int, str, str]] = []
    for m in moves:
        for c in m.classes:
            how = "read by itself" if m.kind == "read" else f"from resource {m.place}"
            todo.append((m.at, m.who, c, int(m.kind == "read"), how, m.span))
        if m.kind in ("take", "put"):
            src, dst = resource_holder(m.place), m.who
            how = f"from resource {m.place}"
            if m.kind == "put":
                src, dst, how = dst, src, f"from agent {m.who}"
            todo += [(max(m.at, h.first), dst, c, 0, how, m.span) for c, h in held[src] if h.first <= m.at + skew]

    best: dict[tuple[str, str, int], float] = {}
    followed: dict[tuple[str, str, int], float] = {}
    #: send -> class -> (read by itself, surely before it, how, the move that brought it)
    hits: dict[str, dict[str, tuple[int, bool, str, str]]] = defaultdict(dict)
    sends: dict[str, tuple[str, str, float, dict[str, int]]] = {}
    wrote = False
    done: dict[tuple[str, str, int], float] = {}
    asked: set[str] = set()
    while todo:
        if new := {holder for _, holder, *_ in todo} - asked:
            asked |= new
            done.update(_followed(db, scope, new, since))
        step: dict[tuple[str, str, int], tuple[float, str, str]] = {}
        for at, holder, cls, own, how, origin in sorted(todo):
            if own < 1 and holder.startswith(resource_holder("")) and done.get((holder, cls, 0), at + 1) <= at:
                continue  # the file had it before, and nothing on a file expires
            if at < best.get((holder, cls, own), float("inf")):
                best[holder, cls, own] = at
                step[holder, cls, own] = (at, how, origin)
        if passed := [(h, c, now, how, at) for (h, c, own), (at, how, _) in step.items() if not own]:
            db.add_passed(scope, passed)
            wrote = True
        todo = []
        # what was read by itself counts for more, so only that stands in for both
        step = {(h, c, own): v for (h, c, own), v in step.items()
                if min(done.get((h, c, own), v[0] + 1), done.get((h, c, 1), v[0] + 1)) > v[0]}
        followed.update({k: v[0] for k, v in step.items()})
        found = _moves_of(db, scope, {h for h, _, _ in step}, min((at for at, _, _ in step.values()), default=0.0) - skew)
        for (holder, cls, own), (at, _, origin) in step.items():
            forgets = not holder.startswith(resource_holder(""))
            for span, who, kind, place, then, answered in found.get(db.stored(holder), ()):
                if then < at - skew or (forgets and then > at + window):
                    continue
                if kind == "send":
                    sends[span] = (who, place, then, answered)
                    sure, before = then >= at, hits[span].get(cls)
                    if before is None or (own, sure) > before[:2]:
                        hits[span][cls] = (own, sure, step[holder, cls, own][1], origin)
                elif kind == "put":
                    todo.append((max(then, at), resource_holder(place), cls, 0, f"from agent {who}", origin))
                elif kind == "take":
                    todo.append((max(then, at), who, cls, 0, f"from resource {place}", origin))

    # the sends of this request are judged on all of it
    senders = {m.who for m in moves if m.kind == "send"}
    if wrote:
        held.update(_holdings(db, scope, senders, since))
    known: dict[str, dict[str, int]] = {}
    for m in moves:
        if m.kind == "send":
            out.held[m.span] = held[m.who]
            known[m.span] = {}
            for c, h in held[m.who]:
                if h.first <= m.at + skew:
                    known[m.span][c] = max(known[m.span].get(c, 0), 1 + (h.own and h.first <= m.at))
    answer(db, scope, known)
    for span, classes in hits.items():
        if span in mine:
            continue
        who, place, then, answered = sends[span]
        by_origin: dict[str, dict[str, Any]] = {}
        for cls, (own, sure, how, origin) in sorted(classes.items()):
            # a doubt that was answered is taken up again when the proof arrives
            if 1 + (own and sure) > answered.get(cls, 0):
                by_origin.setdefault(origin, {})[cls] = [own, sure, how]
        for origin, found_classes in by_origin.items():
            out.late[origin].append({"span": span, "agent": who, "destination": place,
                                     "happened": then, "classes": found_classes})
    if followed and not out.late:
        with db.transaction(flush=False) as tx:
            tx.executemany(
                "UPDATE firsts SET followed=? WHERE scope=? AND principal=? AND cls=? AND own=? "
                "AND (followed IS NULL OR followed>?)",
                [(at, scope, db.stored(h), db.stored(c), own, at) for (h, c, own), at in sorted(followed.items())])
    return out


def _followed(db: SharedState, scope: str, holders: set[str], since: float
              ) -> dict[tuple[str, str, int], float]:
    """From when on each class was followed. An agent forgets after the window, so what was
    followed from before it says nothing about the sends of today."""
    given = {db.stored(h): h for h in holders}
    mark = resource_holder("")
    return {(given[who], cls, int(own)): at for rows in db.ask([
        (f"SELECT principal, cls, own, followed FROM firsts WHERE scope=? AND followed IS NOT NULL "
         f"AND principal IN ({','.join('?' * len(p))})", (scope, *p)) for p in _parts(given)])
        for who, cls, own, at in rows if at >= since or given[who].startswith(mark)}


def _moves_of(db: SharedState, scope: str, holders: set[str], start: float
              ) -> dict[str, list[tuple[str, str, str, str, float, dict[str, int]]]]:
    """What each agent did, and who took from each resource, from ``start`` on."""
    mark = resource_holder("")
    agents = [h for h in holders if not h.startswith(mark)]
    places = {db.stored(h[len(mark):]): h for h in holders if h.startswith(mark)}
    asks = [(f"{_MOVES}kind<>'take' AND who IN ({','.join('?' * len(p))})", (scope, start, *p))
            for p in _parts([db.stored(a) for a in agents])]
    n = len(asks)
    asks += [(f"{_MOVES}kind='take' AND place IN ({','.join('?' * len(p))})", (scope, start, *p))
             for p in _parts(places)]
    out: dict[str, list[tuple[str, str, str, str, float, dict[str, int]]]] = defaultdict(list)
    for i, rows in enumerate(db.ask(asks) if asks else []):
        for span, who, kind, place, at, answered in rows:
            key = who if i < n else db.stored(places[place])
            out[key].append((span, who, kind, place, at, json.loads(answered)))
    return out


def answer(db: SharedState, scope: str, known: dict[str, dict[str, int]]) -> None:
    """These sends have been judged with these classes, or a finding about them is recorded:
    2 when it is sure that the agent had read the class itself before, 1 when a person was
    asked."""
    if not any(known.values()):
        return
    with db.transaction(flush=False) as tx:
        for span, classes in sorted(known.items()):
            row = tx.execute(f"SELECT answered FROM moves WHERE scope=? AND span=? AND kind='send'{db.for_update}",
                             (scope, span)).fetchone()
            if row is not None and classes:
                tx.execute("UPDATE moves SET answered=? WHERE scope=? AND span=? AND kind='send'",
                           (json.dumps({c: max(n, classes.get(c, 0)) for c, n in {
                               **classes, **json.loads(row[0])}.items()}, sort_keys=True), scope, span))

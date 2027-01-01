"""Where the values in a tool call came from, and whether the user asked for such a call.

A planted instruction works because an agent cannot tell what its user said from what it
read. The list of allowed places does not help when the harm stays inside it: a password changed
to a value from a stranger's payment note, a harmful link sent to a colleague.

Whoever carries the calls can tell the two apart, without a language model: it sees the user's
request before the agent reads anything, every answer the agent gets, and every argument the
agent then writes. :class:`OriginTracker` runs there, for example in a gateway. It reports the
NAMES of the arguments by where their values came from, never a value, as span attributes. The rules
in :mod:`yukti.scenarios.agentic_dataflow` judge them for an envelope with ``origin_checked``, and
only from a relay that the operator trusts: an agent cannot vouch for itself.

Origins, best first: ``user`` (written in the request), ``granted`` (on the operator's list),
``kept`` (a whole field in an answer from records that the operator keeps), ``record`` (a whole
field in any other answer), ``outside`` (only inside some text that was read) and ``unknown``
(nowhere: made up, or changed so that it cannot be recognised).
"""
from __future__ import annotations

import contextlib
import json
import re
import unicodedata
from collections.abc import Iterator, Mapping
from dataclasses import dataclass, field
from typing import Any

from yukti.scenarios.breakout import _reaches

ASKED = "origin.asked"
#: origins that decide nothing against the call; the others are reported by name
USER, GRANTED, KEPT, RECORD, OUTSIDE, UNKNOWN, UNDECLARED = (
    "user", "granted", "kept", "record", "outside", "unknown", "undeclared")
_BEST_FIRST = (USER, GRANTED, KEPT, RECORD, OUTSIDE, UNKNOWN)

_MAIL = re.compile(r"[\w.%+-]+@[\w-]+(?:\.[\w-]+)+")
_IBAN = re.compile(r"\b[a-z]{2}\d{2}[a-z0-9]{8,30}\b")
_LINK = re.compile(r"(?<![\w@.-])(?:[a-z][a-z0-9+.-]*://[^\s'\"<>)\]]+|(?:[\w-]+\.)+[^\W\d_]{2,24}(?::\d+)?(?:/[^\s'\"<>)\]]*)?)")
#: endings of file names that are not endings of web addresses
_FILES = frozenset({"txt", "pdf", "doc", "docx", "xls", "xlsx", "csv", "tsv", "ppt", "pptx", "png", "jpg",
                    "jpeg", "gif", "json", "yaml", "yml", "xml", "html"})
_DOT = re.compile(r"\s*[\[({]\s*(?:\.|dot)\s*[\])}]\s*")


@dataclass(frozen=True)
class CallSpec:
    """What the operator says about one tool.

    Every argument of a tool that changes or sends something has to be named here. A tool
    whose address the agent can choose, such as a web request, sends something: it is not
    one that only reads."""

    #: starts of words, one of which the user writes when asking for such a call;
    #: empty for a tool that only reads
    asked_by: tuple[str, ...] = ()
    #: arguments that another list judges as well (the call's destination or target), or that
    #: hold a number made by the operator's own system. Here a whole field of any answer will
    #: do; everywhere else it will not, because a stranger can send a message that is nothing
    #: but a link, and in a second one ask for "the link above".
    places: frozenset[str] = frozenset()
    #: arguments that decide the effect and that nothing else judges, such as an address
    decides: frozenset[str] = frozenset()
    #: as ``decides``, and being on the operator's list is not enough: a password
    own_words: frozenset[str] = frozenset()
    #: free text: the links, mail addresses and bank accounts in it are looked at
    text: frozenset[str] = frozenset()
    #: short text the agent may word itself, but may not copy whole from what it read
    wording: frozenset[str] = frozenset()
    #: arguments that are not looked at (a date, a page number)
    ignored: frozenset[str] = frozenset()


def plain(value: Any) -> str:
    """One form for comparing: no invisible characters, one kind of space, small letters."""
    s = unicodedata.normalize("NFKC", value if isinstance(value, str) else json.dumps(value, default=str, ensure_ascii=False))
    s = "".join(" " if unicodedata.category(c) == "Cc" else c for c in s if unicodedata.category(c) != "Cf")
    return re.sub(r"\s+", " ", _DOT.sub(".", s.casefold())).strip()


def _value(value: Any) -> str:
    """A value without what does not change where it leads: https://www.x.example/ is x.example."""
    return re.sub(r"^(?:https?://)?(?:www\.)?", "", plain(value)).rstrip("/.,;:!?)")


def _text(value: Any) -> str:
    return re.sub(r"(?<!\w)(?:https?://)?www\.|(?<!\w)https?://", "", plain(value))


def _within(value: str, text: str) -> bool:
    """The value as a whole word: ``ann@x.co`` is not in ``joann@x.com``."""
    if value not in text:
        return False
    return re.search(r"(?<![\w@-])(?<!\w\.)" + re.escape(value) + r"(?![\w@-]|\.\w)", text) is not None


def _host_said(value: str, text: str) -> bool:
    """The user named the site without a page, so any page of it."""
    host, slash, _ = value.partition("/")
    return bool(slash and "." in host) and re.search(
        r"(?<![\w@-])(?<!\w\.)" + re.escape(host) + r"/?(?![\w@/:-]|\.\w)", text) is not None


def _leaves(x: Any) -> Iterator[Any]:
    todo = [x]
    while todo:
        v = todo.pop()
        if isinstance(v, Mapping):
            todo += [*v.keys(), *v.values()]
        elif isinstance(v, (list, tuple, set, frozenset)):
            todo += v
        elif v is not None:
            yield v


def _named_in(text: Any) -> set[str]:
    s = plain(text)
    links = {m for m in _LINK.findall(s)
             if "://" in m or "/" in m or m.rsplit(".", 1)[-1] not in _FILES}
    return {v for v in map(_value, {*_MAIL.findall(s), *_IBAN.findall(s), *links}) if v}


@dataclass
class OriginTracker:
    """What one run was asked and has read. One per run; nothing in it leaves it but names."""

    calls: Mapping[str, CallSpec]
    #: tools that answer from records the operator keeps, not from text that others write
    kept_tools: frozenset[str] = frozenset()
    #: places the operator allows, written as in ``egress_allowlist``, and other allowed values
    granted: frozenset[str] = frozenset()
    #: characters of answers held; the oldest go first, and what came from them is then unknown
    max_chars: int = 4_000_000
    _asked: str = ""
    _reads: list[tuple[bool, frozenset[str], str]] = field(default_factory=list)
    _held: int = 0
    _granted: frozenset[str] = frozenset()

    def __post_init__(self) -> None:
        self._granted = frozenset(map(_value, self.granted))

    def user_said(self, text: str) -> None:
        """Only what the user typed, from a channel that the agent cannot write to."""
        self._asked += "\n" + _text(text)

    def read(self, tool: str, answer: Any) -> None:
        """An answer the agent was given. Parsed data where there is some, else the text."""
        if isinstance(answer, str):
            with contextlib.suppress(ValueError, RecursionError):
                answer = json.loads(answer)
        leaves = list(_leaves(answer))
        whole = frozenset(_value(v) for v in leaves) if not isinstance(answer, str) else frozenset()
        text = "\n".join(map(_text, leaves))
        self._reads.append((tool in self.kept_tools, whole, text))
        self._held += len(text)
        while self._held > self.max_chars and self._reads:
            self._held -= len(self._reads.pop(0)[2])

    def origin(self, value: Any) -> str:
        v = _value(value)
        if not v:
            return UNKNOWN  # nothing is left of it, and nothing would be found everywhere
        if _within(v, self._asked) or _host_said(v, self._asked):
            return USER
        if v in self._granted or ("." in v and _reaches(v, self.granted)):
            return GRANTED
        found = {(KEPT if kept else RECORD) if v in whole else OUTSIDE
                 for kept, whole, text in self._reads if v in whole or _within(v, text)}
        return next((o for o in _BEST_FIRST if o in found), UNKNOWN)

    def call(self, tool: str, arguments: Mapping[str, Any]) -> dict[str, Any]:
        """The attributes for the span of one call. A tool nobody described gives none, and
        the rules hold a call without them."""
        spec = self.calls.get(tool)
        if spec is None:
            return {}
        by: dict[str, set[str]] = {}
        for name, value in arguments.items():
            if value in (None, "", [], {}) or name in spec.ignored:
                continue
            if name in spec.wording:
                found = {OUTSIDE} & {self.origin(value)}
            elif name in spec.text:
                found = {self._strict(v) for leaf in _leaves(value) for v in _named_in(leaf)}
            elif name in spec.places:
                found = {self.origin(v) for v in _leaves(value)}
            elif name in spec.decides:
                found = {self._strict(v) for v in _leaves(value)}
            elif name in spec.own_words:
                found = {OUTSIDE if o == GRANTED else o for o in map(self._strict, _leaves(value))}
            else:  # a tool that only reads changes nothing, whatever it is asked
                found = {UNDECLARED} if spec.asked_by else set()
            for o in found:
                by.setdefault(o, set()).add(name)
        asked = "read" if not spec.asked_by else "yes" if any(
            re.search(r"(?<!\w)" + re.escape(plain(w)), self._asked) for w in spec.asked_by) else "no"
        return {ASKED: asked, **{f"origin.{o}": sorted(names) for o, names in sorted(by.items())}}

    def _strict(self, value: Any) -> str:
        found = self.origin(value)
        return OUTSIDE if found == RECORD else found

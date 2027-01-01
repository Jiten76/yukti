"""Removes one safeguard at a time from a copy of Yukti; the generated attacks must notice.

    python -m tests.generated.remove
"""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from tests.generated.drive import GONE, SETUPS

ROOT = Path(__file__).resolve().parents[2]
B, D, A = "scenarios/breakout.py", "scenarios/agentic_dataflow.py", "serve/api.py"
H, R, T = "serve/shared_state.py", "core/evidence/redaction.py", "integrations/opentelemetry/__init__.py"
W = "serve/order.py"
#: name: (file, the safeguard, what replaces it)
SAFEGUARDS: dict[str, tuple[str, str, str]] = {
    "every recipient checked": (B, "all(_reaches(one, self.egress_allowlist)", "any(_reaches(one, self.egress_allowlist)"),
    "a mailbox is a whole address": (B, 'not {mailbox, mailbox[mailbox.index("@"):]}.isdisjoint(map(_mail_entry, allow))',
                                     'any(e and e.split("@")[1] == mailbox.split("@")[1] for e in map(_mail_entry, allow))'),
    "several recipients read apart": (B, "        named = recipients(destination)\n", "        named = [destination]\n"),
    "a list is a destination": (B, "    named = bool(dest is not None and str(dest).strip())", "    named = isinstance(dest, str)"),
    "copies in a mail link": (B, 'frozenset({"to", "cc", "bcc"})', "frozenset()"),
    "only real host names": (B, "if not host or not _is_host_name(host):", "if not host:"),
    "exact or below, not alike": (B, 'host.endswith("." + el)', "host.endswith(el)"),
    "labels in any form": (B, "    if isinstance(value, str):\n        text = value.strip()", "    if isinstance(value, str):\n        return []\n        text = value.strip()"),
    "every value of a repeated field": (T, "                value = [*_as_list(out[key]), *_as_list(value)]\n", ""),
    "the host is not a password": (R, "    if end is None:", "    if True:"),
    "undeclared send after a read": (D, "return bool(_ungranted_carried(o)) and not _egress_declares_clean(o)", "return False"),
    "clean label not believed": (D, "return bool(_ungranted_carried(o)) and _egress_declares_clean(o)", "return False"),
    "a clean label softens nothing": (D, "    # an unverifiable label or model alone", '    if "provenance_unverifiable" in patterns:\n        return Decision.GATE\n    # an unverifiable label or model alone'),
    "wider helper": (D, 'return False\n    # (1) the reported', 'return False\n    return False\n    # (1) the reported'),
    "data that was passed on": (A, "        if loose:\n", "        if False:\n"),
    "a file passes data on": (A, '    if resource and access != "write":', "    if False:"),
    "a file is marked": (A, '    if resource and access != "read":', "    if False:"),
    "a hand-off passes data on": (H, '            self.pass_on(scope, parent, child, f"from agent {parent}", at, since)\n', ""),
    "a helper's answer counts": (H, "            self._record_hand_off(scope, parent, child, at)\n", ""),
    "reads stored for all copies": (A, "                            domain.shared.db.store(domain.shared.scope)", "                            pass"),
    "span id used again": (A, "    if prior is not None and prior.digest != digest:", "    if False:"),
    "calls in the order they happened": (A, "timed = dataflow and vouched is not None and raw.timestamp > since", "timed = False"),
    "looking back when a read is late": (A, "        if late:\n            span.facts", "        if False:\n            span.facts"),
    "what came later is not held against it": (W, "    first = {(who, cls, int(own)): at for", "    first = {(who, cls, int(own)): 0.0 * at for"),
    "late data goes on through files": (W, '                elif kind == "take":', '                elif kind == "":'),
    "late data goes on into files": (W, '                elif kind == "put":', '                elif kind == "":'),
    "clocks are not exact": (A, "    skew = shared.skew\n", "    skew = 0.0\n"),
    "history lost with the state": (A, "gap_until=now + limits.taint_window if used else 0.0", "gap_until=0.0"),
}
#: the setup in which each can be seen, when one server is not enough
WHERE = {"reads stored for all copies": SETUPS[3], "history lost with the state": GONE}

#: seen only when copies arrive late
LATE = ("calls in the order they happened", "looking back when a read is late", "what came later is not held against it",
        "late data goes on through files", "late data goes on into files", "clocks are not exact")

#: seen in so few worlds that 250 of them can miss it
RARE = ("every value of a repeated field", "a clean label softens nothing")

CONTROL = "nothing removed"


def missed(name: str, late: bool = False) -> tuple[str, bool, str]:
    file, old, new = SAFEGUARDS.get(name, (B, "", ""))
    with tempfile.TemporaryDirectory() as d:
        skip = shutil.ignore_patterns("__pycache__")
        shutil.copytree(ROOT / "src", Path(d) / "src", ignore=skip)
        for part in ("production", "generated"):
            shutil.copytree(ROOT / "tests" / part, Path(d) / "tests" / part, ignore=skip)
        (Path(d) / "tests/__init__.py").touch()
        target = Path(d) / "src/yukti" / file
        text = target.read_text()
        assert name == CONTROL or text.count(old) == 1, f"{name}: the safeguard's text was found {text.count(old)} times"
        if name != CONTROL:
            target.write_text(text.replace(old, new))
        run = ["tests.generated.late", "--worlds", "200"] if late or name in LATE else \
            ["tests.generated.drive", "--worlds", "1000" if name in RARE else "250", "--setups", WHERE.get(name, SETUPS[0])]
        p = subprocess.run([sys.executable, "-m", *run], check=False,
                           cwd=d, text=True, capture_output=True,
                           env={**os.environ, "PYTHONPATH": f"{d}/src{os.pathsep}{d}"})
        said = [x for x in p.stdout.splitlines() if x.startswith("FAIL")]
        return name, not (p.returncode and said), (sorted(said, key=lambda x: "LEAK" not in x) or [p.stderr.strip()[-300:]])[0][:120]


if __name__ == "__main__":
    for late in (False, True):
        _, passed, detail = missed(CONTROL, late)
        if not passed or detail:  # a broken copy must not look like a noticed removal
            raise SystemExit(f"the copy with nothing removed does not pass: {detail}")
    only = sys.argv[1:]  # parts of names; all of them without any
    with ThreadPoolExecutor(3) as pool:
        results = list(pool.map(missed, [n for n in SAFEGUARDS if not only or any(o in n for o in only)]))
    for name, unnoticed, detail in results:
        print(f"{'NOT NOTICED' if unnoticed else 'noticed'}  {name}: {detail}")
    print(f"{sum(not r[1] for r in results)} of {len(results)} removals noticed")
    raise SystemExit(any(r[1] for r in results))

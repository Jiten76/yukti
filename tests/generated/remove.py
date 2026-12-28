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
#: name: (file, the safeguard, what replaces it)
SAFEGUARDS: dict[str, tuple[str, str, str]] = {
    "every recipient checked": (B, "all(_host_in(one, allow) for one in named)", "any(_host_in(one, allow) for one in named)"),
    "several recipients read apart": (B, "    named = recipients(value)\n", "    named = [value]\n"),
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
    "history lost with the state": (A, "gap_until=now + limits.taint_window if used else 0.0", "gap_until=0.0"),
}
#: the setup in which each can be seen, when one server is not enough
WHERE = {"reads stored for all copies": SETUPS[3], "history lost with the state": GONE}

CONTROL = "nothing removed"


def missed(name: str) -> tuple[str, bool, str]:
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
        p = subprocess.run([sys.executable, "-m", "tests.generated.drive", "--worlds", "250",
                            "--setups", WHERE.get(name, SETUPS[0])], check=False,
                           cwd=d, text=True, capture_output=True,
                           env={**os.environ, "PYTHONPATH": f"{d}/src{os.pathsep}{d}"})
        said = [x for x in p.stdout.splitlines() if x.startswith("FAIL")]
        return name, not (p.returncode and said), (sorted(said, key=lambda x: "LEAK" not in x) or [p.stderr.strip()[-300:]])[0][:120]


if __name__ == "__main__":
    _, passed, detail = missed(CONTROL)
    if not passed or detail:  # a broken copy must not look like a noticed removal
        raise SystemExit(f"the copy with nothing removed does not pass: {detail}")
    with ThreadPoolExecutor(3) as pool:
        results = list(pool.map(missed, SAFEGUARDS))
    for name, unnoticed, detail in results:
        print(f"{'NOT NOTICED' if unnoticed else 'noticed'}  {name}: {detail}")
    print(f"{sum(not r[1] for r in results)} of {len(results)} removals noticed")
    raise SystemExit(any(r[1] for r in results))

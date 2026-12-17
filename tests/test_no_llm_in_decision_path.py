"""I1: no LLM call in any decision path.

Which modules count as the decision path, and why the scan covers all of
``src/yukti``:

* ``yukti.core`` holds the rules, flows, patterns, policy, runtime and
  evidence store: every verdict is computed or recorded there.
* ``yukti.scenarios`` holds the domain rules a verdict is judged against.
* ``yukti.serve`` turns an ingested span into a decision (``api``), keeps the
  per-session state a later decision reads (``sessions``, ``dedupe``,
  ``breakout``), and re-decides on replay (``replay``, ``record``).
* ``yukti.integrations`` converts OTLP and webhook input into the payload a
  decision is made on, so it sits in front of every verdict.
* ``yukti.cli`` runs ``replay`` and ``verify-evidence``, which re-decide.
* ``yukti.demo`` and the package ``__init__`` import the modules above.

Nothing in the shipped package has a legitimate reason to talk to a model,
so the boundary is the whole package. The governed live agent in
``examples/live_agent`` does call a model: it is the actor being judged,
it lives outside ``src``, and the last test here checks the package never
imports it.

Two independent checks:

1. Static: an AST walk over every ``.py`` file finds ``import x``,
   ``from x import y``, ``importlib.import_module("x")`` and
   ``__import__("x")`` with a constant string, for every banned client.
2. Runtime: a fresh interpreter imports every ``yukti`` module, then
   asserts no banned client is in ``sys.modules``. This catches a client
   pulled in transitively by a third-party dependency, which the static
   scan cannot see.
"""
from __future__ import annotations

import ast
import json
import re
import subprocess
import sys
from pathlib import Path

import pytest

PKG = Path(__file__).resolve().parents[1] / "src" / "yukti"

# Top-level module names of model clients. A match is the name itself or a
# dotted child of it (``openai.types``), plus the two prefix families.
BANNED_EXACT = (
    "openai",
    "anthropic",
    "google.genai",
    "google.generativeai",
    "google.ai.generativelanguage",
    "vertexai",
    "litellm",
    "groq",
    "cohere",
    "mistralai",
    "ollama",
    "together",
    "fireworks",
    "huggingface_hub",
    "transformers",
    "boto3.bedrock_runtime",
)
BANNED_PREFIX = re.compile(r"^(langchain\w*|llama_index\w*|xai\w*)(\.|$)")


def banned(module: str) -> bool:
    if BANNED_PREFIX.match(module):
        return True
    return any(module == b or module.startswith(b + ".") for b in BANNED_EXACT)


def _dynamic_import_target(node: ast.Call) -> str | None:
    """Return the module string of importlib.import_module / __import__ calls."""
    fn = node.func
    name = None
    if isinstance(fn, ast.Name):
        name = fn.id
    elif isinstance(fn, ast.Attribute):
        name = fn.attr
    if name not in {"import_module", "__import__"}:
        return None
    if node.args and isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, str):
        return node.args[0].value
    return None


def imports_in(source: str, filename: str = "<src>") -> list[tuple[int, str]]:
    """Every module a source file imports, statically or by constant string."""
    out: list[tuple[int, str]] = []
    for node in ast.walk(ast.parse(source, filename=filename)):
        if isinstance(node, ast.Import):
            out.extend((node.lineno, a.name) for a in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
            out.append((node.lineno, node.module))
            # ``from google import genai`` imports google.genai
            out.extend((node.lineno, f"{node.module}.{a.name}") for a in node.names)
        elif isinstance(node, ast.Call):
            target = _dynamic_import_target(node)
            if target:
                out.append((node.lineno, target))
    return out


def violations(root: Path) -> list[str]:
    hits = []
    for f in sorted(root.rglob("*.py")):
        for line, mod in imports_in(f.read_text(encoding="utf-8"), str(f)):
            if banned(mod):
                hits.append(f"{f.relative_to(root.parent)}:{line} imports {mod}")
    return hits


def test_decision_path_imports_no_model_client() -> None:
    files = list(PKG.rglob("*.py"))
    assert len(files) > 40, "scan found too few files; the package path is wrong"
    assert violations(PKG) == []


@pytest.mark.parametrize(
    "line",
    [
        "import openai",
        "import anthropic as a",
        "from anthropic import Anthropic",
        "from google import genai",
        "import google.generativeai",
        "from litellm import completion",
        "import langchain_core.messages",
        "from langchain import hub",
        "import groq",
        "import xai_sdk",
        "import importlib\nimportlib.import_module('openai')",
        "from importlib import import_module\nimport_module('anthropic.types')",
        "__import__('litellm')",
    ],
)
def test_scanner_bites_on_every_import_form(line: str, tmp_path: Path) -> None:
    pkg = tmp_path / "yukti"
    (pkg / "core").mkdir(parents=True)
    (pkg / "core" / "planted.py").write_text(line + "\n", encoding="utf-8")
    assert violations(pkg), f"scanner missed: {line!r}"


@pytest.mark.parametrize(
    "line",
    ["import json", "from google.protobuf import json_format", "import openapi_schema", "import groqlike"],
)
def test_scanner_does_not_flag_lookalikes(line: str, tmp_path: Path) -> None:
    pkg = tmp_path / "yukti"
    pkg.mkdir()
    (pkg / "ok.py").write_text(line + "\n", encoding="utf-8")
    assert violations(pkg) == []


_RUNTIME_PROBE = r"""
import importlib, json, pkgutil, sys
import yukti
failed = []
for m in pkgutil.walk_packages(yukti.__path__, "yukti."):
    try:
        importlib.import_module(m.name)
    except Exception as exc:
        failed.append(f"{m.name}: {type(exc).__name__}")
print(json.dumps({"loaded": sorted(sys.modules), "failed": failed}))
"""


def test_importing_every_module_loads_no_model_client() -> None:
    out = subprocess.run(
        [sys.executable, "-c", _RUNTIME_PROBE], capture_output=True, text=True, check=True
    )
    report = json.loads(out.stdout.strip().splitlines()[-1])
    assert report["failed"] == [], report["failed"]
    yukti_mods = [m for m in report["loaded"] if m.startswith("yukti.")]
    assert len(yukti_mods) > 40
    assert [m for m in report["loaded"] if banned(m)] == []
    # the governed agent (which does call a model) never enters the package
    assert not any(m.startswith("examples") for m in report["loaded"])

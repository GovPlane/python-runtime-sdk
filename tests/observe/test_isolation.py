"""The observability module must stay out of the base import graph.

Shipping it inside the SDK rather than as a separate distribution was a
deliberate call for developer experience, but it gave up the one thing a
package boundary was doing for free: guaranteeing that a local, offline
deployment never carries Govplane Cloud code. This is what replaces it.
"""

from __future__ import annotations

import ast
import subprocess
import sys
from pathlib import Path

SRC = Path(__file__).resolve().parents[2] / "src" / "govplane_sdk"


def test_importing_the_sdk_does_not_import_observe() -> None:
    """`import govplane_sdk` must not pull the module in.

    Run in a subprocess because this test session has already imported it.
    """
    code = (
        "import sys; import govplane_sdk; "
        "print(any(m.startswith('govplane_sdk.observe') for m in sys.modules))"
    )
    result = subprocess.run(
        [sys.executable, "-c", code],
        capture_output=True,
        text=True,
        check=True,
        cwd=str(SRC.parents[1]),
    )
    assert result.stdout.strip() == "False"


def _module_scope_imports(path: Path) -> list[str]:
    """Imports at module scope only -- those inside a function are deferred."""
    tree = ast.parse(path.read_text(encoding="utf-8"))
    found: list[str] = []

    for node in tree.body:  # top level only
        if isinstance(node, ast.Import):
            found.extend(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            found.append(node.module)
        elif isinstance(node, ast.If):
            # `if TYPE_CHECKING:` blocks never execute at runtime.
            if "TYPE_CHECKING" in ast.dump(node.test):
                continue
            for inner in ast.walk(node):
                if isinstance(inner, ast.ImportFrom) and inner.module:
                    found.append(inner.module)

    return found


def test_no_module_scope_import_of_observe_outside_it() -> None:
    offenders = []
    for path in SRC.rglob("*.py"):
        if "observe" in path.parts:
            continue
        for name in _module_scope_imports(path):
            if "observe" in name:
                offenders.append(f"{path.name}: {name}")

    assert offenders == []


def test_the_remote_client_imports_it_inside_the_branch_that_needs_it() -> None:
    """The mechanism that keeps the assertion above true.

    If this disappears, observability has either been unwired or made
    unconditional -- and unconditional means every consumer ships it.
    """
    source = (SRC / "client" / "remote.py").read_text(encoding="utf-8")
    assert "from ..observe import Observer" in source
    # Inside a function body, therefore indented.
    assert "\n    from ..observe import Observer" in source


def test_observe_does_not_import_the_rest_of_the_sdk() -> None:
    """It reaches back for nothing at all.

    A value import outward would put engine code in observe's own graph and
    invite a cycle later.
    """
    offenders = []
    for path in (SRC / "observe").rglob("*.py"):
        for name in _module_scope_imports(path):
            if name.startswith("..") or name.startswith("govplane_sdk"):
                offenders.append(f"{path.name}: {name}")

    assert offenders == []

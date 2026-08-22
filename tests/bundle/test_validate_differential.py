"""Differential test: this validator against the Node SDK's.

The codes are a cross-implementation contract, so the only convincing proof
that the port is faithful is running both validators over the same documents
and comparing what they say. Hand-written cases prove the cases somebody
thought of; this proves the ones nobody did.

Skipped unless the Node SDK is present and built, so it strengthens a
developer machine and the monorepo CI without becoming a dependency of the
package's own test suite.
"""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from typing import Any

import pytest

from govplane_sdk.bundle.validate import validate_bundle


def _node_validator() -> Path | None:
    for ancestor in Path(__file__).resolve().parents:
        candidate = (
            ancestor / "SDK" / "node" / "govplane-runtime-sdk" / "dist" / "bundle" / "validate.js"
        )
        if candidate.is_file():
            return candidate
    return None


NODE_VALIDATOR = _node_validator()

requires_node_sdk = pytest.mark.skipif(
    NODE_VALIDATOR is None,
    reason="the built Node SDK is not present (expected outside the monorepo)",
)

# Documents chosen to reach every branch, including the ones where a literal
# Python translation of the original would diverge.
DOCUMENTS: list[Any] = [
    None,
    [],
    "nope",
    7,
    True,
    {},
    {"schemaVersion": 1, "env": "prod", "policies": []},
    {"schemaVersion": 1.0, "env": "prod", "policies": []},
    {"schemaVersion": True, "env": "prod", "policies": []},
    {"schemaVersion": "1", "env": "prod", "policies": []},
    {"schemaVersion": None, "env": "prod", "policies": []},
    {"schemaVersion": 1, "env": "prod", "policies": [], "bundleVersion": 1.0},
    {"schemaVersion": 1, "env": "prod", "policies": [], "bundleVersion": 0},
    {"schemaVersion": 1, "env": "prod", "policies": [], "bundleVersion": True},
    {"schemaVersion": 1, "env": "prod", "policies": [], "bundleVersion": None},
    {"schemaVersion": 1, "env": "prod", "policies": [], "bundleVersion": 1.5},
    {"schemaVersion": 1, "env": "", "policies": []},
    {"schemaVersion": 1, "env": "production", "policies": []},
    {"schemaVersion": 1, "env": "prod", "policies": {}},
    {"schemaVersion": 1, "env": "prod", "policies": [None, 7, "x"]},
    {"schemaVersion": 1, "env": "prod", "policies": [{"policyKey": "p"}]},
    {
        "schemaVersion": 1,
        "env": "prod",
        "policies": [{"policyKey": "p", "activeVersion": True, "rules": []}],
    },
    {
        "schemaVersion": 1,
        "env": "prod",
        "policies": [{"policyKey": "p", "activeVersion": 1, "rules": [], "defaults": None}],
    },
    {
        "schemaVersion": 1,
        "env": "prod",
        "policies": [
            {
                "policyKey": "p",
                "activeVersion": 1,
                "rules": [],
                "defaults": {
                    "effect": "throttle",
                    "throttle": {"limit": True, "windowSeconds": 60, "key": "ip"},
                },
            }
        ],
    },
    {
        "schemaVersion": 1,
        "env": "prod",
        "policies": [
            {
                "policyKey": "p",
                "activeVersion": 1,
                "rules": [
                    {
                        "id": "r",
                        "priority": 1,
                        "effect": {"type": "allow"},
                        "target": {"service": "a", "resource": "b", "action": "c"},
                        "when": {"op": "not", "arg": None},
                    },
                ],
            }
        ],
    },
    {
        "schemaVersion": 1,
        "env": "prod",
        "policies": [
            {
                "policyKey": "p",
                "activeVersion": 1,
                "rules": [
                    {
                        "id": "r",
                        "priority": 1,
                        "effect": {"type": "allow"},
                        "target": {"service": "a", "resource": "b", "action": "c"},
                        "when": {"op": "not"},
                    },
                ],
            }
        ],
    },
    {
        "schemaVersion": 1,
        "env": "prod",
        "policies": [
            {
                "policyKey": "p",
                "activeVersion": 1,
                "rules": [
                    {
                        "id": "r",
                        "priority": 1,
                        "effect": {"type": "allow"},
                        "target": {"service": "a", "resource": "b", "action": "c"},
                        "when": {"op": "or", "args": [{"op": "exists", "path": "a"}]},
                    },
                    {
                        "id": "r",
                        "priority": "x",
                        "effect": {"type": "custom"},
                        "target": {},
                        "when": {"op": "in", "path": "a", "values": []},
                    },
                ],
            },
            {"policyKey": "p", "activeVersion": 1, "rules": "nope"},
        ],
    },
]


def _run_node(documents: list[Any], scope: str, tmp_path: Path) -> list[list[dict[str, str]]]:
    script = tmp_path / f"validate-{scope}.mjs"
    assert NODE_VALIDATOR is not None
    script.write_text(
        f"import {{ validateBundle }} from {json.dumps(NODE_VALIDATOR.as_uri())};\n"
        "import { readFileSync, writeFileSync } from 'node:fs';\n"
        "const docs = JSON.parse(readFileSync(process.argv[2], 'utf8'));\n"
        f"const out = docs.map((d) => validateBundle(d, {{ scope: {json.dumps(scope)} }}));\n"
        "writeFileSync(process.argv[3], JSON.stringify(out));\n",
        encoding="utf-8",
    )
    source = tmp_path / "documents.json"
    source.write_text(json.dumps(documents), encoding="utf-8")
    target = tmp_path / f"issues-{scope}.json"

    subprocess.run(
        ["node", str(script), str(source), str(target)],
        check=True,
        capture_output=True,
        timeout=60,
    )
    return json.loads(target.read_text(encoding="utf-8"))


@requires_node_sdk
@pytest.mark.parametrize("scope", ["required", "optional"])
def test_python_and_node_validators_agree(scope: str, tmp_path: Path) -> None:
    expected = _run_node(DOCUMENTS, scope, tmp_path)

    mismatches = []
    for index, document in enumerate(DOCUMENTS):
        ours = [
            {"code": issue.code, "path": issue.path, "message": issue.message}
            for issue in validate_bundle(document, scope=scope)  # type: ignore[arg-type]
        ]
        if ours != expected[index]:
            mismatches.append({"index": index, "python": ours, "node": expected[index]})

    assert mismatches == []

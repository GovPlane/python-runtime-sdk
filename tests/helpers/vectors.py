"""Signing fixtures: bundles with their expected canonical bytes, checksum and
signatures.

They were generated from ``@govplane/cli``'s own implementation, so they record
what the CLI actually produces rather than a second opinion about what it
should. They live inside this package because it must be independently
testable -- an SDK whose test suite reaches into another repository is not a
package, it is half of one.

That makes them a *regression* check: they prove this SDK's canonicalisation
has not moved since the day it was verified against the CLI. Proving the two
implementations still agree with each other is a different question, answered
by ``tests/integration/test_cli_interop.py``, which signs with the real
``govplane`` binary and verifies the result here.

The normative copy lives in the Govplane monorepo, alongside the CLI and the
control plane. Regenerate from there when the canonical form changes
deliberately -- which is a breaking change to every signature ever issued.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

FIXTURES = Path(__file__).resolve().parent.parent / "fixtures" / "signing"


def vector_file() -> dict[str, Any]:
    return json.loads((FIXTURES / "vectors.json").read_text(encoding="utf-8"))


def vectors() -> dict[str, Any]:
    return vector_file()["vectors"]


def vector_names() -> list[str]:
    return list(vectors().keys())


def bundle_for(name: str) -> Any:
    return json.loads((FIXTURES / f"{name}.bundle.json").read_text(encoding="utf-8"))


def hmac_secret_hex() -> str:
    return str(vector_file()["keys"]["hmacSecretHex"])


def ecdsa_public_key_pem() -> str:
    return str(vector_file()["keys"]["ecdsaPublicKeyPem"])

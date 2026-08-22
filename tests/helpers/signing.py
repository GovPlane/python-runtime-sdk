"""Helpers for building signed and deliberately broken bundles."""

from __future__ import annotations

import base64
import hashlib
import hmac
from copy import deepcopy
from typing import Any

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
    load_pem_private_key,
)

from govplane_sdk.bundle.canonical import canonical_payload, compute_checksum

from .vectors import FIXTURES, ecdsa_public_key_pem, hmac_secret_hex

__all__ = [
    "FIXTURE_PUBLIC_KEY_PEM",
    "FIXTURE_SECRET_HEX",
    "OTHER_SECRET_HEX",
    "bundle",
    "generated_key_pair",
    "sign_ecdsa",
    "sign_hmac",
    "signed",
]

FIXTURE_SECRET_HEX = hmac_secret_hex()
FIXTURE_PUBLIC_KEY_PEM = ecdsa_public_key_pem()

OTHER_SECRET_HEX = "b" * 64


def _fixture_private_key() -> ec.EllipticCurvePrivateKey:
    key = load_pem_private_key((FIXTURES / "ecdsa-private-key.pem").read_bytes(), password=None)
    assert isinstance(key, ec.EllipticCurvePrivateKey)
    return key


def bundle(**overrides: Any) -> dict[str, Any]:
    """A minimal, structurally valid local bundle."""
    document: dict[str, Any] = {
        "schemaVersion": 1,
        "env": "prod",
        "policies": [
            {
                "policyKey": "orders",
                "activeVersion": 1,
                "defaults": {"effect": "allow"},
                "rules": [
                    {
                        "id": "r1",
                        "status": "active",
                        "priority": 10,
                        "target": {"service": "api", "resource": "orders", "action": "read"},
                        "effect": {"type": "allow"},
                    }
                ],
            }
        ],
    }
    document.update(overrides)
    return document


def sign_hmac(document: Any, secret_hex: str = FIXTURE_SECRET_HEX) -> str:
    return hmac.new(
        bytes.fromhex(secret_hex), canonical_payload(document), hashlib.sha256
    ).hexdigest()


def sign_ecdsa(document: Any, private_key: ec.EllipticCurvePrivateKey | None = None) -> str:
    key = private_key if private_key is not None else _fixture_private_key()
    return base64.b64encode(
        key.sign(canonical_payload(document), ec.ECDSA(hashes.SHA256()))
    ).decode("ascii")


def signed(
    document: Any,
    *,
    algorithm: str = "ECDSA_SHA_256",
    key_id: str = "test-key",
    value: str | None = None,
    with_checksum: bool = False,
    private_key: ec.EllipticCurvePrivateKey | None = None,
    secret_hex: str = FIXTURE_SECRET_HEX,
) -> dict[str, Any]:
    """Attaches a signature, computed over the document as it stands."""
    result = deepcopy(document)
    if with_checksum:
        result["checksum"] = compute_checksum(result)

    if value is None:
        value = (
            sign_hmac(result, secret_hex)
            if algorithm == "HMAC_SHA256"
            else sign_ecdsa(result, private_key)
        )

    result["signature"] = {"algorithm": algorithm, "keyId": key_id, "value": value}
    return result


def generated_key_pair() -> tuple[ec.EllipticCurvePrivateKey, str]:
    """A fresh P-256 pair, for "signed by somebody else" cases."""
    private_key = ec.generate_private_key(ec.SECP256R1())
    public_pem = (
        private_key.public_key()
        .public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)
        .decode("ascii")
    )
    return private_key, public_pem


def unrelated_key_pem() -> str:
    """An Ed25519 public key -- valid PEM, wrong kind of key."""
    from cryptography.hazmat.primitives.asymmetric import ed25519

    return (
        ed25519.Ed25519PrivateKey.generate()
        .public_key()
        .public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)
        .decode("ascii")
    )


def private_key_pem(private_key: ec.EllipticCurvePrivateKey) -> str:
    return private_key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()).decode(
        "ascii"
    )

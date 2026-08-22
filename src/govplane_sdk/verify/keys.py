"""Key material parsing.

Two encodings are accepted for public keys because two producers hand them out
differently: ``govplane`` writes PEM files, and the control-plane API returns
base64 DER SPKI. Requiring the caller to normalise between them would be a
papercut with no upside.
"""

from __future__ import annotations

import base64
import binascii
import re

from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import (
    load_der_public_key,
    load_pem_public_key,
)

from ..errors.errors import BundleSignatureError

__all__ = ["parse_hmac_secret", "parse_public_key"]

_CONFIG_ERROR = "BUNDLE_SIGNATURE_CONFIG_ERROR"

# 256 bits written as 64 hexadecimal characters.
_HEX_64 = re.compile(r"[0-9a-fA-F]{64}")

_WHITESPACE = re.compile(r"\s+")


def parse_public_key(raw: str) -> ec.EllipticCurvePublicKey:
    """Parses a PEM or base64 DER SPKI ECDSA P-256 public key."""
    value = raw.strip() if isinstance(raw, str) else ""

    if value == "":
        raise BundleSignatureError("The configured public key is empty.", _CONFIG_ERROR)

    try:
        if value.startswith("-----"):
            key = load_pem_public_key(value.encode("utf-8"))
        else:
            # Whitespace is stripped before decoding because DER from the API
            # is commonly line-wrapped, and Node's `Buffer.from(x, 'base64')`
            # ignores it. `validate=True` then rejects anything that is not
            # base64 at all, rather than silently decoding a prefix.
            key = load_der_public_key(base64.b64decode(_WHITESPACE.sub("", value), validate=True))
    except (ValueError, TypeError, binascii.Error) as cause:
        raise BundleSignatureError(
            f"The configured public key could not be parsed: {cause}",
            _CONFIG_ERROR,
            {"cause": str(cause)},
        ) from cause

    # Reported as a configuration error rather than left to fail during
    # verification. An RSA or Ed25519 key would make `verify` raise, and
    # reporting that as BUNDLE_SIGNATURE_INVALID would tell an operator their
    # bundle had been tampered with when in fact they pasted the wrong key.
    if not isinstance(key, ec.EllipticCurvePublicKey) or not isinstance(key.curve, ec.SECP256R1):
        raise BundleSignatureError(
            "The configured public key is not an ECDSA P-256 key. ECDSA_SHA_256 "
            "signatures are verified with a P-256 (prime256v1) public key.",
            _CONFIG_ERROR,
            {"keyType": type(key).__name__},
        )

    return key


def parse_hmac_secret(raw: str) -> bytes:
    """Decodes a shared HMAC secret.

    The secret is 256 bits written as 64 hexadecimal characters, which is what
    ``govplane sign --hmac-secret`` expects and what the control plane issues. A
    secret of the wrong length is a configuration error worth naming precisely
    -- silently hashing a truncated key would "work" and verify nothing.
    """
    value = raw.strip() if isinstance(raw, str) else ""

    # `fullmatch` rather than a `$` anchor: Python's `$` also matches before a
    # trailing newline, so a secret read from a file with a stray newline would
    # pass and then hash differently from the one that signed the bundle.
    if _HEX_64.fullmatch(value) is None:
        raise BundleSignatureError(
            "The configured HMAC secret must be 64 hexadecimal characters (256 bits).",
            _CONFIG_ERROR,
            {"length": len(value)},
        )

    return bytes.fromhex(value)

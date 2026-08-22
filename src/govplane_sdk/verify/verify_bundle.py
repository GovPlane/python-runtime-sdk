"""The single verification path.

Version 1.x had two, and they disagreed with each other and with both
producers: one canonicalised the whole response body, the other the whole
document minus ``signature``, while ``gp-worker`` and the CLI both sign a field
projection. Local and remote bundles now differ only in *where the bytes came
from* -- never in how they are canonicalised, validated or verified.

The order is deliberate::

    structure -> checksum -> signature

A document that is not a well-formed bundle cannot be meaningfully verified,
and reporting "invalid signature" for a truncated file sends the reader looking
in entirely the wrong place.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
from dataclasses import dataclass
from typing import Any, Literal

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

from ..bundle.canonical import canonical_payload, verify_checksum
from ..bundle.types import (
    BundleOrigin,
    BundleSignature,
    is_non_empty_string,
    is_record,
)
from ..bundle.validate import Scope, validate_bundle
from ..errors.errors import BundleSignatureError, BundleValidationError
from .keys import parse_hmac_secret, parse_public_key

__all__ = [
    "ALGORITHMS_BY_ORIGIN",
    "REMOVED_ALGORITHMS",
    "ChecksumState",
    "EcdsaKey",
    "HmacKey",
    "SignatureState",
    "VerificationKey",
    "VerifiedBundle",
    "read_signature",
    "verify_bundle",
]


@dataclass(frozen=True)
class EcdsaKey:
    """An ECDSA P-256 public key, as PEM or base64 DER SPKI."""

    public_key: str
    algorithm: Literal["ECDSA_SHA_256"] = "ECDSA_SHA_256"


@dataclass(frozen=True)
class HmacKey:
    """A shared 256-bit secret, as 64 hexadecimal characters."""

    secret: str
    algorithm: Literal["HMAC_SHA256"] = "HMAC_SHA256"


VerificationKey = EcdsaKey | HmacKey


@dataclass(frozen=True)
class SignatureState:
    """One of the four outcomes.

    ``verified`` means a configured key checked the signature and it matched.
    ``unsigned`` means either there was no signature and the caller opted in,
    or there was one that nobody checked and the caller opted in. The other two
    outcomes -- a key configured against an unsigned bundle, and a signature
    with no key -- are failures and raise rather than returning.
    """

    status: Literal["verified", "unsigned"]
    algorithm: str | None = None
    key_id: str | None = None


@dataclass(frozen=True)
class ChecksumState:
    status: Literal["verified", "absent"]


@dataclass(frozen=True)
class VerifiedBundle:
    bundle: dict[str, Any]
    signature: SignatureState
    checksum: ChecksumState


# HMAC is symmetric, so verifying one means holding the key that signs it. That
# is fine for a bundle a developer signed with the CLI on their own machine --
# they own both halves. It is not acceptable from Govplane Cloud, where signing
# happens in a FIPS 140-3 Level 3 HSM and a key that can leave the module
# defeats the entire claim. See `specs/compliance/fips-140-3.md` section 5.
ALGORITHMS_BY_ORIGIN: dict[str, tuple[str, ...]] = {
    "local": ("ECDSA_SHA_256", "HMAC_SHA256"),
    "remote": ("ECDSA_SHA_256",),
}

#: Accepted by the 1.x isolated-mode verifier. Nothing ever produced it, and
#: AWS KMS cannot, so it can never sit behind a validated signing path.
REMOVED_ALGORITHMS = frozenset({"Ed25519", "ED25519", "ed25519"})


def read_signature(document: Any) -> BundleSignature | None:
    """Reads the inline signature, if the document carries a usable one.

    A bundle must be verifiable from the file alone. The 1.x remote path took
    the signature from a separate envelope on the HTTP response, which meant a
    bundle saved to disk could no longer be checked.
    """
    if not is_record(document) or not is_record(document.get("signature")):
        return None

    signature = document["signature"]
    if not is_non_empty_string(signature.get("algorithm")) or not is_non_empty_string(
        signature.get("value")
    ):
        return None

    key_id = signature.get("keyId")
    return BundleSignature(
        algorithm=signature["algorithm"],
        key_id=key_id if is_non_empty_string(key_id) else "",
        value=signature["value"],
    )


def _verify_hmac(payload: bytes, signature: BundleSignature, secret: str) -> bool:
    expected = hmac.new(parse_hmac_secret(secret), payload, hashlib.sha256).hexdigest()

    try:
        provided = signature.value.strip().lower().encode("ascii")
    except UnicodeEncodeError:
        # `hmac.compare_digest` raises TypeError on a non-ASCII str. A signature
        # value that is not hexadecimal is simply wrong, not an error.
        return False

    # `compare_digest` is length-safe and constant-time for equal-length input.
    return hmac.compare_digest(expected.encode("ascii"), provided)


def _verify_ecdsa(payload: bytes, signature: BundleSignature, public_key: str) -> bool:
    # Parsed first, and outside the try: a key that cannot be parsed is a
    # configuration error and must not be reported as a bad signature.
    key = parse_public_key(public_key)

    try:
        raw = base64.b64decode(signature.value, validate=True)
    except (binascii.Error, ValueError):
        return False
    if not raw:
        return False

    try:
        key.verify(raw, payload, ec.ECDSA(hashes.SHA256()))
    except (InvalidSignature, ValueError, TypeError):
        # A malformed DER signature raises rather than returning false.
        return False
    return True


def verify_bundle(
    document: Any,
    *,
    origin: BundleOrigin,
    key: VerificationKey | None = None,
    allow_unsigned: bool = False,
    scope: Scope | None = None,
) -> VerifiedBundle:
    """Validates and verifies a bundle, returning it only if every configured
    check passed. Raises otherwise -- there is no partially trusted bundle.

    ``allow_unsigned`` is off by default. A bundle is a governance artifact:
    evaluating one whose provenance you cannot establish should be a decision
    somebody wrote down, not the default behaviour.
    """
    effective_scope: Scope = (
        scope if scope is not None else ("required" if origin == "remote" else "optional")
    )

    issues = validate_bundle(document, scope=effective_scope)
    if issues:
        plural = "" if len(issues) == 1 else "s"
        raise BundleValidationError(
            f"The bundle failed validation with {len(issues)} error{plural}.",
            issues[0].code,
            {"issues": issues},
        )

    bundle: dict[str, Any] = document
    payload = canonical_payload(bundle)

    checksum_status: Literal["verified", "absent"] = "absent"
    if is_non_empty_string(bundle.get("checksum")):
        comparison = verify_checksum(bundle, bundle["checksum"])
        if not comparison.matches:
            raise BundleValidationError(
                "The bundle checksum does not match its contents.",
                "CHECKSUM_MISMATCH",
                comparison._asdict(),
            )
        checksum_status = "verified"

    signature = read_signature(bundle)

    if signature is None:
        if key is not None:
            raise BundleSignatureError(
                "A verification key is configured, but the bundle carries no signature.",
                "BUNDLE_SIGNATURE_MISSING",
            )
        if allow_unsigned is not True:
            raise BundleSignatureError(
                "The bundle is unsigned. Configure a verification key, or pass "
                "allow_unsigned to accept it deliberately.",
                "BUNDLE_UNSIGNED",
            )
        return VerifiedBundle(
            bundle=bundle,
            signature=SignatureState(status="unsigned"),
            checksum=ChecksumState(status=checksum_status),
        )

    if signature.algorithm in REMOVED_ALGORITHMS:
        raise BundleSignatureError(
            "Ed25519 bundle signatures are no longer supported. Re-sign the bundle "
            "with ECDSA_SHA_256 (or HMAC_SHA256 for a locally signed bundle).",
            "BUNDLE_SIGNATURE_ALGORITHM_REMOVED",
            {"algorithm": signature.algorithm},
        )

    acceptable = ALGORITHMS_BY_ORIGIN[origin]
    if signature.algorithm not in acceptable:
        message = (
            "A bundle from Govplane Cloud must be signed with ECDSA_SHA_256. HMAC "
            "requires sharing the signing secret, which is not acceptable for a "
            "cloud-signed bundle."
            if origin == "remote" and signature.algorithm == "HMAC_SHA256"
            else f"Unsupported signature algorithm: {signature.algorithm}"
        )
        raise BundleSignatureError(
            message,
            "BUNDLE_SIGNATURE_ALGORITHM_UNSUPPORTED",
            {"algorithm": signature.algorithm, "acceptable": list(acceptable)},
        )

    if key is None:
        if allow_unsigned is not True:
            raise BundleSignatureError(
                "The bundle is signed but no verification key is configured, so the "
                "signature proves nothing. Configure a key, or pass allow_unsigned "
                "to evaluate it anyway.",
                "BUNDLE_SIGNATURE_UNVERIFIED",
                {"algorithm": signature.algorithm, "keyId": signature.key_id},
            )
        # Reported as `unsigned`, never `verified`. A signature nobody checked
        # proves nothing, and saying otherwise is the most dangerous thing an
        # SDK of this kind can do.
        return VerifiedBundle(
            bundle=bundle,
            signature=SignatureState(
                status="unsigned",
                algorithm=signature.algorithm,
                key_id=signature.key_id,
            ),
            checksum=ChecksumState(status=checksum_status),
        )

    if key.algorithm != signature.algorithm:
        raise BundleSignatureError(
            f"Signature algorithm mismatch: the configured key is {key.algorithm}, "
            f"but the bundle was signed with {signature.algorithm}.",
            "BUNDLE_SIGNATURE_ALGORITHM_MISMATCH",
            {"configured": key.algorithm, "bundle": signature.algorithm},
        )

    valid = (
        _verify_hmac(payload, signature, key.secret)
        if isinstance(key, HmacKey)
        else _verify_ecdsa(payload, signature, key.public_key)
    )

    if not valid:
        raise BundleSignatureError(
            "The bundle signature is not valid - it may have been modified after signing.",
            "BUNDLE_SIGNATURE_INVALID",
            {"algorithm": signature.algorithm, "keyId": signature.key_id},
        )

    return VerifiedBundle(
        bundle=bundle,
        signature=SignatureState(
            status="verified", algorithm=signature.algorithm, key_id=signature.key_id
        ),
        checksum=ChecksumState(status=checksum_status),
    )

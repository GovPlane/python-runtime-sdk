"""The verification path: the four states, and the tamper matrix.

Every rejection must carry a *distinct* code. Two different problems reported
the same way is how an operator ends up looking in the wrong place, and it is
also how a real tampering event gets mistaken for a configuration mistake.
"""

from __future__ import annotations

from copy import deepcopy
from typing import Any

import pytest

from govplane_sdk.bundle.canonical import compute_checksum
from govplane_sdk.errors import BundleSignatureError, BundleValidationError, GovplaneError
from govplane_sdk.verify import EcdsaKey, HmacKey, read_signature, verify_bundle
from tests.helpers import signing
from tests.helpers.signing import (
    FIXTURE_PUBLIC_KEY_PEM,
    FIXTURE_SECRET_HEX,
    OTHER_SECRET_HEX,
    bundle,
    generated_key_pair,
    signed,
)
from tests.helpers.vectors import bundle_for, ecdsa_public_key_pem, vector_names, vectors

ECDSA = EcdsaKey(public_key=FIXTURE_PUBLIC_KEY_PEM)
HMAC = HmacKey(secret=FIXTURE_SECRET_HEX)


def code_of(excinfo: pytest.ExceptionInfo[GovplaneError]) -> str:
    return excinfo.value.code


# --- The fixtures, verified end to end -----------------------------------


@pytest.mark.parametrize("name", vector_names())
@pytest.mark.parametrize("algorithm", ["ECDSA_SHA_256", "HMAC_SHA256"])
def test_every_fixture_signature_verifies(name: str, algorithm: str) -> None:
    """The assertion that says: this SDK accepts exactly what the CLI signs."""
    vector = vectors()[name]["signatures"][algorithm]
    document = {
        **bundle_for(name),
        "signature": {
            "algorithm": algorithm,
            "keyId": vector["keyId"],
            "value": vector["value"],
        },
    }
    key = EcdsaKey(public_key=ecdsa_public_key_pem()) if algorithm == "ECDSA_SHA_256" else HMAC
    result = verify_bundle(document, origin="local", key=key, scope="optional")
    assert result.signature.status == "verified"
    assert result.signature.algorithm == algorithm
    assert result.signature.key_id == vector["keyId"]


# --- The four states -----------------------------------------------------


def test_unsigned_and_opted_in_is_accepted() -> None:
    result = verify_bundle(bundle(), origin="local", allow_unsigned=True)
    assert result.signature.status == "unsigned"
    assert result.signature.algorithm is None


def test_unsigned_without_opting_in_is_refused() -> None:
    with pytest.raises(BundleSignatureError) as excinfo:
        verify_bundle(bundle(), origin="local")
    assert code_of(excinfo) == "BUNDLE_UNSIGNED"


@pytest.mark.parametrize("allow_unsigned", [False, True])
def test_a_configured_key_against_an_unsigned_bundle_always_fails(
    allow_unsigned: bool,
) -> None:
    """The opt-in does not override a key you asked to be used.

    Configuring a key says "this bundle must be signed". Silently accepting an
    unsigned one because another flag was set would defeat the request.
    """
    with pytest.raises(BundleSignatureError) as excinfo:
        verify_bundle(bundle(), origin="local", key=ECDSA, allow_unsigned=allow_unsigned)
    assert code_of(excinfo) == "BUNDLE_SIGNATURE_MISSING"


def test_a_signature_with_no_key_is_refused() -> None:
    """The subtle one. A signature nobody checked proves nothing."""
    with pytest.raises(BundleSignatureError) as excinfo:
        verify_bundle(signed(bundle()), origin="local")
    assert code_of(excinfo) == "BUNDLE_SIGNATURE_UNVERIFIED"


def test_a_signature_with_no_key_but_opted_in_is_reported_unsigned() -> None:
    result = verify_bundle(signed(bundle()), origin="local", allow_unsigned=True)
    assert result.signature.status == "unsigned"
    # The algorithm is still reported, so status output can say what was there.
    assert result.signature.algorithm == "ECDSA_SHA_256"


def test_a_verified_signature_is_reported_verified() -> None:
    result = verify_bundle(signed(bundle()), origin="local", key=ECDSA)
    assert result.signature.status == "verified"


# --- Checksums -----------------------------------------------------------


def test_a_matching_checksum_is_verified() -> None:
    document = bundle()
    document["checksum"] = compute_checksum(document)
    result = verify_bundle(document, origin="local", allow_unsigned=True)
    assert result.checksum.status == "verified"


def test_an_absent_checksum_is_reported_absent() -> None:
    result = verify_bundle(bundle(), origin="local", allow_unsigned=True)
    assert result.checksum.status == "absent"


def test_a_checksum_is_verified_before_the_signature() -> None:
    """Order matters: a corrupted bundle should not be reported as a bad signature."""
    document = signed(bundle(), with_checksum=True)
    document["policies"][0]["activeVersion"] = 99
    with pytest.raises(BundleValidationError) as excinfo:
        verify_bundle(document, origin="local", key=ECDSA)
    assert excinfo.value.code == "CHECKSUM_MISMATCH"


# --- The tamper matrix ---------------------------------------------------


def test_a_mutated_policy_invalidates_the_signature() -> None:
    document = signed(bundle(), key_id="k")
    document["policies"][0]["rules"][0]["effect"] = {"type": "deny"}
    with pytest.raises(BundleSignatureError) as excinfo:
        verify_bundle(document, origin="local", key=ECDSA)
    assert code_of(excinfo) == "BUNDLE_SIGNATURE_INVALID"


def test_metadata_outside_the_projection_does_not_invalidate_the_signature() -> None:
    """The property the projection exists to provide."""
    document = signed(bundle())
    document["bundleVersion"] = 12
    document["generatedAt"] = "2026-08-21T00:00:00.000Z"
    assert verify_bundle(document, origin="local", key=ECDSA).signature.status == "verified"


def test_a_signature_from_a_different_key_is_refused() -> None:
    other_private, _ = generated_key_pair()
    document = signed(bundle(), private_key=other_private)
    with pytest.raises(BundleSignatureError) as excinfo:
        verify_bundle(document, origin="local", key=ECDSA)
    assert code_of(excinfo) == "BUNDLE_SIGNATURE_INVALID"


def test_an_hmac_signature_from_a_different_secret_is_refused() -> None:
    document = signed(bundle(), algorithm="HMAC_SHA256", secret_hex=OTHER_SECRET_HEX)
    with pytest.raises(BundleSignatureError) as excinfo:
        verify_bundle(document, origin="local", key=HMAC)
    assert code_of(excinfo) == "BUNDLE_SIGNATURE_INVALID"


def test_a_key_of_the_wrong_algorithm_is_a_mismatch_not_an_invalid_signature() -> None:
    document = signed(bundle(), algorithm="HMAC_SHA256")
    with pytest.raises(BundleSignatureError) as excinfo:
        verify_bundle(document, origin="local", key=ECDSA)
    assert code_of(excinfo) == "BUNDLE_SIGNATURE_ALGORITHM_MISMATCH"


@pytest.mark.parametrize("algorithm", ["Ed25519", "ED25519", "ed25519"])
def test_ed25519_is_rejected_by_name(algorithm: str) -> None:
    """Rejected, not merely unimplemented.

    An operator upgrading a 1.x deployment must get an answer rather than a
    generic failure, so the message names the replacement.
    """
    document = signed(bundle(), algorithm=algorithm, value="whatever")
    with pytest.raises(BundleSignatureError) as excinfo:
        verify_bundle(document, origin="local", key=ECDSA)
    assert code_of(excinfo) == "BUNDLE_SIGNATURE_ALGORITHM_REMOVED"
    assert "ECDSA_SHA_256" in excinfo.value.message


def test_an_unknown_algorithm_is_unsupported() -> None:
    document = signed(bundle(), algorithm="RSA_PSS", value="whatever")
    with pytest.raises(BundleSignatureError) as excinfo:
        verify_bundle(document, origin="local", key=ECDSA)
    assert code_of(excinfo) == "BUNDLE_SIGNATURE_ALGORITHM_UNSUPPORTED"


def test_hmac_is_refused_from_a_remote_source() -> None:
    """The FIPS boundary, enforced.

    Verifying HMAC requires the signing secret; a cloud signature is produced
    inside an HSM by a key that never leaves it. Accepting HMAC from the cloud
    would silently void that guarantee.
    """
    document = signed(bundle(orgId="org_1", projectId="proj_1"), algorithm="HMAC_SHA256")
    with pytest.raises(BundleSignatureError) as excinfo:
        verify_bundle(document, origin="remote", key=HMAC)
    assert code_of(excinfo) == "BUNDLE_SIGNATURE_ALGORITHM_UNSUPPORTED"
    assert "ECDSA_SHA_256" in excinfo.value.message


def test_hmac_is_accepted_from_a_local_source() -> None:
    document = signed(bundle(), algorithm="HMAC_SHA256")
    assert verify_bundle(document, origin="local", key=HMAC).signature.status == "verified"


@pytest.mark.parametrize("value", ["not-a-signature", "!!!!", "aGVsbG8="])
def test_a_malformed_signature_value_is_invalid_not_a_crash(value: str) -> None:
    document = signed(bundle(), value=value)
    with pytest.raises(BundleSignatureError) as excinfo:
        verify_bundle(document, origin="local", key=ECDSA)
    assert code_of(excinfo) == "BUNDLE_SIGNATURE_INVALID"


def test_an_empty_signature_value_is_treated_as_no_signature() -> None:
    document = signed(bundle(), value="")
    assert read_signature(document) is None
    with pytest.raises(BundleSignatureError) as excinfo:
        verify_bundle(document, origin="local", key=ECDSA)
    assert code_of(excinfo) == "BUNDLE_SIGNATURE_MISSING"


def test_a_non_ascii_hmac_signature_value_is_invalid_not_a_crash() -> None:
    document = signed(bundle(), algorithm="HMAC_SHA256", value="ñ" * 64)
    with pytest.raises(BundleSignatureError) as excinfo:
        verify_bundle(document, origin="local", key=HMAC)
    assert code_of(excinfo) == "BUNDLE_SIGNATURE_INVALID"


# --- Configuration errors, told apart from tampering ---------------------


@pytest.mark.parametrize("public_key", ["", "   ", "not a key", "-----BEGIN NONSENSE-----"])
def test_unparseable_key_material_is_a_configuration_error(public_key: str) -> None:
    document = signed(bundle())
    with pytest.raises(BundleSignatureError) as excinfo:
        verify_bundle(document, origin="local", key=EcdsaKey(public_key=public_key))
    assert code_of(excinfo) == "BUNDLE_SIGNATURE_CONFIG_ERROR"


def test_a_key_of_the_wrong_type_is_a_configuration_error_not_tampering() -> None:
    """Pasting an Ed25519 key must not be reported as a modified bundle."""
    document = signed(bundle())
    with pytest.raises(BundleSignatureError) as excinfo:
        verify_bundle(
            document, origin="local", key=EcdsaKey(public_key=signing.unrelated_key_pem())
        )
    assert code_of(excinfo) == "BUNDLE_SIGNATURE_CONFIG_ERROR"


def test_a_private_key_where_a_public_one_belongs_is_a_configuration_error() -> None:
    private_key, _ = generated_key_pair()
    document = signed(bundle())
    with pytest.raises(BundleSignatureError) as excinfo:
        verify_bundle(
            document,
            origin="local",
            key=EcdsaKey(public_key=signing.private_key_pem(private_key)),
        )
    assert code_of(excinfo) == "BUNDLE_SIGNATURE_CONFIG_ERROR"


@pytest.mark.parametrize(
    "secret",
    [
        "",
        "too-short",
        "z" * 64,  # right length, not hexadecimal
        "a" * 63,
        "a" * 65,
        "a" * 64 + "x",  # trailing junk that `strip` does not remove
        "a" * 32 + "\n" + "a" * 32,  # an embedded newline `$` would have allowed
    ],
)
def test_a_malformed_hmac_secret_is_a_configuration_error(secret: str) -> None:
    document = signed(bundle(), algorithm="HMAC_SHA256")
    with pytest.raises(BundleSignatureError) as excinfo:
        verify_bundle(document, origin="local", key=HmacKey(secret=secret))
    assert code_of(excinfo) == "BUNDLE_SIGNATURE_CONFIG_ERROR"


def test_an_hmac_secret_with_surrounding_whitespace_is_accepted() -> None:
    document = signed(bundle(), algorithm="HMAC_SHA256")
    key = HmacKey(secret=f"  {FIXTURE_SECRET_HEX}\n")
    assert verify_bundle(document, origin="local", key=key).signature.status == "verified"


# --- Structure is checked first ------------------------------------------


def test_structural_problems_are_reported_before_any_signature_check() -> None:
    with pytest.raises(BundleValidationError) as excinfo:
        verify_bundle(
            {"schemaVersion": 1, "env": "prod", "policies": "nope"},
            origin="local",
            allow_unsigned=True,
        )
    assert excinfo.value.code == "POLICIES_NOT_ARRAY"


def test_a_remote_bundle_requires_scope() -> None:
    with pytest.raises(BundleValidationError) as excinfo:
        verify_bundle(bundle(), origin="remote", allow_unsigned=True)
    assert excinfo.value.code == "MISSING_SCOPE_FIELDS"


def test_a_local_bundle_does_not_require_scope() -> None:
    assert verify_bundle(bundle(), origin="local", allow_unsigned=True).bundle is not None


def test_the_scope_default_can_be_overridden() -> None:
    document = bundle(orgId="org_1", projectId="proj_1")
    assert (
        verify_bundle(document, origin="local", scope="required", allow_unsigned=True).bundle
        is not None
    )


def test_the_validation_error_carries_every_issue() -> None:
    with pytest.raises(BundleValidationError) as excinfo:
        verify_bundle(
            {"schemaVersion": 2, "env": "nowhere", "policies": []},
            origin="local",
            allow_unsigned=True,
        )
    assert len(excinfo.value.details["issues"]) == 2
    assert "2 errors" in excinfo.value.message


# --- read_signature ------------------------------------------------------


@pytest.mark.parametrize(
    "document",
    [
        None,
        "nope",
        {},
        {"signature": None},
        {"signature": "x"},
        {"signature": {}},
        {"signature": {"algorithm": "ECDSA_SHA_256"}},
        {"signature": {"value": "v"}},
    ],
)
def test_read_signature_returns_none_for_anything_unusable(document: Any) -> None:
    assert read_signature(document) is None


def test_read_signature_defaults_a_missing_key_id_to_empty() -> None:
    signature = read_signature({"signature": {"algorithm": "HMAC_SHA256", "value": "v"}})
    assert signature is not None
    assert signature.key_id == ""


def test_the_verified_bundle_is_the_same_document() -> None:
    """Not a copy: the bytes handed back must be the bytes that were verified."""
    document = signed(bundle())
    assert verify_bundle(document, origin="local", key=ECDSA).bundle is document


def test_verification_does_not_mutate_the_document() -> None:
    document = signed(bundle(), with_checksum=True)
    before = deepcopy(document)
    verify_bundle(document, origin="local", key=ECDSA)
    assert document == before

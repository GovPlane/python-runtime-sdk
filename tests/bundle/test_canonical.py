"""The gate.

Byte equality against the committed vectors comes before anything else in this
SDK. A checksum can match across two different-but-equivalent serialisations;
the bytes cannot, which is why ``test_canonical_bytes_match_the_vector`` is the
test that actually proves interoperability and the checksum test merely
corroborates it.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import math

import pytest

from govplane_sdk._internal import jsonio
from govplane_sdk._internal.jsonio import utf16_sort_key
from govplane_sdk.bundle.canonical import (
    ABSENT,
    canonical_payload,
    compute_checksum,
    etag_from_checksum,
    project_canonical_bundle,
    sort_keys_deep,
    verify_checksum,
)
from tests.helpers.vectors import (
    bundle_for,
    ecdsa_public_key_pem,
    hmac_secret_hex,
    vector_names,
    vectors,
)

NAMES = vector_names()


@pytest.mark.parametrize("name", NAMES)
def test_canonical_bytes_match_the_vector(name: str) -> None:
    expected = vectors()[name]["canonicalUtf8"]
    assert canonical_payload(bundle_for(name)).decode("utf-8") == expected


@pytest.mark.parametrize("name", NAMES)
def test_byte_length_matches_the_vector(name: str) -> None:
    assert len(canonical_payload(bundle_for(name))) == vectors()[name]["byteLength"]


@pytest.mark.parametrize("name", NAMES)
def test_checksum_matches_the_vector(name: str) -> None:
    vector = vectors()[name]
    assert compute_checksum(bundle_for(name)) == vector["checksum"]
    digest = hashlib.sha256(canonical_payload(bundle_for(name))).hexdigest()
    assert digest == vector["canonicalSha256Hex"]


@pytest.mark.parametrize("name", NAMES)
def test_hmac_signature_verifies(name: str) -> None:
    expected = vectors()[name]["signatures"]["HMAC_SHA256"]["value"]
    actual = hmac.new(
        bytes.fromhex(hmac_secret_hex()),
        canonical_payload(bundle_for(name)),
        hashlib.sha256,
    ).hexdigest()
    assert hmac.compare_digest(actual, expected)


@pytest.mark.parametrize("name", NAMES)
def test_ecdsa_signature_verifies(name: str) -> None:
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.serialization import load_pem_public_key

    key = load_pem_public_key(ecdsa_public_key_pem().encode("utf-8"))
    signature = base64.b64decode(vectors()[name]["signatures"]["ECDSA_SHA_256"]["value"])
    key.verify(signature, canonical_payload(bundle_for(name)), ec.ECDSA(hashes.SHA256()))


# --- The projection -----------------------------------------------


def test_absent_scope_fields_stay_absent() -> None:
    """The trap `minimal-local` exists to catch.

    A bundle from ``govplane build`` has no ``orgId``. Emitting ``"orgId":null``
    instead of omitting the key changes the signed bytes, and every locally
    built bundle then fails to verify everywhere.
    """
    projected = project_canonical_bundle({"env": "prod", "policies": []})
    assert projected["orgId"] is ABSENT
    assert projected["projectId"] is ABSENT
    assert canonical_payload({"env": "prod", "policies": []}) == (
        b'{"env":"prod","policies":[],"schemaVersion":1}'
    )


def test_an_explicit_null_is_preserved() -> None:
    """Absent and null are different, and only absent is dropped."""
    document = {"orgId": None, "env": "prod", "policies": []}
    assert project_canonical_bundle(document)["orgId"] is None
    assert b'"orgId":null' in canonical_payload(document)


def test_schema_version_is_pinned_not_copied() -> None:
    assert project_canonical_bundle({"schemaVersion": 99})["schemaVersion"] == 1
    assert b'"schemaVersion":1' in canonical_payload({"schemaVersion": 99})


def test_excluded_fields_are_outside_the_signed_bytes() -> None:
    """The property that lets a bundle be re-versioned without re-signing."""
    base = {"env": "prod", "policies": []}
    decorated = {
        **base,
        "generatedAt": "2026-08-21T00:00:00.000Z",
        "bundleVersion": 42,
        "checksum": "sha256:whatever",
        "etag": '"whatever"',
        "signature": {"algorithm": "HMAC_SHA256", "keyId": "k", "value": "v"},
    }
    assert canonical_payload(base) == canonical_payload(decorated)


def test_policy_fields_are_projected_and_absent_ones_dropped() -> None:
    payload = canonical_payload(
        {
            "env": "prod",
            "policies": [{"policyKey": "p", "rules": [], "description": "dropped"}],
        }
    )
    assert payload == (
        b'{"env":"prod","policies":[{"policyKey":"p","rules":[]}],"schemaVersion":1}'
    )


def test_non_object_input_degrades_to_an_empty_projection() -> None:
    for document in (None, [1, 2], "nonsense", 7):
        assert canonical_payload(document) == b'{"policies":[],"schemaVersion":1}'


def test_non_list_policies_degrade_to_empty() -> None:
    assert canonical_payload({"policies": "nope"}) == b'{"policies":[],"schemaVersion":1}'


def test_non_object_policy_entries_degrade_to_empty_objects() -> None:
    assert canonical_payload({"policies": [None, 7]}) == (b'{"policies":[{},{}],"schemaVersion":1}')


def test_key_order_in_the_input_does_not_change_the_output() -> None:
    ordered = {"env": "prod", "orgId": "o", "policies": []}
    shuffled = {"policies": [], "orgId": "o", "env": "prod"}
    assert canonical_payload(ordered) == canonical_payload(shuffled)


# --- Serialisation parity with JSON.stringify ----------------------------


def test_keys_are_sorted_at_every_depth() -> None:
    payload = canonical_payload(
        {"policies": [{"rules": [{"b": 1, "a": {"d": 2, "c": 3}}], "policyKey": "p"}]}
    )
    assert payload == (
        b'{"policies":[{"policyKey":"p","rules":[{"a":{"c":3,"d":2},"b":1}]}],"schemaVersion":1}'
    )


def test_sort_keys_deep_agrees_with_the_writer() -> None:
    """Two orderings would be two chances to disagree; this pins them together."""
    document = {"z": 1, "a": {"\ue000": 2, "\U0001f510": 3}, "m": [{"b": 1, "a": 2}]}
    assert list(sort_keys_deep(document)) == ["a", "m", "z"]
    assert list(sort_keys_deep(document)["a"]) == ["\U0001f510", "\ue000"]


def test_array_element_order_is_never_changed() -> None:
    assert sort_keys_deep([3, 1, 2]) == [3, 1, 2]
    assert b'"rules":[3,1,2]' in canonical_payload(
        {"policies": [{"policyKey": "p", "rules": [3, 1, 2]}]}
    )


def test_non_ascii_is_emitted_literally_not_escaped() -> None:
    payload = canonical_payload({"env": "prod", "orgId": "org_ñ_日本_🔐", "policies": []})
    assert "org_ñ_日本_🔐" in payload.decode("utf-8")
    assert b"\\u" not in payload


@pytest.mark.parametrize(
    ("literal", "expected"),
    [
        ("1", "1"),
        ("1.0", "1"),
        ("100", "100"),
        ("1e2", "100"),
        ("1.5", "1.5"),
        ("0.000001", "0.000001"),
        ("1e-7", "1e-7"),
        ("1e16", "10000000000000000"),
        ("1e21", "1e+21"),
        ("-0.0", "0"),
        ("10000000000000000000000", "1e+22"),
        ("123456789012345678901234567890", "1.2345678901234568e+29"),
    ],
)
def test_numbers_serialise_exactly_as_javascript_does(literal: str, expected: str) -> None:
    """None of these is covered by the fixtures.

    Every number in ``specs/fixtures/signing/`` is a small integer, so a naive
    ``json.dumps`` passes all four vectors and still breaks here. ``0.000001``
    is the case that matters most: an ordinary decimal that ``json.dumps``
    renders as ``1e-06``.
    """
    document = jsonio.loads(
        '{"schemaVersion":1,"env":"prod","policies":'
        f'[{{"policyKey":"p","activeVersion":{literal},"rules":[]}}]}}'
    )
    payload = canonical_payload(document).decode("utf-8")
    assert f'"activeVersion":{expected}' in payload


@pytest.mark.parametrize("literal", ["NaN", "Infinity", "-Infinity"])
def test_nan_and_infinity_are_rejected_at_parse_time(literal: str) -> None:
    """``JSON.parse`` rejects all three; Python's decoder accepts them.

    Guarding at parse rather than at write is what gives parity in both
    directions: a document carrying one of these is not JSON, so it never
    reaches the canonicaliser. Should one arrive as an in-memory Python float
    instead, the writer emits ``null`` — which is what ``JSON.stringify`` does.
    """
    with pytest.raises(ValueError):
        jsonio.loads('{"schemaVersion":1,"policies":[],"env":' + literal + "}")


@pytest.mark.parametrize("value", [float("nan"), math.inf, -math.inf])
def test_non_finite_floats_serialise_as_null_like_javascript(value: float) -> None:
    payload = canonical_payload(
        {"env": "prod", "policies": [{"policyKey": "p", "activeVersion": value}]}
    )
    assert b'"activeVersion":null' in payload


def test_booleans_are_not_numbers() -> None:
    """``isinstance(True, int)`` is True in Python and would render ``true`` as ``1``."""
    payload = canonical_payload(
        {"env": "prod", "policies": [{"policyKey": "p", "activeVersion": True}]}
    )
    assert b'"activeVersion":true' in payload


def test_keys_sort_by_utf16_code_unit_not_code_point() -> None:
    """The divergence Python's ``sorted()`` introduces above the BMP.

    JavaScript orders ``"\U0001f510"`` before ``"\ue000"`` because a surrogate
    pair starts at U+D800; Python's ``sorted()`` puts it after. The projection
    carries ``defaults`` and ``rules`` wholesale, so user metadata keys land
    inside the signed bytes and this is reachable in practice.
    """
    keys = ["a", "\U0001f510", "\ue000"]
    assert sorted(keys, key=utf16_sort_key) == ["a", "\U0001f510", "\ue000"]
    assert sorted(keys) == ["a", "\ue000", "\U0001f510"]

    payload = canonical_payload(
        {"policies": [{"policyKey": "p", "defaults": dict.fromkeys(keys, 1)}]}
    ).decode("utf-8")
    assert payload.index("\U0001f510") < payload.index("\ue000")


def test_lone_surrogates_are_escaped_rather_than_crashing() -> None:
    """Python emits them raw, which then fails at ``.encode("utf-8")``."""
    payload = canonical_payload({"env": "prod", "policies": [{"policyKey": "\ud800"}]})
    assert b'"policyKey":"\\ud800"' in payload


def test_a_non_json_value_is_refused_by_name() -> None:
    with pytest.raises(TypeError, match="cannot appear in a runtime bundle"):
        canonical_payload({"env": "prod", "policies": [{"defaults": {1, 2}}]})


# --- Checksums -----------------------------------------------------------


def test_verify_checksum_reports_a_match() -> None:
    bundle = {"env": "prod", "policies": []}
    comparison = verify_checksum(bundle, compute_checksum(bundle))
    assert comparison.matches
    assert comparison.expected == comparison.actual


def test_verify_checksum_is_case_insensitive() -> None:
    bundle = {"env": "prod", "policies": []}
    assert verify_checksum(bundle, compute_checksum(bundle).upper()).matches


def test_verify_checksum_reports_a_mismatch() -> None:
    comparison = verify_checksum({"env": "prod", "policies": []}, "sha256:00")
    assert not comparison.matches


def test_checksum_ignores_the_unsigned_metadata() -> None:
    bundle = {"env": "prod", "policies": []}
    assert compute_checksum(bundle) == compute_checksum(
        {**bundle, "bundleVersion": 9, "generatedAt": "2026-01-01T00:00:00.000Z"}
    )


def test_etag_from_checksum_strips_the_prefix_and_quotes() -> None:
    assert etag_from_checksum("sha256:abc") == '"abc"'
    assert etag_from_checksum("abc") == '"abc"'

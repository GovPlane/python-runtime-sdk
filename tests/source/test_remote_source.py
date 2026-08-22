"""Fetching a bundle from Govplane Cloud."""

from __future__ import annotations

import random
from typing import Any
from urllib.parse import parse_qs, urlsplit

import pytest

from govplane_sdk.errors import BundleSignatureError, BundleValidationError, HttpError
from govplane_sdk.source import PollOptions, RemoteBundleSource
from govplane_sdk.source.transport import HttpResponse
from govplane_sdk.verify import EcdsaKey, HmacKey
from tests.helpers.fakes import FakeTransport, json_response
from tests.helpers.signing import FIXTURE_PUBLIC_KEY_PEM, FIXTURE_SECRET_HEX, bundle, signed

ECDSA = EcdsaKey(public_key=FIXTURE_PUBLIC_KEY_PEM)

SCOPED = {"orgId": "org_1", "projectId": "proj_1"}


def cloud_bundle(**overrides: Any) -> dict[str, Any]:
    return signed(bundle(**SCOPED, **overrides))


def source_for(*responses: Any, **options: Any) -> tuple[RemoteBundleSource, FakeTransport]:
    transport = FakeTransport(*responses)
    options.setdefault("key", ECDSA)
    return (
        RemoteBundleSource(
            base_url="https://runtime.govplane.test/bundle",
            runtime_key="rk_live_secret",
            org_id="org_1",
            project_id="proj_1",
            env="prod",
            transport=transport,
            **options,
        ),
        transport,
    )


# --- Fetching ------------------------------------------------------------


def test_a_signed_cloud_bundle_loads() -> None:
    source, _ = source_for(json_response(cloud_bundle()))
    loaded = source.load()
    assert loaded.verification.signature.status == "verified"


def test_the_scope_is_sent_as_query_parameters() -> None:
    source, transport = source_for(json_response(cloud_bundle()))
    source.load()
    query = parse_qs(urlsplit(transport.requests[0][0]).query)
    assert query == {"orgId": ["org_1"], "projectId": ["proj_1"], "env": ["prod"]}


def test_existing_query_parameters_are_preserved() -> None:
    transport = FakeTransport(json_response(cloud_bundle()))
    source = RemoteBundleSource(
        base_url="https://runtime.govplane.test/bundle?tenant=x",
        runtime_key="rk",
        org_id="org_1",
        project_id="proj_1",
        env="prod",
        key=ECDSA,
        transport=transport,
    )
    source.load()
    query = parse_qs(urlsplit(transport.requests[0][0]).query)
    assert query["tenant"] == ["x"]


def test_the_runtime_key_is_sent_as_the_authorization_header() -> None:
    source, transport = source_for(json_response(cloud_bundle()))
    source.load()
    assert transport.requests[0][1]["Authorization"] == "rk_live_secret"


@pytest.mark.parametrize(
    "envelope",
    [
        lambda body: body,
        lambda body: {"data": body},
        lambda body: {"data": {"body": body}},
        lambda body: {"body": body},
    ],
)
def test_every_response_envelope_the_control_plane_has_served_is_accepted(
    envelope: Any,
) -> None:
    source, _ = source_for(json_response(envelope(cloud_bundle())))
    assert source.load().verification.signature.status == "verified"


# --- ETags ---------------------------------------------------------------


def test_an_etag_is_remembered_and_sent_back() -> None:
    source, transport = source_for(
        json_response(cloud_bundle(), headers={"ETag": '"abc"'}),
        HttpResponse(status=304, headers={}, body=b""),
    )
    source.load()
    with pytest.raises(BundleValidationError) as excinfo:
        source.load()
    assert excinfo.value.code == "BUNDLE_NOT_MODIFIED"
    assert transport.requests[1][1]["If-None-Match"] == '"abc"'


def test_a_304_counts_as_a_success_not_a_failure() -> None:
    """The endpoint answered, and the cached bundle is confirmed current."""
    source, _ = source_for(
        json_response(cloud_bundle(), headers={"ETag": '"abc"'}),
        HttpResponse(status=304, headers={}, body=b""),
    )
    source.load()
    with pytest.raises(BundleValidationError):
        source.load()
    assert source.snapshot().consecutive_failures == 0
    assert source.snapshot().degraded is False


def test_the_bundle_version_header_is_recorded() -> None:
    source, _ = source_for(json_response(cloud_bundle(), headers={"x-gp-bundle-version": "7"}))
    source.load()
    assert source.snapshot().bundle_version == 7


# --- Failures ------------------------------------------------------------


@pytest.mark.parametrize("status", [401, 403, 404, 500, 503])
def test_a_non_success_status_raises(status: int) -> None:
    source, _ = source_for(HttpResponse(status=status, headers={}, body=b""))
    with pytest.raises(HttpError) as excinfo:
        source.load()
    assert excinfo.value.status == status


def test_a_transport_failure_propagates_and_counts() -> None:
    source, _ = source_for(OSError("connection refused"))
    with pytest.raises(OSError, match="connection refused"):
        source.load()
    assert source.snapshot().consecutive_failures == 1


def test_a_malformed_body_is_a_parse_error() -> None:
    source, _ = source_for(HttpResponse(status=200, headers={}, body=b"{ nope"))
    with pytest.raises(BundleValidationError) as excinfo:
        source.load()
    assert excinfo.value.code == "BUNDLE_PARSE_ERROR"


def test_a_cloud_bundle_must_carry_a_scope() -> None:
    source, _ = source_for(json_response(signed(bundle())))
    with pytest.raises(BundleValidationError) as excinfo:
        source.load()
    assert excinfo.value.code == "MISSING_SCOPE_FIELDS"


def test_hmac_is_refused_from_the_cloud() -> None:
    document = signed(bundle(**SCOPED), algorithm="HMAC_SHA256")
    source, _ = source_for(json_response(document), key=HmacKey(secret=FIXTURE_SECRET_HEX))
    with pytest.raises(BundleSignatureError) as excinfo:
        source.load()
    assert excinfo.value.code == "BUNDLE_SIGNATURE_ALGORITHM_UNSUPPORTED"


# --- Degradation ---------------------------------------------------------


def test_degraded_after_the_configured_number_of_failures() -> None:
    source, _ = source_for(OSError("down"), poll=PollOptions(degrade_after_failures=3))
    for expected in (False, False, True):
        with pytest.raises(OSError):
            source.load()
        assert source.snapshot().degraded is expected


def test_one_success_clears_degradation() -> None:
    transport = FakeTransport(OSError("down"))
    source = RemoteBundleSource(
        base_url="https://runtime.govplane.test/bundle",
        runtime_key="rk",
        org_id="org_1",
        project_id="proj_1",
        env="prod",
        key=ECDSA,
        transport=transport,
        poll=PollOptions(degrade_after_failures=1),
    )
    with pytest.raises(OSError):
        source.load()
    assert source.snapshot().degraded is True

    transport._responses = [json_response(cloud_bundle())]
    source.load()
    assert source.snapshot().degraded is False
    assert source.snapshot().last_error is None


# --- Backoff -------------------------------------------------------------


def test_the_steady_interval_applies_when_nothing_has_failed() -> None:
    source, _ = source_for(json_response(cloud_bundle()), poll=PollOptions(interval_ms=5000))
    assert source.next_delay_ms() == 5000


def test_backoff_doubles_and_is_capped() -> None:
    source, _ = source_for(
        OSError("down"),
        poll=PollOptions(backoff_base_ms=100, backoff_max_ms=800, backoff_jitter=0),
    )
    delays = []
    for _ in range(6):
        with pytest.raises(OSError):
            source.load()
        delays.append(source.next_delay_ms())
    assert delays == [100, 200, 400, 800, 800, 800]


def test_jitter_stays_within_the_configured_spread() -> None:
    source, _ = source_for(
        OSError("down"),
        poll=PollOptions(backoff_base_ms=1000, backoff_max_ms=1000, backoff_jitter=0.2),
    )
    with pytest.raises(OSError):
        source.load()
    random.seed(1)
    delays = [source.next_delay_ms() for _ in range(200)]
    assert all(800 <= delay <= 1200 for delay in delays)
    assert len(set(delays)) > 1


# --- Secrets ------------------------------------------------------------


def test_the_runtime_key_never_appears_in_the_description() -> None:
    """Status output ends up in health endpoints and logs."""
    source, _ = source_for(json_response(cloud_bundle()))
    description = source.describe()
    assert "rk_live_secret" not in description.location
    assert "rk_live_secret" not in repr(description)


def test_the_runtime_key_never_appears_in_the_state_snapshot() -> None:
    source, _ = source_for(OSError("connection to rk failed"))
    with pytest.raises(OSError):
        source.load()
    assert "rk_live_secret" not in repr(source.snapshot())

"""The two factories, and the client they both return."""

from __future__ import annotations

import json
import os
import threading
from pathlib import Path
from typing import Any

import pytest

from govplane_sdk import (
    ContextPolicy,
    EcdsaKey,
    EngineConfig,
    HmacKey,
    Target,
    TraceConfig,
    TraceLevel,
    TraceOptions,
    WatchOptions,
    create_local_client,
    create_remote_client,
)
from govplane_sdk.errors import (
    BundleSignatureError,
    ConfigurationError,
    GovplaneError,
    RuleNotFoundError,
)
from tests.helpers.fakes import FakeTransport, json_response
from tests.helpers.signing import (
    FIXTURE_PUBLIC_KEY_PEM,
    FIXTURE_SECRET_HEX,
    bundle,
    signed,
)

ECDSA = EcdsaKey(public_key=FIXTURE_PUBLIC_KEY_PEM)
TARGET = Target("api", "orders", "read")
SCOPED = {"orgId": "org_1", "projectId": "proj_1"}


def write(path: Path, document: Any) -> Path:
    path.write_text(json.dumps(document), encoding="utf-8")
    return path


def local_bundle(tmp_path: Path, document: Any | None = None) -> Path:
    return write(tmp_path / "policy-bundle.json", document or signed(bundle()))


def remote_client(*responses: Any, **options: Any) -> Any:
    options.setdefault("verify", ECDSA)
    return create_remote_client(
        base_url="https://runtime.govplane.test/bundle",
        runtime_key="rk_live_secret",
        org_id="org_1",
        project_id="proj_1",
        env="prod",
        transport=FakeTransport(*responses),
        **options,
    )


# --- Local ---------------------------------------------------------------


def test_a_local_client_needs_no_credentials(tmp_path: Path) -> None:
    with create_local_client(local_bundle(tmp_path), verify=ECDSA) as client:
        assert client.evaluate(TARGET).decision == "allow"


def test_the_bundle_is_verified_before_construction_returns(tmp_path: Path) -> None:
    """There is no window in which evaluate() could be called against nothing."""
    path = local_bundle(tmp_path, bundle())
    with pytest.raises(BundleSignatureError):
        create_local_client(path, verify=ECDSA)


def test_a_missing_key_and_no_opt_in_is_refused(tmp_path: Path) -> None:
    with pytest.raises(ConfigurationError) as excinfo:
        create_local_client(local_bundle(tmp_path))
    assert excinfo.value.code == "INVALID_CONFIGURATION"
    assert "allow_unsigned" in excinfo.value.message


def test_an_empty_path_is_refused() -> None:
    with pytest.raises(ConfigurationError, match="bundle_path is required"):
        create_local_client("   ", allow_unsigned=True)


def test_status_reports_what_is_in_force(tmp_path: Path) -> None:
    path = local_bundle(tmp_path, signed(bundle(bundleVersion=7), with_checksum=True))
    with create_local_client(path, verify=ECDSA) as client:
        status = client.status()
        assert status.origin == "local"
        assert status.location == str(path.resolve())
        assert status.bundle_version == 7
        assert status.env == "prod"
        assert status.policies == 1
        assert status.signature["status"] == "verified"
        assert status.to_dict()["signature"]["algorithm"] == "ECDSA_SHA_256"


def test_the_bundle_handed_back_is_the_one_that_was_verified(tmp_path: Path) -> None:
    document = signed(bundle())
    with create_local_client(local_bundle(tmp_path, document), verify=ECDSA) as client:
        assert client.bundle() == document


def test_reload_picks_up_a_change(tmp_path: Path) -> None:
    path = local_bundle(tmp_path)
    with create_local_client(path, verify=ECDSA) as client:
        assert client.status().env == "prod"
        write(path, signed(bundle(env="staging")))
        assert client.reload().env == "staging"
        assert client.evaluate(TARGET).decision == "allow"


def test_a_failed_background_reload_keeps_the_previous_bundle(tmp_path: Path) -> None:
    """Fail closed on trust, fail open on availability."""
    path = local_bundle(tmp_path)
    errors: list[BaseException] = []

    with create_local_client(
        path, verify=ECDSA, watch=WatchOptions(interval_ms=60_000), on_error=errors.append
    ) as client:
        path.write_text("{ broken", encoding="utf-8")
        stats = path.stat()
        os.utime(path, ns=(stats.st_atime_ns, stats.st_mtime_ns + 2_000_000_000))

        client._source.poll_once(client._adopt, client._report)

        assert len(errors) == 1
        assert client.evaluate(TARGET).decision == "allow"
        assert client.status().env == "prod"


def test_watching_adopts_a_valid_replacement(tmp_path: Path) -> None:
    path = local_bundle(tmp_path)
    with create_local_client(path, verify=ECDSA, watch=WatchOptions(interval_ms=60_000)) as client:
        write(path, signed(bundle(env="dev")))
        stats = path.stat()
        os.utime(path, ns=(stats.st_atime_ns, stats.st_mtime_ns + 2_000_000_000))

        client._source.poll_once(client._adopt, client._report)
        assert client.status().env == "dev"


def test_an_hmac_signed_local_bundle_verifies(tmp_path: Path) -> None:
    path = local_bundle(tmp_path, signed(bundle(), algorithm="HMAC_SHA256"))
    with create_local_client(path, verify=HmacKey(secret=FIXTURE_SECRET_HEX)) as client:
        assert client.status().signature["algorithm"] == "HMAC_SHA256"


# --- Remote --------------------------------------------------------------


def test_a_remote_client_loads_at_construction() -> None:
    with remote_client(json_response(signed(bundle(**SCOPED)))) as client:
        assert client.evaluate(TARGET).decision == "allow"
        assert client.status().origin == "remote"


@pytest.mark.parametrize("missing", ["base_url", "runtime_key", "org_id", "project_id", "env"])
def test_every_remote_field_is_required(missing: str) -> None:
    arguments: dict[str, Any] = {
        "base_url": "https://runtime.govplane.test/bundle",
        "runtime_key": "rk",
        "org_id": "org_1",
        "project_id": "proj_1",
        "env": "prod",
        "verify": ECDSA,
        "transport": FakeTransport(json_response(signed(bundle(**SCOPED)))),
    }
    arguments[missing] = "  "
    with pytest.raises(ConfigurationError) as excinfo:
        create_remote_client(**arguments)
    assert missing in excinfo.value.details["missing"]
    assert "create_local_client" in excinfo.value.message


@pytest.mark.parametrize("base_url", ["file:///etc/passwd", "ftp://host/x", "/local/path"])
def test_a_non_http_base_url_is_refused(base_url: str) -> None:
    """`urllib` speaks file: and ftp:; `fetch` does not.

    Without this guard a base_url from configuration becomes an arbitrary local
    file read.
    """
    with pytest.raises(ConfigurationError) as excinfo:
        create_remote_client(
            base_url=base_url,
            runtime_key="rk",
            org_id="o",
            project_id="p",
            env="prod",
            verify=ECDSA,
            transport=FakeTransport(json_response({})),
        )
    assert excinfo.value.code == "INVALID_CONFIGURATION"


def test_a_remote_client_refuses_to_run_unverified_by_accident() -> None:
    with pytest.raises(ConfigurationError, match="ECDSA public key"):
        create_remote_client(
            base_url="https://runtime.govplane.test/bundle",
            runtime_key="rk",
            org_id="o",
            project_id="p",
            env="prod",
            transport=FakeTransport(json_response({})),
        )


def test_remote_status_reports_degradation() -> None:
    transport = FakeTransport(json_response(signed(bundle(**SCOPED))))
    client = create_remote_client(
        base_url="https://runtime.govplane.test/bundle",
        runtime_key="rk_live_secret",
        org_id="org_1",
        project_id="proj_1",
        env="prod",
        verify=ECDSA,
        transport=transport,
    )
    try:
        assert client.status().degraded is False
        client._source.state.degraded = True
        assert client.status().degraded is True
    finally:
        client.close()


def test_remote_status_never_leaks_the_runtime_key() -> None:
    with remote_client(json_response(signed(bundle(**SCOPED)))) as client:
        assert "rk_live_secret" not in json.dumps(client.status().to_dict())


# --- Evaluation surface --------------------------------------------------


def test_the_shaping_options_are_applied(tmp_path: Path) -> None:
    document = signed(
        bundle(
            policies=[
                {
                    "policyKey": "p",
                    "activeVersion": 1,
                    "rules": [
                        {
                            "id": "r1",
                            "status": "active",
                            "priority": 1,
                            "target": TARGET.to_dict(),
                            "effect": {"type": "deny"},
                        }
                    ],
                }
            ]
        )
    )
    with create_local_client(local_bundle(tmp_path, document), verify=ECDSA) as client:
        assert client.evaluate(TARGET).decision == "deny"
        assert client.evaluate(TARGET, as_boolean=True) is False
        assert client.evaluate(TARGET, as_binary=True) == 0
        assert client.evaluate(TARGET, effect_only=True) == "deny"


def test_a_rule_can_be_addressed_directly(tmp_path: Path) -> None:
    with create_local_client(local_bundle(tmp_path), verify=ECDSA) as client:
        assert client.evaluate(rule_id="r1").decision == "allow"
        assert client.evaluate(rule_id="r1", policy_key="orders").decision == "allow"
        with pytest.raises(RuleNotFoundError):
            client.evaluate(rule_id="nope")


def test_a_target_and_a_rule_id_together_are_refused(tmp_path: Path) -> None:
    with create_local_client(local_bundle(tmp_path), verify=ECDSA) as client:
        with pytest.raises(ConfigurationError) as excinfo:
            client.evaluate(TARGET, rule_id="r1")
        assert excinfo.value.code == "INVALID_EVALUATE_INPUT"


def test_neither_a_target_nor_a_rule_id_is_refused(tmp_path: Path) -> None:
    with create_local_client(local_bundle(tmp_path), verify=ECDSA) as client:  # noqa: SIM117
        with pytest.raises(ConfigurationError, match="required"):
            client.evaluate()


def test_a_policy_key_without_a_rule_id_is_refused(tmp_path: Path) -> None:
    with create_local_client(local_bundle(tmp_path), verify=ECDSA) as client:  # noqa: SIM117
        with pytest.raises(ConfigurationError, match="only narrows a rule_id"):
            client.evaluate(TARGET, policy_key="orders")


def test_evaluate_with_trace_returns_a_trace(tmp_path: Path) -> None:
    with create_local_client(local_bundle(tmp_path), verify=ECDSA) as client:
        decision, trace = client.evaluate_with_trace(
            TARGET, options=TraceOptions(level=TraceLevel.FULL, force=True)
        )
        assert decision.decision == "allow"
        assert trace is not None
        assert trace.rules is not None


# --- Context validation --------------------------------------------------


def test_context_validation_is_off_unless_a_policy_is_configured(tmp_path: Path) -> None:
    """The sharp edge 1.x had: the default policy is a seven-key sample, and
    enforcing it rejects the keys a real application's own rules read."""
    with create_local_client(local_bundle(tmp_path), verify=ECDSA) as client:
        assert client.evaluate(TARGET, context={"anything": "at all"}).decision == "allow"


def test_context_validation_is_on_when_a_policy_is_configured(tmp_path: Path) -> None:
    engine = EngineConfig(context_policy=ContextPolicy(allowed_keys=("plan",)))
    with create_local_client(local_bundle(tmp_path), verify=ECDSA, engine=engine) as client:
        assert client.evaluate(TARGET, context={"plan": "pro"}).decision == "allow"
        with pytest.raises(GovplaneError, match="not allowed"):
            client.evaluate(TARGET, context={"nope": 1})


def test_validate_context_overrides_a_configured_policy(tmp_path: Path) -> None:
    engine = EngineConfig(
        context_policy=ContextPolicy(allowed_keys=("plan",)), validate_context=False
    )
    with create_local_client(local_bundle(tmp_path), verify=ECDSA, engine=engine) as client:
        assert client.evaluate(TARGET, context={"nope": 1}).decision == "allow"


def test_validate_context_can_be_turned_on_without_a_policy(tmp_path: Path) -> None:
    engine = EngineConfig(validate_context=True)
    with create_local_client(  # noqa: SIM117
        local_bundle(tmp_path), verify=ECDSA, engine=engine
    ) as client:
        with pytest.raises(GovplaneError):
            client.evaluate(TARGET, context={"not-in-the-sample": 1})


# --- Lifecycle -----------------------------------------------------------


def test_close_is_idempotent(tmp_path: Path) -> None:
    client = create_local_client(local_bundle(tmp_path), verify=ECDSA)
    client.close()
    client.close()


def test_the_context_manager_closes(tmp_path: Path) -> None:
    with create_local_client(
        local_bundle(tmp_path), verify=ECDSA, watch=WatchOptions(interval_ms=60_000)
    ) as client:
        thread = client._source._thread
    assert thread is None or not thread.is_alive()


def test_traces_reach_a_sink_and_flush(tmp_path: Path) -> None:
    received: list[Any] = []
    done = threading.Event()

    def sink(event: Any) -> None:
        received.append(event)
        done.set()

    trace = TraceConfig(
        defaults=TraceOptions(level=TraceLevel.FULL, force=True),
        on_decision_trace_async=sink,
    )
    with create_local_client(local_bundle(tmp_path), verify=ECDSA, trace=trace) as client:
        client.evaluate_with_trace(TARGET)
        client.flush_traces()
        assert len(received) == 1

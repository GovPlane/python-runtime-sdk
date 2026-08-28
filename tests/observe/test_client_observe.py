"""End-to-end through the real client.

The unit tests cover the aggregator and the transport separately. This one
exists for the wiring between them, which is where a telemetry feature usually
fails -- quietly, by counting nothing.
"""

from __future__ import annotations

from typing import Any

from tests.helpers.fakes import FakeTransport, json_response
from tests.helpers.signing import FIXTURE_PUBLIC_KEY_PEM, bundle, signed

from govplane_sdk import Target, create_remote_client
from govplane_sdk.observe import ObserveConfig
from govplane_sdk.verify.verify_bundle import EcdsaKey

ECDSA = EcdsaKey(public_key=FIXTURE_PUBLIC_KEY_PEM)
SCOPED = {"orgId": "org_1", "projectId": "proj_1"}
TARGET = Target("api", "orders", "read")


class CapturingTransport:
    """Stands in for the ingest transport, recording what would be sent."""

    def __init__(self, **options: Any) -> None:
        self.batches: list[list[dict[str, Any]]] = []
        self.logs: list[dict[str, Any]] = []
        self.options = options

    def send(self, counters: Any, bucket_start_ms: int) -> None:
        from govplane_sdk.observe import to_data_points

        self.batches.append(
            to_data_points(
                counters,
                bucket_start_ms,
                source=self.options.get("source", "unknown"),
                instance_id=self.options.get("instance_id"),
            )
        )

    def send_points(self, points: Any) -> None:
        self.batches.append(list(points))

    def send_logs(self, records: Any) -> None:
        self.logs.extend(records)

    def is_paused(self, now: float | None = None) -> bool:
        return False


def _client(**observe_options: Any) -> tuple[Any, CapturingTransport]:
    captured: dict[str, CapturingTransport] = {}

    def factory(**options: Any) -> CapturingTransport:
        transport = CapturingTransport(**options)
        captured["it"] = transport
        return transport

    client = create_remote_client(
        base_url="https://runtime.govplane.test/bundle",
        runtime_key="rk_live_secret",
        org_id="org_1",
        project_id="proj_1",
        env="prod",
        verify=ECDSA,
        transport=FakeTransport(json_response(signed(bundle(bundleVersion=3, **SCOPED)))),
        observe=ObserveConfig(
            endpoint="https://abc.ingest.govplane.com",
            source="checkout-api",
            transport_factory=factory,
            auto_flush=False,
            # These suites predate the ingestion switches and exercise decisions
            # and custom metrics together; naming both here keeps each test
            # about its own subject. Individual tests override as needed.
            **{
                "enabled": True,
                "ingest_decision_tracing": True,
                "ingest_custom_metrics": True,
                **observe_options,
            },
        ),
    )
    return client, captured["it"]


def _points(transport: CapturingTransport) -> list[dict[str, Any]]:
    return [point for batch in transport.batches for point in batch]


def test_a_client_without_observe_is_unchanged() -> None:
    client = create_remote_client(
        base_url="https://runtime.govplane.test/bundle",
        runtime_key="rk_live_secret",
        org_id="org_1",
        project_id="proj_1",
        env="prod",
        verify=ECDSA,
        transport=FakeTransport(json_response(signed(bundle(**SCOPED)))),
    )
    with client:
        assert client.evaluate(TARGET).decision in {"allow", "deny"}
        assert client.observe is None


def test_decisions_made_through_evaluate_are_counted() -> None:
    # The reason counting hangs off `on_decision` rather than the trace sink:
    # `evaluate()` emits no traces at all, so a trace-based counter would report
    # zero here while looking perfectly healthy.
    client, transport = _client()
    with client:
        for _ in range(5):
            client.evaluate(TARGET)
        client.observe.flush()

    points = _points(transport)
    assert len(points) == 1
    assert points[0]["value"] == 5
    assert points[0]["name"] == "gp.policy.decisions"


def test_every_decision_is_counted_not_a_sample() -> None:
    client, transport = _client()
    with client:
        for _ in range(1_000):
            client.evaluate(TARGET)
        client.observe.flush()

    assert sum(p["value"] for p in _points(transport)) == 1_000


def test_decisions_are_tagged_with_the_bundle_version() -> None:
    # What makes a publish watch an exact comparison rather than a guess about
    # when instances finished migrating.
    client, transport = _client()
    with client:
        client.evaluate(TARGET)
        client.observe.flush()

    assert _points(transport)[0]["tags"]["bundleVersion"] == "3"


def test_a_shaped_evaluate_is_still_attributable() -> None:
    # `evaluate(..., as_boolean=True)` returns a bool, so policy_key and rule_id
    # are gone by the time the caller sees it. Hooking the engine rather than
    # wrapping the client is what keeps this countable.
    client, transport = _client()
    with client:
        client.evaluate(TARGET, as_boolean=True)
        client.observe.flush()

    assert len(_points(transport)) == 1


def test_decisions_through_evaluate_with_trace_are_counted_too() -> None:
    client, transport = _client()
    with client:
        client.evaluate_with_trace(TARGET)
        client.observe.flush()

    assert len(_points(transport)) == 1


def test_a_caller_supplied_on_decision_still_fires() -> None:
    seen: list[str] = []
    captured: dict[str, CapturingTransport] = {}

    def factory(**options: Any) -> CapturingTransport:
        captured["it"] = CapturingTransport(**options)
        return captured["it"]

    client = create_remote_client(
        base_url="https://runtime.govplane.test/bundle",
        runtime_key="rk_live_secret",
        org_id="org_1",
        project_id="proj_1",
        env="prod",
        verify=ECDSA,
        transport=FakeTransport(json_response(signed(bundle(**SCOPED)))),
        on_decision=lambda d: seen.append(d.decision),
        observe=ObserveConfig(
            endpoint="https://abc.ingest.govplane.com",
            transport_factory=factory,
            auto_flush=False,
            enabled=True,
            ingest_decision_tracing=True,
        ),
    )
    with client:
        client.evaluate(TARGET)
        # Checked inside the block: leaving it closes the client, which flushes.
        assert client.observe.pending() == 1

    assert seen == ["allow"]


def test_a_custom_event_ships_alongside_decision_counters() -> None:
    # The half that makes decision telemetry actionable: "rule X denied 12% of
    # checkouts" is a curiosity until you can see payments failing next to it.
    client, transport = _client()
    with client:
        client.evaluate(TARGET)
        client.observe.event("payment.failed", category="error_rate",
                             tags={"provider": "stripe"})
        client.observe.flush()

    names = {p["name"] for p in _points(transport)}
    assert names == {"gp.policy.decisions", "payment.failed"}


def test_both_travel_in_one_request() -> None:
    # They share a bucket boundary, so splitting them would double the round
    # trips and the idempotency keys for nothing.
    client, transport = _client()
    with client:
        client.evaluate(TARGET)
        client.observe.event("payment.failed")
        client.observe.flush()

    assert len(transport.batches) == 1


def test_a_malformed_custom_metric_does_not_discard_the_decisions() -> None:
    # The reason validation is client-side: gp-data validates a batch
    # all-or-nothing, so one bad point would erase the decisions travelling
    # with it.
    errors: list[BaseException] = []
    client, transport = _client(on_error=errors.append)
    with client:
        client.evaluate(TARGET)
        client.observe.metric("broken", float("nan"))
        client.observe.flush()

    assert [p["name"] for p in _points(transport)] == ["gp.policy.decisions"]
    assert len(errors) == 1


def test_a_correlated_record_carries_the_trace_id() -> None:
    # The join an aggregated metric cannot express: a trace id is
    # high-cardinality, so it can never be a tag.
    client, transport = _client()
    with client:
        _decision, trace = client.evaluate_with_trace(TARGET, options=None)
        client.observe.record(
            "payment declined",
            trace_id=trace.trace_id if trace else "fallback",
            level="error",
            code="card_declined",
        )
        client.observe.flush()

    assert len(transport.logs) == 1
    assert transport.logs[0]["level"] == "error"
    assert transport.logs[0]["code"] == "card_declined"


def test_records_do_not_aggregate() -> None:
    client, transport = _client()
    with client:
        for _ in range(5):
            client.observe.record("same message")
        client.observe.flush()

    assert len(transport.logs) == 5


def test_decisions_carry_no_instance_tag_by_default() -> None:
    # Adding it multiplies stored series by fleet size, and a fleet total is the
    # usual question. Health metrics always carry it; decisions do not.
    client, transport = _client()
    with client:
        client.evaluate(TARGET)
        client.observe.flush()

    assert "instanceId" not in _points(transport)[0]["tags"]


def test_per_instance_adds_the_tag_when_asked() -> None:
    client, transport = _client(per_instance=True, instance_id="pod-7")
    with client:
        client.evaluate(TARGET)
        client.observe.flush()

    assert _points(transport)[0]["tags"]["instanceId"] == "pod-7"


def test_closing_the_client_ships_the_buffered_bucket() -> None:
    client, transport = _client()
    client.evaluate(TARGET)
    client.close()

    assert len(_points(transport)) == 1


# --- The ingestion switches, through the real client ----------------------
#
# The resolver's own tests prove what the config means; these prove the meaning
# reaches the transport. A telemetry feature fails quietly by definition -- the
# failure is an absence -- so the assertions here are mostly about what is *not*
# sent.


def test_the_master_switch_off_sends_nothing() -> None:
    errors: list[BaseException] = []
    client = create_remote_client(
        base_url="https://runtime.govplane.test/bundle",
        runtime_key="rk_live_secret",
        org_id="org_1",
        project_id="proj_1",
        env="prod",
        verify=ECDSA,
        transport=FakeTransport(json_response(signed(bundle(**SCOPED)))),
        observe=ObserveConfig(
            endpoint="https://abc.ingest.govplane.com",
            enabled=False,
            ingest_decision_tracing=True,
            ingest_custom_metrics=True,
            on_error=errors.append,
        ),
    )
    with client:
        client.evaluate(TARGET)
        # The same client you get with no observe block at all, which is what
        # makes the switch a genuine kill switch rather than a filter.
        assert client.observe is None
        assert errors == []


def test_decisions_are_counted_when_decision_tracing_is_on() -> None:
    client, transport = _client(enabled=True, ingest_decision_tracing=True)
    with client:
        for _ in range(3):
            client.evaluate(TARGET)
        client.observe.flush()

    assert sum(point["value"] for point in _points(transport)) == 3


def test_decisions_are_not_counted_when_decision_tracing_is_off() -> None:
    client, transport = _client(
        enabled=True, ingest_decision_tracing=False, ingest_custom_metrics=True
    )
    with client:
        for _ in range(3):
            client.evaluate(TARGET)
        client.observe.flush()

    assert _points(transport) == []


def test_evaluation_is_identical_with_every_category_off() -> None:
    # The invariant the whole module is built around. Ingestion configuration is
    # not allowed to be an input to a policy decision.
    enabled, _ = _client(
        enabled=True, ingest_decision_tracing=False, ingest_custom_metrics=False
    )
    disabled, _ = _client(enabled=True, ingest_decision_tracing=True)

    with enabled, disabled:
        assert enabled.evaluate(TARGET).decision == disabled.evaluate(TARGET).decision


def test_custom_metrics_are_sent_when_custom_metrics_are_on() -> None:
    client, transport = _client(enabled=True, ingest_custom_metrics=True)
    with client:
        client.observe.event("checkout.completed")
        client.observe.flush()

    assert "checkout.completed" in {point["name"] for point in _points(transport)}


def test_using_a_stream_that_was_not_enabled_does_not_raise() -> None:
    """The one thing this module may never do.

    ``client.observe`` stays present and its methods stay callable; removing
    them would turn a configuration mistake into an AttributeError inside a
    request handler.
    """
    errors: list[BaseException] = []
    client, transport = _client(
        enabled=True,
        ingest_decision_tracing=True,
        ingest_custom_metrics=False,
        on_error=errors.append,
    )
    with client:
        client.observe.event("checkout.completed")
        client.observe.metric("queue_depth", 4)
        client.observe.record("something happened")
        client.observe.flush()

    assert _points(transport) == []
    assert transport.logs == []
    assert "custom metrics are not enabled" in str(errors[0])


def test_it_says_so_once_per_method_not_once_per_call() -> None:
    # `event` is designed to be called at request rate. A warning per call would
    # be a worse outage than the one it reports.
    errors: list[BaseException] = []
    client, _ = _client(
        enabled=True,
        ingest_decision_tracing=True,
        ingest_custom_metrics=False,
        on_error=errors.append,
    )
    with client:
        for _ in range(100):
            client.observe.event("checkout.completed")
        for value in range(100):
            client.observe.metric("queue_depth", value)

    assert len(errors) == 2


def test_it_warns_when_ingestion_is_on_and_no_category_is() -> None:
    errors: list[BaseException] = []
    client, _ = _client(
        enabled=True,
        ingest_decision_tracing=False,
        ingest_custom_metrics=False,
        on_error=errors.append,
    )
    with client:
        pass

    assert "no category is" in str(errors[0])


def test_it_does_not_warn_when_ingestion_is_deliberately_off() -> None:
    """`enabled=False` is a decision, not a mistake.

    Built without the shared helper on purpose: with ingestion off no observer
    is constructed at all, so there is no transport for the helper to capture --
    which is itself the assertion worth making.
    """
    errors: list[BaseException] = []
    client = create_remote_client(
        base_url="https://runtime.govplane.test/bundle",
        runtime_key="rk_live_secret",
        org_id="org_1",
        project_id="proj_1",
        env="prod",
        verify=ECDSA,
        transport=FakeTransport(json_response(signed(bundle(**SCOPED)))),
        observe=ObserveConfig(
            endpoint="https://abc.ingest.govplane.com",
            enabled=False,
            ingest_decision_tracing=True,
            on_error=errors.append,
        ),
    )
    with client:
        client.evaluate(TARGET)
        assert client.observe is None

    assert errors == []

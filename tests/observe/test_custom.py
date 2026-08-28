"""Custom application metrics.

Most of these guard the batch rather than the feature. gp-data validates a
request all-or-nothing, so a single malformed custom point would discard every
decision counter travelling with it. Rejecting client-side is what keeps one
caller's mistake from erasing everyone else's telemetry.
"""

from __future__ import annotations

import threading
from typing import Any

from govplane_sdk.observe import CUSTOM_LIMITS, CustomAggregator


def drain(agg: CustomAggregator) -> list[dict[str, Any]]:
    return agg.drain(0, "checkout-api")


# --- Counting ------------------------------------------------------------


def test_repeated_events_sum_into_one_point() -> None:
    agg = CustomAggregator()
    for _ in range(12):
        agg.event("payment.failed")

    (point,) = drain(agg)
    assert point["value"] == 12
    assert point["unit"] == "count"


def test_an_explicit_increment_is_honoured() -> None:
    agg = CustomAggregator()
    agg.event("items.sold", value=3)
    agg.event("items.sold", value=4)
    assert drain(agg)[0]["value"] == 7


def test_tags_separate_series_but_order_does_not() -> None:
    agg = CustomAggregator()
    agg.event("e", tags={"provider": "stripe"})
    agg.event("e", tags={"provider": "adyen"})
    agg.event("e", tags={"a": "1", "b": "2"})
    agg.event("e", tags={"b": "2", "a": "1"})

    assert len(drain(agg)) == 3


def test_category_is_carried_so_alert_rules_can_scope_to_it() -> None:
    agg = CustomAggregator()
    agg.event("payment.failed", category="error_rate")
    assert drain(agg)[0]["category"] == "error_rate"


# --- Measuring -----------------------------------------------------------


def test_a_measurement_keeps_the_last_value_by_default() -> None:
    agg = CustomAggregator()
    agg.metric("queue_depth", 10)
    agg.metric("queue_depth", 40)
    assert drain(agg)[0]["value"] == 40


def test_a_measurement_can_average_across_the_interval() -> None:
    agg = CustomAggregator()
    for value in (10, 20, 60):
        agg.metric("cart_value", value, aggregation="avg")
    assert drain(agg)[0]["value"] == 30


def test_a_measurement_can_take_the_maximum() -> None:
    agg = CustomAggregator()
    agg.metric("queue_depth", 40, aggregation="max")
    agg.metric("queue_depth", 10, aggregation="max")
    assert drain(agg)[0]["value"] == 40


# --- Nothing malformed reaches the batch ---------------------------------


def _rejected(act: Any) -> tuple[list[dict[str, Any]], list[BaseException]]:
    errors: list[BaseException] = []
    agg = CustomAggregator(errors.append)
    act(agg)
    return drain(agg), errors


def test_a_non_finite_value_is_dropped_not_sent() -> None:
    # gp-data rejects non-finite values and its batch is all-or-nothing, so one
    # NaN would discard every decision counter in the same request.
    points, errors = _rejected(lambda agg: agg.metric("broken", float("nan")))
    assert points == []
    assert "finite" in str(errors[0])


def test_too_many_tags_is_dropped_with_the_reason() -> None:
    tags = {f"t{i}": "v" for i in range(CUSTOM_LIMITS["max_tag_count"] + 1)}
    points, errors = _rejected(lambda agg: agg.event("e", tags=tags))
    assert points == []
    assert "low-cardinality" in str(errors[0])


def test_an_oversized_tag_value_is_dropped_and_explained() -> None:
    # A value that long is nearly always request data, which must not be sent as
    # a tag -- a privacy problem as much as a cardinality one.
    blob = "x" * (CUSTOM_LIMITS["max_tag_value_length"] + 1)
    points, errors = _rejected(lambda agg: agg.event("e", tags={"blob": blob}))
    assert points == []
    assert "request data" in str(errors[0])


def test_a_boolean_is_not_a_measurement() -> None:
    # bool is an int subclass in Python, so this would otherwise be recorded as
    # 1 or 0 and look deliberate.
    points, _errors = _rejected(lambda agg: agg.metric("flag", True))
    assert points == []


def test_recording_never_raises_at_the_caller() -> None:
    agg = CustomAggregator()
    agg.event(None)  # type: ignore[arg-type]
    agg.metric("x", "not a number")  # type: ignore[arg-type]
    assert drain(agg) == []


# --- Bounds --------------------------------------------------------------


def test_new_series_are_refused_past_the_ceiling() -> None:
    agg = CustomAggregator()
    for i in range(CUSTOM_LIMITS["max_series"] + 50):
        agg.event("e", tags={"id": str(i)})

    assert agg.size() == CUSTOM_LIMITS["max_series"]
    assert agg.dropped_count() == 50


def test_the_ceiling_message_names_the_likely_cause() -> None:
    errors: list[BaseException] = []
    agg = CustomAggregator(errors.append)
    for i in range(CUSTOM_LIMITS["max_series"] + 1):
        agg.event("e", tags={"userId": str(i)})

    assert "high-cardinality tag" in str(errors[-1])


def test_counts_survive_concurrent_recording() -> None:
    agg = CustomAggregator()

    def worker() -> None:
        for _ in range(2_000):
            agg.event("payment.failed")

    threads = [threading.Thread(target=worker) for _ in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert drain(agg)[0]["value"] == 16_000


def test_draining_empties_so_an_interval_is_not_double_counted() -> None:
    agg = CustomAggregator()
    agg.event("e")
    assert len(drain(agg)) == 1
    assert drain(agg) == []

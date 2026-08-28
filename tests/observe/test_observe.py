"""Observability: aggregation, transport, health and the client wiring.

The Node SDK carries an equivalent suite. Where a test here exists to pin a
value shared between the two -- metric names above all -- it says so, because
divergence there is silent: a compiled alert rule fires on one runtime and
never on the other.
"""

from __future__ import annotations

import threading
from dataclasses import dataclass
from typing import Any

import pytest

from govplane_sdk.observe import (
    HEALTH_METRICS,
    OVERFLOW_KEY,
    QUOTA_COOLOFF_SECONDS,
    DecisionAggregator,
    DecisionCounter,
    HealthMonitor,
    Transport,
    bucket_start,
    resolve_rollup_seconds,
    to_data_points,
)


@dataclass
class FakeDecision:
    decision: str = "allow"
    reason: str = "rule"
    policy_key: str | None = "p1"
    rule_id: str | None = "r1"


# --- Aggregation ---------------------------------------------------------


def test_counts_every_decision_not_a_sample() -> None:
    # The reason this sits on the evaluation path rather than the trace sink:
    # traces are sampled at 1% and budget-capped, so a count taken from them
    # would be wrong by orders of magnitude and look fine.
    agg = DecisionAggregator()
    for _ in range(10_000):
        agg.record(FakeDecision(), 3)

    (counter,) = agg.drain()
    assert counter.count == 10_000


def test_separates_series_by_outcome_and_bundle_version() -> None:
    agg = DecisionAggregator()
    agg.record(FakeDecision(decision="allow"), 4)
    agg.record(FakeDecision(decision="deny"), 4)
    agg.record(FakeDecision(decision="allow"), 5)

    assert len(agg.drain()) == 3


def test_drain_empties_so_a_bucket_is_never_double_counted() -> None:
    agg = DecisionAggregator()
    agg.record(FakeDecision(), 1)
    assert len(agg.drain()) == 1
    assert agg.drain() == []


def test_counts_are_not_lost_under_concurrency() -> None:
    # The divergence from Node: a Python application serves requests on many
    # threads, and an unguarded dict increment loses counts silently.
    agg = DecisionAggregator()

    def worker() -> None:
        for _ in range(2_000):
            agg.record(FakeDecision(), 1)

    threads = [threading.Thread(target=worker) for _ in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    (counter,) = agg.drain()
    assert counter.count == 16_000


def test_cardinality_ceiling_folds_rather_than_drops() -> None:
    # Dropping would understate the decision rate, which is the one number the
    # alerting is built on. Folding keeps the sum right and says so.
    agg = DecisionAggregator(max_series=10)
    for i in range(500):
        agg.record(FakeDecision(policy_key=f"p{i}"), 1)

    assert agg.overflowed() is True
    counters = agg.drain()
    assert sum(c.count for c in counters) == 500
    assert any(c.policy_key == OVERFLOW_KEY for c in counters)


def test_record_never_raises_into_the_caller() -> None:
    # record() runs inside evaluate(). Anything escaping would take down the
    # host application's authorization path.
    errors: list[BaseException] = []
    agg = DecisionAggregator(on_error=errors.append)

    class Hostile:
        @property
        def decision(self) -> str:
            raise RuntimeError("boom")

    agg.record(Hostile(), 1)
    assert len(errors) == 1


def test_buckets_align_to_wall_clock() -> None:
    # Unaligned, twenty replicas land on twenty boundaries and cannot be summed
    # into a fleet rate without smearing across intervals.
    assert bucket_start(1_700_000_123_456, 300) == bucket_start(1_700_000_200_000, 300)
    assert bucket_start(1_700_000_123_456, 300) % 300_000 == 0


def test_rollup_defaults_to_300_and_floors_at_10() -> None:
    # 60s exhausts the default project storage quota on a modest estate.
    assert resolve_rollup_seconds() == 300
    assert resolve_rollup_seconds(1) == 10


# --- Data point shape ----------------------------------------------------


def _counter(**over: Any) -> DecisionCounter:
    base = {
        "policy_key": "p1",
        "rule_id": "r1",
        "decision": "allow",
        "reason": "rule",
        "bundle_version": 7,
        "count": 3,
    }
    base.update(over)
    return DecisionCounter(**base)  # type: ignore[arg-type]


def test_data_point_matches_what_gp_data_ingests() -> None:
    (point,) = to_data_points([_counter()], 1_767_225_600_000, source="svc")

    assert point["category"] == "policy_decision"
    assert point["name"] == "gp.policy.decisions"
    assert point["value"] == 3
    assert point["unit"] == "count"
    assert point["tags"]["bundleVersion"] == "7"


def test_absent_bundle_version_is_omitted_not_stringified() -> None:
    # "None" as a tag value would look like a real version in a chart.
    (point,) = to_data_points([_counter(bundle_version=None)], 0, source="s")
    assert "bundleVersion" not in point["tags"]


# --- Transport -----------------------------------------------------------


class Recorder:
    """Stands in for the network, returning a scripted status per call."""

    def __init__(self, statuses: list[int]) -> None:
        self.statuses = statuses
        self.calls: list[Any] = []

    def __call__(self, request: Any, timeout: float) -> int:
        self.calls.append(request)
        index = min(len(self.calls) - 1, len(self.statuses) - 1)
        return self.statuses[index]


def _transport(recorder: Recorder, **over: Any) -> Transport:
    options: dict[str, Any] = {
        "endpoint": "https://abc.ingest.govplane.com",
        "runtime_key": "rt_key",
        "project_id": "proj_1",
        "env": "prod",
        "source": "checkout-api",
        "opener": recorder,
        "sleep": lambda _seconds: None,
    }
    options.update(over)
    return Transport(**options)


def test_posts_to_the_ingest_host_with_project_and_env_in_the_path() -> None:
    recorder = Recorder([202])
    _transport(recorder).send([_counter()], 0)

    assert recorder.calls[0].full_url == (
        "https://abc.ingest.govplane.com/v1/proj_1/prod/metrics"
    )


def test_sends_the_runtime_key_unchanged_from_bundle_polling() -> None:
    recorder = Recorder([202])
    _transport(recorder).send([_counter()], 0)
    assert recorder.calls[0].get_header("Authorization") == "rt_key"


def test_reuses_one_idempotency_key_across_attempts() -> None:
    # A fresh key per attempt would turn every retry into a second write.
    recorder = Recorder([503, 503, 202])
    _transport(recorder).send([_counter()], 0)

    keys = {call.get_header("Idempotency-key") for call in recorder.calls}
    assert len(recorder.calls) == 3
    assert len(keys) == 1


def test_does_not_retry_a_rejected_credential() -> None:
    # A 401 will be a 401 again; repeating it is a retry storm against a key
    # that has been revoked.
    recorder = Recorder([401])
    _transport(recorder).send([_counter()], 0)
    assert len(recorder.calls) == 1


def test_never_raises_when_the_network_fails() -> None:
    errors: list[BaseException] = []

    def explode(request: Any, timeout: float) -> int:
        raise OSError("ECONNREFUSED")

    transport = _transport(Recorder([202]), opener=explode, max_attempts=1,
                           on_error=errors.append)
    transport.send([_counter()], 0)  # must not raise
    assert len(errors) == 1


def test_quota_exhaustion_pauses_and_reports_once() -> None:
    recorder = Recorder([429])
    errors: list[BaseException] = []
    transport = _transport(recorder, on_error=errors.append)

    transport.send([_counter()], 0)
    transport.send([_counter()], 0)
    transport.send([_counter()], 0)

    assert len(recorder.calls) == 1
    assert transport.is_paused() is True
    assert len(errors) == 1
    # The message reaches an operator mid-incident, so it answers "is my app
    # broken?" before anything else.
    assert "evaluation is unaffected" in str(errors[0])


def test_quota_cooloff_expires() -> None:
    import time

    recorder = Recorder([429])
    transport = _transport(recorder)
    transport.send([_counter()], 0)
    assert transport.is_paused(time.time() + QUOTA_COOLOFF_SECONDS + 1) is False


# --- Health --------------------------------------------------------------


def _health(**over: Any) -> HealthMonitor:
    options: dict[str, Any] = {
        "source": "auth-api",
        "get_bundle_state": lambda: {"bundle_version": 3, "loaded_at_ms": 0},
    }
    options.update(over)
    return HealthMonitor(**options)


def test_health_sample_reports_memory_and_uptime() -> None:
    names = {p["name"] for p in _health().sample()}
    assert HEALTH_METRICS["rss"] in names
    assert HEALTH_METRICS["uptime"] in names


def test_health_points_are_categorised_for_separate_retention() -> None:
    # Resource signal exists to fire a threshold and is worthless a week later;
    # decision series are the historical record. Different retention.
    assert all(p["category"] == "resource_consumption" for p in _health().sample())


def test_cpu_is_omitted_on_the_first_sample() -> None:
    # getrusage reports a total since process start. The first sample has
    # nothing to diff against; a zero would read as an idle process.
    names = {p["name"] for p in _health().sample()}
    assert HEALTH_METRICS["cpu"] not in names


def test_cpu_appears_once_there_are_two_samples() -> None:
    clock = {"now": 1_000_000.0}
    monitor = _health(now=lambda: clock["now"])

    monitor.sample()
    clock["now"] += 60_000
    names = {p["name"] for p in monitor.sample()}

    assert HEALTH_METRICS["cpu"] in names


def test_health_never_emits_a_non_finite_value() -> None:
    # gp-data rejects non-finite values and its batches are all-or-nothing, so
    # one NaN discards every other metric in the same request.
    clock = {"now": 1_000_000.0}
    monitor = _health(now=lambda: clock["now"])
    monitor.sample()
    points = monitor.sample()  # same timestamp: elapsed is zero

    assert all(p["value"] == p["value"] for p in points)
    assert HEALTH_METRICS["cpu"] not in {p["name"] for p in points}


def test_health_sample_never_raises() -> None:
    errors: list[BaseException] = []

    def explode() -> dict[str, Any]:
        raise RuntimeError("boom")

    monitor = _health(get_bundle_state=explode, on_error=errors.append)
    assert monitor.sample() == []
    assert len(errors) == 1


def test_health_thread_is_a_daemon() -> None:
    # The equivalent of Node's unref'd timer: a telemetry loop must never be the
    # reason a script or a job fails to exit.
    monitor = _health(interval_seconds=10)
    monitor.start(lambda _points: None)
    thread = next(t for t in threading.enumerate() if t.name == "govplane-health")
    assert thread.daemon is True
    monitor.stop()


# --- The cross-SDK contract ----------------------------------------------


def test_metric_names_match_the_node_sdk() -> None:
    # A Standing Orders clause compiles to a rule naming a specific metric. If
    # the SDKs disagree, the rule fires on one service and silently never fires
    # on the other. These values are copied from the Node SDK's HEALTH_METRICS
    # and changing either without the other is a breaking change for alert
    # rules.
    assert HEALTH_METRICS == {
        "rss": "gp.runtime.memory.rss_bytes",
        "limit_ratio": "gp.runtime.memory.limit_ratio",
        "heap_ratio": "gp.runtime.memory.heap_used_ratio",
        "cpu": "gp.runtime.cpu.percent",
        "lag": "gp.runtime.saturation.lag_ms",
        "bundle_age": "gp.runtime.bundle.age_seconds",
        "uptime": "gp.runtime.uptime_seconds",
    }


@pytest.mark.parametrize("name", ["heap_ratio", "lag"])
def test_names_this_runtime_cannot_emit_are_still_declared(name: str) -> None:
    """Python declares every name but emits a subset, on purpose.

    There is no V8 heap to measure, and a synchronous application has no event
    loop to measure lag on. The names stay in the table so the contract is one
    shared vocabulary rather than two overlapping ones -- but an alert rule
    written against either of these will never fire on a Python service, and
    that is a documented gap rather than a silent one.
    """
    assert name in HEALTH_METRICS
    assert HEALTH_METRICS[name] not in {p["name"] for p in _health().sample()}

"""Wires the aggregator to the transport and owns the flush timer.

The only stateful piece of the module, and it exists mostly to hold the
invariants that keep telemetry from becoming the host application's problem:
bounded work, a daemon thread, and no path by which an exception can reach
``evaluate()``.
"""

from __future__ import annotations

import os
import socket
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from .aggregator import (
    DEFAULT_MAX_SERIES,
    DecisionAggregator,
    bucket_start,
    resolve_rollup_seconds,
)
from .custom import CustomAggregator
from .health import HealthMonitor
from .ingestion import ResolvedIngestion, disabled_category_message, resolve_ingestion
from .records import RecordBuffer
from .transport import Transport, to_data_points


def resolve_instance_id() -> str | None:
    """Identifies this process within a fleet.

    Fleet-aware alert conditions need it: without an instance dimension, twenty
    replicas pool into one series, ``max`` means "the worst instance in the
    window", and an automated action can be tripped by a single sick pod.

    In Kubernetes ``HOSTNAME`` is the pod name, which churns on redeploy -- that
    is correct rather than unfortunate, since a replaced pod genuinely is a
    different instance.
    """
    for name in ("GOVPLANE_INSTANCE_ID", "HOSTNAME"):
        value = os.environ.get(name)
        if value and value.strip():
            return value.strip()
    try:
        host = socket.gethostname()
    except OSError:
        # Some sandboxes refuse it. Better to omit the tag than to invent one.
        return None
    return host.strip() or None


@dataclass
class ObserveConfig:
    """User-facing configuration for :func:`create_remote_client`."""

    #: e.g. ``https://<tenantId>.ingest.govplane.com``
    endpoint: str
    #: The master switch for data ingestion. Required, and deliberately so.
    #:
    #: ``True`` honours the categories exactly as written, each **off** until
    #: named. ``False`` sends nothing whatever else is set, and no thread starts.
    #:
    #: Configuring an ingest endpoint is not the same as consenting to be billed
    #: for what goes to it, so there is no default: the type system asks the
    #: question at the one moment somebody can answer it. See
    #: :mod:`govplane_sdk.observe.ingestion`.
    enabled: bool
    #: Names this service in the series. Defaults to the project id.
    source: str | None = None
    #: Stable per process. Defaults to the pod name or hostname.
    instance_id: str | None = None
    #: Seconds per rollup bucket. Defaults to 300.
    rollup_seconds: int | None = None
    #: Ceiling on distinct decision series held in memory.
    max_series: int = DEFAULT_MAX_SERIES
    #: Tag decision counters with the instance that produced them.
    #:
    #: Off by default, and that default is the important part. Health metrics
    #: are inherently per-instance -- each process has its own memory -- but
    #: decision counts are usually wanted as a fleet total, and adding the
    #: instance tag multiplies stored series by the size of the fleet. Instance
    #: count, not metric count, is the dominant term in storage cost.
    per_instance: bool = False
    #: Aggregated counts of what your policies decided.
    ingest_decision_tracing: bool | None = None
    #: Process resource and runtime health.
    #:
    #: The expensive one. These are per-instance by nature -- each process has
    #: its own memory -- so the cost scales with replica count rather than with
    #: metric count.
    ingest_performance_metrics: bool | None = None
    #: Whatever the application reports itself: ``event``, ``metric``, ``record``.
    ingest_custom_metrics: bool | None = None
    #: Sampling interval for ``ingest_performance_metrics``. Defaults to 60s.
    health_interval_seconds: int | None = None
    #: Receives every telemetry failure. Telemetry never raises at the caller.
    on_error: Callable[[BaseException], None] | None = None
    #: Injected in tests.
    transport_factory: Callable[..., Transport] | None = field(default=None, repr=False)
    auto_flush: bool = True


class Observer:
    """Records decisions, ships them on an interval, and never gets in the way."""

    def __init__(
        self,
        config: ObserveConfig,
        *,
        project_id: str,
        env: str,
        runtime_key: str,
        get_bundle_version: Callable[[], int | None],
        get_bundle_state: Callable[[], dict[str, Any] | None],
    ) -> None:
        self._config = config
        self._on_error = config.on_error
        self._rollup_seconds = resolve_rollup_seconds(config.rollup_seconds)
        self._get_bundle_version = get_bundle_version

        instance_id = config.instance_id or resolve_instance_id()
        source = config.source or project_id

        self._aggregator = DecisionAggregator(
            max_series=config.max_series, on_error=self._on_error
        )
        #: Custom application metrics, recorded by the application itself.
        self.custom = CustomAggregator(self._on_error)
        #: Correlated occurrences, kept whole rather than aggregated.
        self.records = RecordBuffer(self._on_error)
        self._source = source

        factory = config.transport_factory or Transport
        self._transport = factory(
            endpoint=config.endpoint,
            runtime_key=runtime_key,
            project_id=project_id,
            env=env,
            source=source,
            # Decision counters carry the instance tag only on request; health
            # metrics below always do, because they describe one process.
            instance_id=instance_id if config.per_instance else None,
            on_error=self._on_error,
        )
        self._instance_id = instance_id if config.per_instance else None

        self.ingestion: ResolvedIngestion = resolve_ingestion(
            enabled=config.enabled,
            ingest_decision_tracing=config.ingest_decision_tracing,
            ingest_performance_metrics=config.ingest_performance_metrics,
            ingest_custom_metrics=config.ingest_custom_metrics,
            health_interval_seconds=config.health_interval_seconds,
        )

        # Said once per method, not once per call. ``event`` and ``metric`` are
        # designed to be called at request rate, and a warning on each would
        # turn a configuration mistake into a log flood -- a worse problem than
        # the one it reports.
        self._warned: set[str] = set()

        self._health: HealthMonitor | None = None
        if self.ingestion.performance:
            self._health = HealthMonitor(
                source=source,
                get_bundle_state=get_bundle_state,
                interval_seconds=self.ingestion.performance_interval_seconds,
                instance_id=instance_id,
                on_error=self._on_error,
            )

        self._bucket = bucket_start(time.time() * 1000, self._rollup_seconds)
        self._closed = False
        self._flush_lock = threading.Lock()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

        if config.auto_flush:
            self._start()

    # --- Recording -------------------------------------------------------

    def record_decision(self, decision: Any) -> None:
        """The engine's ``on_decision`` hook.

        Named apart from the public :meth:`record`, which keeps a correlated
        occurrence. They are different things: this one aggregates and is called
        on every evaluation; that one stores a whole entry and is called rarely.
        """
        if self._closed or not self.ingestion.decisions:
            return
        self._aggregator.record(decision, self._version())

    def _version(self) -> int | None:
        try:
            return self._get_bundle_version()
        except BaseException:  # reading state must not fail evaluation
            return None

    # --- Shipping --------------------------------------------------------

    def flush(self) -> None:
        """Closes the current bucket and ships it."""
        # Serialised: two overlapping flushes would interleave batches from
        # different buckets and make the idempotency keys meaningless.
        with self._flush_lock:
            bucket = self._bucket
            self._bucket = bucket_start(time.time() * 1000, self._rollup_seconds)
            counters = self._aggregator.drain()

        log_records = self.records.drain()
        # A separate endpoint, so a separate request. Sent first: if the metric
        # batch is what exhausts the quota, the records that explain it have
        # already landed.
        if log_records:
            self._transport.send_logs(log_records)

        custom_points = self.custom.drain(bucket, self._source)

        if counters or custom_points:
            # One request where possible: decision counters and custom metrics
            # share a bucket boundary, so splitting them would double the round
            # trips and the idempotency keys for no benefit.
            points = [
                *to_data_points(
                    counters,
                    bucket,
                    source=self._source,
                    instance_id=self._instance_id,
                ),
                *custom_points,
            ]
            self._transport.send_points(points)

    def _start(self) -> None:
        def loop() -> None:
            while not self._stop.wait(self._rollup_seconds):
                try:
                    self.flush()
                except BaseException as exc:
                    if self._on_error is not None:
                        self._on_error(exc)

        # A daemon thread, the equivalent of Node's unref'd timer: a telemetry
        # loop must never be the reason a script or a job fails to exit.
        self._thread = threading.Thread(target=loop, name="govplane-observe", daemon=True)
        self._thread.start()

        if self._health is not None:
            # Health samples ship on their own cadence rather than waiting for
            # the decision rollup: memory pressure is worth knowing about sooner
            # than a five-minute decision bucket would tell you.
            self._health.start(self._transport.send_points)

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        self._stop.set()
        self._thread = None
        if self._health is not None:
            self._health.stop()
        self.flush()

    # --- Diagnostics -----------------------------------------------------

    def _warn_disabled(self, method: str) -> bool:
        """Reports one disabled-category call. Returns True when it was disabled.

        A no-op rather than a raise. An application that calls ``event()``
        without enabling custom metrics has made a configuration mistake, not a
        fatal one, and telemetry configuration may never be the reason a request
        handler fails.
        """
        if self.ingestion.custom:
            return False
        if method not in self._warned:
            self._warned.add(method)
            if self._on_error is not None:
                self._on_error(RuntimeError(disabled_category_message(method)))
        return True

    def event(self, name: str, **options: Any) -> None:
        """Counts something that happened. Summed over the rollup interval."""
        if self._warn_disabled("event"):
            return
        self.custom.event(name, **options)

    def metric(self, name: str, value: float, **options: Any) -> None:
        """Records a measurement. Reduced over the rollup interval."""
        if self._warn_disabled("metric"):
            return
        self.custom.metric(name, value, **options)

    def record(self, message: str, **options: Any) -> None:
        """Keeps one whole record, correlated to a decision.

        Unlike :meth:`event` and :meth:`metric` this does **not** aggregate: one
        call is one stored record. Use it for the small number of outcomes you
        need to drill into, not at request rate.
        """
        if self._warn_disabled("record"):
            return

        from datetime import UTC, datetime

        now = datetime.now(UTC)
        timestamp = (
            f"{now.strftime('%Y-%m-%dT%H:%M:%S')}.{now.microsecond // 1000:03d}Z"
        )
        self.records.record(
            message, source=self._source, timestamp=timestamp, **options
        )

    def pending(self) -> int:
        return self._aggregator.size() + self.custom.size() + self.records.size()

    def sample_health(self) -> list[dict[str, Any]]:
        return self._health.sample() if self._health is not None else []

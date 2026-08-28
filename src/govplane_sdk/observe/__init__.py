"""Govplane observability -- optional, opt-in, and inert until configured.

Imported as a submodule so that nothing here reaches an application that does
not ask for it::

    from govplane_sdk.observe import DecisionAggregator

The module ships inside the SDK rather than as a separate distribution, so the
package boundary is no longer what keeps Cloud code out of a local deployment.
Two things stand in for it:

* nothing under ``govplane_sdk`` outside ``observe`` imports it at module
  scope -- ``create_remote_client`` imports it inside the branch that needs it,
  so ``import govplane_sdk`` never pulls it in;
* it reaches back into the SDK for nothing at all, so it cannot drag the engine
  into its own graph.

The first is the easy one to lose. It is worth a test rather than a convention.
"""

from __future__ import annotations

from .aggregator import (
    DEFAULT_MAX_SERIES,
    DEFAULT_ROLLUP_SECONDS,
    NONE,
    OVERFLOW_KEY,
    DecisionAggregator,
    DecisionCounter,
    bucket_start,
    resolve_rollup_seconds,
)
from .custom import (
    CUSTOM_LIMITS,
    CustomAggregator,
    CustomCategory,
    MetricAggregation,
)
from .health import (
    HEALTH_METRICS,
    HealthMonitor,
    read_container_memory_limit,
)
from .ingestion import (
    ResolvedIngestion,
    disabled_category_message,
    resolve_ingestion,
)
from .observer import ObserveConfig, Observer, resolve_instance_id
from .records import RECORD_LIMITS, RecordBuffer, RecordLevel
from .transport import (
    DECISION_METRIC,
    MAX_LOGS_PER_BATCH,
    MAX_POINTS_PER_BATCH,
    QUOTA_COOLOFF_SECONDS,
    Transport,
    to_data_points,
)

__all__ = [
    "CUSTOM_LIMITS",
    "DECISION_METRIC",
    "DEFAULT_MAX_SERIES",
    "DEFAULT_ROLLUP_SECONDS",
    "HEALTH_METRICS",
    "MAX_LOGS_PER_BATCH",
    "MAX_POINTS_PER_BATCH",
    "NONE",
    "OVERFLOW_KEY",
    "QUOTA_COOLOFF_SECONDS",
    "RECORD_LIMITS",
    "CustomAggregator",
    "CustomCategory",
    "DecisionAggregator",
    "DecisionCounter",
    "HealthMonitor",
    "MetricAggregation",
    "ObserveConfig",
    "Observer",
    "RecordBuffer",
    "RecordLevel",
    "ResolvedIngestion",
    "Transport",
    "bucket_start",
    "disabled_category_message",
    "read_container_memory_limit",
    "resolve_ingestion",
    "resolve_instance_id",
    "resolve_rollup_seconds",
    "to_data_points",
]

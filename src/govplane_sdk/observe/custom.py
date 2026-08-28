"""Custom application metrics.

Decision telemetry says what your policies decided. This says whether they were
right. "Rule X denied 12% of checkouts" is a curiosity on its own; "...and
payment failures tripled" is a reason to act, and it is the signal an automated
rule can be trusted with.

Two shapes, because counting a thing and measuring a thing aggregate
differently::

    event("payment.failed")          how many times it happened  -> summed
    metric("queue_depth", 128)       what the level was          -> reduced

Both are aggregated in-process for the same reason decisions are: one call per
request shipped individually would exhaust a project's storage quota in
minutes. The SDK reduces within a bucket; gp-data's alert rules reduce across
buckets.
"""

from __future__ import annotations

import threading
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any, Literal

#: Categories gp-data accepts. Choosing one scopes the alert rules that can
#: match the series, so ``error_rate`` for a failure count is worth the keystroke
#: over the ``custom`` default.
CustomCategory = Literal[
    "custom",
    "error_rate",
    "http_error_rate",
    "request_latency",
    "resource_consumption",
    "security",
    "cost",
]

#: How repeated measurements in one bucket reduce to a single point.
MetricAggregation = Literal["last", "avg", "min", "max", "sum"]

#: Client-side limits, deliberately tighter than gp-data's.
#:
#: gp-data validates a batch **all-or-nothing**: one point with 21 tags rejects
#: every other point in the same request, including decision counters that have
#: nothing to do with it. So a bad custom metric is dropped here, with a report,
#: rather than sent and allowed to poison the flush.
CUSTOM_LIMITS = {
    "max_name_length": 200,
    "max_tag_count": 10,
    "max_tag_key_length": 60,
    "max_tag_value_length": 200,
    "max_series": 500,
}


@dataclass
class _Bucket:
    name: str
    category: str
    unit: str
    tags: dict[str, str]
    aggregation: str
    value: float
    samples: int


class CustomAggregator:
    """Counts and measures application-defined series. Never raises."""

    def __init__(self, on_error: Callable[[BaseException], None] | None = None) -> None:
        self._on_error = on_error
        self._buckets: dict[tuple[Any, ...], _Bucket] = {}
        self._dropped = 0
        self._lock = threading.Lock()

    def event(
        self,
        name: str,
        *,
        value: float = 1,
        tags: dict[str, Any] | None = None,
        category: str = "custom",
    ) -> None:
        """Counts something that happened. Summed over the interval."""
        self._upsert(name, value, category=category, unit="count", tags=tags,
                     aggregation="count")

    def metric(
        self,
        name: str,
        value: float,
        *,
        tags: dict[str, Any] | None = None,
        category: str = "custom",
        unit: str = "none",
        aggregation: str = "last",
    ) -> None:
        """Records a measurement. Reduced over the interval."""
        self._upsert(name, value, category=category, unit=unit, tags=tags,
                     aggregation=aggregation)

    def _upsert(
        self,
        name: str,
        value: float,
        *,
        category: str,
        unit: str,
        tags: dict[str, Any] | None,
        aggregation: str,
    ) -> None:
        try:
            if not isinstance(name, str) or not name.strip():
                self._reject("a metric name must be a non-empty string")
                return
            if len(name) > CUSTOM_LIMITS["max_name_length"]:
                self._reject(
                    f"metric name '{name[:40]}...' exceeds "
                    f"{CUSTOM_LIMITS['max_name_length']} characters"
                )
                return
            # bool is an int subclass, and a boolean measurement is nearly always
            # a mistake rather than an intent.
            if isinstance(value, bool) or not isinstance(value, int | float):
                self._reject(f"value for '{name}' must be a number")
                return
            if value != value or value in (float("inf"), float("-inf")):
                # gp-data rejects non-finite values, and its batch is
                # all-or-nothing.
                self._reject(f"value for '{name}' must be finite")
                return

            normalised = self._normalise_tags(name, tags)
            if normalised is None:
                return

            key = (name, category, tuple(sorted(normalised.items())))

            with self._lock:
                existing = self._buckets.get(key)
                if existing is not None:
                    existing.value = _reduce(existing, float(value))
                    existing.samples += 1
                    return

                if len(self._buckets) >= CUSTOM_LIMITS["max_series"]:
                    # Refused rather than folded: unlike decision series, these
                    # names are chosen by the application, so an unbounded set is
                    # a bug in the caller and folding would hide it.
                    self._reject(
                        f"custom series limit of {CUSTOM_LIMITS['max_series']} reached; "
                        f"'{name}' was dropped. Check for a high-cardinality tag value."
                    )
                    return

                self._buckets[key] = _Bucket(
                    name=name,
                    category=category,
                    unit=unit,
                    tags=normalised,
                    aggregation=aggregation,
                    value=float(value),
                    samples=1,
                )
        except BaseException as exc:  # must not reach the caller
            if self._on_error is not None:
                self._on_error(exc)

    def _normalise_tags(self, name: str, tags: dict[str, Any] | None) -> dict[str, str] | None:
        if tags is None:
            return {}

        if len(tags) > CUSTOM_LIMITS["max_tag_count"]:
            self._reject(
                f"'{name}' has {len(tags)} tags; the limit is "
                f"{CUSTOM_LIMITS['max_tag_count']}. Tags are for low-cardinality "
                "dimensions, not for request detail."
            )
            return None

        out: dict[str, str] = {}
        for key, raw in tags.items():
            if len(str(key)) > CUSTOM_LIMITS["max_tag_key_length"]:
                self._reject(f"tag key '{str(key)[:30]}...' on '{name}' is too long")
                return None
            value = str(raw)
            if len(value) > CUSTOM_LIMITS["max_tag_value_length"]:
                self._reject(
                    f"tag '{key}' on '{name}' exceeds "
                    f"{CUSTOM_LIMITS['max_tag_value_length']} characters. A value that "
                    "long is usually request data, which must not be sent as a tag."
                )
                return None
            out[str(key)] = value
        return out

    def _reject(self, message: str) -> None:
        self._dropped += 1
        if self._on_error is not None:
            self._on_error(ValueError(f"Govplane: {message}"))

    def drain(self, bucket_start_ms: int, source: str) -> list[dict[str, Any]]:
        """Returns the bucket's points and empties it."""
        from .health import _iso

        timestamp = _iso(bucket_start_ms)

        with self._lock:
            buckets = list(self._buckets.values())
            self._buckets.clear()

        return [
            {
                "source": source,
                "category": bucket.category,
                "name": bucket.name,
                "value": (
                    bucket.value / bucket.samples
                    if bucket.aggregation == "avg"
                    else bucket.value
                ),
                "unit": bucket.unit,
                "tags": bucket.tags,
                "timestamp": timestamp,
            }
            for bucket in buckets
        ]

    def size(self) -> int:
        with self._lock:
            return len(self._buckets)

    def dropped_count(self) -> int:
        return self._dropped


def _reduce(bucket: _Bucket, nxt: float) -> float:
    if bucket.aggregation in ("count", "sum", "avg"):
        return bucket.value + nxt
    if bucket.aggregation == "min":
        return min(bucket.value, nxt)
    if bucket.aggregation == "max":
        return max(bucket.value, nxt)
    return nxt

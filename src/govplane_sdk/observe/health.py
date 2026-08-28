"""Process resource and runtime health sampling.

Enabled with ``ingest_performance_metrics=True`` and nothing else. Reading a container
memory limit, diffing a cumulative CPU counter and measuring uptime are the
same work in every application, so they belong here rather than in everyone's
codebase.

The metric names are a cross-SDK contract, not an implementation detail. A
Standing Orders clause compiles to a rule naming a specific metric; if the Node
and Python SDKs disagree on a name, the compiled rule fires on one service and
silently never fires on the other. These names are copied from the Node SDK's
``HEALTH_METRICS`` and must not drift from it.
"""

from __future__ import annotations

import os
import resource
import sys
import threading
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

#: Cross-SDK metric names. Changing one is a breaking change for alert rules.
HEALTH_METRICS = {
    "rss": "gp.runtime.memory.rss_bytes",
    "limit_ratio": "gp.runtime.memory.limit_ratio",
    "heap_ratio": "gp.runtime.memory.heap_used_ratio",
    "cpu": "gp.runtime.cpu.percent",
    "lag": "gp.runtime.saturation.lag_ms",
    "bundle_age": "gp.runtime.bundle.age_seconds",
    "uptime": "gp.runtime.uptime_seconds",
}

DEFAULT_INTERVAL_SECONDS = 60

_CGROUP_PATHS = (
    "/sys/fs/cgroup/memory.max",  # cgroup v2
    "/sys/fs/cgroup/memory/memory.limit_in_bytes",  # cgroup v1
)


def read_container_memory_limit() -> int | None:
    """The container memory limit, or ``None`` outside a limited cgroup.

    Total system memory is deliberately not used as a fallback: in a container
    it reports the *host's* memory, which would make ``limit_ratio``
    meaningless in exactly the deployment where the metric matters most. Where
    the real limit cannot be determined the metric is omitted rather than
    computed against a wrong denominator -- a missing series is obvious, a
    confidently wrong one is not.
    """
    for path in _CGROUP_PATHS:
        try:
            raw = Path(path).read_text(encoding="utf-8").strip()
        except OSError:
            continue  # Not Linux, or no cgroup mounted.

        if raw == "max":
            return None  # cgroup v2's "no limit"
        try:
            value = int(raw)
        except ValueError:
            continue
        # v1 reports a sentinel near 2**63 when unlimited.
        if 0 < value < 2**62:
            return value
    return None


def _rss_bytes() -> int | None:
    """Resident set size, normalised to bytes.

    ``ru_maxrss`` is kilobytes on Linux and bytes on macOS. The SDK normalises;
    a user should never meet that difference.
    """
    try:
        raw = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    except (OSError, ValueError):
        return None
    return int(raw) if sys.platform == "darwin" else int(raw) * 1024


class HealthMonitor:
    """Samples process health on a background daemon thread."""

    def __init__(
        self,
        *,
        source: str,
        get_bundle_state: Callable[[], dict[str, Any] | None],
        interval_seconds: int | None = None,
        instance_id: str | None = None,
        on_error: Callable[[BaseException], None] | None = None,
        now: Callable[[], float] | None = None,
    ) -> None:
        self._source = source
        self._get_bundle_state = get_bundle_state
        self._interval = max(10, interval_seconds or DEFAULT_INTERVAL_SECONDS)
        self._instance_id = instance_id
        self._on_error = on_error
        self._now = now or (lambda: time.time() * 1000)

        self._memory_limit = read_container_memory_limit()
        self._last_cpu: float | None = None
        self._last_cpu_at: float | None = None
        self._started_at = self._now()

        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def _point(self, name: str, value: float, unit: str, timestamp: str) -> dict[str, Any]:
        tags = {"instanceId": self._instance_id} if self._instance_id else {}
        return {
            "source": self._source,
            "category": "resource_consumption",
            "name": name,
            "value": value,
            "unit": unit,
            "tags": tags,
            "timestamp": timestamp,
        }

    def sample(self) -> list[dict[str, Any]]:
        """Builds one sample. Returns ``[]`` when nothing can be measured."""
        try:
            at = self._now()
            timestamp = _iso(at)
            points: list[dict[str, Any]] = []

            rss = _rss_bytes()
            if rss is not None:
                points.append(self._point(HEALTH_METRICS["rss"], rss, "bytes", timestamp))
                if self._memory_limit:
                    points.append(
                        self._point(
                            HEALTH_METRICS["limit_ratio"],
                            rss / self._memory_limit,
                            "ratio",
                            timestamp,
                        )
                    )

            # Cumulative since process start, so it is only meaningful as a
            # delta. The first sample has nothing to diff against and is skipped
            # rather than reported as zero -- and never as NaN, which gp-data
            # rejects and which would take the whole all-or-nothing batch with
            # it.
            cpu_seconds = _process_cpu_seconds()
            if cpu_seconds is not None:
                if self._last_cpu is not None and self._last_cpu_at is not None:
                    elapsed_ms = at - self._last_cpu_at
                    if elapsed_ms > 0:
                        cores = max(1, os.cpu_count() or 1)
                        used_ms = (cpu_seconds - self._last_cpu) * 1000
                        percent = (used_ms / elapsed_ms) * (100 / cores)
                        if _finite(percent):
                            points.append(
                                self._point(HEALTH_METRICS["cpu"], percent, "percent", timestamp)
                            )
                self._last_cpu = cpu_seconds
                self._last_cpu_at = at

            points.append(
                self._point(
                    HEALTH_METRICS["uptime"], (at - self._started_at) / 1000, "seconds", timestamp
                )
            )

            state = self._get_bundle_state()
            if state and state.get("loaded_at_ms") is not None:
                age = max(0.0, (at - float(state["loaded_at_ms"])) / 1000)
                points.append(
                    self._point(HEALTH_METRICS["bundle_age"], age, "seconds", timestamp)
                )

            return points
        except BaseException as exc:  # must not reach the caller
            if self._on_error is not None:
                self._on_error(exc)
            return []

    def start(self, on_sample: Callable[[list[dict[str, Any]]], None]) -> None:
        if self._thread is not None:
            return

        def loop() -> None:
            # `wait` rather than `sleep`, so `stop()` is immediate rather than
            # taking up to a full interval.
            while not self._stop.wait(self._interval):
                points = self.sample()
                if points:
                    on_sample(points)

        # A daemon thread. The equivalent of Node's unref'd timer: a telemetry
        # loop must never be the reason a script or a job fails to exit.
        self._thread = threading.Thread(
            target=loop, name="govplane-health", daemon=True
        )
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        self._thread = None


def _process_cpu_seconds() -> float | None:
    try:
        usage = resource.getrusage(resource.RUSAGE_SELF)
    except (OSError, ValueError):
        return None
    return float(usage.ru_utime + usage.ru_stime)


def _finite(value: float) -> bool:
    return value == value and value not in (float("inf"), float("-inf"))


def _iso(ms: float) -> str:
    from datetime import UTC, datetime

    moment = datetime.fromtimestamp(ms / 1000, tz=UTC)
    return f"{moment.strftime('%Y-%m-%dT%H:%M:%S')}.{moment.microsecond // 1000:03d}Z"

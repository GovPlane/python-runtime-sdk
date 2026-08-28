"""Ships rolled-up counters to Govplane Cloud.

Everything here is subordinate to one rule: the host application must not be
able to tell that it is running. No exception escapes, no thread outlives the
process, no buffer grows without bound, and nothing blocks a decision.

Uses ``urllib`` from the standard library rather than ``requests`` or
``httpx``: the SDK has exactly one runtime dependency and it is load-bearing
for signature verification. Telemetry is not a good enough reason to add a
second.
"""

from __future__ import annotations

import json
import random
import time
import urllib.error
import urllib.request
from collections.abc import Callable, Sequence
from typing import Any

from .aggregator import DecisionCounter

#: gp-data accepts at most this many data points per request.
MAX_POINTS_PER_BATCH = 500

#: Log entries carry more per record, so gp-data caps their batch lower.
MAX_LOGS_PER_BATCH = 100

DEFAULT_TIMEOUT_SECONDS = 5.0
DEFAULT_MAX_ATTEMPTS = 3
_BACKOFF_BASE_SECONDS = 0.5
_BACKOFF_MAX_SECONDS = 8.0

#: How long to stop trying after the server says the project is out of quota.
#:
#: Retrying into a full quota cannot succeed, and doing it on every rollup turns
#: one problem into a second one. The condition is reported once and the
#: transport goes quiet until the window elapses.
QUOTA_COOLOFF_SECONDS = 15 * 60

#: The metric every decision counter is reported under.
DECISION_METRIC = "gp.policy.decisions"

_QUOTA_MESSAGE = (
    "Govplane observability quota exhausted; telemetry paused for 15 minutes. "
    "Policy evaluation is unaffected."
)


def to_data_points(
    counters: Sequence[DecisionCounter],
    bucket_start_ms: int,
    *,
    source: str,
    instance_id: str | None = None,
) -> list[dict[str, Any]]:
    from .health import _iso  # local import keeps the module graph acyclic

    timestamp = _iso(bucket_start_ms)
    points: list[dict[str, Any]] = []

    for counter in counters:
        tags: dict[str, str] = {
            "policyKey": counter.policy_key,
            "ruleId": counter.rule_id,
            "decision": counter.decision,
            "reason": counter.reason,
        }
        # Omitted rather than sent as "None": a literal string would create a
        # series that looks like a real bundle version.
        if counter.bundle_version is not None:
            tags["bundleVersion"] = str(counter.bundle_version)
        if instance_id:
            tags["instanceId"] = instance_id

        points.append(
            {
                "source": source,
                "category": "policy_decision",
                "name": DECISION_METRIC,
                "value": counter.count,
                "unit": "count",
                "tags": tags,
                "timestamp": timestamp,
            }
        )

    return points


class Transport:
    """Batches, retries and gives up. Never raises at the caller."""

    def __init__(
        self,
        *,
        endpoint: str,
        runtime_key: str,
        project_id: str,
        env: str,
        source: str,
        instance_id: str | None = None,
        timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS,
        max_attempts: int = DEFAULT_MAX_ATTEMPTS,
        on_error: Callable[[BaseException], None] | None = None,
        opener: Callable[[urllib.request.Request, float], int] | None = None,
        sleep: Callable[[float], None] | None = None,
    ) -> None:
        scope = f"{endpoint.rstrip('/')}/v1/{project_id}/{env}"
        self._url = f"{scope}/metrics"
        self._logs_url = f"{scope}/logs"
        self._runtime_key = runtime_key
        self._env = env
        self._source = source
        self._instance_id = instance_id
        self._timeout = timeout_seconds
        self._max_attempts = max(1, max_attempts)
        self._on_error = on_error
        self._opener = opener or _default_opener
        self._sleep = sleep or time.sleep

        self._paused_until = 0.0
        self._quota_reported = False
        self._key_counter = 0

    def is_paused(self, now: float | None = None) -> bool:
        return (now if now is not None else time.time()) < self._paused_until

    def send(self, counters: Sequence[DecisionCounter], bucket_start_ms: int) -> None:
        if not counters:
            return
        self.send_points(
            to_data_points(
                counters,
                bucket_start_ms,
                source=self._source,
                instance_id=self._instance_id,
            )
        )

    def send_points(self, points: Sequence[dict[str, Any]]) -> None:
        """Ships already-built points.

        Health samples are gauges rather than counters, so they arrive here
        already shaped. Sharing the batching, retry and quota cool-off matters
        more than the shape they arrived in: a paused transport must stay paused
        for every kind of telemetry, not only the one that hit the limit.
        """
        if not points or self.is_paused():
            return

        try:
            for start in range(0, len(points), MAX_POINTS_PER_BATCH):
                batch = points[start : start + MAX_POINTS_PER_BATCH]
                self._send_batch(
                    json.dumps({"env": self._env, "points": list(batch)}).encode("utf-8"),
                    self._url,
                )
        except BaseException as exc:  # telemetry never raises
            if self._on_error is not None:
                self._on_error(exc)

    def send_logs(self, records: Sequence[dict[str, Any]]) -> None:
        """Ships correlated occurrences to the log path.

        A separate endpoint and a separate batch ceiling, but the same cool-off:
        a project out of quota is out of quota for every kind of telemetry.
        """
        if not records or self.is_paused():
            return

        try:
            for start in range(0, len(records), MAX_LOGS_PER_BATCH):
                batch = records[start : start + MAX_LOGS_PER_BATCH]
                self._send_batch(
                    json.dumps({"env": self._env, "entries": list(batch)}).encode("utf-8"),
                    self._logs_url,
                )
        except BaseException as exc:  # telemetry never raises
            if self._on_error is not None:
                self._on_error(exc)

    def _next_key(self) -> str:
        self._key_counter += 1
        suffix = f"{random.getrandbits(32):08x}"  # not a security decision
        return f"gp-{int(time.time() * 1000):x}-{self._key_counter:x}-{suffix}"

    def _send_batch(self, body: bytes, target: str) -> None:
        # One key per batch, reused across attempts: that is what makes a retry
        # after a timeout a replay rather than a double count.
        key = self._next_key()

        for attempt in range(self._max_attempts):
            if self.is_paused():
                return

            outcome = self._post_once(
                body, key, target, is_last=attempt == self._max_attempts - 1
            )
            if outcome in ("ok", "stop"):
                return
            if attempt < self._max_attempts - 1:
                self._sleep(_backoff_seconds(attempt))

    def _post_once(self, body: bytes, key: str, target: str, *, is_last: bool) -> str:
        request = urllib.request.Request(  # fixed https endpoint
            target,
            data=body,
            method="POST",
            headers={
                "content-type": "application/json",
                # `env` is sent even though the edge pins it from the runtime
                # key. A mismatch is then a loud 403 at the first batch rather
                # than telemetry filed silently under an environment nobody is
                # looking at.
                "authorization": self._runtime_key,
                "idempotency-key": key,
            },
        )

        try:
            status = self._opener(request, self._timeout)
        except BaseException as exc:  # network faults are expected
            if is_last and self._on_error is not None:
                self._on_error(exc)
            return "retry"

        if 200 <= status < 300:
            return "ok"

        if status == 429:
            self._paused_until = time.time() + QUOTA_COOLOFF_SECONDS
            if not self._quota_reported:
                self._quota_reported = True
                if self._on_error is not None:
                    self._on_error(RuntimeError(_QUOTA_MESSAGE))
            return "stop"

        # A rejected credential or a malformed batch will be rejected again
        # identically; only the server's own faults are worth repeating.
        if 400 <= status < 500:
            return "stop"
        return "retry"


def _backoff_seconds(attempt: int) -> float:
    base = min(_BACKOFF_BASE_SECONDS * (2**attempt), _BACKOFF_MAX_SECONDS)
    # Jitter, so a fleet that started together does not retry together.
    return float(base / 2 + random.random() * (base / 2))  # not a security decision


def _default_opener(request: urllib.request.Request, timeout: float) -> int:
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return int(response.status)
    except urllib.error.HTTPError as exc:
        # An HTTP error status is a response, not a transport failure; the
        # caller decides whether it is worth retrying.
        return int(exc.code)

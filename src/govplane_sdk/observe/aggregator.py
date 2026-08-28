"""In-process rollup of policy decisions.

**Why this exists rather than a trace sink.** The obvious seam looks like
``on_decision_trace``, but it cannot answer "how many decisions did this rule
make". Two reasons, both silent if missed:

* ``evaluate()`` never emits a trace at all. Only ``evaluate_with_trace()``
  does, and most applications call the former.
* Even ``evaluate_with_trace()`` samples: the default level is ``sampled`` at
  1%, under a per-minute budget.

Telemetry built on that stream would under-count by orders of magnitude while
looking perfectly healthy. So decisions are counted here, on the evaluation
path, unsampled -- and the trace stream keeps its proper job of carrying a
small number of full exemplars.
"""

from __future__ import annotations

import math
import threading
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

DEFAULT_ROLLUP_SECONDS = 300
DEFAULT_MAX_SERIES = 1000

#: Stands in for every series past the ceiling.
#:
#: Folding rather than dropping keeps the totals honest: the count is still
#: right even when the breakdown is not, and ``overflowed`` says so.
OVERFLOW_KEY = "__overflow__"

#: Used when a decision carries no policy or rule -- a ``default`` outcome.
NONE = "-"


@dataclass(frozen=True)
class DecisionCounter:
    policy_key: str
    rule_id: str
    decision: str
    reason: str
    bundle_version: int | None
    count: int


class DecisionAggregator:
    """Counts decisions by series, with a hard ceiling on distinct series.

    Unlike the Node implementation this is lock-guarded. A Python application
    typically serves requests on many threads, and two of them incrementing the
    same counter without a lock would lose counts silently -- the failure this
    module exists to avoid.
    """

    def __init__(
        self,
        *,
        max_series: int = DEFAULT_MAX_SERIES,
        on_error: Callable[[BaseException], None] | None = None,
    ) -> None:
        self._max_series = max_series
        self._on_error = on_error
        self._buckets: dict[tuple[Any, ...], int] = {}
        self._overflow = False
        self._lock = threading.Lock()

    def record(self, decision: Any, bundle_version: int | None) -> None:
        """Records one decision. Never raises: this runs inside ``evaluate()``."""
        try:
            key = (
                getattr(decision, "policy_key", None) or NONE,
                getattr(decision, "rule_id", None) or NONE,
                _decision_name(decision),
                _reason_name(decision),
                bundle_version,
            )

            with self._lock:
                if key in self._buckets:
                    self._buckets[key] += 1
                    return

                if len(self._buckets) >= self._max_series:
                    self._overflow = True
                    folded = (
                        OVERFLOW_KEY,
                        OVERFLOW_KEY,
                        _decision_name(decision),
                        "overflow",
                        bundle_version,
                    )
                    self._buckets[folded] = self._buckets.get(folded, 0) + 1
                    return

                self._buckets[key] = 1
        except BaseException as exc:  # must not reach the caller
            if self._on_error is not None:
                self._on_error(exc)

    def drain(self) -> list[DecisionCounter]:
        """Returns the current counters and empties the buffer."""
        with self._lock:
            items = list(self._buckets.items())
            self._buckets.clear()
            self._overflow = False

        return [
            DecisionCounter(
                policy_key=key[0],
                rule_id=key[1],
                decision=key[2],
                reason=key[3],
                bundle_version=key[4],
                count=count,
            )
            for key, count in items
        ]

    def size(self) -> int:
        with self._lock:
            return len(self._buckets)

    def overflowed(self) -> bool:
        with self._lock:
            return self._overflow


def _decision_name(decision: Any) -> str:
    value = getattr(decision, "decision", None)
    return str(getattr(value, "value", value))


def _reason_name(decision: Any) -> str:
    value = getattr(decision, "reason", None)
    return str(getattr(value, "value", value))


def bucket_start(now_ms: float, rollup_seconds: int) -> int:
    """Start of the wall-clock-aligned bucket containing ``now_ms``.

    Alignment matters across instances: unaligned buckets from twenty replicas
    land on twenty different boundaries and cannot be summed into a fleet rate
    without smearing across adjacent intervals.
    """
    width = rollup_seconds * 1000
    return int(math.floor(now_ms / width) * width)


def resolve_rollup_seconds(rollup_seconds: int | None = None) -> int:
    requested = DEFAULT_ROLLUP_SECONDS if rollup_seconds is None else rollup_seconds
    # A sub-10s rollup produces more data points than the decisions they
    # summarise are worth, and quota is the binding constraint here.
    return max(10, int(requested))

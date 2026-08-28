"""Correlated occurrences -- the drill-down half of custom telemetry.

``event()`` and ``metric()`` aggregate, which is what makes them affordable at
request rate. What they cannot do is answer "which decision caused *this* one?",
because a trace id is by definition high-cardinality and cannot be a tag on an
aggregated series.

This keeps whole records instead, one per call, so a business outcome can be
joined back to the exact evaluation that produced it.

**This is not a logging facility.** Keep using ``logging`` for logs. A project's
observability storage is metered and per-occurrence records do not aggregate, so
the rate cap below exists to make a mistake here survivable rather than
expensive.
"""

from __future__ import annotations

import json
import threading
from collections.abc import Callable
from typing import Any, Literal

RecordLevel = Literal["info", "warn", "error", "critical"]

RECORD_LIMITS = {
    #: Records kept per rollup interval.
    #:
    #: Deliberately small. At the 300s default this is 200 records every five
    #: minutes; past it, records are dropped and the drop is reported. The cap
    #: is what stops a ``record()`` call left in a hot path from consuming a
    #: project's whole storage quota overnight.
    "max_per_interval": 200,
    "max_message_length": 1_000,
    #: gp-data allows 16 KB; the headroom keeps a batch from being refused.
    "max_metadata_bytes": 8_000,
    "max_code_length": 100,
    "max_trace_id_length": 128,
}


class RecordBuffer:
    """Holds whole records for one interval. Never raises at the caller."""

    def __init__(self, on_error: Callable[[BaseException], None] | None = None) -> None:
        self._on_error = on_error
        self._records: list[dict[str, Any]] = []
        self._dropped = 0
        self._lock = threading.Lock()

    def record(
        self,
        message: str,
        *,
        source: str,
        timestamp: str,
        trace_id: str | None = None,
        level: str = "info",
        code: str | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> None:
        try:
            if not isinstance(message, str) or not message.strip():
                self._reject("a record needs a non-empty message")
                return

            with self._lock:
                over_cap = len(self._records) >= RECORD_LIMITS["max_per_interval"]

            if over_cap:
                self._dropped += 1
                # Reported once per interval rather than per drop: a hot-path
                # call site would otherwise turn one mistake into a second
                # flood, this time through the caller's error handler.
                if self._dropped == 1:
                    self._reject(
                        f"more than {RECORD_LIMITS['max_per_interval']} correlated "
                        "records in one interval; the rest were dropped. record() "
                        "keeps one entry per call and does not aggregate -- use "
                        "event() for anything at request rate.",
                        count=False,
                    )
                return

            normalised = self._normalise_metadata(metadata)
            if normalised is None:
                return

            entry: dict[str, Any] = {
                "source": source,
                "level": level,
                "message": message[: RECORD_LIMITS["max_message_length"]],
                "metadata": normalised,
                "timestamp": timestamp,
            }
            if code is not None:
                entry["code"] = code[: RECORD_LIMITS["max_code_length"]]
            if trace_id is not None:
                entry["traceId"] = trace_id[: RECORD_LIMITS["max_trace_id_length"]]

            with self._lock:
                self._records.append(entry)
        except BaseException as exc:  # must not reach the caller
            if self._on_error is not None:
                self._on_error(exc)

    def _normalise_metadata(self, metadata: dict[str, Any] | None) -> dict[str, Any] | None:
        if metadata is None:
            return {}

        try:
            serialised = json.dumps(metadata)
        except (TypeError, ValueError):
            # A circular structure, or a value json cannot encode. Either would
            # fail at the wire and take the whole batch with it.
            self._reject("record metadata must be JSON-serialisable")
            return None

        if len(serialised) > RECORD_LIMITS["max_metadata_bytes"]:
            self._reject(
                f"record metadata exceeds {RECORD_LIMITS['max_metadata_bytes']} bytes. "
                "Metadata is for the few fields you need to understand an outcome, "
                "not for a request dump -- and everything in it leaves your process."
            )
            return None

        return metadata

    def _reject(self, message: str, *, count: bool = True) -> None:
        if count:
            self._dropped += 1
        if self._on_error is not None:
            self._on_error(ValueError(f"Govplane: {message}"))

    def drain(self) -> list[dict[str, Any]]:
        with self._lock:
            out = self._records
            self._records = []
        self._dropped = 0
        return out

    def size(self) -> int:
        with self._lock:
            return len(self._records)

    def dropped_count(self) -> int:
        return self._dropped

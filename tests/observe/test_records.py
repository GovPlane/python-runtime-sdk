"""Correlated occurrences.

This is the only part of the module that does not aggregate, so it is the only
part where a call site in a hot path costs real money. Most of what follows
guards that, not the feature.
"""

from __future__ import annotations

from typing import Any

from govplane_sdk.observe import RECORD_LIMITS, RecordBuffer

AT = "2026-01-01T00:00:00.000Z"


def _buffer(errors: list[BaseException] | None = None) -> RecordBuffer:
    return RecordBuffer(errors.append if errors is not None else None)


def _record(buf: RecordBuffer, message: str = "x", **options: Any) -> None:
    buf.record(message, source="svc", timestamp=AT, **options)


def test_stores_the_message_level_and_code() -> None:
    buf = _buffer()
    _record(buf, "payment declined", level="error", code="card_declined")

    (entry,) = buf.drain()
    assert entry["message"] == "payment declined"
    assert entry["level"] == "error"
    assert entry["code"] == "card_declined"


def test_carries_the_trace_id_that_joins_it_to_a_decision() -> None:
    # The whole reason this path exists: an aggregated metric cannot hold a
    # trace id, so it can never answer "which decision caused this one?".
    buf = _buffer()
    _record(buf, trace_id="trace-abc")
    assert buf.drain()[0]["traceId"] == "trace-abc"


def test_defaults_to_info() -> None:
    buf = _buffer()
    _record(buf)
    assert buf.drain()[0]["level"] == "info"


def test_does_not_aggregate() -> None:
    # The opposite of event(): five calls are five records, which is why the cap
    # below matters.
    buf = _buffer()
    for _ in range(5):
        _record(buf, "same message")
    assert len(buf.drain()) == 5


def test_draining_empties_the_buffer() -> None:
    buf = _buffer()
    _record(buf)
    assert len(buf.drain()) == 1
    assert buf.drain() == []


# --- The rate cap --------------------------------------------------------


def test_stops_buffering_past_the_per_interval_limit() -> None:
    buf = _buffer()
    for _ in range(RECORD_LIMITS["max_per_interval"] + 500):
        _record(buf, "hot path")

    assert buf.size() == RECORD_LIMITS["max_per_interval"]
    assert buf.dropped_count() == 500


def test_reports_the_overflow_once_not_per_dropped_record() -> None:
    # A hot-path call site would otherwise turn one mistake into a second flood,
    # this time through the caller's own error handler.
    errors: list[BaseException] = []
    buf = _buffer(errors)
    for _ in range(RECORD_LIMITS["max_per_interval"] + 500):
        _record(buf, "hot path")

    assert len(errors) == 1
    assert "event()" in str(errors[0])


# --- Nothing malformed reaches the batch ---------------------------------


def test_drops_an_empty_message() -> None:
    buf = _buffer()
    _record(buf, "   ")
    assert buf.drain() == []


def test_drops_metadata_that_cannot_be_serialised() -> None:
    # A value json cannot encode would fail at the wire and take the whole batch
    # with it.
    errors: list[BaseException] = []
    buf = _buffer(errors)
    _record(buf, metadata={"when": object()})

    assert buf.drain() == []
    assert "serialisable" in str(errors[0])


def test_drops_oversized_metadata_and_says_why_it_matters() -> None:
    errors: list[BaseException] = []
    buf = _buffer(errors)
    _record(buf, metadata={"blob": "y" * RECORD_LIMITS["max_metadata_bytes"]})

    assert buf.drain() == []
    # Metadata is the one field on this path carrying free-form application
    # data, so the message says plainly that it leaves the process.
    assert "leaves your process" in str(errors[0])


def test_truncates_an_overlong_message_rather_than_dropping_it() -> None:
    # A long message is a formatting mistake, not a data-protection one, and
    # losing the record entirely would be the worse outcome.
    buf = _buffer()
    _record(buf, "z" * 5_000)
    assert len(buf.drain()[0]["message"]) == RECORD_LIMITS["max_message_length"]


def test_never_raises_at_the_caller() -> None:
    buf = _buffer()
    buf.record(None, source="svc", timestamp=AT)  # type: ignore[arg-type]
    assert buf.drain() == []

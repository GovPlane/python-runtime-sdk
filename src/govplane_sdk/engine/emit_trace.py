"""Hands a completed trace to whichever sinks are configured."""

from __future__ import annotations

from collections.abc import Callable

from .structured_trace import to_structured_trace_event
from .trace_dispatcher import TraceDispatcher
from .types import Decision, DecisionTrace, StructuredTraceEvent, TraceLevel

__all__ = ["emit_trace_if_any"]


def emit_trace_if_any(
    *,
    level: TraceLevel,
    decision: Decision,
    trace: DecisionTrace | None,
    sink: Callable[[StructuredTraceEvent], None] | None = None,
    dispatcher: TraceDispatcher | None = None,
    on_sink_error: Callable[[BaseException], None] | None = None,
) -> None:
    if trace is None:
        return

    try:
        event = to_structured_trace_event(level=level, decision=decision, trace=trace)
    except Exception as error:
        if on_sink_error is not None:
            on_sink_error(error)
        return

    # A synchronous sink is best-effort: a caller's logging mistake must never
    # turn a successful authorisation decision into an exception.
    if sink is not None:
        try:
            sink(event)
        except Exception as error:
            if on_sink_error is not None:
                on_sink_error(error)

    if dispatcher is not None:
        dispatcher.enqueue(event)

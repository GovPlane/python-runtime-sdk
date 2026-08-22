"""Converts an internal trace into the published event shape (schema v1)."""

from __future__ import annotations

from .types import Decision, DecisionTrace, StructuredTraceEvent, TraceLevel

__all__ = ["to_structured_trace_event"]


def to_structured_trace_event(
    *, level: TraceLevel, decision: Decision, trace: DecisionTrace
) -> StructuredTraceEvent:
    return StructuredTraceEvent(
        v=1,
        ts=trace.evaluated_at,
        trace_id=trace.trace_id,
        sampled=trace.sampled,
        level=level.value if isinstance(level, TraceLevel) else str(level),
        target=trace.target,
        decision=decision.decision,
        reason=decision.reason,
        winner=trace.winner,
        summary=trace.summary,
        # Per-rule detail is carried only at `full`; the cheaper levels exist to
        # be cheap, and a sink receiving them should not have to guess whether
        # an empty list means "no rules" or "not collected".
        rules=trace.rules if level == TraceLevel.FULL else None,
    )

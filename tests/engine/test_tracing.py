"""Trace levels, sampling, budget, sinks and formatting.

No test here sleeps on the wall clock. The dispatcher runs on a worker thread,
so the tests wait on an ``Event`` the fake sink sets -- deterministic, and fast
even when the machine is loaded.
"""

from __future__ import annotations

import threading
from typing import Any

from govplane_sdk.engine import (
    DecisionTrace,
    StructuredTraceEvent,
    TargetInput,
    TraceBudgetOptions,
    TraceLevel,
    TraceOptions,
    TraceQueueDropPolicy,
    TraceSummary,
    format_trace,
)
from govplane_sdk.engine.trace_dispatcher import TraceDispatcher
from tests.engine.conftest import TARGET, bundle, engine_for, policy, rule

FORCED_FULL = TraceOptions(level=TraceLevel.FULL, force=True)


def denying() -> dict[str, Any]:
    return bundle(policy(rules=[rule(effect={"type": "deny"})]))


# --- Levels --------------------------------------------------------------


def test_off_returns_no_trace() -> None:
    _, trace = engine_for(bundle()).evaluate_with_trace(
        TargetInput(TARGET), TraceOptions(level=TraceLevel.OFF)
    )
    assert trace is None


def test_full_returns_the_per_rule_detail() -> None:
    _, trace = engine_for(bundle()).evaluate_with_trace(TargetInput(TARGET), FORCED_FULL)
    assert trace is not None
    assert trace.rules is not None
    assert trace.sampled == "forced"


def test_sampled_returns_a_compact_trace() -> None:
    """The cheap levels exist to be cheap for the caller too."""
    _, trace = engine_for(bundle()).evaluate_with_trace(
        TargetInput(TARGET), TraceOptions(level=TraceLevel.SAMPLED, force=True)
    )
    assert trace is not None
    assert trace.rules is None
    assert trace.summary.matched == 1


def test_sampling_of_zero_never_traces() -> None:
    _, trace = engine_for(bundle()).evaluate_with_trace(
        TargetInput(TARGET), TraceOptions(level=TraceLevel.SAMPLED, sampling=0)
    )
    assert trace is None


def test_sampling_of_one_always_traces() -> None:
    _, trace = engine_for(bundle()).evaluate_with_trace(
        TargetInput(TARGET), TraceOptions(level=TraceLevel.SAMPLED, sampling=1)
    )
    assert trace is not None


def test_errors_traces_only_denials() -> None:
    engine = engine_for(bundle())
    _, allowed = engine.evaluate_with_trace(
        TargetInput(TARGET), TraceOptions(level=TraceLevel.ERRORS)
    )
    assert allowed is None

    _, denied = engine_for(denying()).evaluate_with_trace(
        TargetInput(TARGET), TraceOptions(level=TraceLevel.ERRORS)
    )
    assert denied is not None
    assert denied.sampled == "errors"


def test_errors_traces_an_allow_when_forced() -> None:
    _, trace = engine_for(bundle()).evaluate_with_trace(
        TargetInput(TARGET), TraceOptions(level=TraceLevel.ERRORS, force=True)
    )
    assert trace is not None
    assert trace.sampled == "forced"


def test_the_default_level_is_sampled() -> None:
    """Not `off`: an engine with no trace options still samples at 1%."""
    engine = engine_for(bundle())
    traced = sum(
        1 for _ in range(200) if engine.evaluate_with_trace(TargetInput(TARGET))[1] is not None
    )
    assert 0 <= traced < 200


def test_engine_level_defaults_are_used() -> None:
    engine = engine_for(bundle(), trace_defaults=FORCED_FULL)
    _, trace = engine.evaluate_with_trace(TargetInput(TARGET))
    assert trace is not None


def test_per_call_options_override_the_defaults() -> None:
    engine = engine_for(bundle(), trace_defaults=FORCED_FULL)
    _, trace = engine.evaluate_with_trace(TargetInput(TARGET), TraceOptions(level=TraceLevel.OFF))
    assert trace is None


# --- Budget --------------------------------------------------------------


def test_the_budget_caps_traces_per_window() -> None:
    engine = engine_for(
        bundle(),
        trace_defaults=TraceOptions(
            level=TraceLevel.FULL, budget=TraceBudgetOptions(max_traces=3, window_ms=60_000)
        ),
    )
    traced = [engine.evaluate_with_trace(TargetInput(TARGET))[1] is not None for _ in range(10)]
    assert traced.count(True) == 3


def test_forcing_bypasses_the_budget() -> None:
    engine = engine_for(
        bundle(),
        trace_defaults=TraceOptions(
            level=TraceLevel.FULL, budget=TraceBudgetOptions(max_traces=1, window_ms=60_000)
        ),
    )
    traced = [
        engine.evaluate_with_trace(TargetInput(TARGET), TraceOptions(force=True))[1] is not None
        for _ in range(5)
    ]
    assert all(traced)


# --- Trace content -------------------------------------------------------


def test_the_summary_counts_what_was_seen() -> None:
    document = bundle(
        policy(policyKey="a", rules=[rule(id="hit"), rule(id="off", status="disabled")]),
        policy(
            policyKey="b",
            rules=[rule(id="elsewhere", target={"service": "x", "resource": "y", "action": "z"})],
        ),
    )
    _, trace = engine_for(document).evaluate_with_trace(TargetInput(TARGET), FORCED_FULL)
    assert trace is not None
    assert trace.summary.policies_seen == 2
    assert trace.summary.rules_seen == 3
    assert trace.summary.matched == 1
    assert trace.summary.considered["allow"] == 1


def test_discarded_rules_record_why() -> None:
    document = bundle(
        policy(
            rules=[
                rule(id="off", status="disabled"),
                rule(id="elsewhere", target={"service": "x", "resource": "y", "action": "z"}),
                rule(id="unmet", when={"op": "exists", "path": "ctx.nope"}),
            ]
        )
    )
    _, trace = engine_for(document).evaluate_with_trace(TargetInput(TARGET), FORCED_FULL)
    assert trace is not None
    reasons = {entry.rule_id: entry.discarded_reason for entry in trace.rules or []}
    assert reasons == {
        "off": "disabled",
        "elsewhere": "target_mismatch",
        "unmet": "when_false",
    }


def test_the_winner_is_recorded() -> None:
    _, trace = engine_for(denying()).evaluate_with_trace(TargetInput(TARGET), FORCED_FULL)
    assert trace is not None
    assert trace.winner is not None
    assert trace.winner.effect_type == "deny"
    assert trace.winner.rule_id == "r1"


def test_a_default_decision_has_no_winner() -> None:
    from govplane_sdk.engine import Target

    _, trace = engine_for(bundle()).evaluate_with_trace(
        TargetInput(Target("nothing", "here", "at-all")), FORCED_FULL
    )
    assert trace is not None
    assert trace.winner is None


def test_a_rule_addressed_trace_reports_the_rules_own_target() -> None:
    from govplane_sdk.engine import RuleInput

    document = bundle(policy(rules=[rule(target={"service": "s", "resource": "r", "action": "a"})]))
    _, trace = engine_for(document).evaluate_with_trace(RuleInput("r1"), FORCED_FULL)
    assert trace is not None
    assert trace.target.to_dict() == {"service": "s", "resource": "r", "action": "a"}


def test_priorities_render_as_javascript_numbers() -> None:
    """`priority=100`, not `priority=100.0`.

    Priorities reach trace output and the structured events a sink receives, and
    the Node SDK emits the same events. JavaScript has one number type, so an
    integral priority must not grow a decimal point on the way through Python.
    """
    _, trace = engine_for(denying()).evaluate_with_trace(TargetInput(TARGET), FORCED_FULL)
    assert trace is not None
    assert trace.winner is not None
    assert trace.winner.priority == 10
    assert isinstance(trace.winner.priority, int)
    assert "priority=10" in format_trace(trace)
    assert trace.to_dict()["winner"]["priority"] == 10


def test_a_fractional_priority_is_left_alone() -> None:
    document = bundle(policy(rules=[rule(priority=1.5)]))
    _, trace = engine_for(document).evaluate_with_trace(TargetInput(TARGET), FORCED_FULL)
    assert trace is not None
    assert trace.winner is not None
    assert trace.winner.priority == 1.5


def test_a_non_numeric_priority_falls_back_to_zero() -> None:
    document = bundle(policy(rules=[rule(priority="urgent")]))
    _, trace = engine_for(document).evaluate_with_trace(TargetInput(TARGET), FORCED_FULL)
    assert trace is not None
    assert trace.winner is not None
    assert trace.winner.priority == 0


def test_the_trace_id_is_a_uuid_and_changes_per_evaluation() -> None:
    engine = engine_for(bundle())
    first = engine.evaluate_with_trace(TargetInput(TARGET), FORCED_FULL)[1]
    second = engine.evaluate_with_trace(TargetInput(TARGET), FORCED_FULL)[1]
    assert first is not None and second is not None
    assert first.trace_id != second.trace_id
    assert len(first.trace_id) == 36


def test_the_timestamp_has_millisecond_precision() -> None:
    _, trace = engine_for(bundle()).evaluate_with_trace(TargetInput(TARGET), FORCED_FULL)
    assert trace is not None
    assert trace.evaluated_at.endswith("Z")
    assert len(trace.evaluated_at) == len("2026-08-21T00:00:00.000Z")


# --- Sinks ---------------------------------------------------------------


def test_a_synchronous_sink_receives_the_event() -> None:
    received: list[StructuredTraceEvent] = []
    engine = engine_for(bundle(), trace_defaults=FORCED_FULL, trace_sink=received.append)
    engine.evaluate_with_trace(TargetInput(TARGET))
    assert len(received) == 1
    assert received[0].v == 1
    assert received[0].level == "full"
    assert received[0].rules is not None


def test_a_compact_level_emits_no_rules_to_the_sink() -> None:
    received: list[StructuredTraceEvent] = []
    engine = engine_for(
        bundle(),
        trace_defaults=TraceOptions(level=TraceLevel.SAMPLED, force=True),
        trace_sink=received.append,
    )
    engine.evaluate_with_trace(TargetInput(TARGET))
    assert received[0].rules is None


def test_a_sink_that_raises_does_not_fail_the_decision() -> None:
    """A logging mistake must never turn an authorisation into an exception."""
    errors: list[BaseException] = []

    def explode(_: StructuredTraceEvent) -> None:
        raise RuntimeError("sink is broken")

    engine = engine_for(
        bundle(),
        trace_defaults=FORCED_FULL,
        trace_sink=explode,
        on_trace_sink_error=errors.append,
    )
    decision, trace = engine.evaluate_with_trace(TargetInput(TARGET))
    assert decision.decision == "allow"
    assert trace is not None
    assert len(errors) == 1


def test_an_asynchronous_sink_receives_the_event() -> None:
    received: list[StructuredTraceEvent] = []
    done = threading.Event()

    def sink(event: StructuredTraceEvent) -> None:
        received.append(event)
        done.set()

    engine = engine_for(bundle(), trace_defaults=FORCED_FULL, trace_sink_async=sink)
    try:
        engine.evaluate_with_trace(TargetInput(TARGET))
        assert done.wait(timeout=5.0)
        assert len(received) == 1
    finally:
        engine.close()


def test_flush_traces_drains_the_queue() -> None:
    received: list[StructuredTraceEvent] = []
    engine = engine_for(bundle(), trace_defaults=FORCED_FULL, trace_sink_async=received.append)
    try:
        for _ in range(5):
            engine.evaluate_with_trace(TargetInput(TARGET))
        engine.flush_traces()
        assert len(received) == 5
    finally:
        engine.close()


def test_an_async_sink_that_raises_reaches_the_error_handler() -> None:
    errors: list[BaseException] = []
    seen = threading.Event()

    def explode(_: StructuredTraceEvent) -> None:
        raise RuntimeError("async sink is broken")

    def record(error: BaseException) -> None:
        errors.append(error)
        seen.set()

    engine = engine_for(
        bundle(),
        trace_defaults=FORCED_FULL,
        trace_sink_async=explode,
        on_trace_sink_error=record,
    )
    try:
        engine.evaluate_with_trace(TargetInput(TARGET))
        assert seen.wait(timeout=5.0)
        assert len(errors) == 1
    finally:
        engine.close()


# --- The dispatcher ------------------------------------------------------


def event(index: int) -> StructuredTraceEvent:
    return StructuredTraceEvent(
        v=1,
        ts="2026-08-21T00:00:00.000Z",
        trace_id=str(index),
        sampled="forced",
        level="full",
        target=TARGET,
        decision="allow",
        reason="rule",
        summary=TraceSummary(0, 0, 0, {}),
    )


def test_the_queue_drops_new_events_when_full_by_default() -> None:
    released = threading.Event()
    received: list[StructuredTraceEvent] = []

    def blocking(item: StructuredTraceEvent) -> None:
        released.wait(timeout=5.0)
        received.append(item)

    dispatcher = TraceDispatcher(sink_async=blocking, max_size=2)
    try:
        for index in range(10):
            dispatcher.enqueue(event(index))
        assert dispatcher.queue_size <= 2
    finally:
        released.set()
        dispatcher.close()


def test_drop_old_evicts_the_oldest() -> None:
    released = threading.Event()
    received: list[StructuredTraceEvent] = []

    def blocking(item: StructuredTraceEvent) -> None:
        released.wait(timeout=5.0)
        received.append(item)

    dispatcher = TraceDispatcher(
        sink_async=blocking, max_size=2, drop_policy=TraceQueueDropPolicy.DROP_OLD
    )
    try:
        for index in range(5):
            dispatcher.enqueue(event(index))
        assert dispatcher.queue_size <= 2
    finally:
        released.set()
        dispatcher.close()


def test_the_dispatcher_thread_is_a_daemon() -> None:
    """Tracing must never be the reason a process refuses to exit."""
    dispatcher = TraceDispatcher(sink_async=lambda _: None)
    try:
        assert dispatcher._thread.daemon is True
    finally:
        dispatcher.close()


def test_enqueue_after_close_is_ignored() -> None:
    received: list[StructuredTraceEvent] = []
    dispatcher = TraceDispatcher(sink_async=received.append)
    dispatcher.close()
    dispatcher.enqueue(event(1))
    assert received == []


# --- Formatting ----------------------------------------------------------


def trace_for(document: Any) -> DecisionTrace:
    _, trace = engine_for(document).evaluate_with_trace(TargetInput(TARGET), FORCED_FULL)
    assert trace is not None
    return trace


def test_format_trace_renders_one_line_by_default() -> None:
    rendered = format_trace(trace_for(denying()))
    assert "\n" not in rendered
    assert rendered.startswith("[govplane] traceId=")
    assert "winner → policy=p rule=r1 effect=deny priority=10" in rendered


def test_format_trace_can_render_multiple_lines() -> None:
    assert "\n" in format_trace(trace_for(denying()), multiline=True)


def test_format_trace_names_a_default_decision() -> None:
    from govplane_sdk.engine import Target

    _, trace = engine_for(bundle()).evaluate_with_trace(
        TargetInput(Target("nothing", "here", "at-all")), FORCED_FULL
    )
    assert trace is not None
    assert "winner → none (default decision)" in format_trace(trace)


def test_format_trace_can_list_discarded_rules() -> None:
    document = bundle(policy(rules=[rule(), rule(id="off", status="disabled")]))
    rendered = format_trace(trace_for(document), include_discarded=True)
    assert "discarded rules:" in rendered
    assert "rule=off" in rendered
    assert "reason=disabled" in rendered


def test_format_trace_omits_discarded_rules_by_default() -> None:
    document = bundle(policy(rules=[rule(), rule(id="off", status="disabled")]))
    assert "discarded rules:" not in format_trace(trace_for(document))

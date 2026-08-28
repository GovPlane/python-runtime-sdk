"""What a customer is billed for, decided in one pure function.

The table below is the whole contract. It is worth testing exhaustively rather
than sampling, because both directions of getting it wrong are expensive and
neither announces itself: too eager and somebody pays for telemetry they never
asked for, too strict and somebody's dashboards go blank on an upgrade with
nothing to say why.

Mirrors the Node SDK's ``test/observe/ingestion.test.ts`` case for case. Two
SDKs that disagree about what a flag means are worse than one.
"""

from __future__ import annotations

from typing import Any

import pytest

from govplane_sdk.observe import resolve_ingestion

CATEGORIES = [
    ("ingest_decision_tracing", "decisions"),
    ("ingest_custom_metrics", "custom"),
    ("ingest_performance_metrics", "performance"),
]


def resolve(**overrides: Any) -> Any:
    defaults: dict[str, Any] = {
        "enabled": True,
        "ingest_decision_tracing": None,
        "ingest_performance_metrics": None,
        "ingest_custom_metrics": None,
        "health_interval_seconds": None,
    }
    return resolve_ingestion(**{**defaults, **overrides})


# --- The master switch ---------------------------------------------------


def test_sends_nothing_when_the_master_switch_is_off() -> None:
    # Every category set, and none of them honoured. `enabled=False` is a kill
    # switch, so it has to outrank the things it is killing.
    resolved = resolve(
        enabled=False,
        ingest_decision_tracing=True,
        ingest_custom_metrics=True,
        ingest_performance_metrics=True,
    )

    assert (resolved.decisions, resolved.custom, resolved.performance) == (False, False, False)


def test_sends_nothing_when_it_is_on_and_nothing_else_is() -> None:
    # A master switch that turned everything on by itself would be a cost
    # control that increases costs.
    resolved = resolve(enabled=True)

    assert (resolved.decisions, resolved.custom, resolved.performance) == (False, False, False)


def test_flags_that_state_rather_than_leaving_it_to_be_discovered() -> None:
    assert resolve(enabled=True).inert is True
    assert resolve(enabled=True, ingest_custom_metrics=True).inert is False


# --- Each category is independent ----------------------------------------


@pytest.mark.parametrize(("flag", "field"), CATEGORIES)
def test_each_category_turns_on_only_itself(flag: str, field: str) -> None:
    resolved = resolve(enabled=True, **{flag: True})

    assert getattr(resolved, field) is True
    for _, other in CATEGORIES:
        if other != field:
            assert getattr(resolved, other) is False


def test_an_unnamed_category_is_off_not_absent_means_yes() -> None:
    assert resolve(enabled=True, ingest_decision_tracing=True).custom is False


def test_an_explicit_false_is_off() -> None:
    assert resolve(enabled=True, ingest_decision_tracing=False).decisions is False


def test_the_sampling_interval_travels_with_the_switch() -> None:
    resolved = resolve(
        enabled=True, ingest_performance_metrics=True, health_interval_seconds=30
    )

    assert resolved.performance is True
    assert resolved.performance_interval_seconds == 30


# --- The master switch is not optional -----------------------------------


def test_sends_nothing_when_it_is_false_whatever_else_is_set() -> None:
    """There is no shape in which telemetry is billed unnamed.

    ``ObserveConfig`` requires ``enabled``, so the type system asks the question
    at the one moment somebody is in a position to answer it; this covers what
    the answer then means.
    """
    resolved = resolve(
        enabled=False,
        ingest_decision_tracing=True,
        ingest_custom_metrics=True,
        ingest_performance_metrics=True,
        health_interval_seconds=10,
    )

    assert (resolved.decisions, resolved.custom, resolved.performance) == (False, False, False)
    assert resolved.performance_interval_seconds is None


def test_the_rest_of_the_config_stays_meaningful_while_it_is_off() -> None:
    # Switching ingestion off should not mean deleting the endpoint and the
    # source, and switching it back on should be the same one boolean.
    assert resolve(enabled=False, ingest_decision_tracing=True).decisions is False
    assert resolve(enabled=True, ingest_decision_tracing=True).decisions is True

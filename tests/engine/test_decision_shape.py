"""The shorter answers: as_boolean, as_binary and effect_only."""

from __future__ import annotations

from typing import Any

import pytest

from govplane_sdk.engine import Decision, TargetInput, is_permissive, shape_decision
from govplane_sdk.errors import ConfigurationError
from tests.engine.conftest import TARGET, bundle, engine_for, policy, rule


def decision_of(kind: str) -> Decision:
    return Decision(decision=kind, reason="rule")  # type: ignore[arg-type]


@pytest.mark.parametrize(
    ("kind", "permissive"),
    [
        ("allow", True),
        ("custom", True),
        ("deny", False),
        ("kill_switch", False),
        ("throttle", False),
    ],
)
def test_which_decisions_count_as_permission(kind: str, permissive: bool) -> None:
    """`throttle` is false.

    The action is permitted, but only within a limit a boolean cannot carry. A
    caller seeing `True` would proceed while silently discarding the rate limit.
    Note this is the Node implementation's judgement; `refactor.md` describes
    the option without mentioning throttle at all.
    """
    assert is_permissive(kind) is permissive  # type: ignore[arg-type]
    assert shape_decision(decision_of(kind), as_boolean=True) is permissive


@pytest.mark.parametrize(("kind", "bit"), [("allow", 1), ("throttle", 0)])
def test_as_binary_matches_as_boolean(kind: str, bit: int) -> None:
    assert shape_decision(decision_of(kind), as_binary=True) == bit


def test_effect_only_returns_the_decision_name() -> None:
    assert shape_decision(decision_of("kill_switch"), effect_only=True) == "kill_switch"


def test_no_option_returns_the_decision_untouched() -> None:
    decision = decision_of("allow")
    assert shape_decision(decision) is decision


@pytest.mark.parametrize(
    "options",
    [
        {"as_boolean": True, "as_binary": True},
        {"as_boolean": True, "effect_only": True},
        {"as_binary": True, "effect_only": True},
        {"as_boolean": True, "as_binary": True, "effect_only": True},
    ],
)
def test_setting_more_than_one_option_is_refused(options: dict[str, Any]) -> None:
    """Three answers to one question. Two set is a misunderstanding, not a
    preference to be guessed at."""
    with pytest.raises(ConfigurationError) as excinfo:
        shape_decision(decision_of("allow"), **options)
    assert excinfo.value.code == "INVALID_EVALUATE_OPTIONS"
    assert excinfo.value.details["requested"] == sorted(
        options, key=["as_boolean", "as_binary", "effect_only"].index
    )


def test_the_engine_applies_the_shape() -> None:
    engine = engine_for(bundle(policy(rules=[rule(effect={"type": "deny"})])))
    request = TargetInput(TARGET)
    assert engine.evaluate(request).decision == "deny"
    assert engine.evaluate(request, as_boolean=True) is False
    assert engine.evaluate(request, as_binary=True) == 0
    assert engine.evaluate(request, effect_only=True) == "deny"


def test_a_trace_is_never_reduced() -> None:
    """A trace explains a decision; a boolean beside it explains nothing."""
    from govplane_sdk.engine import TraceLevel, TraceOptions

    engine = engine_for(bundle())
    decision, trace = engine.evaluate_with_trace(
        TargetInput(TARGET), TraceOptions(level=TraceLevel.FULL, force=True)
    )
    assert isinstance(decision, Decision)
    assert trace is not None

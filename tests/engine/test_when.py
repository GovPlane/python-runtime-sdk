"""Condition evaluation, including the cases that surprise people."""

from __future__ import annotations

from typing import Any

import pytest

from govplane_sdk.engine.jsvalue import MISSING, js_number, js_strict_equals
from govplane_sdk.engine.when import eval_when, resolve_path

CONTEXT: dict[str, Any] = {
    "plan": "pro",
    "n": 5,
    "flag": True,
    "zero": 0,
    "blank": "",
    "off": False,
    "nothing": None,
    "nested": {"deep": {"value": 7}},
    "tags": ["a", "b"],
}


def check(condition: Any, context: dict[str, Any] | None = None) -> bool:
    return eval_when(condition, CONTEXT if context is None else context)


# --- Paths ---------------------------------------------------------------


def test_a_ctx_prefix_is_optional() -> None:
    assert resolve_path(CONTEXT, "ctx.plan") == "pro"
    assert resolve_path(CONTEXT, "plan") == "pro"


def test_nested_paths_are_traversed() -> None:
    assert resolve_path(CONTEXT, "ctx.nested.deep.value") == 7


def test_a_missing_path_is_undefined_not_none() -> None:
    """The distinction `eq` against an explicit null depends on."""
    assert resolve_path(CONTEXT, "ctx.nope") is MISSING
    assert resolve_path(CONTEXT, "ctx.nothing") is None


def test_traversing_through_a_non_object_is_undefined() -> None:
    assert resolve_path(CONTEXT, "ctx.plan.deeper") is MISSING


@pytest.mark.parametrize("path", [None, 7, ["a"]])
def test_a_non_string_path_is_undefined(path: Any) -> None:
    assert resolve_path(CONTEXT, path) is MISSING


# --- exists --------------------------------------------------------------


@pytest.mark.parametrize("path", ["ctx.zero", "ctx.blank", "ctx.off"])
def test_exists_is_true_for_falsy_but_present_values(path: str) -> None:
    """`exists` asks whether a key is there, not whether it is truthy."""
    assert check({"op": "exists", "path": path}) is True


@pytest.mark.parametrize("path", ["ctx.nothing", "ctx.nope"])
def test_exists_is_false_for_null_and_absent(path: str) -> None:
    assert check({"op": "exists", "path": path}) is False


# --- Equality ------------------------------------------------------------


def test_eq_compares_strictly() -> None:
    assert check({"op": "eq", "path": "ctx.plan", "value": "pro"}) is True
    assert check({"op": "eq", "path": "ctx.plan", "value": "free"}) is False


def test_a_boolean_is_never_equal_to_a_number() -> None:
    """`True == 1` in Python; `true === 1` is false in JavaScript."""
    assert check({"op": "eq", "path": "ctx.flag", "value": 1}) is False
    assert check({"op": "eq", "path": "ctx.zero", "value": False}) is False


def test_an_integer_equals_the_same_float() -> None:
    """JavaScript has one number type, so `5 === 5.0`."""
    assert check({"op": "eq", "path": "ctx.n", "value": 5.0}) is True


def test_a_string_is_never_equal_to_a_number() -> None:
    assert check({"op": "eq", "path": "ctx.n", "value": "5"}) is False


def test_eq_against_null_matches_a_present_null_only() -> None:
    assert check({"op": "eq", "path": "ctx.nothing", "value": None}) is True
    assert check({"op": "eq", "path": "ctx.nope", "value": None}) is False


def test_neq_and_ne_are_the_same_operator() -> None:
    for spelling in ("neq", "ne"):
        assert check({"op": spelling, "path": "ctx.plan", "value": "free"}) is True
        assert check({"op": spelling, "path": "ctx.plan", "value": "pro"}) is False


# --- Membership ----------------------------------------------------------


def test_in_uses_strict_equality() -> None:
    assert check({"op": "in", "path": "ctx.plan", "values": ["pro", "team"]}) is True
    assert check({"op": "in", "path": "ctx.flag", "values": [1]}) is False
    assert check({"op": "in", "path": "ctx.n", "values": [True]}) is False


def test_in_with_no_values_is_false() -> None:
    assert check({"op": "in", "path": "ctx.plan", "values": []}) is False
    assert check({"op": "in", "path": "ctx.plan"}) is False


# --- Ordering ------------------------------------------------------------


@pytest.mark.parametrize(
    ("operator", "value", "expected"),
    [
        ("gt", 4, True),
        ("gt", 5, False),
        ("gte", 5, True),
        ("lt", 6, True),
        ("lt", 5, False),
        ("lte", 5, True),
    ],
)
def test_ordering_comparisons(operator: str, value: int, expected: bool) -> None:
    assert check({"op": operator, "path": "ctx.n", "value": value}) is expected


@pytest.mark.parametrize("operator", ["gt", "gte", "lt", "lte"])
def test_ordering_against_a_missing_value_is_always_false(operator: str) -> None:
    """Including `gte` and `lte`.

    `Number(undefined)` is NaN and every comparison with NaN is false. The 1.x
    Python SDK coerced the failure to 0, which made `lte` true for a request
    that carried no such key at all -- a rule meant for under-18s firing for
    everyone who did not send an age.
    """
    assert check({"op": operator, "path": "ctx.nope", "value": 5}) is False


@pytest.mark.parametrize("operator", ["gt", "gte", "lt", "lte"])
def test_ordering_against_a_non_numeric_string_is_always_false(operator: str) -> None:
    assert check({"op": operator, "path": "ctx.plan", "value": 5}) is False


def test_a_numeric_string_is_coerced() -> None:
    assert eval_when({"op": "gt", "path": "ctx.n", "value": 4}, {"n": "5"}) is True


def test_null_coerces_to_zero_as_javascript_does() -> None:
    assert check({"op": "gte", "path": "ctx.nothing", "value": 0}) is True


# --- Logical operators ---------------------------------------------------


def test_an_empty_and_is_true_and_an_empty_or_is_false() -> None:
    assert check({"op": "and", "conditions": []}) is True
    assert check({"op": "or", "conditions": []}) is False


def test_and_or_accept_the_legacy_args_spelling() -> None:
    branch = {"op": "exists", "path": "ctx.plan"}
    assert check({"op": "and", "args": [branch]}) is True
    assert check({"op": "or", "args": [branch]}) is True


def test_conditions_wins_over_args_when_both_are_present() -> None:
    assert (
        check(
            {
                "op": "and",
                "conditions": [{"op": "exists", "path": "ctx.nope"}],
                "args": [{"op": "exists", "path": "ctx.plan"}],
            }
        )
        is False
    )


def test_not_accepts_both_spellings() -> None:
    inner = {"op": "exists", "path": "ctx.nope"}
    assert check({"op": "not", "condition": inner}) is True
    assert check({"op": "not", "arg": inner}) is True


def test_not_without_a_condition_is_true() -> None:
    """`not` of an unreadable condition, which is false, is true.

    The Node implementation raises here; structural validation rejects such a
    bundle first, and answering rather than crashing is what the policy language
    specifies for anything a runtime cannot interpret.
    """
    assert check({"op": "not"}) is True


def test_nested_trees_are_evaluated() -> None:
    assert (
        check(
            {
                "op": "and",
                "conditions": [
                    {"op": "eq", "path": "ctx.plan", "value": "pro"},
                    {"op": "not", "condition": {"op": "exists", "path": "ctx.nope"}},
                    {
                        "op": "or",
                        "conditions": [
                            {"op": "gt", "path": "ctx.n", "value": 100},
                            {"op": "in", "path": "ctx.n", "values": [5]},
                        ],
                    },
                ],
            }
        )
        is True
    )


# --- Robustness ----------------------------------------------------------


def test_an_unknown_operator_is_false_not_an_error() -> None:
    """An older runtime must not crash on a newer policy language."""
    assert check({"op": "matches", "path": "ctx.plan", "value": ".*"}) is False


@pytest.mark.parametrize("node", [None, "nope", 7, [], {"path": "a"}])
def test_a_malformed_node_is_false(node: Any) -> None:
    assert check(node) is False


# --- The primitives ------------------------------------------------------


def test_js_strict_equals_compares_objects_by_identity() -> None:
    value: dict[str, int] = {"a": 1}
    assert js_strict_equals(value, value) is True
    assert js_strict_equals({"a": 1}, {"a": 1}) is False
    assert js_strict_equals([1], [1]) is False


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        (None, 0.0),
        (True, 1.0),
        (False, 0.0),
        ("", 0.0),
        ("  ", 0.0),
        ("5", 5.0),
        ("0x10", 16.0),
        ([], 0.0),
        ([5], 5.0),
        (5, 5.0),
    ],
)
def test_js_number_coercion(value: Any, expected: float) -> None:
    assert js_number(value) == expected


@pytest.mark.parametrize("value", ["abc", [1, 2], {}, MISSING])
def test_js_number_is_nan_for_anything_unreadable(value: Any) -> None:
    assert js_number(value) != js_number(value)

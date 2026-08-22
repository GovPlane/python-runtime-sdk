"""Context validation."""

from __future__ import annotations

from typing import Any

import pytest

from govplane_sdk.engine import (
    DEFAULT_CONTEXT_POLICY,
    ContextPolicy,
    TargetInput,
    validate_context,
)
from govplane_sdk.errors import GovplaneError
from tests.engine.conftest import TARGET, bundle, engine_for

POLICY = ContextPolicy(allowed_keys=("plan", "amount", "flag", "tags"))


def check(context: dict[str, Any], policy: ContextPolicy = POLICY) -> None:
    validate_context(context, policy)


def test_an_allowed_context_passes() -> None:
    check({"plan": "pro", "amount": 5, "flag": True, "tags": ["a"]})


def test_an_empty_context_passes() -> None:
    check({})


def test_an_unlisted_key_is_refused() -> None:
    with pytest.raises(GovplaneError) as excinfo:
        check({"unexpected": 1})
    assert excinfo.value.code == "CONTEXT_INVALID"
    assert excinfo.value.message == "Context key not allowed: unexpected"


def test_allowed_keys_may_be_written_with_a_ctx_prefix() -> None:
    check({"plan": "pro"}, ContextPolicy(allowed_keys=("ctx.plan",)))


def test_null_values_are_skipped() -> None:
    check({"plan": None})


@pytest.mark.parametrize("value", [1, 1.5, True, False])
def test_numbers_and_booleans_are_always_acceptable(value: Any) -> None:
    check({"amount": value})


def test_a_string_may_not_exceed_the_limit() -> None:
    policy = ContextPolicy(allowed_keys=("plan",), max_string_len=3)
    check({"plan": "abc"}, policy)
    with pytest.raises(GovplaneError, match="Context value too long: plan"):
        check({"plan": "abcd"}, policy)


def test_an_array_may_not_exceed_the_limit() -> None:
    policy = ContextPolicy(allowed_keys=("tags",), max_array_len=2)
    check({"tags": ["a", "b"]}, policy)
    with pytest.raises(GovplaneError, match="Context array too long: tags"):
        check({"tags": ["a", "b", "c"]}, policy)


def test_array_items_must_be_strings() -> None:
    with pytest.raises(GovplaneError, match="Invalid array value type: tags"):
        check({"tags": [1]})


def test_array_items_obey_the_string_limit() -> None:
    policy = ContextPolicy(allowed_keys=("tags",), max_string_len=2)
    with pytest.raises(GovplaneError, match="Invalid array value length: tags"):
        check({"tags": ["abc"]}, policy)


def test_a_nested_object_is_refused() -> None:
    with pytest.raises(GovplaneError, match="Invalid context type for plan"):
        check({"plan": {"nested": True}})


# --- PII heuristics ------------------------------------------------------


@pytest.mark.parametrize(
    "key",
    ["email", "userEmail", "phone", "lastName", "address", "city", "ssn", "passport", "clientIp"],
)
def test_keys_that_look_like_personal_data_are_blocked(key: str) -> None:
    policy = ContextPolicy(allowed_keys=(key,))
    with pytest.raises(GovplaneError, match="looks like PII"):
        check({key: "x"}, policy)


def test_the_heuristic_over_matches_and_that_is_deliberate() -> None:
    """`ip` also matches `recipient`; `name` matches `username`.

    A false positive costs one rename; a false negative puts personal data in a
    policy trace. Documented so it reads as a choice rather than a bug.
    """
    policy = ContextPolicy(allowed_keys=("recipient", "username"))
    for key in ("recipient", "username"):
        with pytest.raises(GovplaneError, match="looks like PII"):
            check({key: "x"}, policy)


def test_the_heuristic_can_be_switched_off() -> None:
    check({"email": "x"}, ContextPolicy(allowed_keys=("email",), block_likely_pii_keys=False))


def test_an_unlisted_key_is_refused_before_the_pii_check() -> None:
    with pytest.raises(GovplaneError, match="not allowed"):
        check({"email": "x"})


# --- Defaults ------------------------------------------------------------


def test_a_policy_with_only_keys_gets_the_looser_limits() -> None:
    """80 and 25, not the 64 and 10 the sample policy carries."""
    policy = ContextPolicy(allowed_keys=("plan", "tags"))
    check({"plan": "x" * 80})
    with pytest.raises(GovplaneError):
        check({"plan": "x" * 81}, policy)
    check({"tags": ["a"] * 25}, policy)


def test_the_default_policy_is_a_small_sample() -> None:
    """Which is exactly why the client does not enforce it unless asked."""
    assert set(DEFAULT_CONTEXT_POLICY.allowed_keys) == {
        "plan",
        "country",
        "requestTier",
        "feature",
        "amount",
        "isAuthenticated",
        "role",
    }
    assert DEFAULT_CONTEXT_POLICY.max_string_len == 64


# --- Through the engine --------------------------------------------------


def test_the_engine_enforces_the_policy_when_asked() -> None:
    engine = engine_for(bundle(), validate_context=True, context_policy=POLICY)
    with pytest.raises(GovplaneError, match="not allowed"):
        engine.evaluate(TargetInput(TARGET, {"nope": 1}))


def test_the_engine_skips_validation_when_told_to() -> None:
    engine = engine_for(bundle(), validate_context=False)
    assert engine.evaluate(TargetInput(TARGET, {"nope": 1})).decision == "allow"

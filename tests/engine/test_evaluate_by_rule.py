"""Addressing one rule directly, instead of a target."""

from __future__ import annotations

from typing import Any

import pytest

from govplane_sdk.engine import RuleInput, Target, TargetInput
from govplane_sdk.errors import RuleNotFoundError
from tests.engine.conftest import TARGET, bundle, engine_for, policy, rule

OTHER = Target(service="billing", resource="invoices", action="write")


def test_answering_by_rule_id_agrees_with_answering_by_target() -> None:
    """The property that makes one implementation instead of two worthwhile."""
    document = bundle(
        policy(
            defaults={"effect": "deny"},
            rules=[rule(when={"op": "gte", "path": "ctx.n", "value": 5}, effect={"type": "deny"})],
        )
    )
    engine = engine_for(document)
    for context in ({"n": 9}, {"n": 1}, {}):
        by_target = engine.evaluate(TargetInput(TARGET, context))
        by_rule = engine.evaluate(RuleInput("r1", context=context))
        assert by_target.to_dict() == by_rule.to_dict()


def test_a_rule_is_evaluated_even_when_its_target_does_not_match() -> None:
    """The caller addressed it directly; its target says what it is about."""
    document = bundle(policy(rules=[rule(target=OTHER.to_dict())]))
    assert engine_for(document).evaluate(RuleInput("r1")).decision == "allow"


def test_a_named_rule_puts_its_policy_in_scope() -> None:
    document = bundle(
        policy(defaults={"effect": "deny"}, rules=[rule(when={"op": "exists", "path": "ctx.nope"})])
    )
    decision = engine_for(document).evaluate(RuleInput("r1"))
    assert decision.decision == "deny"
    assert decision.reason == "default"


def test_a_policy_key_narrows_the_search() -> None:
    document = bundle(
        policy(policyKey="a", rules=[rule(effect={"type": "allow"})]),
        policy(policyKey="b", rules=[rule(effect={"type": "deny"})]),
    )
    engine = engine_for(document)
    assert engine.evaluate(RuleInput("r1", policy_key="b")).decision == "deny"
    assert engine.evaluate(RuleInput("r1", policy_key="a")).decision == "allow"


def test_without_a_policy_key_the_first_match_in_bundle_order_wins() -> None:
    document = bundle(
        policy(policyKey="a", rules=[rule(effect={"type": "allow"})]),
        policy(policyKey="b", rules=[rule(effect={"type": "deny"})]),
    )
    decision = engine_for(document).evaluate(RuleInput("r1"))
    assert decision.policy_key == "a"


def test_rules_in_other_policies_are_not_even_considered() -> None:
    document = bundle(
        policy(policyKey="a", rules=[rule(id="x")]),
        policy(policyKey="b", rules=[rule(id="r1")]),
    )
    _, trace = engine_for(document).evaluate_with_trace(RuleInput("r1"), _force_full())
    assert trace is not None
    assert trace.summary.rules_seen == 1


def _force_full() -> Any:
    from govplane_sdk.engine import TraceLevel, TraceOptions

    return TraceOptions(level=TraceLevel.FULL, force=True)


# --- Failures ------------------------------------------------------------


def test_an_unknown_rule_raises_rather_than_denying() -> None:
    """A typo must not be reported as a policy decision nobody investigates."""
    with pytest.raises(RuleNotFoundError) as excinfo:
        engine_for(bundle()).evaluate(RuleInput("nope"))
    assert excinfo.value.code == "RULE_NOT_FOUND"
    assert 'No rule "nope" in this bundle.' in excinfo.value.message


def test_an_unknown_policy_is_named() -> None:
    with pytest.raises(RuleNotFoundError) as excinfo:
        engine_for(bundle()).evaluate(RuleInput("r1", policy_key="nope"))
    assert 'No policy "nope" in this bundle.' in excinfo.value.message


def test_a_rule_missing_from_a_named_policy_is_named() -> None:
    with pytest.raises(RuleNotFoundError) as excinfo:
        engine_for(bundle()).evaluate(RuleInput("nope", policy_key="p"))
    assert 'Policy "p" has no rule "nope".' in excinfo.value.message


def test_the_default_marker_is_not_addressable() -> None:
    with pytest.raises(RuleNotFoundError) as excinfo:
        engine_for(bundle()).evaluate(RuleInput("__default__"))
    assert "marker for a policy default" in excinfo.value.message


def test_a_rule_lookup_against_an_absent_bundle_denies_rather_than_raising() -> None:
    """There is no bundle to be absent from, so this is deny-by-default."""
    assert engine_for(None).evaluate(RuleInput("r1")).decision == "deny"

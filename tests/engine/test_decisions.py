"""Decision semantics: precedence, ordering, defaults and deny-by-default."""

from __future__ import annotations

from typing import Any

import pytest

from govplane_sdk.engine import Target, TargetInput
from tests.engine.conftest import TARGET, bundle, engine_for, policy, rule

OTHER = Target(service="billing", resource="invoices", action="write")


def decide(document: Any, context: dict[str, Any] | None = None, **options: Any) -> Any:
    return engine_for(document, **options).evaluate(TargetInput(TARGET, context or {}))


# --- Precedence ----------------------------------------------------------


def test_precedence_beats_priority() -> None:
    """A kill switch at priority 1 outranks an allow at priority 100."""
    document = bundle(
        policy(
            rules=[
                rule(id="a", priority=100, effect={"type": "allow"}),
                rule(
                    id="b",
                    priority=1,
                    effect={"type": "kill_switch", "killSwitch": {"service": "api"}},
                ),
            ]
        )
    )
    assert decide(document).decision == "kill_switch"


@pytest.mark.parametrize(
    ("higher", "lower"),
    [("kill_switch", "deny"), ("deny", "throttle"), ("throttle", "allow"), ("allow", "custom")],
)
def test_the_precedence_order(higher: str, lower: str) -> None:
    def effect(kind: str) -> dict[str, Any]:
        if kind == "kill_switch":
            return {"type": kind, "killSwitch": {"service": "api"}}
        if kind == "throttle":
            return {"type": kind, "throttle": {"limit": 5, "windowSeconds": 60, "key": "ip"}}
        if kind == "custom":
            return {"type": kind, "value": "x"}
        return {"type": kind}

    document = bundle(
        policy(
            rules=[
                rule(id="a", priority=1, effect=effect(higher)),
                rule(id="b", priority=100, effect=effect(lower)),
            ]
        )
    )
    assert decide(document).decision == higher


# --- Ordering within one effect ------------------------------------------


def test_priority_descending_wins_within_one_effect() -> None:
    document = bundle(
        policy(
            rules=[
                rule(id="low", priority=1, effect={"type": "allow"}),
                rule(id="high", priority=99, effect={"type": "allow"}),
            ]
        )
    )
    assert decide(document).rule_id == "high"


def test_policy_key_breaks_a_priority_tie() -> None:
    document = bundle(
        policy(policyKey="b", rules=[rule(id="x")]),
        policy(policyKey="a", rules=[rule(id="x")]),
    )
    assert decide(document).policy_key == "a"


def test_rule_id_breaks_a_policy_key_tie() -> None:
    document = bundle(policy(rules=[rule(id="z"), rule(id="a")]))
    assert decide(document).rule_id == "a"


# --- Throttles -----------------------------------------------------------


def test_the_strictest_throttle_wins_not_the_highest_priority() -> None:
    document = bundle(
        policy(
            rules=[
                rule(
                    id="loose",
                    priority=100,
                    effect={
                        "type": "throttle",
                        "throttle": {"limit": 100, "windowSeconds": 60, "key": "ip"},
                    },
                ),
                rule(
                    id="tight",
                    priority=1,
                    effect={
                        "type": "throttle",
                        "throttle": {"limit": 10, "windowSeconds": 60, "key": "ip"},
                    },
                ),
            ]
        )
    )
    decision = decide(document)
    assert decision.rule_id == "tight"
    assert decision.throttle["limit"] == 10


def test_strictness_is_a_rate_not_a_limit() -> None:
    """10 per 60s is stricter than 100 per 1s, despite the larger number."""
    document = bundle(
        policy(
            rules=[
                rule(
                    id="per-second",
                    priority=100,
                    effect={
                        "type": "throttle",
                        "throttle": {"limit": 100, "windowSeconds": 1, "key": "ip"},
                    },
                ),
                rule(
                    id="per-minute",
                    priority=1,
                    effect={
                        "type": "throttle",
                        "throttle": {"limit": 10, "windowSeconds": 60, "key": "ip"},
                    },
                ),
            ]
        )
    )
    assert decide(document).rule_id == "per-minute"


def test_a_zero_window_does_not_divide_by_zero() -> None:
    document = bundle(
        policy(
            rules=[
                rule(
                    id="broken",
                    effect={
                        "type": "throttle",
                        "throttle": {"limit": 1, "windowSeconds": 0, "key": "ip"},
                    },
                ),
            ]
        )
    )
    assert decide(document).decision == "throttle"


# --- Rule status ---------------------------------------------------------


@pytest.mark.parametrize("status", ["disabled", "draft", "", None, "ACTIVE"])
def test_only_the_exact_string_active_fires(status: Any) -> None:
    document = bundle(policy(rules=[{**rule(), "status": status}]))
    assert decide(document).reason == "default"


def test_a_rule_with_no_status_never_fires() -> None:
    without_status = {key: value for key, value in rule().items() if key != "status"}
    assert decide(bundle(policy(rules=[without_status]))).reason == "default"


# --- Defaults ------------------------------------------------------------


def test_a_default_applies_when_a_governing_rule_does_not_fire() -> None:
    document = bundle(
        policy(defaults={"effect": "deny"}, rules=[rule(when={"op": "exists", "path": "ctx.nope"})])
    )
    decision = decide(document)
    assert decision.decision == "deny"
    assert decision.reason == "default"
    assert decision.rule_id is None
    assert decision.policy_key == "p"


def test_a_default_does_not_speak_for_a_target_its_policy_does_not_govern() -> None:
    """Without this, one deny-by-default policy denies the entire bundle."""
    document = bundle(
        policy(policyKey="deny-everything", defaults={"effect": "deny"}, rules=[]),
        policy(policyKey="orders", rules=[rule(effect={"type": "allow"})]),
    )
    assert decide(document).decision == "allow"


def test_a_policy_is_governed_even_when_its_only_rule_is_disabled() -> None:
    """Turning a rule off must not swap the policy's default for the global one."""
    document = bundle(policy(defaults={"effect": "allow"}, rules=[rule(status="off")]))
    decision = decide(document)
    assert decision.decision == "allow"
    assert decision.reason == "default"


def test_a_policy_with_no_rules_governs_nothing() -> None:
    document = bundle(policy(defaults={"effect": "allow"}, rules=[]))
    assert decide(document).decision == "deny"


def test_an_explicit_rule_outranks_a_default_of_the_same_effect() -> None:
    document = bundle(policy(defaults={"effect": "allow"}, rules=[rule()]))
    assert decide(document).reason == "rule"


# --- Deny by default -----------------------------------------------------


def test_nothing_matching_denies() -> None:
    assert engine_for(bundle()).evaluate(TargetInput(OTHER)).decision == "deny"


@pytest.mark.parametrize("document", [None, {}, {"schemaVersion": 2}, "nope"])
def test_a_missing_or_wrong_version_bundle_denies(document: Any) -> None:
    decision = decide(document)
    assert decision.decision == "deny"
    assert decision.reason == "default"


# --- then / else effects -------------------------------------------------


def test_then_effect_is_used_when_the_condition_holds() -> None:
    document = bundle(
        policy(
            rules=[
                rule(
                    when={"op": "exists", "path": "ctx.plan"},
                    thenEffect={"type": "deny"},
                    effect={"type": "allow"},
                )
            ]
        )
    )
    assert decide(document, {"plan": "pro"}).decision == "deny"


def test_effect_is_the_fallback_when_there_is_no_then_effect() -> None:
    document = bundle(
        policy(rules=[rule(when={"op": "exists", "path": "ctx.plan"}, effect={"type": "deny"})])
    )
    assert decide(document, {"plan": "pro"}).decision == "deny"


def test_else_effect_is_used_when_the_condition_fails() -> None:
    document = bundle(
        policy(
            rules=[
                rule(
                    when={"op": "exists", "path": "ctx.nope"},
                    elseEffect={"type": "deny"},
                    effect={"type": "allow"},
                )
            ]
        )
    )
    assert decide(document).decision == "deny"


def test_without_an_else_effect_a_false_condition_is_silent() -> None:
    document = bundle(
        policy(
            defaults={"effect": "custom", "customEffect": "fell-through"},
            rules=[rule(when={"op": "exists", "path": "ctx.nope"})],
        )
    )
    decision = decide(document)
    assert decision.decision == "custom"
    assert decision.value == "fell-through"


# --- Custom effects ------------------------------------------------------


def test_a_custom_effect_carries_its_raw_value() -> None:
    document = bundle(policy(rules=[rule(effect={"type": "custom", "value": "gold"})]))
    decision = decide(document)
    assert decision.decision == "custom"
    assert decision.value == "gold"
    assert "parsedValue" not in decision.to_dict()


def test_a_custom_effect_is_parsed_on_request() -> None:
    document = bundle(policy(rules=[rule(effect={"type": "custom", "value": '{"tier":"gold"}'})]))
    decision = decide(document, parse_custom_effect=True)
    assert decision.parsed_value == {"tier": "gold"}
    assert decision.to_dict()["parsedValue"] == {"tier": "gold"}


def test_unparseable_custom_json_leaves_the_parsed_value_unset() -> None:
    document = bundle(policy(rules=[rule(effect={"type": "custom", "value": "not json"})]))
    decision = decide(document, parse_custom_effect=True)
    assert "parsedValue" not in decision.to_dict()
    assert decision.value == "not json"


# --- The decision object -------------------------------------------------


def test_a_default_decision_carries_no_rule_id() -> None:
    document = bundle(policy(defaults={"effect": "deny"}, rules=[rule(status="off")]))
    assert "ruleId" not in decide(document).to_dict()


def test_the_wire_shape_is_camel_case() -> None:
    document = bundle(
        policy(
            rules=[
                rule(
                    effect={
                        "type": "kill_switch",
                        "killSwitch": {"service": "api", "reason": "incident"},
                    }
                )
            ]
        )
    )
    assert decide(document).to_dict() == {
        "decision": "kill_switch",
        "reason": "rule",
        "policyKey": "p",
        "ruleId": "r1",
        "killSwitch": {"service": "api", "reason": "incident"},
    }


# --- Malformed rules are discarded, not fatal ----------------------------


@pytest.mark.parametrize("effect", [None, {}, {"type": 7}, "allow"])
def test_an_unusable_effect_is_discarded(effect: Any) -> None:
    document = bundle(policy(defaults={"effect": "deny"}, rules=[rule(effect=effect)]))
    assert decide(document).reason == "default"


def test_a_non_object_rule_is_ignored() -> None:
    assert decide(bundle(policy(rules=[None, 7, rule()]))).decision == "allow"


def test_a_non_object_policy_is_ignored() -> None:
    assert decide(bundle(None, policy())).decision == "allow"  # type: ignore[arg-type]

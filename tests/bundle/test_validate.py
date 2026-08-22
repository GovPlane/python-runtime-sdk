"""Structural validation, code by code.

Every code the validator can emit gets a case here, because the codes are the
contract: `@govplane/cli`, `gp-worker` and both SDKs are expected to name the
same problem the same way, and an operator who greps one codebase for a code
they saw in a log needs to find it.
"""

from __future__ import annotations

from typing import Any

import pytest

from govplane_sdk.bundle.validate import validate_bundle


def codes(document: Any, **kwargs: Any) -> list[str]:
    return [issue.code for issue in validate_bundle(document, **kwargs)]


def bundle(**overrides: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "schemaVersion": 1,
        "orgId": "org_1",
        "projectId": "proj_1",
        "env": "prod",
        "policies": [],
    }
    base.update(overrides)
    return base


def policy(**overrides: Any) -> dict[str, Any]:
    base: dict[str, Any] = {"policyKey": "p", "activeVersion": 1, "rules": []}
    base.update(overrides)
    return base


def rule(**overrides: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "id": "r1",
        "status": "active",
        "priority": 10,
        "target": {"service": "api", "resource": "orders", "action": "read"},
        "effect": {"type": "allow"},
    }
    base.update(overrides)
    return base


# --- Document level ------------------------------------------------------


@pytest.mark.parametrize("document", [None, [], "nope", 7, True])
def test_a_non_object_document_is_rejected_alone(document: Any) -> None:
    """Reported on its own: nothing else can be checked about a non-object."""
    assert codes(document) == ["DOCUMENT_NOT_OBJECT"]


def test_a_valid_bundle_has_no_issues() -> None:
    assert validate_bundle(bundle()) == []


@pytest.mark.parametrize("value", [0, 2, "1", None, [1]])
def test_the_schema_version_must_be_one(value: Any) -> None:
    assert "INVALID_SCHEMA_VERSION" in codes(bundle(schemaVersion=value))


def test_a_boolean_schema_version_is_not_one() -> None:
    """`True == 1` in Python, so the obvious comparison would accept it."""
    issues = validate_bundle(bundle(schemaVersion=True))
    assert [issue.code for issue in issues] == ["INVALID_SCHEMA_VERSION"]
    assert issues[0].message == "schemaVersion must be 1, got: true"


def test_a_missing_schema_version_says_undefined_not_none() -> None:
    document = bundle()
    del document["schemaVersion"]
    assert validate_bundle(document)[0].message == "schemaVersion must be 1, got: undefined"


def test_a_float_one_is_accepted_as_the_schema_version() -> None:
    """JavaScript has one number type, so `1.0 === 1`."""
    assert validate_bundle(bundle(schemaVersion=1.0)) == []


# --- Scope ---------------------------------------------------------------


def test_scope_is_required_by_default() -> None:
    document = bundle()
    del document["orgId"]
    del document["projectId"]
    assert codes(document) == ["MISSING_SCOPE_FIELDS", "MISSING_SCOPE_FIELDS"]


def test_scope_is_optional_for_a_local_bundle() -> None:
    document = bundle()
    del document["orgId"]
    del document["projectId"]
    assert validate_bundle(document, scope="optional") == []


@pytest.mark.parametrize("value", ["", "   ", None, 7])
def test_a_blank_scope_field_is_missing(value: Any) -> None:
    assert "MISSING_SCOPE_FIELDS" in codes(bundle(orgId=value))


# --- Environment ---------------------------------------------------------


@pytest.mark.parametrize("value", ["prod", "staging", "dev", "test"])
def test_every_known_environment_is_accepted(value: Any) -> None:
    assert validate_bundle(bundle(env=value)) == []


def test_an_unknown_environment_is_rejected() -> None:
    issues = validate_bundle(bundle(env="production"))
    assert [issue.code for issue in issues] == ["INVALID_ENV"]
    assert "prod, staging, dev, test" in issues[0].message


@pytest.mark.parametrize("value", ["", None, 7])
def test_a_missing_environment_is_rejected(value: Any) -> None:
    assert "INVALID_ENV" in codes(bundle(env=value))


# --- Bundle version ------------------------------------------------------


@pytest.mark.parametrize("value", [1, 7, 1.0, 1000000])
def test_a_whole_bundle_version_is_accepted(value: Any) -> None:
    assert validate_bundle(bundle(bundleVersion=value)) == []


@pytest.mark.parametrize("value", [0, -1, 1.5, "1", None, True])
def test_an_invalid_bundle_version_is_rejected(value: Any) -> None:
    assert "INVALID_BUNDLE_VERSION" in codes(bundle(bundleVersion=value))


def test_an_absent_bundle_version_is_fine() -> None:
    assert validate_bundle(bundle()) == []


# --- Policies ------------------------------------------------------------


@pytest.mark.parametrize("value", [None, "nope", {}, 7])
def test_policies_must_be_an_array(value: Any) -> None:
    assert codes(bundle(policies=value)) == ["POLICIES_NOT_ARRAY"]


@pytest.mark.parametrize("value", [None, "nope", 7, []])
def test_a_policy_must_be_an_object(value: Any) -> None:
    assert codes(bundle(policies=[value])) == ["INVALID_POLICY"]


def test_a_policy_key_is_required() -> None:
    assert "MISSING_POLICY_KEY" in codes(bundle(policies=[policy(policyKey="")]))


def test_duplicate_policy_keys_are_reported() -> None:
    assert "DUPLICATE_POLICY_KEY" in codes(bundle(policies=[policy(), policy()]))


@pytest.mark.parametrize("value", ["1", None, True])
def test_the_active_version_must_be_a_number(value: Any) -> None:
    assert "INVALID_ACTIVE_VERSION" in codes(bundle(policies=[policy(activeVersion=value)]))


def test_rules_must_be_an_array() -> None:
    assert "RULES_NOT_ARRAY" in codes(bundle(policies=[policy(rules=None)]))


# --- Defaults ------------------------------------------------------------


def test_absent_defaults_are_fine_but_null_defaults_are_not() -> None:
    """The distinction `dict.get()` cannot make."""
    assert validate_bundle(bundle(policies=[policy()])) == []
    assert "INVALID_DEFAULT_EFFECT" in codes(bundle(policies=[policy(defaults=None)]))


@pytest.mark.parametrize("effect", ["allow", "deny"])
def test_a_simple_default_is_accepted(effect: str) -> None:
    assert validate_bundle(bundle(policies=[policy(defaults={"effect": effect})])) == []


def test_an_unknown_default_effect_is_rejected() -> None:
    assert "INVALID_DEFAULT_EFFECT" in codes(
        bundle(policies=[policy(defaults={"effect": "maybe"})])
    )


def test_a_kill_switch_default_requires_a_service() -> None:
    assert "MISSING_KILL_SWITCH_SERVICE" in codes(
        bundle(policies=[policy(defaults={"effect": "kill_switch"})])
    )
    assert (
        validate_bundle(
            bundle(
                policies=[
                    policy(defaults={"effect": "kill_switch", "killSwitch": {"service": "api"}})
                ]
            )
        )
        == []
    )


def test_a_throttle_default_requires_numbers_and_a_key() -> None:
    assert "INVALID_THROTTLE_DEFAULT" in codes(
        bundle(policies=[policy(defaults={"effect": "throttle", "throttle": {}})])
    )
    assert (
        validate_bundle(
            bundle(
                policies=[
                    policy(
                        defaults={
                            "effect": "throttle",
                            "throttle": {"limit": 10, "windowSeconds": 60, "key": "ip"},
                        }
                    )
                ]
            )
        )
        == []
    )


def test_a_boolean_throttle_limit_is_not_a_number() -> None:
    assert "INVALID_THROTTLE_DEFAULT" in codes(
        bundle(
            policies=[
                policy(
                    defaults={
                        "effect": "throttle",
                        "throttle": {"limit": True, "windowSeconds": 60, "key": "ip"},
                    }
                )
            ]
        )
    )


def test_a_custom_default_requires_a_custom_effect() -> None:
    assert "INVALID_CUSTOM_DEFAULT" in codes(
        bundle(policies=[policy(defaults={"effect": "custom"})])
    )


# --- Rules ---------------------------------------------------------------


@pytest.mark.parametrize("value", [None, "nope", 7])
def test_a_rule_must_be_an_object(value: Any) -> None:
    assert "INVALID_RULE" in codes(bundle(policies=[policy(rules=[value])]))


def test_a_rule_id_is_required() -> None:
    assert "MISSING_RULE_ID" in codes(bundle(policies=[policy(rules=[rule(id="")])]))


def test_duplicate_rule_ids_are_reported_within_a_policy() -> None:
    assert "DUPLICATE_RULE_ID" in codes(bundle(policies=[policy(rules=[rule(), rule()])]))


def test_rule_ids_are_scoped_to_their_policy() -> None:
    """Two policies may each carry a rule called `r1`; only ids inside one clash."""
    document = bundle(
        policies=[policy(policyKey="a", rules=[rule()]), policy(policyKey="b", rules=[rule()])]
    )
    assert validate_bundle(document) == []


@pytest.mark.parametrize("value", ["10", None, True, float("nan")])
def test_the_priority_must_be_a_number(value: Any) -> None:
    assert "INVALID_RULE_PRIORITY" in codes(bundle(policies=[policy(rules=[rule(priority=value)])]))


def test_a_negative_or_fractional_priority_is_allowed() -> None:
    for value in (-1, 0, 1.5):
        assert validate_bundle(bundle(policies=[policy(rules=[rule(priority=value)])])) == []


def test_a_target_is_required() -> None:
    assert "INVALID_RULE_TARGET" in codes(bundle(policies=[policy(rules=[rule(target=None)])]))


def test_every_target_field_is_required() -> None:
    issues = validate_bundle(bundle(policies=[policy(rules=[rule(target={"service": "api"})])]))
    assert [issue.path.rsplit(".", 1)[-1] for issue in issues] == ["resource", "action"]


# --- Effects -------------------------------------------------------------


@pytest.mark.parametrize("effect_type", ["allow", "deny", "kill_switch", "throttle"])
def test_known_effect_types_are_accepted(effect_type: str) -> None:
    assert (
        validate_bundle(bundle(policies=[policy(rules=[rule(effect={"type": effect_type})])])) == []
    )


@pytest.mark.parametrize("value", [None, {}, {"type": "maybe"}, "allow"])
def test_an_invalid_effect_is_rejected(value: Any) -> None:
    assert "INVALID_RULE_EFFECT" in codes(bundle(policies=[policy(rules=[rule(effect=value)])]))


def test_a_custom_effect_requires_a_value() -> None:
    assert "INVALID_RULE_EFFECT" in codes(
        bundle(policies=[policy(rules=[rule(effect={"type": "custom"})])])
    )


def test_then_and_else_effects_are_validated_when_present() -> None:
    document = bundle(
        policies=[
            policy(
                rules=[
                    rule(
                        when={"op": "eq", "path": "ctx.plan", "value": "pro"},
                        thenEffect={"type": "nope"},
                        elseEffect={"type": "also-nope"},
                    )
                ]
            )
        ]
    )
    assert codes(document) == ["INVALID_RULE_EFFECT", "INVALID_RULE_EFFECT"]


# --- Conditions ----------------------------------------------------------


def test_an_absent_when_is_fine_but_a_null_one_is_not() -> None:
    assert validate_bundle(bundle(policies=[policy(rules=[rule()])])) == []
    assert "INVALID_CONDITION_AST" in codes(bundle(policies=[policy(rules=[rule(when=None)])]))


@pytest.mark.parametrize(
    "condition",
    [
        {"op": "eq", "path": "ctx.plan", "value": "pro"},
        {"op": "exists", "path": "ctx.plan"},
        {"op": "in", "path": "ctx.plan", "values": ["pro", "team"]},
        {"op": "gte", "path": "ctx.n", "value": 5},
        {"op": "not", "condition": {"op": "exists", "path": "ctx.plan"}},
        {"op": "and", "conditions": [{"op": "exists", "path": "a"}]},
        {"op": "or", "args": [{"op": "exists", "path": "a"}]},
    ],
)
def test_well_formed_conditions_are_accepted(condition: Any) -> None:
    assert validate_bundle(bundle(policies=[policy(rules=[rule(when=condition)])])) == []


def test_an_unknown_operator_is_reported() -> None:
    issues = validate_bundle(
        bundle(policies=[policy(rules=[rule(when={"op": "matches", "path": "a"})])])
    )
    assert [issue.code for issue in issues] == ["UNSUPPORTED_CONDITION_OPERATOR"]
    assert issues[0].message == "Unsupported condition operator: matches"


def test_a_missing_operator_says_undefined() -> None:
    issues = validate_bundle(bundle(policies=[policy(rules=[rule(when={"path": "a"})])]))
    assert issues[0].message == "Unsupported condition operator: undefined"


@pytest.mark.parametrize("condition", [{"op": "and"}, {"op": "and", "conditions": []}])
def test_and_requires_a_non_empty_branch_list(condition: Any) -> None:
    assert "INVALID_CONDITION_AST" in codes(bundle(policies=[policy(rules=[rule(when=condition)])]))


def test_not_requires_a_condition() -> None:
    issues = validate_bundle(bundle(policies=[policy(rules=[rule(when={"op": "not"})])]))
    assert issues[0].message == '"not" requires a condition.'


def test_not_with_an_explicit_null_recurses_rather_than_reporting_it_missing() -> None:
    """`??` falls through on null, but only `undefined` is the missing case."""
    issues = validate_bundle(
        bundle(policies=[policy(rules=[rule(when={"op": "not", "arg": None})])])
    )
    assert issues[0].message == "Condition must be an object."


def test_a_comparison_requires_a_path_and_a_scalar_value() -> None:
    issues = validate_bundle(
        bundle(policies=[policy(rules=[rule(when={"op": "eq", "value": {"a": 1}})])])
    )
    assert [issue.path.rsplit(".", 1)[-1] for issue in issues] == ["path", "value"]


def test_in_requires_a_non_empty_values_array() -> None:
    assert "INVALID_CONDITION_AST" in codes(
        bundle(policies=[policy(rules=[rule(when={"op": "in", "path": "a", "values": []})])])
    )


def test_deeply_nested_conditions_are_refused_rather_than_recursed() -> None:
    condition: Any = {"op": "exists", "path": "a"}
    for _ in range(40):
        condition = {"op": "not", "condition": condition}
    issues = validate_bundle(bundle(policies=[policy(rules=[rule(when=condition)])]))
    assert issues[-1].message == "Condition nesting is too deep."


# --- Reporting -----------------------------------------------------------


def test_every_problem_is_reported_not_just_the_first() -> None:
    document = bundle(
        schemaVersion=2, env="nowhere", policies=[policy(policyKey="", activeVersion="x")]
    )
    assert set(codes(document)) == {
        "INVALID_SCHEMA_VERSION",
        "INVALID_ENV",
        "MISSING_POLICY_KEY",
        "INVALID_ACTIVE_VERSION",
    }


def test_paths_locate_the_problem() -> None:
    document = bundle(policies=[policy(), policy(policyKey="q", rules=[rule(target={})])])
    paths = [issue.path for issue in validate_bundle(document)]
    assert "$.policies[1].rules[0].target.service" in paths

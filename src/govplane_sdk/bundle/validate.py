"""Structural validation of a runtime bundle.

The checks and their codes mirror ``@govplane/cli``'s validator, the remote
validator in ``gp-worker`` and the Node SDK's ``bundle/validate.ts``, so a
bundle that ``govplane validate`` accepts is one this SDK will load, and an
operator reading a code in an application log finds the same code in the CLI's
documentation.

This is not a linter. It reports what would make evaluation unsafe or
meaningless, and says nothing about style -- the CLI does that.

Porting note
------------

Four JavaScript idioms in the original do not survive a literal translation,
and each failure mode is *acceptance* of an invalid bundle rather than a
crash:

- ``typeof x === "number"`` -- ``isinstance(True, int)`` is ``True``.
- ``x === 1`` -- ``True == 1``.
- ``Number.isInteger`` -- JSON ``1.0`` is an integer to JavaScript.
- ``x !== undefined`` -- ``dict.get()`` cannot tell absent from ``null``, and
  the two take different branches here: an absent ``defaults`` is fine, a
  ``null`` one is an error.

The first three live in :mod:`govplane_sdk.bundle.types`; the fourth is handled
with ``in`` checks throughout.
"""

from __future__ import annotations

import math
from dataclasses import dataclass
from typing import Any, Literal

from .._internal.jsonio import format_number
from .types import (
    ENVIRONMENTS,
    is_js_number,
    is_js_one,
    is_non_empty_string,
    is_record,
    is_scalar,
    is_whole_number,
)

__all__ = ["Scope", "ValidationIssue", "validate_bundle"]

Scope = Literal["required", "optional"]

EFFECT_TYPES = ("allow", "deny", "kill_switch", "throttle", "custom")

CONDITION_OPERATORS = (
    "eq",
    "neq",
    "ne",
    "gt",
    "gte",
    "lt",
    "lte",
    "and",
    "or",
    "not",
    "in",
    "exists",
)

COMPARISON_OPERATORS = ("eq", "neq", "ne", "gt", "gte", "lt", "lte")

# A condition tree deep enough to hit this is malformed or hostile; either way,
# refusing is better than recursing.
MAX_CONDITION_DEPTH = 32

_MISSING: Any = object()


@dataclass(frozen=True)
class ValidationIssue:
    code: str
    #: JSON path into the document, e.g. ``$.policies[2].rules[0].target``.
    path: str
    message: str


def _js_str(value: Any) -> str:
    """``String(value)``, for messages that quote what they rejected.

    Python's ``str`` renders ``None`` as ``None`` and ``True`` as ``True``, and
    a float ``1.0`` as ``1.0``. An operator comparing this SDK's message with
    the CLI's should see the same text.
    """
    if value is _MISSING:
        return "undefined"
    if value is None:
        return "null"
    if value is True:
        return "true"
    if value is False:
        return "false"
    if isinstance(value, (int, float)):
        return format_number(value)
    if isinstance(value, str):
        return value
    if isinstance(value, list):
        return ",".join(_js_str(item) for item in value)
    return "[object Object]"


def _validate_condition(
    condition: Any,
    path: str,
    issues: list[ValidationIssue],
    depth: int = 0,
) -> None:
    if depth > MAX_CONDITION_DEPTH:
        issues.append(
            ValidationIssue("INVALID_CONDITION_AST", path, "Condition nesting is too deep.")
        )
        return

    if not is_record(condition):
        issues.append(
            ValidationIssue("INVALID_CONDITION_AST", path, "Condition must be an object.")
        )
        return

    operator = condition.get("op", _MISSING)
    if not isinstance(operator, str) or operator not in CONDITION_OPERATORS:
        issues.append(
            ValidationIssue(
                "UNSUPPORTED_CONDITION_OPERATOR",
                f"{path}.op",
                f"Unsupported condition operator: {_js_str(operator)}",
            )
        )
        return

    if operator in ("and", "or"):
        # `conditions` is canonical; `args` is accepted for bundles written
        # against the earlier shape, matching what the engine evaluates.
        branches = condition.get("conditions")
        if not isinstance(branches, list):
            branches = condition.get("args")
        if not isinstance(branches, list) or len(branches) == 0:
            issues.append(
                ValidationIssue(
                    "INVALID_CONDITION_AST",
                    path,
                    f'"{operator}" requires a non-empty conditions array.',
                )
            )
            return
        for index, branch in enumerate(branches):
            _validate_condition(branch, f"{path}.conditions[{index}]", issues, depth + 1)
        return

    if operator == "not":
        # `condition.condition ?? condition.arg`, then a check for `undefined`.
        # `??` falls through on null *and* undefined, but only undefined is the
        # error — so `{"op": "not", "arg": null}` recurses into null and is
        # reported as "must be an object", not as a missing condition.
        inner = condition.get("condition")
        if inner is None:
            inner = condition.get("arg", _MISSING)
        if inner is _MISSING:
            issues.append(
                ValidationIssue("INVALID_CONDITION_AST", path, '"not" requires a condition.')
            )
            return
        _validate_condition(inner, f"{path}.condition", issues, depth + 1)
        return

    if not is_non_empty_string(condition.get("path")):
        issues.append(
            ValidationIssue(
                "INVALID_CONDITION_AST",
                f"{path}.path",
                f'"{operator}" requires a non-empty path.',
            )
        )

    if operator == "in":
        values = condition.get("values")
        if not isinstance(values, list) or len(values) == 0:
            issues.append(
                ValidationIssue(
                    "INVALID_CONDITION_AST",
                    f"{path}.values",
                    '"in" requires a non-empty values array.',
                )
            )
        return

    if operator in COMPARISON_OPERATORS and not is_scalar(condition.get("value")):
        issues.append(
            ValidationIssue(
                "INVALID_CONDITION_AST",
                f"{path}.value",
                f'"{operator}" requires a scalar value.',
            )
        )


def _validate_effect(effect: Any, path: str, issues: list[ValidationIssue]) -> None:
    if not is_record(effect):
        issues.append(
            ValidationIssue("INVALID_RULE_EFFECT", path, "effect must be an object with a type.")
        )
        return

    effect_type = effect.get("type")
    if not isinstance(effect_type, str) or effect_type not in EFFECT_TYPES:
        issues.append(
            ValidationIssue(
                "INVALID_RULE_EFFECT",
                f"{path}.type",
                f"effect.type must be one of: {', '.join(EFFECT_TYPES)}",
            )
        )
        return

    if effect_type == "custom" and not is_non_empty_string(effect.get("value")):
        issues.append(
            ValidationIssue(
                "INVALID_RULE_EFFECT",
                f"{path}.value",
                "A custom effect requires a non-empty value.",
            )
        )


def _validate_defaults(policy: dict[str, Any], path: str, issues: list[ValidationIssue]) -> None:
    # Absent is fine — a policy need not have a default. Present-but-null is
    # not, which is why this is an `in` check rather than a `.get()`.
    if "defaults" not in policy:
        return
    defaults = policy["defaults"]

    if not is_record(defaults):
        issues.append(
            ValidationIssue("INVALID_DEFAULT_EFFECT", path, "defaults must be an object.")
        )
        return

    effect = defaults.get("effect")
    if not isinstance(effect, str) or effect not in EFFECT_TYPES:
        issues.append(
            ValidationIssue(
                "INVALID_DEFAULT_EFFECT",
                f"{path}.effect",
                f"defaults.effect must be one of: {', '.join(EFFECT_TYPES)}",
            )
        )
        return

    if effect == "kill_switch":
        kill_switch = defaults.get("killSwitch")
        if not is_record(kill_switch) or not is_non_empty_string(kill_switch.get("service")):
            issues.append(
                ValidationIssue(
                    "MISSING_KILL_SWITCH_SERVICE",
                    f"{path}.killSwitch.service",
                    "A kill_switch default requires killSwitch.service.",
                )
            )

    if effect == "throttle":
        throttle = defaults.get("throttle")
        if (
            not is_record(throttle)
            or not is_js_number(throttle.get("limit"))
            or not is_js_number(throttle.get("windowSeconds"))
            or not is_non_empty_string(throttle.get("key"))
        ):
            issues.append(
                ValidationIssue(
                    "INVALID_THROTTLE_DEFAULT",
                    f"{path}.throttle",
                    "A throttle default requires numeric limit and windowSeconds, and a key.",
                )
            )

    if effect == "custom" and not is_non_empty_string(defaults.get("customEffect")):
        issues.append(
            ValidationIssue(
                "INVALID_CUSTOM_DEFAULT",
                f"{path}.customEffect",
                "A custom default requires a non-empty customEffect.",
            )
        )


def _validate_rule(
    rule: Any,
    path: str,
    issues: list[ValidationIssue],
    seen_ids: set[str],
) -> None:
    if not is_record(rule):
        issues.append(ValidationIssue("INVALID_RULE", path, "Rule must be an object."))
        return

    rule_id = rule.get("id")
    if not is_non_empty_string(rule_id):
        issues.append(ValidationIssue("MISSING_RULE_ID", f"{path}.id", "id is required."))
    elif rule_id in seen_ids:
        issues.append(
            ValidationIssue("DUPLICATE_RULE_ID", f"{path}.id", f'Duplicate rule id: "{rule_id}"')
        )
    else:
        seen_ids.add(rule_id)

    priority = rule.get("priority")
    if not is_js_number(priority) or (isinstance(priority, float) and math.isnan(priority)):
        issues.append(
            ValidationIssue(
                "INVALID_RULE_PRIORITY", f"{path}.priority", "priority must be a number."
            )
        )

    target = rule.get("target")
    if not is_record(target):
        issues.append(
            ValidationIssue("INVALID_RULE_TARGET", f"{path}.target", "target is required.")
        )
    else:
        for field in ("service", "resource", "action"):
            if not is_non_empty_string(target.get(field)):
                issues.append(
                    ValidationIssue(
                        "INVALID_RULE_TARGET",
                        f"{path}.target.{field}",
                        f"target.{field} is required.",
                    )
                )

    _validate_effect(rule.get("effect"), f"{path}.effect", issues)

    if "when" in rule:
        _validate_condition(rule["when"], f"{path}.when", issues)
    if "thenEffect" in rule:
        _validate_effect(rule["thenEffect"], f"{path}.thenEffect", issues)
    if "elseEffect" in rule:
        _validate_effect(rule["elseEffect"], f"{path}.elseEffect", issues)


def _validate_policy(
    policy: Any,
    path: str,
    issues: list[ValidationIssue],
    seen_keys: set[str],
) -> None:
    if not is_record(policy):
        issues.append(ValidationIssue("INVALID_POLICY", path, "Policy must be an object."))
        return

    policy_key = policy.get("policyKey")
    if not is_non_empty_string(policy_key):
        issues.append(
            ValidationIssue("MISSING_POLICY_KEY", f"{path}.policyKey", "policyKey is required.")
        )
    elif policy_key in seen_keys:
        issues.append(
            ValidationIssue(
                "DUPLICATE_POLICY_KEY",
                f"{path}.policyKey",
                f'Duplicate policy key: "{policy_key}"',
            )
        )
    else:
        seen_keys.add(policy_key)

    if not is_js_number(policy.get("activeVersion")):
        issues.append(
            ValidationIssue(
                "INVALID_ACTIVE_VERSION",
                f"{path}.activeVersion",
                "activeVersion must be a number.",
            )
        )

    _validate_defaults(policy, f"{path}.defaults", issues)

    rules = policy.get("rules")
    if not isinstance(rules, list):
        issues.append(
            ValidationIssue("RULES_NOT_ARRAY", f"{path}.rules", "rules must be an array.")
        )
        return

    seen_rule_ids: set[str] = set()
    for index, rule in enumerate(rules):
        _validate_rule(rule, f"{path}.rules[{index}]", issues, seen_rule_ids)


def validate_bundle(document: Any, *, scope: Scope = "required") -> list[ValidationIssue]:
    """Validates a bundle's structure.

    Returns **every** problem rather than stopping at the first, so a malformed
    bundle can be fixed in one pass instead of one error at a time.

    ``scope`` decides whether ``orgId`` and ``projectId`` are required:
    ``"required"`` for bundles fetched from Govplane Cloud, where the control
    plane always materialises a scope and its absence means something went
    wrong in transit; ``"optional"`` for local bundles, which are built without
    one. Anything other than the literal ``"optional"`` requires scope, which
    matches the original's ``options.scope !== 'optional'``.
    """
    if not is_record(document):
        return [ValidationIssue("DOCUMENT_NOT_OBJECT", "$", "Bundle must be a JSON object.")]

    issues: list[ValidationIssue] = []

    if not is_js_one(document.get("schemaVersion", _MISSING)):
        issues.append(
            ValidationIssue(
                "INVALID_SCHEMA_VERSION",
                "$.schemaVersion",
                f"schemaVersion must be 1, got: {_js_str(document.get('schemaVersion', _MISSING))}",
            )
        )

    if scope != "optional":
        for field in ("orgId", "projectId"):
            if not is_non_empty_string(document.get(field)):
                issues.append(
                    ValidationIssue(
                        "MISSING_SCOPE_FIELDS",
                        f"$.{field}",
                        f"{field} is required for a bundle fetched from Govplane Cloud.",
                    )
                )

    env = document.get("env")
    if not is_non_empty_string(env):
        issues.append(ValidationIssue("INVALID_ENV", "$.env", "env is required."))
    elif env not in ENVIRONMENTS:
        issues.append(
            ValidationIssue(
                "INVALID_ENV", "$.env", f"env must be one of: {', '.join(ENVIRONMENTS)}"
            )
        )

    # A revision counter, not a schema version: it climbs every time the control
    # plane materialises the bundle again.
    if "bundleVersion" in document:
        bundle_version = document["bundleVersion"]
        if not is_whole_number(bundle_version) or bundle_version < 1:
            issues.append(
                ValidationIssue(
                    "INVALID_BUNDLE_VERSION",
                    "$.bundleVersion",
                    "bundleVersion must be a whole number of 1 or more.",
                )
            )

    policies = document.get("policies")
    if not isinstance(policies, list):
        issues.append(
            ValidationIssue("POLICIES_NOT_ARRAY", "$.policies", "policies must be an array.")
        )
        return issues

    seen_keys: set[str] = set()
    for index, policy in enumerate(policies):
        _validate_policy(policy, f"$.policies[{index}]", issues, seen_keys)

    return issues

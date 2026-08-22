"""Differential test: this engine against the Node SDK's.

Decision semantics are the policy language's contract, and ``govplane
simulate`` reports them to users -- so a Python engine that quietly disagrees
with the Node one makes the toolkit describe behaviour this runtime does not
have. Hand-written cases prove the cases somebody thought of; this compares
both engines over a generated corpus.

The corpus is built to reach the places a literal translation goes wrong:
JavaScript's ``===`` against Python's ``==`` for booleans and numbers, its
``Number()`` coercion in ordering comparisons, the policy-default scope rule,
throttle strictness, and the tie-break ordering.

Skipped unless the built Node SDK is present.
"""

from __future__ import annotations

import itertools
import json
import subprocess
from pathlib import Path
from typing import Any

import pytest

from govplane_sdk.engine import (
    EngineOptions,
    RuleInput,
    Target,
    TargetInput,
    create_policy_engine,
)


def _node_engine() -> Path | None:
    for ancestor in Path(__file__).resolve().parents:
        candidate = (
            ancestor
            / "SDK"
            / "node"
            / "govplane-runtime-sdk"
            / "dist"
            / "engine"
            / "createPolicyEngine.js"
        )
        if candidate.is_file():
            return candidate
    return None


NODE_ENGINE = _node_engine()

requires_node_sdk = pytest.mark.skipif(
    NODE_ENGINE is None,
    reason="the built Node SDK is not present (expected outside the monorepo)",
)

TARGET = {"service": "api", "resource": "orders", "action": "read"}
OTHER_TARGET = {"service": "billing", "resource": "invoices", "action": "write"}


def rule(**overrides: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "id": "r1",
        "status": "active",
        "priority": 10,
        "target": TARGET,
        "effect": {"type": "allow"},
    }
    base.update(overrides)
    return base


def policy(**overrides: Any) -> dict[str, Any]:
    base: dict[str, Any] = {"policyKey": "p", "activeVersion": 1, "rules": [rule()]}
    base.update(overrides)
    return base


def bundle(*policies: dict[str, Any]) -> dict[str, Any]:
    return {
        "schemaVersion": 1,
        "env": "prod",
        "policies": list(policies) if policies else [policy()],
    }


# --- The corpus ----------------------------------------------------------

CONDITIONS: list[Any] = [
    {"op": "eq", "path": "ctx.plan", "value": "pro"},
    {"op": "eq", "path": "ctx.n", "value": 1},
    {"op": "eq", "path": "ctx.flag", "value": True},
    {"op": "eq", "path": "ctx.missing", "value": None},
    {"op": "neq", "path": "ctx.plan", "value": "pro"},
    {"op": "ne", "path": "ctx.n", "value": 1},
    {"op": "gt", "path": "ctx.n", "value": 5},
    {"op": "gte", "path": "ctx.n", "value": 5},
    {"op": "lt", "path": "ctx.n", "value": 5},
    {"op": "lte", "path": "ctx.n", "value": 5},
    {"op": "gte", "path": "ctx.missing", "value": 5},
    {"op": "lte", "path": "ctx.missing", "value": 5},
    {"op": "gte", "path": "ctx.plan", "value": 5},
    {"op": "lte", "path": "ctx.flag", "value": 5},
    {"op": "gte", "path": "ctx.text", "value": 5},
    {"op": "exists", "path": "ctx.plan"},
    {"op": "exists", "path": "ctx.zero"},
    {"op": "exists", "path": "ctx.nothing"},
    {"op": "exists", "path": "ctx.missing"},
    {"op": "in", "path": "ctx.plan", "values": ["pro", "team"]},
    {"op": "in", "path": "ctx.n", "values": [1, 2]},
    {"op": "in", "path": "ctx.flag", "values": [1]},
    {"op": "in", "path": "ctx.n", "values": [True]},
    {"op": "not", "condition": {"op": "exists", "path": "ctx.plan"}},
    {"op": "not", "arg": {"op": "exists", "path": "ctx.plan"}},
    {"op": "and", "conditions": []},
    {"op": "or", "conditions": []},
    {
        "op": "and",
        "conditions": [
            {"op": "exists", "path": "ctx.plan"},
            {"op": "gt", "path": "ctx.n", "value": 0},
        ],
    },
    {
        "op": "or",
        "args": [
            {"op": "exists", "path": "ctx.nope"},
            {"op": "eq", "path": "ctx.plan", "value": "pro"},
        ],
    },
    {"op": "unknown_operator", "path": "ctx.plan"},
    {"op": "eq", "path": "nested.deep.value", "value": 7},
    {"op": "eq", "path": "plan", "value": "pro"},
]

CONTEXTS: list[dict[str, Any]] = [
    {},
    {"plan": "pro", "n": 1, "flag": True, "zero": 0, "nothing": None, "text": "abc"},
    {"plan": "free", "n": 9, "flag": False, "zero": 0, "text": "12"},
    {"plan": "pro", "n": 5, "nested": {"deep": {"value": 7}}},
    {"n": 0, "plan": "", "text": ""},
]


def _condition_cases() -> list[dict[str, Any]]:
    cases = []
    for index, (condition, context) in enumerate(itertools.product(CONDITIONS, CONTEXTS)):
        cases.append(
            {
                "name": f"condition-{index}",
                "bundle": bundle(
                    policy(
                        defaults={"effect": "deny"},
                        rules=[rule(when=condition, effect={"type": "allow"})],
                    )
                ),
                "target": TARGET,
                "context": context,
            }
        )
    return cases


def _structural_cases() -> list[dict[str, Any]]:
    return [
        # Precedence beats priority.
        {
            "name": "kill-switch-beats-high-priority-allow",
            "bundle": bundle(
                policy(
                    rules=[
                        rule(id="a", priority=100, effect={"type": "allow"}),
                        rule(
                            id="b",
                            priority=1,
                            effect={
                                "type": "kill_switch",
                                "killSwitch": {"service": "api", "reason": "incident"},
                            },
                        ),
                    ]
                )
            ),
            "target": TARGET,
            "context": {},
        },
        # Strictest throttle wins, not the highest priority.
        {
            "name": "strictest-throttle-wins",
            "bundle": bundle(
                policy(
                    rules=[
                        rule(
                            id="a",
                            priority=100,
                            effect={
                                "type": "throttle",
                                "throttle": {"limit": 100, "windowSeconds": 60, "key": "ip"},
                            },
                        ),
                        rule(
                            id="b",
                            priority=1,
                            effect={
                                "type": "throttle",
                                "throttle": {"limit": 10, "windowSeconds": 60, "key": "ip"},
                            },
                        ),
                    ]
                )
            ),
            "target": TARGET,
            "context": {},
        },
        # A policy default must not speak for a target it does not govern.
        {
            "name": "default-does-not-escape-its-policy",
            "bundle": bundle(
                policy(policyKey="deny-all", defaults={"effect": "deny"}, rules=[]),
                policy(policyKey="allow-orders", rules=[rule(effect={"type": "allow"})]),
            ),
            "target": TARGET,
            "context": {},
        },
        {
            "name": "deny-by-default-policy-with-a-rule-elsewhere",
            "bundle": bundle(
                policy(
                    policyKey="other",
                    defaults={"effect": "deny"},
                    rules=[rule(id="x", target=OTHER_TARGET)],
                ),
                policy(policyKey="orders", rules=[rule(effect={"type": "allow"})]),
            ),
            "target": TARGET,
            "context": {},
        },
        # A disabled rule still places its policy in scope.
        {
            "name": "disabled-rule-keeps-policy-in-scope",
            "bundle": bundle(policy(defaults={"effect": "deny"}, rules=[rule(status="disabled")])),
            "target": TARGET,
            "context": {},
        },
        {
            "name": "rule-with-no-status-never-fires",
            "bundle": bundle(
                policy(defaults={"effect": "deny"}, rules=[{**rule(), "status": None}])
            ),
            "target": TARGET,
            "context": {},
        },
        # Tie-breaks.
        {
            "name": "tie-break-by-policy-key-then-rule-id",
            "bundle": bundle(
                policy(policyKey="b", rules=[rule(id="z", effect={"type": "allow"})]),
                policy(policyKey="a", rules=[rule(id="y", effect={"type": "allow"})]),
            ),
            "target": TARGET,
            "context": {},
        },
        # then/else effects.
        {
            "name": "then-effect-when-true",
            "bundle": bundle(
                policy(
                    rules=[
                        rule(
                            when={"op": "exists", "path": "ctx.plan"},
                            thenEffect={"type": "deny"},
                            effect={"type": "allow"},
                        )
                    ]
                )
            ),
            "target": TARGET,
            "context": {"plan": "pro"},
        },
        {
            "name": "else-effect-when-false",
            "bundle": bundle(
                policy(
                    rules=[
                        rule(
                            when={"op": "exists", "path": "ctx.plan"},
                            elseEffect={"type": "deny"},
                            effect={"type": "allow"},
                        )
                    ]
                )
            ),
            "target": TARGET,
            "context": {},
        },
        {
            "name": "no-else-effect-means-silent",
            "bundle": bundle(
                policy(
                    defaults={"effect": "custom", "customEffect": "fallback"},
                    rules=[rule(when={"op": "exists", "path": "ctx.plan"})],
                )
            ),
            "target": TARGET,
            "context": {},
        },
        # Defaults of every kind.
        *[
            {
                "name": f"default-{defaults['effect']}",
                "bundle": bundle(policy(defaults=defaults, rules=[rule(status="disabled")])),
                "target": TARGET,
                "context": {},
            }
            for defaults in (
                {"effect": "allow"},
                {"effect": "deny"},
                {"effect": "kill_switch", "killSwitch": {"service": "api"}},
                {"effect": "throttle", "throttle": {"limit": 5, "windowSeconds": 60, "key": "ip"}},
                {"effect": "custom", "customEffect": '{"tier":"gold"}'},
                {"effect": "kill_switch"},
                {"effect": "throttle"},
                {"effect": "nonsense"},
            )
        ],
        # Nothing matches at all.
        {"name": "no-policies", "bundle": bundle(*[]), "target": OTHER_TARGET, "context": {}},
        {
            "name": "policy-with-no-rules-governs-nothing",
            "bundle": bundle(policy(defaults={"effect": "allow"}, rules=[])),
            "target": TARGET,
            "context": {},
        },
        # An invalid effect is discarded, not fatal.
        {
            "name": "invalid-effect-is-discarded",
            "bundle": bundle(policy(defaults={"effect": "deny"}, rules=[rule(effect={"type": 7})])),
            "target": TARGET,
            "context": {},
        },
        # Custom effects.
        {
            "name": "custom-effect",
            "bundle": bundle(
                policy(rules=[rule(effect={"type": "custom", "value": '{"tier":"gold"}'})])
            ),
            "target": TARGET,
            "context": {},
        },
        {
            "name": "allow-outranks-custom",
            "bundle": bundle(
                policy(
                    rules=[
                        rule(id="a", priority=1, effect={"type": "allow"}),
                        rule(id="b", priority=100, effect={"type": "custom", "value": "x"}),
                    ]
                )
            ),
            "target": TARGET,
            "context": {},
        },
    ]


CASES = _condition_cases() + _structural_cases()

RULE_CASES = [
    {
        "name": "by-rule-id",
        "bundle": bundle(policy(defaults={"effect": "deny"})),
        "ruleId": "r1",
        "context": {},
    },
    {
        "name": "by-rule-id-and-policy",
        "bundle": bundle(policy(policyKey="a"), policy(policyKey="b")),
        "ruleId": "r1",
        "policyKey": "b",
        "context": {},
    },
    {
        "name": "by-rule-id-when-false-falls-to-default",
        "bundle": bundle(
            policy(
                defaults={"effect": "deny"}, rules=[rule(when={"op": "exists", "path": "ctx.nope"})]
            )
        ),
        "ruleId": "r1",
        "context": {},
    },
    {
        "name": "by-rule-id-ignores-target-mismatch",
        "bundle": bundle(policy(rules=[rule(target=OTHER_TARGET)])),
        "ruleId": "r1",
        "context": {},
    },
    {
        "name": "by-rule-id-disabled-rule",
        "bundle": bundle(policy(defaults={"effect": "allow"}, rules=[rule(status="disabled")])),
        "ruleId": "r1",
        "context": {},
    },
]

RUNNER = """
import { createPolicyEngine } from %(engine)s;
import { readFileSync, writeFileSync } from 'node:fs';

const cases = JSON.parse(readFileSync(process.argv[2], 'utf8'));
const out = cases.map((c) => {
  const engine = createPolicyEngine({
    getBundle: () => c.bundle,
    validateContext: false,
    parseCustomEffect: c.parseCustomEffect === true,
  });
  const input = c.ruleId !== undefined
    ? { ruleId: c.ruleId, policyKey: c.policyKey, context: c.context }
    : { target: c.target, context: c.context };
  try {
    return { ok: true, decision: engine.evaluate(input) };
  } catch (error) {
    return { ok: false, code: error.code, message: error.message };
  }
});
writeFileSync(process.argv[3], JSON.stringify(out));
"""


def _run_node(cases: list[dict[str, Any]], tmp_path: Path) -> list[dict[str, Any]]:
    assert NODE_ENGINE is not None
    script = tmp_path / "engine.mjs"
    script.write_text(RUNNER % {"engine": json.dumps(NODE_ENGINE.as_uri())}, encoding="utf-8")
    source = tmp_path / "cases.json"
    source.write_text(json.dumps(cases), encoding="utf-8")
    target = tmp_path / "out.json"
    subprocess.run(
        ["node", str(script), str(source), str(target)],
        check=True,
        capture_output=True,
        timeout=120,
    )
    return json.loads(target.read_text(encoding="utf-8"))


def _run_python(case: dict[str, Any]) -> dict[str, Any]:
    engine = create_policy_engine(
        EngineOptions(
            get_bundle=lambda: case["bundle"],
            validate_context=False,
            parse_custom_effect=case.get("parseCustomEffect", False),
        )
    )
    request: Any
    if "ruleId" in case:
        request = RuleInput(
            rule_id=case["ruleId"],
            policy_key=case.get("policyKey"),
            context=case.get("context", {}),
        )
    else:
        request = TargetInput(target=Target(**case["target"]), context=case.get("context", {}))
    try:
        return {"ok": True, "decision": engine.evaluate(request).to_dict()}
    except Exception as error:
        return {"ok": False, "code": getattr(error, "code", None), "message": str(error)}


@requires_node_sdk
@pytest.mark.parametrize("cases", [CASES, RULE_CASES], ids=["by-target", "by-rule"])
def test_python_and_node_engines_agree(cases: list[dict[str, Any]], tmp_path: Path) -> None:
    expected = _run_node(cases, tmp_path)

    mismatches = []
    for index, case in enumerate(cases):
        ours = _run_python(case)
        theirs = expected[index]
        if ours.get("ok") != theirs.get("ok") or ours.get("decision") != theirs.get("decision"):
            mismatches.append({"case": case["name"], "python": ours, "node": theirs})

    assert mismatches == []

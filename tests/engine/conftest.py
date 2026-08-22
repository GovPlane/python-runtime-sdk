"""Shared engine fixtures."""

from __future__ import annotations

from typing import Any

import pytest

from govplane_sdk.engine import EngineOptions, PolicyEngine, Target, create_policy_engine

TARGET = Target(service="api", resource="orders", action="read")


def rule(**overrides: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "id": "r1",
        "status": "active",
        "priority": 10,
        "target": TARGET.to_dict(),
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


def engine_for(document: Any, **options: Any) -> PolicyEngine:
    options.setdefault("validate_context", False)
    return create_policy_engine(EngineOptions(get_bundle=lambda: document, **options))


@pytest.fixture
def target() -> Target:
    return TARGET

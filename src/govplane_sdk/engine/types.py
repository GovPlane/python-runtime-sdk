"""Types the engine produces and consumes.

Bundles stay raw mappings (see :mod:`govplane_sdk.bundle.types`); the values the
engine *returns* are dataclasses, because those are the SDK's own vocabulary and
a caller should not have to read a dictionary to find out what was decided.

``to_dict()`` renders the camelCase wire shape, matching the Node SDK's decision
object field for field, and omits anything absent -- so a ``deny`` by default
carries no ``ruleId`` rather than a null one.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any, Literal

__all__ = [
    "DEFAULT_RULE_ID",
    "UNSET",
    "Decision",
    "DecisionTrace",
    "DecisionType",
    "EvaluateInput",
    "Reason",
    "RuleInput",
    "StructuredTraceEvent",
    "Target",
    "TargetInput",
    "TraceBudgetOptions",
    "TraceLevel",
    "TraceOptions",
    "TraceQueueDropPolicy",
    "TraceRule",
    "TraceSummary",
    "TraceWinner",
]

DecisionType = Literal["allow", "deny", "kill_switch", "throttle", "custom"]
Reason = Literal["default", "rule"]

#: The synthetic id the engine gives policy defaults; never a real rule.
DEFAULT_RULE_ID = "__default__"


class _Unset:
    """Absent, as distinct from ``None``.

    ``parsed_value`` may legitimately be ``None`` -- a custom effect whose value
    is the JSON text ``null`` parses to exactly that -- so "no parsed value" and
    "parsed to null" need different representations.
    """

    __slots__ = ()

    def __repr__(self) -> str:  # pragma: no cover - debugging aid
        return "<unset>"

    def __bool__(self) -> bool:
        return False


UNSET: Any = _Unset()


@dataclass(frozen=True)
class Target:
    """What is being decided about: an action on a resource in a service."""

    service: str
    resource: str
    action: str

    def to_dict(self) -> dict[str, str]:
        return {
            "service": self.service,
            "resource": self.resource,
            "action": self.action,
        }


@dataclass(frozen=True)
class Decision:
    decision: DecisionType
    reason: Reason
    policy_key: str | None = None
    #: Absent for a policy default, which is not attributable to a rule.
    rule_id: str | None = None
    kill_switch: dict[str, Any] | None = None
    throttle: dict[str, Any] | None = None
    value: str | None = None
    parsed_value: Any = UNSET

    def to_dict(self) -> dict[str, Any]:
        result: dict[str, Any] = {"decision": self.decision, "reason": self.reason}
        if self.policy_key is not None:
            result["policyKey"] = self.policy_key
        if self.rule_id is not None:
            result["ruleId"] = self.rule_id
        if self.kill_switch is not None:
            result["killSwitch"] = self.kill_switch
        if self.throttle is not None:
            result["throttle"] = self.throttle
        if self.value is not None:
            result["value"] = self.value
        if self.parsed_value is not UNSET:
            result["parsedValue"] = self.parsed_value
        return result


# --- Evaluation input ----------------------------------------------------


@dataclass(frozen=True)
class TargetInput:
    target: Target
    context: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class RuleInput:
    """Addressing one rule directly.

    Ambiguous across policies unless ``policy_key`` is given: rule ids are
    unique within a policy, not within a bundle.
    """

    rule_id: str
    policy_key: str | None = None
    context: dict[str, Any] = field(default_factory=dict)


EvaluateInput = TargetInput | RuleInput


# --- Tracing -------------------------------------------------------------


class TraceLevel(StrEnum):
    OFF = "off"
    ERRORS = "errors"
    SAMPLED = "sampled"
    FULL = "full"


class TraceQueueDropPolicy(StrEnum):
    DROP_NEW = "drop_new"
    DROP_OLD = "drop_old"


@dataclass(frozen=True)
class TraceBudgetOptions:
    max_traces: int = 60
    window_ms: int = 60_000


@dataclass(frozen=True)
class TraceOptions:
    level: TraceLevel | None = None
    sampling: float | None = None
    force: bool | None = None
    budget: TraceBudgetOptions | None = None


@dataclass(frozen=True)
class TraceSummary:
    policies_seen: int
    rules_seen: int
    matched: int
    considered: dict[str, int]

    def to_dict(self) -> dict[str, Any]:
        return {
            "policiesSeen": self.policies_seen,
            "rulesSeen": self.rules_seen,
            "matched": self.matched,
            "considered": dict(self.considered),
        }


@dataclass(frozen=True)
class TraceWinner:
    policy_key: str
    rule_id: str
    effect_type: str
    priority: float

    def to_dict(self) -> dict[str, Any]:
        return {
            "policyKey": self.policy_key,
            "ruleId": self.rule_id,
            "effectType": self.effect_type,
            "priority": self.priority,
        }


@dataclass(frozen=True)
class TraceRule:
    policy_key: str
    rule_id: str
    priority: float
    effect_type: str | None
    matched: bool
    discarded_reason: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "policyKey": self.policy_key,
            "ruleId": self.rule_id,
            "priority": self.priority,
            "effectType": self.effect_type,
            "matched": self.matched,
            "discardedReason": self.discarded_reason,
        }


@dataclass(frozen=True)
class DecisionTrace:
    """Why a decision came out the way it did.

    ``rules`` is populated only at ``full`` level. At ``errors`` and ``sampled``
    the trace is compact -- the summary and the winner, without the per-rule
    detail -- because those levels exist to be cheap.
    """

    trace_id: str
    sampled: Literal["forced", "random", "errors"]
    evaluated_at: str
    target: Target
    summary: TraceSummary
    winner: TraceWinner | None = None
    rules: list[TraceRule] | None = None

    def to_dict(self) -> dict[str, Any]:
        result: dict[str, Any] = {
            "traceId": self.trace_id,
            "sampled": self.sampled,
            "evaluatedAt": self.evaluated_at,
            "target": self.target.to_dict(),
            "summary": self.summary.to_dict(),
            "winner": None if self.winner is None else self.winner.to_dict(),
        }
        if self.rules is not None:
            result["rules"] = [rule.to_dict() for rule in self.rules]
        return result


@dataclass(frozen=True)
class StructuredTraceEvent:
    """The shape handed to a trace sink. Schema version 1."""

    v: int
    ts: str
    trace_id: str
    sampled: str
    level: str
    target: Target
    decision: str
    reason: str
    summary: TraceSummary
    winner: TraceWinner | None = None
    rules: list[TraceRule] | None = None

    def to_dict(self) -> dict[str, Any]:
        result: dict[str, Any] = {
            "v": self.v,
            "ts": self.ts,
            "traceId": self.trace_id,
            "sampled": self.sampled,
            "level": self.level,
            "target": self.target.to_dict(),
            "decision": self.decision,
            "reason": self.reason,
            "winner": None if self.winner is None else self.winner.to_dict(),
            "summary": self.summary.to_dict(),
        }
        if self.rules is not None:
            result["rules"] = [rule.to_dict() for rule in self.rules]
        return result


TraceSink = Callable[[StructuredTraceEvent], None]

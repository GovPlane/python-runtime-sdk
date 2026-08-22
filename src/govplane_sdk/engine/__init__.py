"""Policy evaluation."""

from .context import DEFAULT_CONTEXT_POLICY, ContextPolicy, validate_context
from .decision_shape import is_permissive, shape_decision
from .format_trace import format_trace
from .policy_engine import EngineOptions, PolicyEngine, create_policy_engine
from .types import (
    DEFAULT_RULE_ID,
    Decision,
    DecisionTrace,
    DecisionType,
    EvaluateInput,
    RuleInput,
    StructuredTraceEvent,
    Target,
    TargetInput,
    TraceBudgetOptions,
    TraceLevel,
    TraceOptions,
    TraceQueueDropPolicy,
    TraceRule,
    TraceSummary,
    TraceWinner,
)
from .when import eval_when, resolve_path

__all__ = [
    "DEFAULT_CONTEXT_POLICY",
    "DEFAULT_RULE_ID",
    "ContextPolicy",
    "Decision",
    "DecisionTrace",
    "DecisionType",
    "EngineOptions",
    "EvaluateInput",
    "PolicyEngine",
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
    "create_policy_engine",
    "eval_when",
    "format_trace",
    "is_permissive",
    "resolve_path",
    "shape_decision",
    "validate_context",
]

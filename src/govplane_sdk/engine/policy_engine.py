"""The policy engine.

A port of the Node SDK's ``engine/createPolicyEngine.ts``. The decision
semantics are the policy language's contract, and ``govplane simulate`` reports
them to users -- so any change here silently changes what the toolkit tells
people about their own policies. They are reproduced exactly.

Precedence, highest first::

    kill_switch > deny > throttle > allow > custom > deny-by-default

Precedence beats priority: a ``kill_switch`` at priority 1 wins over a ``deny``
at priority 100. Within one effect: priority descending, then ``policyKey``
ascending, then ``ruleId`` ascending. Among throttles the **strictest** wins --
the lowest limit per second -- not the highest priority.
"""

from __future__ import annotations

import json
import math
import random
import threading
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from ..errors.errors import RuleNotFoundError
from .context import DEFAULT_CONTEXT_POLICY, ContextPolicy, validate_context
from .decision_shape import shape_decision
from .jsvalue import js_number
from .trace_dispatcher import TraceDispatcher
from .types import (
    DEFAULT_RULE_ID,
    UNSET,
    Decision,
    DecisionTrace,
    EvaluateInput,
    RuleInput,
    StructuredTraceEvent,
    Target,
    TraceLevel,
    TraceOptions,
    TraceQueueDropPolicy,
    TraceRule,
    TraceSummary,
    TraceWinner,
)

__all__ = ["EngineOptions", "PolicyEngine", "create_policy_engine"]

_NO_TARGET = Target(service="", resource="", action="")

_EFFECT_ORDER = ("kill_switch", "deny", "throttle", "allow", "custom")


def _clamp01(value: Any) -> float:
    number = js_number(value)
    if math.isnan(number) or math.isinf(number):
        return 0.0
    return min(1.0, max(0.0, number))


def _iso_now() -> str:
    """An ISO-8601 timestamp with millisecond precision, as JavaScript writes."""
    now = datetime.now(UTC)
    return f"{now.strftime('%Y-%m-%dT%H:%M:%S')}.{now.microsecond // 1000:03d}Z"


def _as_javascript_number(value: float) -> float:
    """Narrows an integral float to an int, the way a JavaScript number reads.

    Priorities travel into traces and into the structured events a sink
    receives, so a priority of 100 must render as ``100`` and not ``100.0`` —
    JavaScript has one number type, and the Node SDK emits these events too. The
    same reasoning as the canonicaliser's number formatting, applied where the
    value is produced rather than where it is serialised.
    """
    if value != value:  # NaN, which sorts as 0 and is not a usable priority
        return 0
    return int(value) if value.is_integer() else value


def _effect_type(effect: Any) -> str | None:
    if not isinstance(effect, dict):
        return None
    value = effect.get("type")
    return value if isinstance(value, str) else None


def _as_target(value: Any) -> Target | None:
    if not isinstance(value, dict):
        return None
    return Target(
        service=str(value.get("service", "")),
        resource=str(value.get("resource", "")),
        action=str(value.get("action", "")),
    )


def _targets_match(rule_target: Any, requested: Target) -> bool:
    candidate = _as_target(rule_target)
    if candidate is None:
        return False
    return (
        candidate.service == requested.service
        and candidate.resource == requested.resource
        and candidate.action == requested.action
    )


@dataclass
class _Match:
    policy_key: str
    rule_id: str
    priority: float
    effect: dict[str, Any]


def _rule_order_key(match: _Match) -> tuple[float, str, str]:
    """Priority descending, then ``policyKey`` ascending, then ``ruleId``.

    The Node implementation orders the two string components with
    ``String.localeCompare``, which is locale- and ICU-version-dependent. This
    uses code-point order: identical for the ASCII identifiers policy keys and
    rule ids actually use, deterministic everywhere else, and matching the
    documented rule of "policyKey ascending" -- a deliberate divergence, and
    one the Node side should adopt.
    """
    priority = js_number(match.priority)
    if math.isnan(priority):
        priority = 0.0
    return (-priority, match.policy_key, match.rule_id)


def _throttle_strictness(match: _Match) -> tuple[float, float, float]:
    throttle = match.effect.get("throttle")
    throttle = throttle if isinstance(throttle, dict) else {}
    limit = js_number(throttle.get("limit"))
    window_seconds = js_number(throttle.get("windowSeconds"))
    # Lower rate is stricter. A non-positive window is treated as unbounded,
    # which sorts last rather than dividing by zero.
    rate = limit / window_seconds if window_seconds > 0 else math.inf
    return (rate, limit, window_seconds)


def _best(matches: list[_Match]) -> _Match:
    return min(matches, key=_rule_order_key)


def _strictest_throttle(matches: list[_Match]) -> _Match:
    return min(matches, key=lambda m: (*_throttle_strictness(m), *_rule_order_key(m)))


class _TraceBudget:
    """N traces per window. Guarded by a lock: unlike the Node engine, a Python
    client is evaluated from many request threads at once, and an unsynchronised
    counter would under-count rather than fail visibly."""

    def __init__(self, max_traces: int, window_ms: int) -> None:
        self._max = max_traces
        self._window_ms = window_ms
        self._lock = threading.Lock()
        self._window_start = self._now_ms()
        self._used = 0

    @staticmethod
    def _now_ms() -> float:
        return datetime.now(UTC).timestamp() * 1000.0

    def allow(self) -> bool:
        with self._lock:
            now = self._now_ms()
            if now - self._window_start >= self._window_ms:
                self._window_start = now
                self._used = 0
            if self._used >= self._max:
                return False
            self._used += 1
            return True


@dataclass
class _RuleSelection:
    """The address of a rule named directly by the caller.

    Resolving it up front turns "evaluate this rule" into "evaluate the bundle,
    looking only here", so the rule then travels the same path a target-selected
    rule does -- same status check, same ``when``, same policy default, same
    decision construction. Answering by rule id and by target therefore cannot
    disagree, because there is only one implementation to disagree with.
    """

    policy_key: str
    rule_id: str
    #: The selected rule's own target, carried so traces stay well-formed.
    target: Target


def _resolve_rule_selection(bundle: dict[str, Any], request: RuleInput) -> _RuleSelection:
    rule_id = request.rule_id

    if rule_id == DEFAULT_RULE_ID:
        raise RuleNotFoundError(
            f'"{DEFAULT_RULE_ID}" is the engine\'s marker for a policy default, '
            "not a rule that can be evaluated.",
            {"ruleId": rule_id},
        )

    policies = bundle.get("policies")
    policies = policies if isinstance(policies, list) else []

    def find_rule(policy: Any) -> Any:
        rules = policy.get("rules") if isinstance(policy, dict) else None
        for rule in rules if isinstance(rules, list) else []:
            if isinstance(rule, dict) and str(rule.get("id", "")) == rule_id:
                return rule
        return None

    if request.policy_key is not None:
        policy = next(
            (
                candidate
                for candidate in policies
                if isinstance(candidate, dict)
                and str(candidate.get("policyKey", "")) == request.policy_key
            ),
            None,
        )
        if policy is None:
            raise RuleNotFoundError(
                f'No policy "{request.policy_key}" in this bundle.',
                {"policyKey": request.policy_key, "ruleId": rule_id},
            )
        rule = find_rule(policy)
        if rule is None:
            raise RuleNotFoundError(
                f'Policy "{request.policy_key}" has no rule "{rule_id}".',
                {"policyKey": request.policy_key, "ruleId": rule_id},
            )
        return _RuleSelection(
            policy_key=request.policy_key,
            rule_id=rule_id,
            target=_as_target(rule.get("target")) or _NO_TARGET,
        )

    # No policy given: first match in bundle order. Rule ids are only unique
    # within a policy -- the validator's duplicate check resets per policy -- so
    # this is a genuine choice between candidates, and bundle order is the one
    # that stays stable for a given bundle.
    for policy in policies:
        rule = find_rule(policy)
        if rule is not None:
            return _RuleSelection(
                policy_key=str(policy.get("policyKey", "")),
                rule_id=rule_id,
                target=_as_target(rule.get("target")) or _NO_TARGET,
            )

    raise RuleNotFoundError(f'No rule "{rule_id}" in this bundle.', {"ruleId": rule_id})


def _synthetic_effect(defaults: dict[str, Any]) -> dict[str, Any] | None:
    """Builds an effect object from a policy's ``defaults`` descriptor."""
    effect = str(defaults.get("effect", ""))
    if effect == "custom":
        return {"type": "custom", "value": str(defaults.get("customEffect", ""))}
    if effect == "throttle" and defaults.get("throttle"):
        return {"type": "throttle", "throttle": defaults["throttle"]}
    if effect == "kill_switch" and defaults.get("killSwitch"):
        return {"type": "kill_switch", "killSwitch": defaults["killSwitch"]}
    if effect in ("allow", "deny"):
        return {"type": effect}
    return None


@dataclass
class EngineOptions:
    get_bundle: Callable[[], dict[str, Any] | None]
    validate_context: bool = True
    context_policy: ContextPolicy | None = None
    parse_custom_effect: bool = False
    trace_defaults: TraceOptions | None = None
    trace_sink: Callable[[StructuredTraceEvent], None] | None = None
    trace_sink_async: Callable[[StructuredTraceEvent], Any] | None = None
    trace_queue_max: int = 1000
    trace_queue_drop_policy: TraceQueueDropPolicy = TraceQueueDropPolicy.DROP_NEW
    on_trace_sink_error: Callable[[BaseException], None] | None = None
    # Called with every decision, unsampled, before output shaping.
    #
    # The counting companion to ``trace_sink``, and deliberately a different
    # thing. A trace carries full detail and is therefore sampled and budgeted:
    # ``evaluate()`` emits none at all, and ``evaluate_with_trace()`` emits 1%
    # by default. That can describe a decision but cannot count one. This fires
    # on every evaluation through either method, and receives the decision while
    # ``policy_key`` and ``rule_id`` are still on it.
    #
    # It runs on the hot path. Keep it to a counter increment; anything raised
    # here is swallowed rather than allowed to fail the evaluation.
    on_decision: Callable[[Decision], None] | None = None


class _TraceState:
    """Accumulates trace detail during one evaluation."""

    def __init__(self, target: Target) -> None:
        self.trace_id = str(uuid.uuid4())
        self.evaluated_at = _iso_now()
        self.target = target
        self.policies_seen = 0
        self.rules_seen = 0
        self.matched = 0
        self.considered = dict.fromkeys(_EFFECT_ORDER, 0)
        self.rules: list[TraceRule] = []
        self.winner: TraceWinner | None = None

    def summary(self) -> TraceSummary:
        return TraceSummary(
            policies_seen=self.policies_seen,
            rules_seen=self.rules_seen,
            matched=self.matched,
            considered=dict(self.considered),
        )


class PolicyEngine:
    """Evaluates targets and rules against whatever bundle it is handed."""

    def __init__(self, options: EngineOptions) -> None:
        self._options = options

        budget_options = (
            options.trace_defaults.budget if options.trace_defaults is not None else None
        )
        self._budget = _TraceBudget(
            budget_options.max_traces if budget_options is not None else 60,
            budget_options.window_ms if budget_options is not None else 60_000,
        )

        self._dispatcher = (
            TraceDispatcher(
                sink_async=options.trace_sink_async,
                max_size=options.trace_queue_max,
                drop_policy=options.trace_queue_drop_policy,
                on_error=options.on_trace_sink_error,
            )
            if options.trace_sink_async is not None
            else None
        )

    # --- Evaluation ------------------------------------------------------

    def _notify_decision(self, decision: Decision) -> None:
        """Fires the decision hook without letting it affect the decision.

        A counter in a telemetry module has no business failing an
        authorization call, so anything raised here is swallowed the same way a
        trace sink's is.
        """
        if self._options.on_decision is None:
            return
        try:
            self._options.on_decision(decision)
        except BaseException as exc:  # must not reach the caller
            if self._options.on_trace_sink_error is not None:
                self._options.on_trace_sink_error(exc)

    def evaluate(
        self,
        request: EvaluateInput,
        *,
        as_boolean: bool = False,
        as_binary: bool = False,
        effect_only: bool = False,
    ) -> Any:
        decision, _ = self._core_evaluate(request, want_trace=False)
        self._notify_decision(decision)
        return shape_decision(
            decision,
            as_boolean=as_boolean,
            as_binary=as_binary,
            effect_only=effect_only,
        )

    def evaluate_with_trace(
        self, request: EvaluateInput, options: TraceOptions | None = None
    ) -> tuple[Decision, DecisionTrace | None]:
        """Evaluates, returning a trace when the level and budget allow one.

        Wrapped so the decision hook fires exactly once regardless of which
        branch the trace level takes, and whether a trace was emitted at all:
        counting must not inherit tracing's sampling.
        """
        decision, trace = self._evaluate_with_trace_inner(request, options)
        self._notify_decision(decision)
        return (decision, trace)

    def _evaluate_with_trace_inner(
        self, request: EvaluateInput, options: TraceOptions | None = None
    ) -> tuple[Decision, DecisionTrace | None]:
        """The original ``evaluate_with_trace`` body, unchanged.

        The shaping options are deliberately unavailable here: a trace explains
        a decision, so reducing the decision to a boolean beside it would leave
        the explanation with nothing to explain.
        """
        defaults = self._options.trace_defaults or TraceOptions()
        supplied = options or TraceOptions()

        level = supplied.level if supplied.level is not None else defaults.level
        level = level if level is not None else TraceLevel.SAMPLED
        sampling = supplied.sampling if supplied.sampling is not None else defaults.sampling
        sampling = _clamp01(sampling if sampling is not None else 0.01)
        force = (supplied.force if supplied.force is not None else defaults.force) is True

        if level == TraceLevel.OFF:
            return (self._core_evaluate(request, want_trace=False)[0], None)

        # The decision is always computed first, without tracing, so a request
        # that is not traced costs nothing beyond an ordinary evaluation -- and
        # so RuleNotFoundError surfaces before any sampling decision is made.
        base_decision, _ = self._core_evaluate(request, want_trace=False)

        if level == TraceLevel.ERRORS:
            is_error = base_decision.decision in ("deny", "kill_switch")
            if not is_error and not force:
                return (base_decision, None)
            if not force and not self._budget.allow():
                return (base_decision, None)
            return self._traced(request, level, "forced" if force else "errors", compact=True)

        if level == TraceLevel.FULL:
            if not force and not self._budget.allow():
                return (base_decision, None)
            return self._traced(request, level, "forced" if force else "random", compact=False)

        if level == TraceLevel.SAMPLED:
            if not force and random.random() >= sampling:
                return (base_decision, None)
            if not force and not self._budget.allow():
                return (base_decision, None)
            return self._traced(request, level, "forced" if force else "random", compact=True)

        # Unreachable to a type checker, since the four levels above are
        # exhaustive — but reachable at runtime, because nothing stops a caller
        # passing `TraceOptions(level="verbose")`. An unrecognised level yields
        # no trace rather than an exception: tracing is diagnostic, and a typo in
        # an observability setting must not fail an authorisation decision.
        return (base_decision, None)  # type: ignore[unreachable]

    def _traced(
        self,
        request: EvaluateInput,
        level: TraceLevel,
        sampled: str,
        *,
        compact: bool,
    ) -> tuple[Decision, DecisionTrace]:
        decision, trace = self._core_evaluate(request, want_trace=True)
        assert trace is not None
        full = DecisionTrace(
            trace_id=trace.trace_id,
            sampled=sampled,  # type: ignore[arg-type]
            evaluated_at=trace.evaluated_at,
            target=trace.target,
            summary=trace.summary(),
            winner=trace.winner,
            rules=list(trace.rules),
        )

        self._emit(level, decision, full)

        if compact:
            # The per-rule detail is emitted to the sink but not returned: the
            # cheap levels exist to be cheap for the caller too.
            return (
                decision,
                DecisionTrace(
                    trace_id=full.trace_id,
                    sampled=full.sampled,
                    evaluated_at=full.evaluated_at,
                    target=full.target,
                    summary=full.summary,
                    winner=full.winner,
                    rules=None,
                ),
            )
        return (decision, full)

    def _emit(self, level: TraceLevel, decision: Decision, trace: DecisionTrace) -> None:
        from .emit_trace import emit_trace_if_any

        emit_trace_if_any(
            level=level,
            decision=decision,
            trace=trace,
            sink=self._options.trace_sink,
            dispatcher=self._dispatcher,
            on_sink_error=self._options.on_trace_sink_error,
        )

    def flush_traces(self) -> None:
        if self._dispatcher is not None:
            self._dispatcher.flush()

    def close(self) -> None:
        if self._dispatcher is not None:
            self._dispatcher.close()

    # --- The core loop ---------------------------------------------------

    def _core_evaluate(
        self, request: EvaluateInput, *, want_trace: bool
    ) -> tuple[Decision, _TraceState | None]:
        bundle = self._options.get_bundle()
        context = dict(request.context or {})

        if self._options.validate_context is not False:
            validate_context(context, self._options.context_policy or DEFAULT_CONTEXT_POLICY)

        is_rule_request = isinstance(request, RuleInput)
        requested_target = (
            _NO_TARGET if is_rule_request else request.target  # type: ignore[union-attr]
        )

        trace = _TraceState(requested_target) if want_trace else None

        # Deny by default when there is no bundle, and when it is not schema
        # version 1. Silence never means permission.
        if not isinstance(bundle, dict) or bundle.get("schemaVersion") != 1:
            return (Decision(decision="deny", reason="default"), trace)

        # Addressing a rule by name narrows the search to it; addressing a
        # target leaves the search open and lets target matching do the
        # narrowing. Resolution raises when the rule is not there, which is the
        # one evaluation input the engine refuses to answer with a denial.
        selection = (
            _resolve_rule_selection(bundle, request)  # type: ignore[arg-type]
            if is_rule_request
            else None
        )
        target = None if is_rule_request else requested_target

        if selection is not None and trace is not None:
            trace.target = selection.target

        buckets: dict[str, list[_Match]] = {name: [] for name in _EFFECT_ORDER}

        policies = bundle.get("policies")
        policies = policies if isinstance(policies, list) else []
        if trace is not None:
            trace.policies_seen = len(policies)

        for policy in policies:
            self._evaluate_policy(policy, selection, target, context, buckets, trace)

        return (self._resolve(buckets, trace), trace)

    def _evaluate_policy(
        self,
        policy: Any,
        selection: _RuleSelection | None,
        target: Target | None,
        context: dict[str, Any],
        buckets: dict[str, list[_Match]],
        trace: _TraceState | None,
    ) -> None:
        entry = policy if isinstance(policy, dict) else {}
        policy_key = str(entry.get("policyKey", ""))

        # A named rule lives in exactly one policy. Skipping the rest here rather
        # than discarding them later keeps them out of the trace as well: they
        # were never candidates, so reporting them as rejected would be noise.
        if selection is not None and policy_key != selection.policy_key:
            return

        rules = entry.get("rules")
        rules = rules if isinstance(rules, list) else []

        policy_had_match = False
        # Whether this policy governs the target at all: at least one rule aims
        # at it, however that rule's condition then resolved. A policy about
        # refunds has nothing to say about a login, and its default must not be
        # read as an opinion on one.
        policy_governs_target = False

        for raw_rule in rules:
            rule = raw_rule if isinstance(raw_rule, dict) else {}
            rule_id = str(rule.get("id", ""))

            if selection is not None and rule_id != selection.rule_id:
                continue

            if trace is not None:
                trace.rules_seen += 1

            priority = _as_javascript_number(js_number(rule.get("priority", 0)))

            # Scope is what the policy is *about*, so it is read before anything
            # that can discard a rule. A rule aimed here still places the policy
            # in scope while switched off: otherwise disabling one rule would
            # swap the policy's own default for the global deny-by-default,
            # silently denying everything that rule covered -- far more than
            # turning a rule off should ever mean.
            #
            # A rule named directly is in scope by definition: the caller asked
            # for this rule, so its policy is the one being consulted and its
            # default is the one that stands in if the rule does not fire.
            if selection is not None or (
                target is not None and _targets_match(rule.get("target"), target)
            ):
                policy_governs_target = True

            if rule.get("status") != "active":
                self._discard(trace, policy_key, rule_id, priority, rule, "disabled")
                continue

            # Skipped when the rule was named: the caller addressed it directly,
            # so what it happens to target says what it is about, not whether it
            # was selected.
            if selection is None and (
                target is None or not _targets_match(rule.get("target"), target)
            ):
                self._discard(trace, policy_key, rule_id, priority, rule, "target_mismatch")
                continue

            resolved_effect = self._resolve_effect(rule, context)
            if resolved_effect is None:
                self._discard(trace, policy_key, rule_id, priority, rule, "when_false")
                continue

            effect_type = _effect_type(resolved_effect)
            if effect_type is None:
                self._discard(trace, policy_key, rule_id, priority, rule, "invalid_effect")
                continue

            policy_had_match = True
            if trace is not None:
                trace.matched += 1
                trace.rules.append(
                    TraceRule(
                        policy_key=policy_key,
                        rule_id=rule_id,
                        priority=priority,
                        effect_type=effect_type,
                        matched=True,
                    )
                )

            if effect_type in buckets:
                buckets[effect_type].append(_Match(policy_key, rule_id, priority, resolved_effect))
                if trace is not None:
                    trace.considered[effect_type] += 1

        # Applies when this policy governs the target but none of its rules
        # fired -- a rule aimed at it whose condition turned out false, for
        # instance.
        #
        # Both halves matter. Without `policy_governs_target`, every policy in
        # the bundle would answer every question: one policy that denies by
        # default would deny every target in the bundle, including those another
        # policy explicitly allows, because deny outranks allow. A policy with
        # no rules governs nothing and is silent everywhere; targets no policy
        # covers still fall to deny-by-default, so silence never means
        # permission.
        if not policy_had_match and policy_governs_target:
            defaults = entry.get("defaults")
            if isinstance(defaults, dict) and defaults.get("effect"):
                effect = _synthetic_effect(defaults)
                if effect is not None:
                    effect_type = str(defaults["effect"])
                    if effect_type in buckets:
                        # Priority -1 so an explicit rule always wins.
                        buckets[effect_type].append(_Match(policy_key, DEFAULT_RULE_ID, -1, effect))
                        if trace is not None:
                            trace.considered[effect_type] += 1

    @staticmethod
    def _discard(
        trace: _TraceState | None,
        policy_key: str,
        rule_id: str,
        priority: float,
        rule: dict[str, Any],
        reason: str,
    ) -> None:
        if trace is None:
            return
        trace.rules.append(
            TraceRule(
                policy_key=policy_key,
                rule_id=rule_id,
                priority=priority,
                effect_type=_effect_type(rule.get("effect")),
                matched=False,
                discarded_reason=reason,
            )
        )

    @staticmethod
    def _resolve_effect(rule: dict[str, Any], context: dict[str, Any]) -> Any:
        """Picks the effect a rule contributes, or ``None`` if it does not fire."""
        from .when import eval_when

        if "when" not in rule:
            return rule.get("effect")

        if eval_when(rule["when"], context):
            then_effect = rule.get("thenEffect")
            return then_effect if then_effect is not None else rule.get("effect")

        # `when` is false: an `elseEffect` fires, otherwise the rule is silent.
        else_effect = rule.get("elseEffect")
        return else_effect if else_effect else None

    def _resolve(self, buckets: dict[str, list[_Match]], trace: _TraceState | None) -> Decision:
        for effect_type in _EFFECT_ORDER:
            matches = buckets[effect_type]
            if not matches:
                continue

            winner = _strictest_throttle(matches) if effect_type == "throttle" else _best(matches)
            if trace is not None:
                trace.winner = TraceWinner(
                    policy_key=winner.policy_key,
                    rule_id=winner.rule_id,
                    effect_type=effect_type,
                    priority=winner.priority,
                )
            return self._decision_for(effect_type, winner)

        if trace is not None:
            trace.winner = None
        return Decision(decision="deny", reason="default")

    def _decision_for(self, effect_type: str, winner: _Match) -> Decision:
        is_default = winner.rule_id == DEFAULT_RULE_ID
        common: dict[str, Any] = {
            "reason": "default" if is_default else "rule",
            "policy_key": winner.policy_key,
            "rule_id": None if is_default else winner.rule_id,
        }

        if effect_type == "kill_switch":
            return Decision(
                decision="kill_switch", kill_switch=winner.effect.get("killSwitch"), **common
            )
        if effect_type == "throttle":
            return Decision(decision="throttle", throttle=winner.effect.get("throttle"), **common)
        if effect_type == "custom":
            raw_value = str(winner.effect.get("value", ""))
            parsed = UNSET
            if self._options.parse_custom_effect:
                try:
                    parsed = json.loads(raw_value)
                except (ValueError, TypeError):
                    # Invalid JSON leaves `parsed_value` unset; the raw string
                    # is still reported, so nothing is lost.
                    parsed = UNSET
            return Decision(decision="custom", value=raw_value, parsed_value=parsed, **common)
        return Decision(decision=effect_type, **common)  # type: ignore[arg-type]


def create_policy_engine(options: EngineOptions) -> PolicyEngine:
    """Builds an engine over a bundle supplier.

    Exported for callers that hold a bundle already and want evaluation with no
    source at all -- ``govplane simulate`` is one.
    """
    return PolicyEngine(options)

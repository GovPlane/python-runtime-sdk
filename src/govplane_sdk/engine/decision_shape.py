"""Reducing a decision to a boolean, a bit, or its effect name.

The mapping lives here rather than at each call site so the two entry points
cannot drift, and so the one judgement it encodes is written down once.

That judgement is about ``throttle``. ``allow`` and ``custom`` are permissions;
``deny`` and ``kill_switch`` are plainly not. A throttle sits between them: the
action is permitted, but only within a limit that a boolean cannot carry. A
caller who reduced it to ``True`` would proceed while silently discarding the
rate limit -- so it reduces to ``False``, and anything that needs the limit
reads the full decision instead.

Worth noting because the specification text disagrees: ``specs/new-sdk/
refactor.md`` describes this option as "deny, kill, and error decisions as
false" and does not mention throttle at all. The Node implementation is the
contract the two SDKs must share, and it puts throttle on the false side.
"""

from __future__ import annotations

from typing import Any

from ..errors.errors import ConfigurationError
from .types import Decision, DecisionType

__all__ = ["PERMISSIVE", "is_permissive", "shape_decision"]

PERMISSIVE: frozenset[str] = frozenset({"allow", "custom"})


def is_permissive(decision: DecisionType) -> bool:
    """Whether a decision permits the action, with no detail about the terms."""
    return decision in PERMISSIVE


def shape_decision(
    decision: Decision,
    *,
    as_boolean: bool = False,
    as_binary: bool = False,
    effect_only: bool = False,
) -> Any:
    """Applies whichever return shape the caller asked for.

    Returns the decision untouched when none was requested, which is the whole
    of the behaviour before this option existed.
    """
    requested = [
        name
        for name, wanted in (
            ("as_boolean", as_boolean),
            ("as_binary", as_binary),
            ("effect_only", effect_only),
        )
        if wanted is True
    ]

    if len(requested) > 1:
        # Three answers to the same question. A caller who set two has a
        # misunderstanding worth surfacing, not a preference worth guessing at.
        raise ConfigurationError(
            "Only one of as_boolean, as_binary or effect_only may be set; "
            f"received {', '.join(requested)}.",
            "INVALID_EVALUATE_OPTIONS",
            {"requested": requested},
        )

    if as_boolean:
        return is_permissive(decision.decision)
    if as_binary:
        return 1 if is_permissive(decision.decision) else 0
    if effect_only:
        return decision.decision
    return decision

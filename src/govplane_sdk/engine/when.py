"""Condition evaluation.

A port of the Node SDK's ``engine/when.ts``. The semantics are the policy
language's contract and are reported to users by ``govplane simulate``, so they
are reproduced exactly rather than improved.

Two properties are deliberate and easy to mistake for bugs:

- **An unknown operator is false, not an error.** A runtime must keep working
  when it meets a bundle written against a newer policy language.
- **Ordering comparisons are false for non-numeric operands**, including
  ``>=`` and ``<=``, because ``Number()`` yields ``NaN`` and every comparison
  with ``NaN`` is false.
"""

from __future__ import annotations

from typing import Any

from .jsvalue import MISSING, js_number, js_strict_equals

__all__ = ["eval_when", "resolve_path"]

_LOGICAL_ALL = "and"
_LOGICAL_ANY = "or"


def resolve_path(context: dict[str, Any], path: Any) -> Any:
    """Reads a dotted path from the context, returning ``MISSING`` if absent.

    A leading ``ctx.`` is stripped, so ``plan`` and ``ctx.plan`` are the same
    path -- rules are written both ways in the wild.
    """
    if not isinstance(path, str):
        return MISSING

    normalised = path[4:] if path.startswith("ctx.") else path

    current: Any = context
    for segment in normalised.split("."):
        if not isinstance(current, dict):
            return MISSING
        if segment not in current:
            return MISSING
        current = current[segment]
    return current


def _branches(node: dict[str, Any]) -> list[Any]:
    """``node.conditions ?? node.args ?? []``.

    ``conditions`` is canonical; ``args`` is accepted for bundles written
    against the earlier shape.
    """
    conditions = node.get("conditions")
    if conditions is not None:
        return conditions if isinstance(conditions, list) else []
    args = node.get("args")
    if args is not None:
        return args if isinstance(args, list) else []
    return []


def eval_when(node: Any, context: dict[str, Any]) -> bool:
    """Evaluates a condition tree against a context."""
    # A malformed node is false rather than an error. The Node implementation
    # would raise on a non-object here; structural validation rejects such a
    # bundle before it can be evaluated, and answering false is the behaviour
    # the policy language specifies for anything it cannot interpret.
    if not isinstance(node, dict):
        return False

    operator = node.get("op")

    if operator == _LOGICAL_ALL:
        # An empty `and` is true, matching `Array.prototype.every`.
        return all(eval_when(branch, context) for branch in _branches(node))

    if operator == _LOGICAL_ANY:
        # An empty `or` is false, matching `Array.prototype.some`.
        return any(eval_when(branch, context) for branch in _branches(node))

    if operator == "not":
        inner = node.get("condition")
        if inner is None:
            inner = node.get("arg")
        return not eval_when(inner, context)

    if operator == "exists":
        value = resolve_path(context, node.get("path"))
        return value is not MISSING and value is not None

    if operator == "in":
        value = resolve_path(context, node.get("path"))
        candidates = node.get("values")
        if not isinstance(candidates, list):
            return False
        return any(js_strict_equals(candidate, value) for candidate in candidates)

    if operator == "eq":
        return js_strict_equals(resolve_path(context, node.get("path")), node.get("value"))

    # `neq` is canonical; `ne` is kept for bundles written against the earlier
    # spelling.
    if operator in ("neq", "ne"):
        return not js_strict_equals(resolve_path(context, node.get("path")), node.get("value"))

    if operator in ("gt", "gte", "lt", "lte"):
        left = js_number(resolve_path(context, node.get("path")))
        right = js_number(node.get("value"))
        if operator == "gt":
            return left > right
        if operator == "gte":
            return left >= right
        if operator == "lt":
            return left < right
        return left <= right

    return False

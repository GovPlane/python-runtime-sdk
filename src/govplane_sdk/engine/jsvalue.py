"""JavaScript value semantics, for the parts of evaluation that depend on them.

The policy language was specified by a JavaScript implementation, and two of its
operators are defined in terms of JavaScript's own rules: ``eq``/``in`` use
strict equality (``===``), and the ordering comparisons coerce both sides with
``Number()``. Both differ from the obvious Python spelling in ways that change
decisions rather than merely raising errors.

``govplane simulate`` reports these semantics to users, so a divergence here
would make the toolkit describe behaviour the Python runtime does not have.
"""

from __future__ import annotations

import math
from typing import Any

__all__ = ["MISSING", "js_number", "js_strict_equals"]


class _Missing:
    """``undefined``.

    Distinct from ``None`` because the policy language distinguishes them:
    ``exists`` is false for both, but ``{"op": "eq", "value": null}`` matches a
    context key that is present and null, and does not match one that is absent.
    """

    __slots__ = ()

    def __repr__(self) -> str:  # pragma: no cover - debugging aid
        return "<undefined>"


MISSING: Any = _Missing()


def js_strict_equals(left: Any, right: Any) -> bool:
    """``left === right``.

    Three Python behaviours have to be suppressed:

    - ``True == 1`` and ``False == 0``. In JavaScript a boolean is never equal
      to a number under ``===``, so ``{"op": "eq", "value": 1}`` must not match
      a context value of ``true``.
    - ``{} == {}`` and ``[] == []``. JavaScript compares objects and arrays by
      reference, so two structurally identical ones are not equal.
    - ``1 == 1.0`` is correct and kept: JavaScript has a single number type, so
      an integer and a float of the same value are the same number.
    """
    if left is MISSING or right is MISSING:
        return left is MISSING and right is MISSING
    if left is None or right is None:
        return left is None and right is None

    left_is_bool = isinstance(left, bool)
    right_is_bool = isinstance(right, bool)
    if left_is_bool or right_is_bool:
        return left_is_bool and right_is_bool and left is right

    if isinstance(left, (int, float)) and isinstance(right, (int, float)):
        return bool(left == right)

    if isinstance(left, str) and isinstance(right, str):
        return left == right

    # Objects and arrays compare by identity, as they do in JavaScript.
    if isinstance(left, (dict, list)) or isinstance(right, (dict, list)):
        return left is right

    return bool(left == right)


def js_number(value: Any) -> float:
    """``Number(value)``.

    The ordering operators are specified as ``Number(a) > Number(b)``, and
    JavaScript's coercion produces ``NaN`` for anything it cannot read as a
    number -- which makes every comparison false, including ``>=`` and ``<=``.

    That last point is the one worth stating: the 1.x Python SDK coerced
    failures to ``0``, which made ``gte`` and ``lte`` *true* for a missing or
    non-numeric context value. A rule reading ``{"op": "lte", "path": "ctx.age",
    "value": 18}`` would then fire for a request that carried no ``age`` at all.
    """
    if value is MISSING:
        return math.nan
    if value is None:
        return 0.0
    if isinstance(value, bool):
        return 1.0 if value else 0.0
    if isinstance(value, (int, float)):
        return float(value)
    if isinstance(value, str):
        text = value.strip()
        if text == "":
            return 0.0
        try:
            # `int(text, 0)` handles the 0x/0o/0b forms `float()` rejects and
            # JavaScript accepts.
            if text[:2].lower() in ("0x", "0o", "0b") or text[:3].lower() in (
                "-0x",
                "+0x",
                "-0o",
                "+0o",
                "-0b",
                "+0b",
            ):
                return float(int(text, 0))
            return float(text)
        except ValueError:
            return math.nan
    if isinstance(value, list):
        # Number([]) is 0, Number([5]) is 5, Number([1, 2]) is NaN.
        if len(value) == 0:
            return 0.0
        if len(value) == 1:
            return js_number(value[0])
        return math.nan
    return math.nan

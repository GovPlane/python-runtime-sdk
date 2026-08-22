"""JSON reading and writing that matches JavaScript's, because the wire format
was defined by a JavaScript implementation.

A bundle signature covers *bytes*. Those bytes were first produced by
``JSON.stringify`` in ``gp-worker`` and ``@govplane/cli``, so anywhere Python's
``json`` module disagrees with ``JSON.stringify``, Python is wrong -- however
reasonable its output looks in isolation.

The disagreements are not theoretical. Measured against Node 24:

===========================  =========================  =========================
Value                        ``JSON.stringify``         ``json.dumps``
===========================  =========================  =========================
``1.0``                      ``1``                      ``1.0``
``1e2``                      ``100``                    ``100.0``
``1e16``                     ``10000000000000000``      ``1e+16``
``0.000001``                 ``0.000001``               ``1e-06``
``1e-7``                     ``1e-7``                   ``1e-07``
``-0.0``                     ``0``                      ``-0.0``
``10**22`` (int)             ``1e+22``                  ``10000000000000000000000``
===========================  =========================  =========================

``0.000001`` is the one that should end any debate about whether this module is
over-engineering: it is an ordinary decimal, it could appear as a throttle rate
tomorrow, and ``json.dumps`` gets it wrong.

**None of this is caught by the shared fixtures.** Every number in
``specs/fixtures/signing/`` is a small integer and every key is ASCII, so a
naive ``json.dumps(..., sort_keys=True, separators=(",", ":"),
ensure_ascii=False)`` passes all four vectors -- and then produces an
unverifiable bundle the first time a float, a large integer or a non-ASCII key
appears. That is precisely the "months later, on somebody else's machine"
failure the fixtures were created to prevent, so it is closed here instead.
"""

from __future__ import annotations

import json
from json.encoder import encode_basestring  # ensure_ascii=False escaper
from typing import Any

__all__ = ["encode_string", "format_number", "loads", "utf16_sort_key"]

# Beyond this a JavaScript engine has already lost precision at parse time, so
# an integer larger than it must be rendered as the double it would have become.
_MAX_SAFE_INTEGER = 2**53 - 1


def _reject_constant(constant: str) -> Any:
    raise ValueError(f"{constant} is not valid JSON")


def loads(text: str) -> Any:
    """``json.loads`` with JavaScript's rejection of ``NaN`` and ``Infinity``.

    Python's decoder accepts all three as bare tokens; ``JSON.parse`` rejects
    them. A bundle carrying one would parse here, fail to parse everywhere
    else, and canonicalise to bytes no signer ever produced.
    """
    return json.loads(text, parse_constant=_reject_constant)


def utf16_sort_key(key: str) -> bytes:
    """Orders keys as ``Object.keys().sort()`` does: by UTF-16 code unit.

    Python's ``sorted()`` orders by code point. The two agree for the whole
    Basic Multilingual Plane and disagree above it, because a non-BMP character
    encodes as a surrogate pair starting at U+D800 -- which sorts *below*
    U+E000..U+FFFF as code units and *above* them as code points.

    Measured: JavaScript sorts ``["a", "\\U0001f510", "\\ue000"]``; Python's
    ``sorted()`` gives ``["a", "\\ue000", "\\U0001f510"]``. The projection
    carries ``defaults`` and ``rules`` wholesale, so arbitrary user metadata
    keys land inside the signed bytes and this is reachable.
    """
    return key.encode("utf-16-be", "surrogatepass")


def _escape_lone_surrogates(value: str) -> str:
    parts = []
    for character in value:
        if "\ud800" <= character <= "\udfff":
            parts.append(f"\\u{ord(character):04x}")
        else:
            parts.append(encode_basestring(character)[1:-1])
    return '"' + "".join(parts) + '"'


def encode_string(value: str) -> str:
    """``JSON.stringify`` string escaping.

    Python's ``encode_basestring`` already agrees on quotes, backslash, the
    short control escapes and ``\\uXXXX`` for the remaining control characters,
    and on leaving U+2028/U+2029 unescaped. It differs only on lone surrogates,
    which JavaScript escapes (well-formed ``JSON.stringify``, ES2019) and Python
    emits raw -- producing a ``UnicodeEncodeError`` at ``.encode("utf-8")``.
    """
    if any("\ud800" <= character <= "\udfff" for character in value):
        return _escape_lone_surrogates(value)
    return encode_basestring(value)


def _shortest_digits(value: float) -> tuple[str, int]:
    """Splits a positive finite float into its shortest digits and exponent.

    Returns ``(digits, n)`` where the value equals ``0.digits * 10**n`` -- the
    ``k``/``n`` decomposition ECMAScript's ``Number::toString`` is written in
    terms of. ``repr`` supplies the shortest round-tripping digits, which are
    the same digits a JavaScript engine selects; only the formatting envelope
    around them differs, and that is what this module rebuilds.
    """
    text = repr(value)
    mantissa, _, exponent_text = text.partition("e")
    exponent = int(exponent_text) if exponent_text else 0

    integer_part, _, fraction_part = mantissa.partition(".")
    digits = integer_part + fraction_part
    power = exponent - len(fraction_part)

    stripped = digits.lstrip("0")
    trimmed = stripped.rstrip("0")
    power += len(stripped) - len(trimmed)

    if trimmed == "":
        return "0", 1
    return trimmed, len(trimmed) + power


def format_number(value: float) -> str:
    """Renders a number exactly as ``JSON.stringify`` would.

    Implements ECMAScript ``Number::toString`` (the ``k``/``n``/``s``
    decomposition of the specification), plus ``JSON.stringify``'s rule that a
    non-finite number serialises as ``null``.
    """
    if isinstance(value, bool):  # bool is an int subclass; JSON has neither as a number
        raise TypeError("a boolean is not a number in JSON")

    if isinstance(value, int):
        if -_MAX_SAFE_INTEGER <= value <= _MAX_SAFE_INTEGER:
            return str(value)
        try:
            value = float(value)
        except OverflowError:
            # Larger than any double. JavaScript would have parsed it as
            # Infinity, and JSON.stringify renders that as null.
            return "null"

    if value != value or value in (float("inf"), float("-inf")):
        return "null"
    if value == 0:
        return "0"  # also covers -0.0: JSON.stringify(-0) === "0"
    if value < 0:
        return "-" + format_number(-value)

    digits, n = _shortest_digits(value)
    k = len(digits)

    if k <= n <= 21:
        return digits + "0" * (n - k)
    if 0 < n <= 21:
        return f"{digits[:n]}.{digits[n:]}"
    if -6 < n <= 0:
        return "0." + "0" * -n + digits

    exponent = n - 1
    head = digits if k == 1 else f"{digits[0]}.{digits[1:]}"
    return f"{head}e{'+' if exponent >= 0 else '-'}{abs(exponent)}"

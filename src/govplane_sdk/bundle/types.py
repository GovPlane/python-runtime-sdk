"""Bundle-level types: what a bundle carries beyond the policies the engine
evaluates.

Everything here beyond the engine's view is integrity and provenance metadata,
and all of it sits **outside** the signed bytes -- see :mod:`.canonical`.

A bundle is handled as the raw parsed JSON document (a ``dict``), not as a
parsed object tree. Two reasons, both load-bearing:

- The document handed back by ``client.bundle()`` must be the same one whose
  bytes were signed. A round trip through typed objects drops unknown fields,
  so re-serialising it would produce different bytes and a signature that no
  longer verifies.
- Forward compatibility. A bundle written against a newer policy language must
  still evaluate on an older runtime, and a strict parser turns "a field I do
  not recognise" into a crash instead of something to ignore.

The dataclasses below describe values the SDK *produces*; the bundle itself
stays a mapping.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Literal

__all__ = [
    "ENVIRONMENTS",
    "SIGNATURE_ALGORITHMS",
    "BundleOrigin",
    "BundleSignature",
    "SignatureAlgorithm",
    "is_js_number",
    "is_js_one",
    "is_non_empty_string",
    "is_record",
    "is_scalar",
    "is_whole_number",
]

SIGNATURE_ALGORITHMS: tuple[str, ...] = ("ECDSA_SHA_256", "HMAC_SHA256")
SignatureAlgorithm = Literal["ECDSA_SHA_256", "HMAC_SHA256"]

ENVIRONMENTS: tuple[str, ...] = ("prod", "staging", "dev", "test")

#: Where a bundle came from. Determines which algorithms are acceptable.
BundleOrigin = Literal["local", "remote"]


@dataclass(frozen=True)
class BundleSignature:
    algorithm: str
    #: Which key signed it, so a verifier knows which one to reach for.
    key_id: str
    #: Lowercase hex for HMAC; base64 DER for ECDSA.
    value: str


# --- JavaScript predicate equivalents ------------------------------------
#
# The validator below is a port of `bundle/validate.ts`, and four of its
# predicates do not translate literally. Each of these exists because the
# obvious Python spelling silently accepts a bundle JavaScript would reject.


def is_record(value: Any) -> bool:
    """``isRecord`` -- a JSON object, not an array and not null."""
    return isinstance(value, dict)


def is_non_empty_string(value: Any) -> bool:
    """``isNonEmptyString`` -- present, a string, and not only whitespace."""
    return isinstance(value, str) and value.strip() != ""


def is_js_number(value: Any) -> bool:
    """``typeof value === "number"``.

    ``isinstance(True, int)`` is ``True`` in Python, so the obvious spelling
    accepts JSON ``true`` wherever a number is required -- for ``priority``,
    ``activeVersion``, ``throttle.limit`` and ``throttle.windowSeconds``. A
    ``NaN`` is a number to ``typeof`` and is rejected separately where it
    matters, mirroring the ``Number.isNaN`` guard in the original.
    """
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def is_js_one(value: Any) -> bool:
    """``value === 1``.

    ``True == 1`` in Python, so ``document.get("schemaVersion") == 1`` would
    accept ``"schemaVersion": true``.
    """
    return is_js_number(value) and value == 1


def is_whole_number(value: Any) -> bool:
    """``Number.isInteger``.

    JavaScript has one number type, so ``1.0`` is an integer to it. JSON
    ``1.0`` parses to a Python ``float``, so ``isinstance(value, int)`` alone is
    wrong in the other direction.
    """
    if isinstance(value, bool):
        return False
    if isinstance(value, int):
        return True
    return isinstance(value, float) and value.is_integer()


def is_scalar(value: Any) -> bool:
    """``null | string | number | boolean`` -- anything but an object or array."""
    return value is None or isinstance(value, (str, int, float, bool))

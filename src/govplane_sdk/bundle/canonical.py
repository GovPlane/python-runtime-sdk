"""Canonicalisation of runtime bundles.

This module is **normative and duplicated on purpose**. The identical
projection and serialisation exist in four other places:

- ``gp-worker`` -- ``BuildCanonicalBundle.usecase.ts`` plus ``sortDeep()`` in
  its signing adapters. This is what Govplane Cloud actually signs.
- ``@govplane/cli`` -- ``src/domain/canonical.ts``. This is what
  ``govplane build --signed`` and ``govplane sign`` produce.
- ``@govplane/runtime-sdk`` -- ``src/bundle/canonical.ts``.
- This file -- what the Python SDK verifies.

They must agree byte for byte, or a signature produced by one is rejected by
another -- precisely the defect the 2.0 SDKs exist to fix. The duplication is
deliberate rather than lazy: an SDK is a production runtime library that must
stay standalone, and a JavaScript module cannot be shared with Python anyway.
What keeps the copies honest is the shared fixture set every implementation
asserts against; a copy travels with this package, in
``tests/fixtures/signing/``.

**If you change anything here, change it in all five places and regenerate the
fixtures.** A silent divergence looks like "signature invalid" in production,
months later, on somebody else's machine.

The projection -- only these fields are covered::

    schemaVersion, orgId, projectId, env,
    policies[] -> policyKey, activeVersion, defaults, rules

Deliberately excluded: ``generatedAt``, ``bundleVersion``, ``checksum``,
``etag``, ``signature``. Keeping the revision counter and the timestamp outside
the signed bytes is what lets a bundle be re-materialised or re-versioned
without invalidating its signature.

Why this module writes its own JSON
-----------------------------------

``json.dumps`` cannot produce these bytes. It disagrees with ``JSON.stringify``
about number formatting (``0.000001`` becomes ``1e-06``) and about key ordering
above the Basic Multilingual Plane, and it escapes lone surrogates differently.
See :mod:`govplane_sdk._internal.jsonio`, which documents each divergence with
measured output.

The trap worth stating here: **the shared fixtures do not catch any of that.**
Every number in them is a small integer and every key is ASCII, so a naive
``json.dumps(..., sort_keys=True, separators=(",", ":"), ensure_ascii=False)``
passes all four vectors and still ships a canonicaliser that breaks on the
first float or non-ASCII key. Fixture-green is necessary, not sufficient.
"""

from __future__ import annotations

import hashlib
from collections.abc import Mapping, Sequence
from typing import Any, NamedTuple

from .._internal.jsonio import encode_string, format_number, utf16_sort_key

__all__ = [
    "ABSENT",
    "CHECKSUM_PREFIX",
    "ChecksumComparison",
    "canonical_payload",
    "compute_checksum",
    "etag_from_checksum",
    "project_canonical_bundle",
    "sort_keys_deep",
    "verify_checksum",
]

CHECKSUM_PREFIX = "sha256:"


class _Absent:
    """Distinguishes "the key was not in the document" from "the key was null".

    ``dict.get()`` collapses the two, and the difference is load-bearing: a
    bundle from ``govplane build`` has no ``orgId``, and the canonical bytes
    must omit the key entirely rather than emit ``"orgId":null``. JavaScript
    gets this free because ``JSON.stringify`` drops ``undefined`` properties;
    Python does not, so the projection carries a sentinel and the writer skips
    it.

    A bundle that genuinely carries ``"orgId": null`` still serialises that
    null -- which is why the sentinel cannot simply be ``None``. The
    ``minimal-local`` fixture exists to catch this exact mistake.
    """

    __slots__ = ()

    def __repr__(self) -> str:  # pragma: no cover - debugging aid
        return "<absent>"


ABSENT: Any = _Absent()

_PROJECTED_BUNDLE_FIELDS = ("orgId", "projectId", "env")
_PROJECTED_POLICY_FIELDS = ("policyKey", "activeVersion", "defaults", "rules")


def project_canonical_bundle(bundle: Any) -> dict[str, Any]:
    """Reduces a bundle to the fields the signature covers.

    ``schemaVersion`` is **pinned, not copied**: the projection always emits
    the literal ``1``, whatever the document claims. The projection defines
    version 1 of the canonical form, and a document claiming to be something
    else has already failed structural validation before reaching here.
    """
    source: Mapping[str, Any] = bundle if isinstance(bundle, Mapping) else {}

    raw_policies = source.get("policies")
    policies: Sequence[Any] = raw_policies if isinstance(raw_policies, (list, tuple)) else ()

    def project_policy(policy: Any) -> dict[str, Any]:
        entry: Mapping[str, Any] = policy if isinstance(policy, Mapping) else {}
        return {field: entry.get(field, ABSENT) for field in _PROJECTED_POLICY_FIELDS}

    projected: dict[str, Any] = {"schemaVersion": 1}
    for field in _PROJECTED_BUNDLE_FIELDS:
        projected[field] = source.get(field, ABSENT)
    projected["policies"] = [project_policy(policy) for policy in policies]

    return projected


def _write(value: Any, out: list[str]) -> None:
    """Serialises one value the way ``JSON.stringify`` would.

    Sorting happens here rather than in a preparatory pass, so there is exactly
    one place that decides key order.
    """
    if value is None:
        out.append("null")
        return
    # Before the numeric branch: bool is a subclass of int, and JSON's `true`
    # is not a number.
    if value is True:
        out.append("true")
        return
    if value is False:
        out.append("false")
        return
    if isinstance(value, str):
        out.append(encode_string(value))
        return
    if isinstance(value, (int, float)):
        out.append(format_number(value))
        return
    if isinstance(value, (list, tuple)):
        # Element order is never changed. Rule order is meaningful to a reader
        # even though it is not to the engine.
        out.append("[")
        for index, item in enumerate(value):
            if index:
                out.append(",")
            _write(item, out)
        out.append("]")
        return
    if isinstance(value, Mapping):
        out.append("{")
        first = True
        for key in sorted(value, key=lambda k: utf16_sort_key(str(k))):
            item = value[key]
            if item is ABSENT:
                continue
            if not first:
                out.append(",")
            first = False
            out.append(encode_string(str(key)))
            out.append(":")
            _write(item, out)
        out.append("}")
        return

    raise TypeError(
        f"{type(value).__name__} cannot appear in a runtime bundle. Bundles hold "
        "only JSON values: objects, arrays, strings, numbers, booleans and null."
    )


def sort_keys_deep(value: Any) -> Any:
    """A recursively key-sorted copy, for callers that want the structure.

    Not on the serialisation path -- :func:`canonical_payload` sorts as it
    writes -- but exported because the Node SDK exports its equivalent, and
    pinned by a test asserting the two orderings agree.
    """
    if isinstance(value, (list, tuple)):
        return [sort_keys_deep(item) for item in value]
    if isinstance(value, Mapping):
        return {
            key: sort_keys_deep(value[key])
            for key in sorted(value, key=lambda k: utf16_sort_key(str(k)))
        }
    return value


def canonical_payload(bundle: Any) -> bytes:
    """The exact bytes of a runtime bundle that are checksummed and signed."""
    out: list[str] = []
    _write(project_canonical_bundle(bundle), out)
    return "".join(out).encode("utf-8")


def compute_checksum(bundle: Any) -> str:
    """``sha256:<hex>`` over the canonical payload."""
    return f"{CHECKSUM_PREFIX}{hashlib.sha256(canonical_payload(bundle)).hexdigest()}"


def etag_from_checksum(checksum: str) -> str:
    """The HTTP entity tag a checksum corresponds to."""
    digest = checksum[len(CHECKSUM_PREFIX) :] if checksum.startswith(CHECKSUM_PREFIX) else checksum
    return f'"{digest}"'


class ChecksumComparison(NamedTuple):
    expected: str
    actual: str
    matches: bool


def verify_checksum(bundle: Any, checksum: str) -> ChecksumComparison:
    actual = compute_checksum(bundle)
    return ChecksumComparison(
        expected=checksum,
        actual=actual,
        matches=actual.lower() == checksum.lower(),
    )

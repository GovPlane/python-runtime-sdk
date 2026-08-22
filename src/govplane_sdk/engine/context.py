"""Limits applied to evaluation context.

Only ``allowed_keys`` is required. Every other field falls back to a default
below -- the 1.x type demanded all four, forcing callers to restate three
numbers to express "these are my keys".

A note on where this is enforced: the engine's own default is to validate
against :data:`DEFAULT_CONTEXT_POLICY`, which is a **seven-key sample**.
Enforcing that against a real application rejects the very keys that
application's rules read, so the client turns validation on only when a policy
has actually been configured. See ``client/govplane_client.py``.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

from ..errors.errors import GovplaneError

__all__ = ["DEFAULT_CONTEXT_POLICY", "ContextPolicy", "validate_context"]


@dataclass(frozen=True)
class ContextPolicy:
    allowed_keys: tuple[str, ...] | list[str] = field(default_factory=tuple)
    max_string_len: int | None = None
    max_array_len: int | None = None
    block_likely_pii_keys: bool | None = None


DEFAULT_CONTEXT_POLICY = ContextPolicy(
    allowed_keys=(
        "plan",
        "country",
        "requestTier",
        "feature",
        "amount",
        "isAuthenticated",
        "role",
    ),
    max_string_len=64,
    max_array_len=10,
    block_likely_pii_keys=True,
)

# Fallbacks for a policy that leaves a field unset. Deliberately different from
# the numbers in DEFAULT_CONTEXT_POLICY, and matching the Node SDK: a caller who
# supplies only `allowed_keys` gets the looser limits, while the sample policy
# keeps the tighter ones it was written with.
_FALLBACK_MAX_STRING_LEN = 80
_FALLBACK_MAX_ARRAY_LEN = 25
_FALLBACK_BLOCK_PII = True

# A simple heuristic, not a classifier: it blocks key names that typically carry
# personal data. It over-matches by design -- `ip` also matches `recipient`, and
# `name` matches `username` -- because a false positive costs a caller one
# rename and a false negative puts personal data in a policy trace.
_PII_KEY_PATTERNS = [
    re.compile(pattern, re.IGNORECASE)
    for pattern in (
        "email",
        "phone",
        "mobile",
        "name",
        "firstname",
        "lastname",
        "address",
        "street",
        "postcode|postal",
        "city",
        "ip",
        "ssn",
        "dni|nie",
        "passport",
    )
]


def _strip_ctx_prefix(key: str) -> str:
    return key[4:] if key.startswith("ctx.") else key


def validate_context(context: dict[str, Any], policy: ContextPolicy) -> None:
    """Raises :class:`GovplaneError` if the context breaks the policy.

    The Node SDK throws a bare ``Error`` here. Raising a coded error instead is
    a deliberate improvement: a caller can tell a context problem from a bundle
    problem without matching on message text.
    """
    allowed = {_strip_ctx_prefix(key) for key in policy.allowed_keys}
    max_string_len = (
        policy.max_string_len if policy.max_string_len is not None else _FALLBACK_MAX_STRING_LEN
    )
    max_array_len = (
        policy.max_array_len if policy.max_array_len is not None else _FALLBACK_MAX_ARRAY_LEN
    )
    block_pii = (
        policy.block_likely_pii_keys
        if policy.block_likely_pii_keys is not None
        else _FALLBACK_BLOCK_PII
    )

    for key, value in context.items():
        if key not in allowed:
            raise GovplaneError(f"Context key not allowed: {key}", "CONTEXT_INVALID")

        if block_pii:
            for pattern in _PII_KEY_PATTERNS:
                if pattern.search(key):
                    raise GovplaneError(
                        f"Context key looks like PII and is blocked: {key}",
                        "CONTEXT_INVALID",
                    )

        if value is None:
            continue

        if isinstance(value, (bool, int, float)):
            continue

        if isinstance(value, str):
            if len(value) > max_string_len:
                raise GovplaneError(f"Context value too long: {key}", "CONTEXT_INVALID")
            continue

        if isinstance(value, list):
            if len(value) > max_array_len:
                raise GovplaneError(f"Context array too long: {key}", "CONTEXT_INVALID")
            for item in value:
                if not isinstance(item, str):
                    raise GovplaneError(f"Invalid array value type: {key}", "CONTEXT_INVALID")
                if len(item) > max_string_len:
                    raise GovplaneError(f"Invalid array value length: {key}", "CONTEXT_INVALID")
            continue

        raise GovplaneError(f"Invalid context type for {key}", "CONTEXT_INVALID")

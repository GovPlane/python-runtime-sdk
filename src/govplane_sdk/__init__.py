"""Govplane Runtime SDK.

Two ways in, one everything else::

    create_local_client   -- a bundle from disk. No account, no key, no network.
    create_remote_client  -- a bundle from Govplane Cloud.

Both return the same client, backed by the same verification path and the same
policy engine. Nothing in this package requires Govplane infrastructure.

    from govplane_sdk import EcdsaKey, Target, create_local_client

    with create_local_client(
        "policy-bundle.json",
        verify=EcdsaKey(public_key=pem),
    ) as govplane:
        decision = govplane.evaluate(
            Target("api", "orders", "read"), context={"plan": "pro"}
        )
"""

from __future__ import annotations

__version__ = "2.0.0"

# --- Clients -------------------------------------------------------------

# --- Bundles, canonicalisation and verification --------------------------
from .bundle import (
    ChecksumComparison,
    canonical_payload,
    compute_checksum,
    etag_from_checksum,
    project_canonical_bundle,
    sort_keys_deep,
    verify_checksum,
)
from .bundle.types import (
    ENVIRONMENTS,
    SIGNATURE_ALGORITHMS,
    BundleOrigin,
    BundleSignature,
    SignatureAlgorithm,
)
from .bundle.validate import ValidationIssue, validate_bundle
from .client import (
    ClientStatus,
    EngineConfig,
    GovplaneClient,
    TraceConfig,
    create_local_client,
    create_remote_client,
)

# --- The engine ----------------------------------------------------------
#
# Exported for callers that hold a bundle already and want evaluation with no
# source at all -- `govplane simulate` is one.
from .engine import (
    DEFAULT_CONTEXT_POLICY,
    DEFAULT_RULE_ID,
    ContextPolicy,
    Decision,
    DecisionTrace,
    DecisionType,
    EngineOptions,
    PolicyEngine,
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
    create_policy_engine,
    eval_when,
    format_trace,
    is_permissive,
    validate_context,
)

# --- Errors --------------------------------------------------------------
from .errors import (
    BundleSignatureError,
    BundleValidationError,
    ConfigurationError,
    GovplaneError,
    HttpError,
    RuleNotFoundError,
    SafeBundleValidationError,
)

# --- Sources, for callers building their own -----------------------------
from .source import (
    BundleSource,
    LoadedBundle,
    LocalBundleSource,
    PollOptions,
    RemoteBundleSource,
    RemoteState,
    SourceDescription,
    WatchOptions,
)
from .verify import (
    EcdsaKey,
    HmacKey,
    VerificationKey,
    VerifiedBundle,
    read_signature,
    verify_bundle,
)

__all__ = [
    "DEFAULT_CONTEXT_POLICY",
    "DEFAULT_RULE_ID",
    "ENVIRONMENTS",
    "SIGNATURE_ALGORITHMS",
    "BundleOrigin",
    "BundleSignature",
    "BundleSignatureError",
    "BundleSource",
    "BundleValidationError",
    "ChecksumComparison",
    "ClientStatus",
    "ConfigurationError",
    "ContextPolicy",
    "Decision",
    "DecisionTrace",
    "DecisionType",
    "EcdsaKey",
    "EngineConfig",
    "EngineOptions",
    "GovplaneClient",
    "GovplaneError",
    "HmacKey",
    "HttpError",
    "LoadedBundle",
    "LocalBundleSource",
    "PolicyEngine",
    "PollOptions",
    "RemoteBundleSource",
    "RemoteState",
    "RuleInput",
    "RuleNotFoundError",
    "SafeBundleValidationError",
    "SignatureAlgorithm",
    "SourceDescription",
    "StructuredTraceEvent",
    "Target",
    "TargetInput",
    "TraceBudgetOptions",
    "TraceConfig",
    "TraceLevel",
    "TraceOptions",
    "TraceQueueDropPolicy",
    "TraceRule",
    "TraceSummary",
    "TraceWinner",
    "ValidationIssue",
    "VerificationKey",
    "VerifiedBundle",
    "WatchOptions",
    "__version__",
    "canonical_payload",
    "compute_checksum",
    "create_local_client",
    "create_policy_engine",
    "create_remote_client",
    "etag_from_checksum",
    "eval_when",
    "format_trace",
    "is_permissive",
    "project_canonical_bundle",
    "read_signature",
    "sort_keys_deep",
    "validate_bundle",
    "validate_context",
    "verify_bundle",
    "verify_checksum",
]

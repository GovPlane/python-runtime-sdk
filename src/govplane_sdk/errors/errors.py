"""SDK error types.

Every error carries a stable ``code``. Messages are written for a human reading
a log at three in the morning; codes are what application code and alerting
should match on, and they do not change when the wording improves.

The codes are deliberately identical to the ones the Node SDK raises
(``src/errors/errors.ts``), so both implementations are debuggable from one
runbook and an operator moving between services does not have to learn a second
vocabulary for the same failure.
"""

from __future__ import annotations

from typing import Any


class GovplaneError(Exception):
    """Base class for everything this SDK raises."""

    def __init__(
        self,
        message: str,
        code: str = "GP_ERROR",
        details: Any = None,
    ) -> None:
        super().__init__(message)
        self.message = message
        self.code = code
        self.details = details

    def __str__(self) -> str:  # pragma: no cover - trivial
        return self.message


class HttpError(GovplaneError):
    """A request to Govplane Cloud failed at the HTTP layer."""

    def __init__(
        self,
        message: str,
        status: int,
        headers: dict[str, str] | None = None,
        details: Any = None,
    ) -> None:
        super().__init__(message, "HTTP_ERROR", details)
        self.status = status
        self.headers = headers


class BundleValidationError(GovplaneError):
    """A bundle was structurally invalid, or its checksum did not match.

    Raised before any signature check: a document that is not a well-formed
    bundle cannot be meaningfully verified, and reporting "bad signature" for a
    malformed file sends the reader looking in the wrong place.
    """

    def __init__(
        self,
        message: str,
        code: str = "BUNDLE_INVALID",
        details: Any = None,
    ) -> None:
        super().__init__(message, code, details)


class BundleSignatureError(GovplaneError):
    """A bundle's cryptographic signature could not be verified.

    Covers a mismatched signature, an algorithm this SDK will not accept from
    the source in question, a missing signature where one is required, and
    malformed key material.
    """

    def __init__(
        self,
        message: str,
        code: str = "BUNDLE_SIGNATURE_ERROR",
        details: Any = None,
    ) -> None:
        super().__init__(message, code, details)


class RuleNotFoundError(GovplaneError):
    """A rule addressed by name is not in the bundle.

    Raised rather than returned as a denial, unlike every other evaluation-time
    problem. Those describe a policy outcome; this describes a caller naming
    something that does not exist, and reporting it as ``deny`` would hide a
    typo as a decision nobody investigates.
    """

    def __init__(self, message: str, details: Any = None) -> None:
        super().__init__(message, "RULE_NOT_FOUND", details)


class ConfigurationError(GovplaneError):
    """Configuration that cannot produce a working client."""

    def __init__(
        self,
        message: str,
        code: str = "INVALID_CONFIGURATION",
        details: Any = None,
    ) -> None:
        super().__init__(message, code, details)


class SafeBundleValidationError(BundleValidationError):
    """Retained so code written against the 1.x SDK keeps importing.

    .. deprecated:: 2.0.0
       Use :class:`BundleValidationError`. The "safe bundle" concept was
       replaced by local bundles, which may come from any source and are
       verified identically.
    """

    def __init__(
        self,
        message: str,
        code: str = "BUNDLE_INVALID",
        details: Any = None,
    ) -> None:
        super().__init__(message, code, details)

"""A client that evaluates a bundle from the local filesystem.

No account, no credentials, no network. This is the path that makes the runtime
genuinely free of Govplane infrastructure: build a bundle with ``govplane
build``, sign it with ``govplane sign``, ship it however you ship configuration,
and point here.
"""

from __future__ import annotations

import os
from collections.abc import Callable

from ..errors.errors import ConfigurationError
from ..source.base import WatchOptions
from ..source.local import LocalBundleSource
from ..verify.verify_bundle import VerificationKey
from .govplane_client import EngineConfig, GovplaneClient, TraceConfig

__all__ = ["create_local_client"]


def create_local_client(
    bundle_path: str | os.PathLike[str],
    *,
    verify: VerificationKey | None = None,
    allow_unsigned: bool = False,
    watch: WatchOptions | None = None,
    engine: EngineConfig | None = None,
    trace: TraceConfig | None = None,
    on_error: Callable[[BaseException], None] | None = None,
) -> GovplaneClient:
    """Builds a client over a bundle on disk.

    ``verify`` takes the key the signature is checked against:
    :class:`~govplane_sdk.verify.EcdsaKey` with a public key (PEM or base64 DER
    SPKI), or :class:`~govplane_sdk.verify.HmacKey` with the 64-hex-character
    shared secret.

    ``allow_unsigned`` is required to load an unsigned bundle, and to load a
    signed one with no key configured. It is off by default: a policy bundle
    decides who may do what, and running one of unknown provenance should be a
    decision somebody made on purpose and can find again in code review.

    The bundle is loaded and verified before this returns, so a client that
    exists always holds a bundle it has checked.
    """
    if not str(bundle_path).strip():
        raise ConfigurationError("bundle_path is required.", "INVALID_CONFIGURATION")

    if verify is None and allow_unsigned is not True:
        raise ConfigurationError(
            "No verification key was configured. Pass verify with a key, or "
            "allow_unsigned=True to evaluate a bundle whose provenance is not checked.",
            "INVALID_CONFIGURATION",
        )

    source = LocalBundleSource(bundle_path, key=verify, allow_unsigned=allow_unsigned, watch=watch)
    initial = source.load()

    return GovplaneClient(source, initial, engine=engine, trace=trace, on_error=on_error)

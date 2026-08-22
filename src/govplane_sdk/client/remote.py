"""A client that fetches its bundle from Govplane Cloud.

Everything this needs -- endpoint, runtime key, scope -- is required here and
nowhere else. A local client asks for none of it, which is the structural
expression of "the runtime does not depend on Govplane infrastructure".
"""

from __future__ import annotations

from collections.abc import Callable
from urllib.parse import urlsplit

from ..errors.errors import ConfigurationError
from ..source.remote import PollOptions, RemoteBundleSource
from ..source.transport import Transport
from ..verify.verify_bundle import EcdsaKey
from .govplane_client import EngineConfig, GovplaneClient, TraceConfig

__all__ = ["create_remote_client"]

_REQUIRED = ("base_url", "runtime_key", "org_id", "project_id", "env")

#: `urllib` also speaks `file:`, `ftp:` and `data:`; `fetch` does not. Without
#: this guard a `base_url` taken from configuration could turn a policy fetch
#: into an arbitrary local file read.
_ALLOWED_SCHEMES = ("http", "https")


def create_remote_client(
    *,
    base_url: str,
    runtime_key: str,
    org_id: str,
    project_id: str,
    env: str,
    verify: EcdsaKey | None = None,
    allow_unsigned: bool = False,
    timeout_ms: int = 5000,
    user_agent: str | None = None,
    poll: PollOptions | None = None,
    transport: Transport | None = None,
    engine: EngineConfig | None = None,
    trace: TraceConfig | None = None,
    on_error: Callable[[BaseException], None] | None = None,
) -> GovplaneClient:
    """Builds a client over a bundle served by Govplane Cloud.

    ``verify`` is ECDSA only. A cloud bundle is signed inside a FIPS 140-3 Level
    3 HSM by a key that never leaves it; HMAC would require sharing the secret,
    which defeats that. See ``specs/compliance/fips-140-3.md``.

    ``org_id``, ``project_id`` and ``env`` address the bundle within the control
    plane, and are required here alone.
    """
    supplied = {
        "base_url": base_url,
        "runtime_key": runtime_key,
        "org_id": org_id,
        "project_id": project_id,
        "env": env,
    }
    missing = [
        name
        for name in _REQUIRED
        if not isinstance(supplied[name], str) or not supplied[name].strip()
    ]
    if missing:
        raise ConfigurationError(
            f"A remote client requires: {', '.join(missing)}. To evaluate a bundle "
            "from disk instead, use create_local_client, which needs none of them.",
            "INVALID_CONFIGURATION",
            {"missing": missing},
        )

    scheme = urlsplit(base_url).scheme.lower()
    if scheme not in _ALLOWED_SCHEMES:
        raise ConfigurationError(
            f"base_url must be an http or https URL; got a {scheme or 'relative'} URL. "
            "To evaluate a bundle from disk, use create_local_client.",
            "INVALID_CONFIGURATION",
            {"scheme": scheme},
        )

    if verify is None and allow_unsigned is not True:
        raise ConfigurationError(
            "No verification key was configured for a remote bundle. Pass verify with "
            "the ECDSA public key, or allow_unsigned=True to accept an unverified bundle.",
            "INVALID_CONFIGURATION",
        )

    source = RemoteBundleSource(
        base_url=base_url,
        runtime_key=runtime_key,
        org_id=org_id,
        project_id=project_id,
        env=env,
        key=verify,
        allow_unsigned=allow_unsigned,
        timeout_ms=timeout_ms,
        **({} if user_agent is None else {"user_agent": user_agent}),
        poll=poll,
        transport=transport,
    )
    initial = source.load()

    return GovplaneClient(source, initial, engine=engine, trace=trace, on_error=on_error)

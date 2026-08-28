"""A client that fetches its bundle from Govplane Cloud.

Everything this needs -- endpoint, runtime key, scope -- is required here and
nowhere else. A local client asks for none of it, which is the structural
expression of "the runtime does not depend on Govplane infrastructure".
"""

from __future__ import annotations

from collections.abc import Callable
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any
from urllib.parse import urlsplit

from ..engine import Decision
from ..errors.errors import ConfigurationError
from ..source.remote import PollOptions, RemoteBundleSource
from ..source.transport import Transport
from ..verify.verify_bundle import EcdsaKey
from .govplane_client import EngineConfig, GovplaneClient, TraceConfig

if TYPE_CHECKING:  # pragma: no cover - typing only, never imported at runtime
    from ..observe import ObserveConfig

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
    on_decision: Callable[[Decision], None] | None = None,
    observe: ObserveConfig | None = None,
) -> GovplaneClient:
    """Builds a client over a bundle served by Govplane Cloud.

    ``verify`` is ECDSA only. A cloud bundle is signed inside a FIPS 140-3 Level
    3 HSM by a key that never leaves it; HMAC would require sharing the secret,
    which defeats that.

    ``org_id``, ``project_id`` and ``env`` address the bundle within the control
    plane, and are required here alone.

    ``observe`` reports decision telemetry to Govplane Cloud. Absent, nothing
    changes: no thread is started, no module is imported, and the client
    returned is exactly the one earlier versions returned.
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

    # ``enabled=False`` returns before the module is even imported.
    #
    # Checked here rather than inside the Observer so that switching ingestion
    # off costs exactly what leaving it unconfigured costs: no import, no
    # thread, no allocation. A kill switch that still loaded the thing it kills
    # would be a poor kill switch.
    if observe is None or not observe.enabled:
        return GovplaneClient(
            source,
            initial,
            engine=engine,
            trace=trace,
            on_error=on_error,
            on_decision=on_decision,
        )

    # Imported on this branch alone. A module-scope import would place the
    # observability module in every consumer's graph, so `import govplane_sdk`
    # would load it whether or not anything reports -- the property a separate
    # distribution used to guarantee for free.
    from ..observe import Observer

    client: GovplaneClient | None = None

    observer = Observer(
        observe,
        project_id=project_id,
        env=env,
        runtime_key=runtime_key,
        get_bundle_version=lambda: client.status().bundle_version if client else None,
        get_bundle_state=lambda: _bundle_state(client),
    )

    # Ingestion on, and nothing named to send.
    #
    # Reported rather than tolerated. Somebody in this state has configured an
    # endpoint, a source and a master switch, and will reasonably expect data to
    # appear; finding out a week later that no category was ever turned on is
    # the kind of quiet nothing this codebase spends most of its comments
    # avoiding.
    if observer.ingestion.inert and observe.on_error is not None:
        observe.on_error(
            RuntimeError(
                "Govplane: ObserveConfig(enabled=True) but no category is, so nothing "
                "will be sent. Set ingest_decision_tracing, ingest_custom_metrics or "
                "ingest_performance_metrics."
            )
        )

    def _record(decision: Decision) -> None:
        # Composed, never replaced: a caller's own hook keeps working.
        if on_decision is not None:
            on_decision(decision)
        observer.record_decision(decision)

    # The hook is registered either way, unlike Node's: Python's is one
    # attribute read and a branch on a bool, and keeping the caller's own
    # ``on_decision`` composed here is worth more than the branch costs.
    client = GovplaneClient(
        source, initial, engine=engine, trace=trace, on_error=on_error, on_decision=_record
    )
    client._observer = observer  # the client owns its observer's lifetime
    return client


def _bundle_state(client: GovplaneClient | None) -> dict[str, Any] | None:
    """Bundle age, for the health monitor.

    Returned as epoch milliseconds rather than the ISO string `status()` shows,
    so the sampler does no parsing on its own path.
    """
    if client is None:
        return None
    status = client.status()
    loaded = datetime.strptime(status.loaded_at, "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=UTC)
    return {
        "bundle_version": status.bundle_version,
        "loaded_at_ms": loaded.timestamp() * 1000,
    }

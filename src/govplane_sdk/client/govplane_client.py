"""The client an application holds.

It owns a source, a verified bundle and one engine. Local and remote clients
differ only in the source they were built with -- the evaluation path is
identical, which is the property 1.x lacked.
"""

from __future__ import annotations

import contextlib
import threading
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from ..engine import (
    ContextPolicy,
    Decision,
    DecisionTrace,
    EngineOptions,
    RuleInput,
    StructuredTraceEvent,
    Target,
    TargetInput,
    TraceOptions,
    TraceQueueDropPolicy,
    create_policy_engine,
)
from ..errors.errors import ConfigurationError
from ..source.base import BundleSource, LoadedBundle

__all__ = ["ClientStatus", "EngineConfig", "GovplaneClient", "TraceConfig"]


@dataclass(frozen=True)
class EngineConfig:
    #: ``None`` means "decide from whether a context policy was configured".
    validate_context: bool | None = None
    context_policy: ContextPolicy | None = None
    #: JSON-parse custom effect values into ``parsed_value``.
    parse_custom_effect: bool = False


@dataclass(frozen=True)
class TraceConfig:
    defaults: TraceOptions | None = None
    on_decision_trace: Callable[[StructuredTraceEvent], None] | None = None
    on_decision_trace_async: Callable[[StructuredTraceEvent], Any] | None = None
    queue_max: int = 1000
    drop_policy: TraceQueueDropPolicy = TraceQueueDropPolicy.DROP_NEW
    on_trace_error: Callable[[BaseException], None] | None = None


@dataclass(frozen=True)
class ClientStatus:
    origin: str
    location: str
    bundle_version: int | None
    checksum: str | None
    env: str | None
    signature: dict[str, Any]
    policies: int
    loaded_at: str
    degraded: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "origin": self.origin,
            "location": self.location,
            "bundleVersion": self.bundle_version,
            "checksum": self.checksum,
            "env": self.env,
            "signature": dict(self.signature),
            "policies": self.policies,
            "loadedAt": self.loaded_at,
            "degraded": self.degraded,
        }


def _should_validate_context(engine: EngineConfig | None) -> bool:
    """Whether to enforce the context policy.

    The engine's own default is ``True`` against ``DEFAULT_CONTEXT_POLICY``,
    which is a **seven-key sample** -- ``plan``, ``country``, ``requestTier``,
    ``feature``, ``amount``, ``isAuthenticated``, ``role``. Enforcing that
    against a real application rejects the very keys that application's own
    rules read, so every evaluation raises until the caller finds the flag. That
    is a sharp edge, not a safety feature.

    A client therefore enforces the policy exactly when one has been configured.
    Pin ``context_policy`` to your application's real key set and it is
    enforced; pin nothing and nothing is enforced. ``validate_context`` still
    overrides explicitly in either direction -- which is why it is a tri-state
    and not a plain boolean.
    """
    if engine is not None and engine.validate_context is not None:
        return engine.validate_context
    return engine is not None and engine.context_policy is not None


def _now() -> str:
    now = datetime.now(UTC)
    return f"{now.strftime('%Y-%m-%dT%H:%M:%S')}.{now.microsecond // 1000:03d}Z"


class GovplaneClient:
    """Evaluates policy against the bundle currently in force.

    Built by :func:`create_local_client` or :func:`create_remote_client`, never
    directly: the first bundle is loaded and verified before construction
    finishes, so a client always holds a verified bundle and ``evaluate()`` can
    never be called against nothing -- a state 1.x had and reported as
    ``hasValidBundle``.
    """

    def __init__(
        self,
        source: BundleSource,
        initial: LoadedBundle,
        *,
        engine: EngineConfig | None = None,
        trace: TraceConfig | None = None,
        on_error: Callable[[BaseException], None] | None = None,
        on_decision: Callable[[Decision], None] | None = None,
    ) -> None:
        self._source = source
        self._on_error = on_error
        # The bundle pointer is written by the polling thread and read by every
        # request thread. Node's engine is single-threaded and needs no such
        # guard.
        self._lock = threading.RLock()
        self._current = initial
        self._loaded_at = _now()
        self._closed = False
        # Set by `create_remote_client` when telemetry is configured. Held here
        # so that `close()` stops it: an application should not have to remember
        # to shut down something it never explicitly started.
        self._observer: Any | None = None

        trace = trace or TraceConfig()
        self._engine = create_policy_engine(
            EngineOptions(
                get_bundle=self._bundle,
                validate_context=_should_validate_context(engine),
                context_policy=engine.context_policy if engine else None,
                parse_custom_effect=bool(engine.parse_custom_effect) if engine else False,
                trace_defaults=trace.defaults,
                trace_sink=trace.on_decision_trace,
                trace_sink_async=trace.on_decision_trace_async,
                trace_queue_max=trace.queue_max,
                trace_queue_drop_policy=trace.drop_policy,
                on_trace_sink_error=trace.on_trace_error,
                on_decision=on_decision,
            )
        )

        source.start(self._adopt, self._report)

    # --- Evaluation ------------------------------------------------------

    def evaluate(
        self,
        target: Target | None = None,
        *,
        context: dict[str, Any] | None = None,
        rule_id: str | None = None,
        policy_key: str | None = None,
        as_boolean: bool = False,
        as_binary: bool = False,
        effect_only: bool = False,
    ) -> Any:
        """Evaluates a target, or one rule named directly.

        The shaping options are per call rather than per client on purpose: they
        change what the method returns, and a client-wide setting would make
        ``evaluate`` mean different things in different files for a reason
        invisible at the call site.
        """
        return self._engine.evaluate(
            self._request(target, context, rule_id, policy_key),
            as_boolean=as_boolean,
            as_binary=as_binary,
            effect_only=effect_only,
        )

    def evaluate_with_trace(
        self,
        target: Target | None = None,
        *,
        context: dict[str, Any] | None = None,
        rule_id: str | None = None,
        policy_key: str | None = None,
        options: TraceOptions | None = None,
    ) -> tuple[Decision, DecisionTrace | None]:
        return self._engine.evaluate_with_trace(
            self._request(target, context, rule_id, policy_key), options
        )

    @staticmethod
    def _request(
        target: Target | None,
        context: dict[str, Any] | None,
        rule_id: str | None,
        policy_key: str | None,
    ) -> TargetInput | RuleInput:
        if target is not None and rule_id is not None:
            raise ConfigurationError(
                "Pass either a target or a rule_id, not both. They are two ways of "
                "selecting what to evaluate, and supplying both leaves it ambiguous "
                "which one was meant.",
                "INVALID_EVALUATE_INPUT",
            )
        if rule_id is not None:
            return RuleInput(rule_id=rule_id, policy_key=policy_key, context=context or {})
        if target is None:
            raise ConfigurationError("A target or a rule_id is required.", "INVALID_EVALUATE_INPUT")
        if policy_key is not None:
            raise ConfigurationError(
                "policy_key only narrows a rule_id; it has no meaning alongside a target.",
                "INVALID_EVALUATE_INPUT",
            )
        return TargetInput(target=target, context=context or {})

    # --- The bundle in force ---------------------------------------------

    def _bundle(self) -> dict[str, Any]:
        with self._lock:
            return self._current.bundle

    def bundle(self) -> dict[str, Any]:
        """The bundle currently in force, exactly as it was verified."""
        return self._bundle()

    def status(self) -> ClientStatus:
        """A snapshot for a health endpoint. Never contains credentials."""
        description = self._source.describe()
        with self._lock:
            current = self._current
            loaded_at = self._loaded_at

        signature = current.verification.signature
        degraded = bool(getattr(getattr(self._source, "state", None), "degraded", False))

        return ClientStatus(
            origin=description.origin,
            location=description.location,
            bundle_version=current.bundle.get("bundleVersion"),
            checksum=current.bundle.get("checksum"),
            env=current.bundle.get("env"),
            signature={
                "status": signature.status,
                "algorithm": signature.algorithm,
                "keyId": signature.key_id,
            },
            policies=len(current.bundle.get("policies") or []),
            loaded_at=loaded_at,
            degraded=degraded,
        )

    def reload(self) -> ClientStatus:
        """Re-reads the source now, regardless of any watch or poll interval."""
        self._adopt(self._source.load())
        return self.status()

    def _adopt(self, loaded: LoadedBundle) -> None:
        with self._lock:
            self._current = loaded
            self._loaded_at = _now()

    def _report(self, error: BaseException) -> None:
        # A failed reload must never replace a good bundle with nothing. The
        # application is told; evaluation continues against what it already has.
        # Fail closed on trust, fail open on availability.
        if self._on_error is not None:
            self._on_error(error)

    # --- Lifecycle -------------------------------------------------------

    def flush_traces(self) -> None:
        self._engine.flush_traces()

    @property
    def observe(self) -> Any | None:
        """The telemetry observer, when ``observe`` was configured.

        ``None`` on a local client, and on a remote client without telemetry.
        """
        return self._observer

    def close(self) -> None:
        """Stops watching and drains any pending traces.

        The polling thread is a daemon and can never keep the process alive, so
        this is not required for a clean exit -- but calling it stops the thread
        at a moment you chose and flushes traces that would otherwise be lost.
        """
        if self._closed:
            return
        self._closed = True
        self._source.stop()
        self._engine.close()
        if self._observer is not None:
            # Best effort: ships the buffered bucket, but a slow endpoint must
            # not stop the application from shutting down.
            with contextlib.suppress(BaseException):  # shutdown must not raise
                self._observer.close()

    def __enter__(self) -> GovplaneClient:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

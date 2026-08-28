"""Which streams the application actually asked to send.

Data ingestion is metered and billed. Section 10 of the observability spec works
through the arithmetic, and the short version is that per-instance health
sampling across a fleet is the single easiest way for a customer to exhaust
their project quota -- so "on" must be something somebody typed, not something
that happened to them.

Hence a master switch and three named categories, one per stream::

    ingest_decision_tracing     what your policies decided        (stream A)
    ingest_custom_metrics       what your application reported    (stream B)
    ingest_performance_metrics  what this process is doing        (stream C)

Every one of them defaults to **off**. A master switch that quietly turned
everything on would be a cost control that increases costs.

The resolution lives here, alone and pure, because it decides what a customer is
billed for and both directions of getting it wrong are silent: too eager and
somebody pays for telemetry they never asked for, too strict and somebody opens
an empty dashboard a week later.

Mirrors the Node SDK's ``observe/ingestion.ts`` field for field. The names are a
cross-language contract: a rule compiled against one SDK's telemetry has to mean
the same thing when the next service is written in the other.

``enabled`` is required rather than defaulted. Configuring an ingest endpoint is
not the same as consenting to be billed for what goes to it, and a flag
defaulting either way would make one of those two things happen silently.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class ResolvedIngestion:
    """What the observer will actually do."""

    decisions: bool
    performance: bool
    custom: bool
    #: From ``health_interval_seconds``, when given.
    performance_interval_seconds: int | None
    #: Ingestion is on and every category is off, which is almost certainly a mistake.
    inert: bool


def resolve_ingestion(
    *,
    enabled: bool,
    ingest_decision_tracing: bool | None,
    ingest_performance_metrics: bool | None,
    ingest_custom_metrics: bool | None,
    health_interval_seconds: int | None,
) -> ResolvedIngestion:
    """Reduces the switch fields on ``ObserveConfig`` to three booleans."""
    if not enabled:
        # Off outranks everything below it.
        #
        # Deliberately not the same as omitting the whole config: a deployment
        # that flips one boolean to stop ingesting should not have to delete the
        # endpoint and the source alongside it, and should be able to put it
        # back by flipping the boolean again.
        return ResolvedIngestion(
            decisions=False,
            performance=False,
            custom=False,
            performance_interval_seconds=None,
            inert=True,
        )

    decisions = ingest_decision_tracing is True
    custom = ingest_custom_metrics is True
    performance = ingest_performance_metrics is True

    return ResolvedIngestion(
        decisions=decisions,
        performance=performance,
        custom=custom,
        performance_interval_seconds=health_interval_seconds,
        inert=not (decisions or custom or performance),
    )


def disabled_category_message(method: str) -> str:
    """What to say when the application uses a stream it did not enable.

    Raised once per category rather than per call -- this is reachable from a
    request path, and a warning per request would be its own outage.
    """
    return (
        f"Govplane: client.observe.{method}() was called but custom metrics are not "
        "enabled, so nothing was recorded. Set ObserveConfig(ingest_custom_metrics=True) "
        "to send them."
    )

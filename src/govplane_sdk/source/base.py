"""Where bundles come from.

The whole point of the 2.0 architecture: local and remote are two
implementations of one interface, and everything downstream -- validation,
verification, evaluation -- is shared. A source produces bytes and says where
they came from; it decides nothing about trust.
"""

from __future__ import annotations

import contextlib
import threading
from abc import ABC, abstractmethod
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from ..bundle.types import BundleOrigin
from ..verify.verify_bundle import VerifiedBundle

__all__ = ["BundleSource", "LoadedBundle", "SourceDescription", "WatchOptions"]


@dataclass(frozen=True)
class LoadedBundle:
    bundle: dict[str, Any]
    verification: VerifiedBundle
    #: Set when the source knows the bundle has not changed since the last load.
    unchanged: bool = False


@dataclass(frozen=True)
class SourceDescription:
    origin: BundleOrigin
    #: A path or URL, for status output and logs. Never contains credentials.
    location: str


@dataclass(frozen=True)
class WatchOptions:
    interval_ms: int = 5000


class BundleSource(ABC):
    """A source of verified bundles.

    Subclasses share the polling machinery below because the difference between
    watching a file and polling an endpoint is only what one tick does and how
    long to wait before the next.
    """

    origin: BundleOrigin

    def __init__(self) -> None:
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    @abstractmethod
    def load(self) -> LoadedBundle:
        """Fetches and verifies. Raises if the bundle cannot be trusted."""

    @abstractmethod
    def describe(self) -> SourceDescription:
        """A path or URL for status output. Never contains credentials."""

    @abstractmethod
    def _poll_once(
        self,
        on_change: Callable[[LoadedBundle], None],
        on_error: Callable[[BaseException], None],
    ) -> None:
        """One tick. Implemented by each source."""

    def _next_delay_seconds(self) -> float:
        """How long to wait before the next tick. Recomputed each time."""
        raise NotImplementedError

    def _should_watch(self) -> bool:
        return False

    def _thread_name(self) -> str:
        return "govplane-source"

    def start(
        self,
        on_change: Callable[[LoadedBundle], None],
        on_error: Callable[[BaseException], None],
    ) -> None:
        """Begins watching for changes, where the source is configured to.

        The callback receives every successfully verified reload; a failed
        reload is reported through ``on_error`` and the previously loaded bundle
        stays in force.
        """
        if not self._should_watch() or self._thread is not None or self._stop.is_set():
            return

        def loop() -> None:
            # `Event.wait` is the interruptible sleep: it returns the instant
            # `stop()` sets the event, so shutdown is immediate rather than up
            # to one interval late. The next wait is computed after the tick
            # finishes, so a slow tick cannot stack requests on top of itself.
            while not self._stop.wait(self._next_delay_seconds()):
                try:
                    self._poll_once(on_change, on_error)
                except Exception as error:
                    # A handler that raises must not kill the loop; the source
                    # would then silently stop watching for the process's life.
                    with contextlib.suppress(Exception):
                        on_error(error)

        # A daemon thread is what replaces Node's `timer.unref()`: watching for
        # policy changes must never be the reason a process stays alive. The
        # difference worth knowing is that a daemon thread is killed abruptly at
        # interpreter shutdown, which is why `close()` still matters -- it stops
        # the thread at a moment the application chose.
        self._thread = threading.Thread(target=loop, name=self._thread_name(), daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        thread, self._thread = self._thread, None
        if thread is not None and thread is not threading.current_thread():
            thread.join(timeout=5.0)

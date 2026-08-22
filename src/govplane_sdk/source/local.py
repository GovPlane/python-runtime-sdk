"""A bundle read from the local filesystem.

This replaces 1.x "isolated mode" and its safe-bundle vocabulary. The
distinction that mattered there -- control-plane-signed versus not -- turned out
to be the wrong axis: what matters is whether a bundle verifies against a key
you configured, and that is the same question wherever the file came from. A
bundle built by ``govplane build``, committed to a repository, baked into a
container image or dropped in by configuration management is the same artifact
to this source.

The SDK never fetches it. If a bundle needs to arrive from a repository or an
object store, the application puts it on disk and points here -- which keeps
every network protocol, credential and failure mode outside the SDK's trust
boundary.
"""

from __future__ import annotations

import contextlib
import os
from collections.abc import Callable
from pathlib import Path

from .._internal import jsonio
from ..bundle.types import BundleOrigin
from ..errors.errors import BundleValidationError
from ..verify.verify_bundle import VerificationKey, verify_bundle
from .base import BundleSource, LoadedBundle, SourceDescription, WatchOptions

__all__ = ["LocalBundleSource"]

_DEFAULT_WATCH_MS = 5000


class LocalBundleSource(BundleSource):
    origin: BundleOrigin = "local"

    def __init__(
        self,
        bundle_path: str | os.PathLike[str],
        *,
        key: VerificationKey | None = None,
        allow_unsigned: bool = False,
        watch: WatchOptions | None = None,
    ) -> None:
        super().__init__()
        self._path = Path(bundle_path).resolve()
        self._key = key
        self._allow_unsigned = allow_unsigned
        self._watch = watch
        self._last_fingerprint: str | None = None

    def _fingerprint(self) -> str:
        """Identity of the file as it is now: changed content, changed value.

        Modification time and size rather than a content hash, because this runs
        on every tick and the file may be large. ``st_mtime_ns`` rather than a
        float: integer comparison, higher resolution, and no float formatting in
        the middle of a correctness check. Size is carried too because some
        filesystems quantise modification time to a whole second.
        """
        stats = self._path.stat()
        return f"{stats.st_mtime_ns}:{stats.st_size}"

    def load(self) -> LoadedBundle:
        # Baselined here, before the read, for two reasons. A bundle replaced
        # between construction and the first poll would otherwise be adopted as
        # the baseline and never loaded -- the change lost for the life of the
        # process rather than merely delayed, which is exactly what happens when
        # a new bundle is deployed as a service starts. And recording it before
        # the read means a file that fails to parse or verify is reported once
        # rather than on every tick.
        # Unreadable is reported by the read below, which says what went wrong
        # rather than merely that something did.
        with contextlib.suppress(OSError):
            self._last_fingerprint = self._fingerprint()

        try:
            text = self._path.read_text(encoding="utf-8")
        except OSError as cause:
            raise BundleValidationError(
                f"The bundle could not be read: {self._path}",
                "BUNDLE_READ_ERROR",
                {"cause": str(cause)},
            ) from cause

        try:
            parsed = jsonio.loads(text)
        except ValueError as cause:
            raise BundleValidationError(
                f"The bundle is not valid JSON: {self._path}",
                "BUNDLE_PARSE_ERROR",
                {"cause": str(cause)},
            ) from cause

        verification = verify_bundle(
            parsed,
            origin="local",
            key=self._key,
            allow_unsigned=self._allow_unsigned,
        )
        return LoadedBundle(bundle=verification.bundle, verification=verification)

    def poll_once(
        self,
        on_change: Callable[[LoadedBundle], None],
        on_error: Callable[[BaseException], None],
    ) -> None:
        """Checks for a change now. Exposed so tests drive it directly."""
        try:
            fingerprint = self._fingerprint()
        except OSError as error:
            on_error(error)
            return

        if fingerprint == self._last_fingerprint:
            return

        # Polled before anything was loaded, so there is no bundle to compare
        # against and nothing to report: take this file as the baseline. In
        # normal use the client loads at construction and this does not arise.
        if self._last_fingerprint is None:
            self._last_fingerprint = fingerprint
            return

        try:
            # `load` records the new baseline itself, before reading, so a file
            # that cannot be parsed or verified is reported once rather than on
            # every tick.
            on_change(self.load())
        except Exception as error:
            on_error(error)

    # --- Watching --------------------------------------------------------

    def _poll_once(
        self,
        on_change: Callable[[LoadedBundle], None],
        on_error: Callable[[BaseException], None],
    ) -> None:
        self.poll_once(on_change, on_error)

    def _should_watch(self) -> bool:
        return self._watch is not None

    def _next_delay_seconds(self) -> float:
        interval = self._watch.interval_ms if self._watch is not None else _DEFAULT_WATCH_MS
        return max(0.001, interval / 1000.0)

    def _thread_name(self) -> str:
        return "govplane-local-watch"

    def describe(self) -> SourceDescription:
        return SourceDescription(origin="local", location=str(self._path))

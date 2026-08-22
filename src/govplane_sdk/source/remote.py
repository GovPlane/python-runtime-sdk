"""A bundle fetched from Govplane Cloud.

Optional by design: nothing in the SDK requires it, and an application that
never calls :func:`create_remote_client` needs no runtime key, no endpoint and
no account. What this adds over the local source is *delivery* -- polling, ETag
revalidation and backoff -- not trust. Verification is the same code path, with
one difference the FIPS decision requires: a cloud bundle must be ECDSA-signed,
because an HMAC secret would have to leave the HSM.
"""

from __future__ import annotations

import random
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from .._internal import jsonio
from ..bundle.types import BundleOrigin, is_js_one
from ..errors.errors import BundleValidationError, HttpError
from ..verify.verify_bundle import VerificationKey, verify_bundle
from .base import BundleSource, LoadedBundle, SourceDescription
from .transport import Transport, urllib_transport

__all__ = ["PollOptions", "RemoteBundleSource", "RemoteState"]


@dataclass(frozen=True)
class PollOptions:
    interval_ms: int = 5000
    backoff_base_ms: int = 500
    backoff_max_ms: int = 30_000
    backoff_jitter: float = 0.2
    degrade_after_failures: int = 3


@dataclass
class RemoteState:
    etag: str | None = None
    bundle_version: int | None = None
    updated_at: str | None = None
    consecutive_failures: int = 0
    degraded: bool = False
    last_error: str | None = None


_DEFAULT_TIMEOUT_MS = 5000
_DEFAULT_USER_AGENT = "govplane-runtime-sdk-python/2.x"


class RemoteBundleSource(BundleSource):
    origin: BundleOrigin = "remote"

    def __init__(
        self,
        *,
        base_url: str,
        runtime_key: str,
        org_id: str,
        project_id: str,
        env: str,
        key: VerificationKey | None = None,
        allow_unsigned: bool = False,
        timeout_ms: int = _DEFAULT_TIMEOUT_MS,
        user_agent: str = _DEFAULT_USER_AGENT,
        poll: PollOptions | None = None,
        transport: Transport | None = None,
    ) -> None:
        super().__init__()
        self._base_url = base_url
        self._runtime_key = runtime_key
        self._org_id = org_id
        self._project_id = project_id
        self._env = env
        self._key = key
        self._allow_unsigned = allow_unsigned
        self._timeout_ms = timeout_ms
        self._user_agent = user_agent
        self._poll = poll or PollOptions()
        self._transport = transport or urllib_transport
        self.state = RemoteState()

    def snapshot(self) -> RemoteState:
        return RemoteState(**vars(self.state))

    # --- The request -----------------------------------------------------

    def _url(self) -> str:
        parts = urlsplit(self._base_url)
        query = dict(parse_qsl(parts.query, keep_blank_values=True))
        query.update({"orgId": self._org_id, "projectId": self._project_id, "env": self._env})
        return urlunsplit(
            (parts.scheme, parts.netloc, parts.path, urlencode(query), parts.fragment)
        )

    def _headers(self) -> dict[str, str]:
        headers = {
            "Authorization": self._runtime_key,
            "User-Agent": self._user_agent,
            "Accept": "application/json",
        }
        if self.state.etag is not None:
            headers["If-None-Match"] = self.state.etag
        return headers

    @staticmethod
    def _body(parsed: Any) -> Any:
        """Extracts the bundle body from the response envelope.

        The control plane has served several shapes over time -- bare,
        ``{data}``, ``{data: {body}}``. Accepting all of them costs a few lines
        and avoids a lockstep deployment between the runtime service and every
        installed SDK.
        """
        candidates = [parsed]
        if isinstance(parsed, dict):
            data = parsed.get("data")
            candidates.append(data)
            if isinstance(data, dict):
                candidates.append(data.get("body"))
            candidates.append(parsed.get("body"))

        for candidate in candidates:
            if isinstance(candidate, dict) and is_js_one(candidate.get("schemaVersion")):
                return candidate
        return parsed

    def load(self) -> LoadedBundle:
        try:
            response = self._transport(
                self._url(), self._headers(), max(0.001, self._timeout_ms / 1000.0)
            )
        except Exception as cause:
            self._record_failure(cause)
            raise

        if response.status == 304:
            # The steady state, not a problem. Recorded as a success because the
            # endpoint answered and the cached bundle is confirmed current.
            self._record_success()
            raise BundleValidationError(
                "The bundle is unchanged; there is nothing to load.",
                "BUNDLE_NOT_MODIFIED",
            )

        if not 200 <= response.status < 300:
            error = HttpError(f"Fetching the bundle failed ({response.status})", response.status)
            self._record_failure(error)
            raise error

        try:
            parsed = jsonio.loads(response.body.decode("utf-8"))
        except (ValueError, UnicodeDecodeError) as cause:
            parse_error = BundleValidationError(
                "The response from Govplane Cloud is not valid JSON.",
                "BUNDLE_PARSE_ERROR",
                {"cause": str(cause)},
            )
            self._record_failure(parse_error)
            raise parse_error from cause

        verification = verify_bundle(
            self._body(parsed),
            origin="remote",
            key=self._key,
            allow_unsigned=self._allow_unsigned,
        )

        self.state.etag = response.header("etag") or self.state.etag
        version = response.header("x-gp-bundle-version")
        self.state.bundle_version = (
            int(version)
            if version is not None and version.strip().lstrip("-").isdigit()
            else verification.bundle.get("bundleVersion")
        )
        self.state.updated_at = response.header("x-gp-updated-at") or self.state.updated_at
        self._record_success()

        return LoadedBundle(bundle=verification.bundle, verification=verification)

    # --- Health ----------------------------------------------------------

    def _record_success(self) -> None:
        self.state.consecutive_failures = 0
        self.state.degraded = False
        self.state.last_error = None

    def _record_failure(self, error: BaseException) -> None:
        self.state.consecutive_failures += 1
        self.state.last_error = str(error)
        if self.state.consecutive_failures >= self._poll.degrade_after_failures:
            # Degraded means "serving the last good bundle and no longer
            # confident it is current". It never means "serving nothing" -- the
            # cached bundle stays in force, which is the entire reason it is
            # cached.
            self.state.degraded = True

    def next_delay_ms(self) -> float:
        """Exponential backoff with jitter, so a fleet does not retry in lockstep."""
        if self.state.consecutive_failures == 0:
            return float(self._poll.interval_ms)

        exponential = float(
            min(
                self._poll.backoff_max_ms,
                self._poll.backoff_base_ms * 2 ** (self.state.consecutive_failures - 1),
            )
        )
        spread = exponential * self._poll.backoff_jitter
        return max(0.0, float(round(exponential + (random.random() * 2 - 1) * spread)))

    # --- Watching --------------------------------------------------------

    def _poll_once(
        self,
        on_change: Callable[[LoadedBundle], None],
        on_error: Callable[[BaseException], None],
    ) -> None:
        try:
            on_change(self.load())
        except BundleValidationError as error:
            # 304 is the steady state, not something worth reporting.
            if error.code != "BUNDLE_NOT_MODIFIED":
                on_error(error)
        except Exception as error:
            on_error(error)

    def _should_watch(self) -> bool:
        return True

    def _next_delay_seconds(self) -> float:
        return max(0.001, self.next_delay_ms() / 1000.0)

    def _thread_name(self) -> str:
        return "govplane-remote-poll"

    def describe(self) -> SourceDescription:
        # The runtime key is never included -- this string reaches logs and
        # status output.
        return SourceDescription(origin="remote", location=self._base_url)

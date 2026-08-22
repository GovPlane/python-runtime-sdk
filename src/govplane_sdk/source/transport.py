"""The HTTP transport, on the standard library.

``urllib`` rather than ``requests`` or ``httpx``: a runtime SDK that evaluates
authorisation decisions should add as little to an application's dependency
tree as possible, and this needs one GET with a header and an ETag.

Two of its defaults have to be changed, because ``urllib`` is a general-purpose
URL opener where the Node SDK uses ``fetch``, and the differences are security
relevant rather than cosmetic. Both are handled in :func:`urllib_transport`.
"""

from __future__ import annotations

import contextlib
import urllib.error
import urllib.request
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any

__all__ = ["HttpResponse", "Transport", "urllib_transport"]


@dataclass(frozen=True)
class HttpResponse:
    status: int
    headers: Mapping[str, str]
    body: bytes

    def header(self, name: str) -> str | None:
        lowered = name.lower()
        for key, value in self.headers.items():
            if key.lower() == lowered:
                return value
        return None


#: ``(url, headers, timeout_seconds) -> HttpResponse``. Injected in tests.
Transport = Callable[[str, Mapping[str, str], float], HttpResponse]


class _NoRedirects(urllib.request.HTTPRedirectHandler):
    """Refuses redirects.

    ``urllib`` follows them and **replays every header**, including
    ``Authorization``, at whatever host the response names. ``fetch`` strips
    credentials on a cross-origin redirect; ``urllib`` does not. A control plane
    does not redirect, so refusing outright costs nothing and removes a way for
    a compromised or misconfigured endpoint to harvest a runtime key.
    """

    def redirect_request(self, *_: Any, **__: Any) -> None:
        return None


_OPENER = urllib.request.build_opener(_NoRedirects)


def urllib_transport(url: str, headers: Mapping[str, str], timeout_seconds: float) -> HttpResponse:
    request = urllib.request.Request(url, headers=dict(headers), method="GET")

    try:
        with _OPENER.open(request, timeout=timeout_seconds) as response:
            return HttpResponse(
                status=response.status,
                headers=dict(response.headers.items()),
                body=response.read(),
            )
    except urllib.error.HTTPError as error:
        # Anything non-2xx arrives here, including 304, which is the steady
        # state rather than a failure. The caller decides what each status
        # means; this only turns it back into a response.
        body = b""
        with contextlib.suppress(Exception):
            body = error.read()
        return HttpResponse(status=error.code, headers=dict(error.headers.items()), body=body)

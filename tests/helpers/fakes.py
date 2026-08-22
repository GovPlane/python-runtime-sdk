"""Test doubles for the remote transport."""

from __future__ import annotations

import json
import threading
from collections.abc import Mapping
from typing import Any

from govplane_sdk.source.transport import HttpResponse

__all__ = ["FakeTransport", "json_response"]


def json_response(
    body: Any, *, status: int = 200, headers: dict[str, str] | None = None
) -> HttpResponse:
    return HttpResponse(
        status=status,
        headers={"Content-Type": "application/json", **(headers or {})},
        body=json.dumps(body).encode("utf-8"),
    )


class FakeTransport:
    """Serves a scripted sequence of responses and records every request.

    Replaces patching `urllib`, and gives the tests a deterministic way to wait
    for the polling thread: `served` is set each time a request is answered, so
    a test waits on an event rather than sleeping on the wall clock.
    """

    def __init__(self, *responses: HttpResponse | BaseException) -> None:
        self._responses = list(responses)
        self.requests: list[tuple[str, dict[str, str]]] = []
        self.served = threading.Event()
        self._lock = threading.Lock()

    def __call__(
        self, url: str, headers: Mapping[str, str], timeout_seconds: float
    ) -> HttpResponse:
        with self._lock:
            self.requests.append((url, dict(headers)))
            # The last response repeats, so a polling test does not run out.
            response = self._responses.pop(0) if len(self._responses) > 1 else self._responses[0]
        self.served.set()
        if isinstance(response, BaseException):
            raise response
        return response

    @property
    def call_count(self) -> int:
        with self._lock:
            return len(self.requests)

    def wait_for_request(self, timeout: float = 5.0) -> bool:
        self.served.clear()
        return self.served.wait(timeout)

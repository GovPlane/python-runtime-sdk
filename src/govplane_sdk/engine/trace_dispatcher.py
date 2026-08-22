"""Delivers trace events to an asynchronous sink without blocking evaluation.

The Node dispatcher drains on the microtask queue; there is no equivalent in a
synchronous Python API, so this drains on a worker thread. The queue is bounded
and the drop policy is explicit, because the alternative -- an unbounded queue
behind a slow sink -- turns a tracing misconfiguration into a memory leak.

The thread is a daemon, so it can never be the reason a process stays alive.
``flush()`` and ``close()`` exist so an application can choose the moment
instead.
"""

from __future__ import annotations

import contextlib
import threading
from collections import deque
from collections.abc import Callable
from typing import Any

from .types import StructuredTraceEvent, TraceQueueDropPolicy

__all__ = ["TraceDispatcher"]


class TraceDispatcher:
    def __init__(
        self,
        *,
        sink_async: Callable[[StructuredTraceEvent], Any],
        max_size: int = 1000,
        drop_policy: TraceQueueDropPolicy = TraceQueueDropPolicy.DROP_NEW,
        on_error: Callable[[BaseException], None] | None = None,
    ) -> None:
        self._sink = sink_async
        self._max = max(1, int(max_size))
        self._drop_policy = drop_policy
        self._on_error = on_error

        self._queue: deque[StructuredTraceEvent] = deque()
        self._lock = threading.Lock()
        self._work = threading.Event()
        self._idle = threading.Event()
        self._idle.set()
        self._closed = False

        self._thread = threading.Thread(
            target=self._run, name="govplane-trace-dispatcher", daemon=True
        )
        self._thread.start()

    @property
    def queue_size(self) -> int:
        with self._lock:
            return len(self._queue)

    def enqueue(self, event: StructuredTraceEvent) -> None:
        with self._lock:
            if self._closed:
                return
            if len(self._queue) >= self._max:
                if self._drop_policy == TraceQueueDropPolicy.DROP_OLD:
                    self._queue.popleft()
                else:
                    # drop_new: the incoming event is discarded. Tracing is
                    # diagnostic, and losing a trace is always preferable to
                    # slowing down or unbounding the evaluation path.
                    return
            self._queue.append(event)
            self._idle.clear()
            self._work.set()

    def flush(self, timeout: float | None = 5.0) -> bool:
        """Waits until the queue has drained. Returns False if it timed out."""
        with self._lock:
            if not self._queue:
                return True
            self._work.set()
        return self._idle.wait(timeout)

    def close(self, timeout: float | None = 5.0) -> None:
        self.flush(timeout)
        with self._lock:
            self._closed = True
        self._work.set()
        if self._thread is not threading.current_thread():
            self._thread.join(timeout=timeout)

    def _run(self) -> None:
        while True:
            self._work.wait()

            with self._lock:
                if self._queue:
                    event: StructuredTraceEvent | None = self._queue.popleft()
                else:
                    event = None
                    self._work.clear()
                    self._idle.set()
                    closed = self._closed

            if event is None:
                if closed:
                    return
                continue

            try:
                self._sink(event)
            except Exception as error:
                if self._on_error is not None:
                    # An error handler that itself raises is out of options.
                    with contextlib.suppress(Exception):
                        self._on_error(error)

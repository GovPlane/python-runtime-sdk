"""The polling thread itself, rather than the tick it runs.

Both sources share one loop in `BundleSource`, so these cover the machinery
once: that it starts, that it delivers, that a raising handler does not kill it,
and that it stops promptly. The tests wait on an `Event` the callback sets,
never on the wall clock.
"""

from __future__ import annotations

import json
import os
import threading
from pathlib import Path

from govplane_sdk.source import (
    LoadedBundle,
    LocalBundleSource,
    PollOptions,
    RemoteBundleSource,
    WatchOptions,
)
from govplane_sdk.verify import EcdsaKey
from tests.helpers.fakes import FakeTransport, json_response
from tests.helpers.signing import FIXTURE_PUBLIC_KEY_PEM, bundle, signed

ECDSA = EcdsaKey(public_key=FIXTURE_PUBLIC_KEY_PEM)


def test_the_watch_thread_delivers_a_change(tmp_path: Path) -> None:
    path = tmp_path / "bundle.json"
    path.write_text(json.dumps(signed(bundle())), encoding="utf-8")

    source = LocalBundleSource(path, key=ECDSA, watch=WatchOptions(interval_ms=10))
    source.load()

    delivered = threading.Event()
    seen: list[LoadedBundle] = []

    def on_change(loaded: LoadedBundle) -> None:
        seen.append(loaded)
        delivered.set()

    source.start(on_change, lambda _: None)
    try:
        path.write_text(json.dumps(signed(bundle(env="staging"))), encoding="utf-8")
        stats = path.stat()
        os.utime(path, ns=(stats.st_atime_ns, stats.st_mtime_ns + 2_000_000_000))

        assert delivered.wait(timeout=5.0)
        assert seen[0].bundle["env"] == "staging"
    finally:
        source.stop()


def test_a_handler_that_raises_does_not_kill_the_loop(tmp_path: Path) -> None:
    path = tmp_path / "bundle.json"
    path.write_text(json.dumps(signed(bundle())), encoding="utf-8")

    source = LocalBundleSource(path, key=ECDSA, watch=WatchOptions(interval_ms=5))
    source.load()

    calls: list[int] = []
    twice = threading.Event()

    def on_change(_: LoadedBundle) -> None:
        calls.append(1)
        if len(calls) >= 2:
            twice.set()
        raise RuntimeError("handler is broken")

    source.start(on_change, lambda _: None)
    try:
        for offset in (2, 4):
            path.write_text(json.dumps(signed(bundle(env="staging"))), encoding="utf-8")
            stats = path.stat()
            os.utime(path, ns=(stats.st_atime_ns, stats.st_mtime_ns + offset * 1_000_000_000))
            if not twice.wait(timeout=1.0) and offset == 2:
                continue
        assert twice.wait(timeout=5.0)
    finally:
        source.stop()


def test_starting_twice_is_a_no_op(tmp_path: Path) -> None:
    path = tmp_path / "bundle.json"
    path.write_text(json.dumps(signed(bundle())), encoding="utf-8")
    source = LocalBundleSource(path, key=ECDSA, watch=WatchOptions(interval_ms=60_000))
    try:
        source.start(lambda _: None, lambda _: None)
        first = source._thread
        source.start(lambda _: None, lambda _: None)
        assert source._thread is first
    finally:
        source.stop()


def test_starting_after_stopping_is_a_no_op(tmp_path: Path) -> None:
    path = tmp_path / "bundle.json"
    path.write_text(json.dumps(signed(bundle())), encoding="utf-8")
    source = LocalBundleSource(path, key=ECDSA, watch=WatchOptions(interval_ms=60_000))
    source.stop()
    source.start(lambda _: None, lambda _: None)
    assert source._thread is None


def test_a_remote_source_polls_and_reports_errors() -> None:
    transport = FakeTransport(
        json_response(signed(bundle(orgId="org_1", projectId="proj_1"))),
        OSError("down"),
    )
    source = RemoteBundleSource(
        base_url="https://runtime.govplane.test/bundle",
        runtime_key="rk",
        org_id="org_1",
        project_id="proj_1",
        env="prod",
        key=ECDSA,
        transport=transport,
        poll=PollOptions(interval_ms=5, backoff_base_ms=5),
    )
    source.load()

    reported = threading.Event()
    errors: list[BaseException] = []

    def on_error(error: BaseException) -> None:
        errors.append(error)
        reported.set()

    source.start(lambda _: None, on_error)
    try:
        assert reported.wait(timeout=5.0)
        assert isinstance(errors[0], OSError)
    finally:
        source.stop()


def test_a_remote_304_is_not_reported_as_an_error() -> None:
    """The steady state, not something to page anyone about."""
    from govplane_sdk.source.transport import HttpResponse

    transport = FakeTransport(
        json_response(signed(bundle(orgId="org_1", projectId="proj_1")), headers={"ETag": '"a"'}),
        HttpResponse(status=304, headers={}, body=b""),
    )
    source = RemoteBundleSource(
        base_url="https://runtime.govplane.test/bundle",
        runtime_key="rk",
        org_id="org_1",
        project_id="proj_1",
        env="prod",
        key=ECDSA,
        transport=transport,
        poll=PollOptions(interval_ms=5),
    )
    source.load()

    errors: list[BaseException] = []
    source.start(lambda _: None, errors.append)
    try:
        assert transport.wait_for_request(timeout=5.0)
        assert transport.wait_for_request(timeout=5.0)
        assert errors == []
    finally:
        source.stop()

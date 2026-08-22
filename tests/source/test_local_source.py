"""Reading and watching a bundle on disk.

No test here sleeps waiting for a filesystem clock. Where a distinct
modification time is needed, `os.utime` sets one; where a poll is needed, the
test calls `poll_once` directly rather than waiting on the watch thread.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

import pytest

from govplane_sdk.errors import BundleSignatureError, BundleValidationError
from govplane_sdk.source import LoadedBundle, LocalBundleSource, WatchOptions
from govplane_sdk.verify import EcdsaKey
from tests.helpers.signing import FIXTURE_PUBLIC_KEY_PEM, bundle, signed

ECDSA = EcdsaKey(public_key=FIXTURE_PUBLIC_KEY_PEM)


def write(path: Path, document: Any) -> Path:
    path.write_text(json.dumps(document), encoding="utf-8")
    return path


def touch_forward(path: Path) -> None:
    """Moves the modification time on, so a change is visible immediately."""
    stats = path.stat()
    os.utime(path, ns=(stats.st_atime_ns, stats.st_mtime_ns + 2_000_000_000))


class Recorder:
    def __init__(self) -> None:
        self.changes: list[LoadedBundle] = []
        self.errors: list[BaseException] = []

    def on_change(self, loaded: LoadedBundle) -> None:
        self.changes.append(loaded)

    def on_error(self, error: BaseException) -> None:
        self.errors.append(error)


# --- Loading -------------------------------------------------------------


def test_a_signed_bundle_loads_and_verifies(tmp_path: Path) -> None:
    path = write(tmp_path / "bundle.json", signed(bundle()))
    loaded = LocalBundleSource(path, key=ECDSA).load()
    assert loaded.verification.signature.status == "verified"
    assert loaded.bundle["env"] == "prod"


def test_an_unsigned_bundle_needs_the_opt_in(tmp_path: Path) -> None:
    path = write(tmp_path / "bundle.json", bundle())
    with pytest.raises(BundleSignatureError):
        LocalBundleSource(path).load()
    assert LocalBundleSource(path, allow_unsigned=True).load() is not None


def test_a_missing_file_is_a_read_error(tmp_path: Path) -> None:
    with pytest.raises(BundleValidationError) as excinfo:
        LocalBundleSource(tmp_path / "nope.json", allow_unsigned=True).load()
    assert excinfo.value.code == "BUNDLE_READ_ERROR"


def test_invalid_json_is_a_parse_error(tmp_path: Path) -> None:
    path = tmp_path / "bundle.json"
    path.write_text("{not json", encoding="utf-8")
    with pytest.raises(BundleValidationError) as excinfo:
        LocalBundleSource(path, allow_unsigned=True).load()
    assert excinfo.value.code == "BUNDLE_PARSE_ERROR"


def test_a_nan_literal_is_refused_as_it_would_be_by_json_parse(tmp_path: Path) -> None:
    """Python's decoder accepts it; every other implementation does not."""
    path = tmp_path / "bundle.json"
    path.write_text('{"schemaVersion": NaN}', encoding="utf-8")
    with pytest.raises(BundleValidationError) as excinfo:
        LocalBundleSource(path, allow_unsigned=True).load()
    assert excinfo.value.code == "BUNDLE_PARSE_ERROR"


def test_a_local_bundle_does_not_need_a_scope(tmp_path: Path) -> None:
    path = write(tmp_path / "bundle.json", bundle())
    assert LocalBundleSource(path, allow_unsigned=True).load().bundle is not None


def test_describe_reports_the_resolved_path(tmp_path: Path) -> None:
    path = write(tmp_path / "bundle.json", bundle())
    description = LocalBundleSource(path, allow_unsigned=True).describe()
    assert description.origin == "local"
    assert description.location == str(path.resolve())


# --- Watching ------------------------------------------------------------


def test_polling_an_unchanged_file_reports_nothing(tmp_path: Path) -> None:
    path = write(tmp_path / "bundle.json", bundle())
    source = LocalBundleSource(path, allow_unsigned=True)
    source.load()

    recorder = Recorder()
    for _ in range(3):
        source.poll_once(recorder.on_change, recorder.on_error)

    assert recorder.changes == []
    assert recorder.errors == []


def test_a_rewritten_file_is_reported_once(tmp_path: Path) -> None:
    path = write(tmp_path / "bundle.json", bundle())
    source = LocalBundleSource(path, allow_unsigned=True)
    source.load()

    write(path, bundle(env="staging"))
    touch_forward(path)

    recorder = Recorder()
    source.poll_once(recorder.on_change, recorder.on_error)
    source.poll_once(recorder.on_change, recorder.on_error)

    assert len(recorder.changes) == 1
    assert recorder.changes[0].bundle["env"] == "staging"


def test_a_change_between_load_and_the_first_poll_is_not_lost(tmp_path: Path) -> None:
    """Deploying a new bundle as a service starts is exactly when this happens."""
    path = write(tmp_path / "bundle.json", bundle())
    source = LocalBundleSource(path, allow_unsigned=True)
    source.load()

    write(path, bundle(env="dev"))
    touch_forward(path)

    recorder = Recorder()
    source.poll_once(recorder.on_change, recorder.on_error)
    assert len(recorder.changes) == 1


def test_a_broken_file_is_reported_once_not_every_tick(tmp_path: Path) -> None:
    path = write(tmp_path / "bundle.json", bundle())
    source = LocalBundleSource(path, allow_unsigned=True)
    source.load()

    path.write_text("{ broken", encoding="utf-8")
    touch_forward(path)

    recorder = Recorder()
    for _ in range(4):
        source.poll_once(recorder.on_change, recorder.on_error)

    assert len(recorder.errors) == 1
    assert recorder.changes == []


def test_a_file_that_disappears_is_reported_as_an_error(tmp_path: Path) -> None:
    path = write(tmp_path / "bundle.json", bundle())
    source = LocalBundleSource(path, allow_unsigned=True)
    source.load()
    path.unlink()

    recorder = Recorder()
    source.poll_once(recorder.on_change, recorder.on_error)
    assert len(recorder.errors) == 1


def test_polling_before_loading_takes_the_file_as_the_baseline(tmp_path: Path) -> None:
    path = write(tmp_path / "bundle.json", bundle())
    source = LocalBundleSource(path, allow_unsigned=True)

    recorder = Recorder()
    source.poll_once(recorder.on_change, recorder.on_error)
    assert recorder.changes == []
    assert recorder.errors == []


def test_watching_is_off_unless_configured(tmp_path: Path) -> None:
    path = write(tmp_path / "bundle.json", bundle())
    source = LocalBundleSource(path, allow_unsigned=True)
    recorder = Recorder()
    source.start(recorder.on_change, recorder.on_error)
    try:
        assert source._thread is None
    finally:
        source.stop()


def test_the_watch_thread_is_a_daemon(tmp_path: Path) -> None:
    """Watching must never be the reason a process refuses to exit."""
    path = write(tmp_path / "bundle.json", bundle())
    source = LocalBundleSource(path, allow_unsigned=True, watch=WatchOptions(interval_ms=50))
    recorder = Recorder()
    source.start(recorder.on_change, recorder.on_error)
    try:
        assert source._thread is not None
        assert source._thread.daemon is True
    finally:
        source.stop()


def test_stop_is_immediate_rather_than_one_interval_late(tmp_path: Path) -> None:
    path = write(tmp_path / "bundle.json", bundle())
    source = LocalBundleSource(path, allow_unsigned=True, watch=WatchOptions(interval_ms=60_000))
    recorder = Recorder()
    source.start(recorder.on_change, recorder.on_error)
    thread = source._thread
    assert thread is not None
    source.stop()
    assert not thread.is_alive()

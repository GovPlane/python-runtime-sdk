"""The vendored fixtures must not drift from the normative set.

``specs/fixtures/signing/`` is the definition; ``tests/fixtures/signing/`` is a
copy, because a package whose test suite reaches into another repository is not
a package, it is half of one -- the same reasoning the Node SDK records in
``test/helpers/vectors.ts``.

A copy is a thing that can go stale, so this test compares the two whenever
both are present. Once this package is extracted to its own repository the
normative path is simply absent and the test skips, which is the correct
outcome rather than a failure.
"""

from __future__ import annotations

import hashlib
from pathlib import Path

import pytest

from tests.helpers.vectors import FIXTURES


def _normative_fixtures() -> Path | None:
    """Finds ``specs/fixtures/signing`` by walking up, if it is there at all.

    Searched rather than hard-coded as a parent index, so moving this package
    within the monorepo does not silently turn the comparison into a skip --
    which would look identical to the extracted-repository case and hide drift.
    """
    for ancestor in Path(__file__).resolve().parents:
        candidate = ancestor / "specs" / "fixtures" / "signing"
        if candidate.is_dir():
            return candidate
    return None


NORMATIVE = _normative_fixtures()

FILES = [
    "vectors.json",
    "minimal-local.bundle.json",
    "scoped-cloud.bundle.json",
    "all-effects.bundle.json",
    "ordering-and-unicode.bundle.json",
    "ecdsa-public-key.pem",
    "ecdsa-private-key.pem",
    "README.md",
]

needs_normative = pytest.mark.skipif(
    NORMATIVE is None,
    reason="the normative fixture set is not present (expected outside the monorepo)",
)


@needs_normative
@pytest.mark.parametrize("name", FILES)
def test_vendored_fixture_matches_the_normative_copy(name: str) -> None:
    vendored = (FIXTURES / name).read_bytes()
    normative = (NORMATIVE / name).read_bytes()
    assert hashlib.sha256(vendored).hexdigest() == hashlib.sha256(normative).hexdigest()


def test_every_expected_fixture_is_vendored() -> None:
    missing = [name for name in FILES if not (FIXTURES / name).is_file()]
    assert missing == []

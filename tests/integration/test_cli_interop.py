"""End to end against the real `govplane` CLI.

This is the only test that proves *interoperability* rather than
self-consistency, and its absence is what allowed the Node SDK to diverge from
the signers for as long as it did. Every other test in this suite checks that
this SDK agrees with itself or with committed fixtures; this one builds and
signs a bundle with the actual binary a customer would run, then verifies it
here.

Skipped, never failed, when the CLI is missing or the (free) Toolkit is not
activated: a contributor without them has an incomplete environment, not a
broken SDK.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any

import pytest

from govplane_sdk import (
    EcdsaKey,
    HmacKey,
    Target,
    compute_checksum,
    create_local_client,
)
from govplane_sdk.errors import BundleSignatureError
from tests.helpers.vectors import FIXTURES

pytestmark = pytest.mark.integration

GOVPLANE = shutil.which("govplane")

SECRET_HEX = "a3f1" * 16
TARGET = Target("auth", "login", "authenticate")

DRAFTS: dict[str, Any] = {
    "schemaVersion": "1.0",
    "generatedAt": "2026-08-21T12:00:00.000Z",
    "env": "prod",
    "policies": [
        {
            "policyKey": "login-protection",
            "activeVersion": 1,
            "defaults": {"effect": "allow"},
            "rules": [
                {
                    "id": "deny-after-five-failures",
                    "status": "active",
                    "priority": 100,
                    "target": {
                        "service": "auth",
                        "resource": "login",
                        "action": "authenticate",
                    },
                    "when": {"op": "gte", "path": "ctx.failedAttempts", "value": 5},
                    "effect": {"type": "deny"},
                }
            ],
        }
    ],
}


def _cli_version(cli: str) -> tuple[int, ...]:
    """The installed CLI's version, for gating behaviour it gained in a release.

    An older binary should skip a test that describes newer behaviour, not fail
    it: the SDK is not what is out of date.
    """
    probe = subprocess.run([cli, "--version"], capture_output=True, text=True, timeout=60)
    match = re.search(r"(\d+)\.(\d+)\.(\d+)", probe.stdout)
    return tuple(int(part) for part in match.groups()) if match else (0, 0, 0)


@pytest.fixture(scope="session")
def govplane_cli() -> str:
    if GOVPLANE is None:
        pytest.skip("`govplane` is not on PATH")

    probe = subprocess.run(
        [GOVPLANE, "build", "--help"], capture_output=True, text=True, timeout=60
    )
    combined = f"{probe.stdout}{probe.stderr}"
    if probe.returncode != 0 or "requires the Govplane" in combined:
        # `build` and `sign` live behind the free CLI Toolkit. An unactivated
        # machine is a missing capability, not a failing SDK.
        pytest.skip(
            "the govplane CLI Toolkit is not available or not activated (run `govplane activate`)"
        )
    return GOVPLANE


@pytest.fixture
def project(tmp_path: Path) -> Path:
    (tmp_path / "policy-drafts.json").write_text(json.dumps(DRAFTS), encoding="utf-8")
    return tmp_path


def run(cli: str, *arguments: str, cwd: Path, env: dict[str, str] | None = None) -> None:
    result = subprocess.run(
        [cli, *arguments, "-w", str(cwd), "--quiet"],
        cwd=cwd,
        capture_output=True,
        text=True,
        timeout=120,
        env={**os.environ, **(env or {})},
    )
    if result.returncode != 0:
        pytest.fail(
            f"`govplane {' '.join(arguments)}` failed ({result.returncode}):\n"
            f"{result.stdout}\n{result.stderr}"
        )


def build(cli: str, project: Path, output: str, *extra: str, **kwargs: Any) -> Path:
    run(
        cli,
        "build",
        "--draft",
        str(project / "policy-drafts.json"),
        "--output",
        str(project / output),
        *extra,
        cwd=project,
        **kwargs,
    )
    return project / output


def load(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


# --- Canonicalisation ----------------------------------------------------


def test_the_sdk_computes_the_checksum_the_cli_wrote(govplane_cli: str, project: Path) -> None:
    """The strongest interop assertion available without a key.

    The CLI writes a checksum over its own canonical bytes. If this SDK's
    canonicalisation had drifted by so much as a key order, this would differ.
    """
    path = build(govplane_cli, project, "bundle.json")
    document = load(path)

    assert document["checksum"] == compute_checksum(document)


def test_the_checksum_survives_the_metadata_the_cli_adds(govplane_cli: str, project: Path) -> None:
    """`generatedAt` and `bundleVersion` are outside the signed bytes."""
    path = build(govplane_cli, project, "bundle.json")
    document = load(path)

    stripped = {
        key: value
        for key, value in document.items()
        if key not in ("generatedAt", "bundleVersion", "checksum", "etag")
    }
    assert compute_checksum(stripped) == document["checksum"]


# --- Signing -------------------------------------------------------------


def test_an_hmac_bundle_from_build_verifies(govplane_cli: str, project: Path) -> None:
    path = build(
        govplane_cli,
        project,
        "bundle-hmac.json",
        "--signed",
        "--signing-algorithm",
        "HMAC_SHA256",
        "--hmac-secret-env",
        "GP_E2E_SECRET",
        "--signing-key-id",
        "e2e-hmac",
        env={"GP_E2E_SECRET": SECRET_HEX},
    )

    with create_local_client(path, verify=HmacKey(secret=SECRET_HEX)) as client:
        status = client.status()
        assert status.signature == {
            "status": "verified",
            "algorithm": "HMAC_SHA256",
            "keyId": "e2e-hmac",
        }
        assert client.evaluate(TARGET, context={"failedAttempts": 6}).decision == "deny"
        assert client.evaluate(TARGET, context={"failedAttempts": 1}).decision == "allow"


def test_an_ecdsa_bundle_from_sign_verifies(govplane_cli: str, project: Path) -> None:
    """Signed with the committed test key, verified with its public half."""
    path = build(govplane_cli, project, "bundle.json")

    run(
        govplane_cli,
        "sign",
        "--bundle",
        str(path),
        "--signing-algorithm",
        "ECDSA_SHA_256",
        "--ecdsa-private-key",
        str(FIXTURES / "ecdsa-private-key.pem"),
        "--signing-key-id",
        "e2e-ecdsa",
        cwd=project,
    )

    public_key = (FIXTURES / "ecdsa-public-key.pem").read_text(encoding="utf-8")
    with create_local_client(path, verify=EcdsaKey(public_key=public_key)) as client:
        status = client.status()
        assert status.signature["status"] == "verified"
        assert status.signature["algorithm"] == "ECDSA_SHA_256"
        assert status.signature["keyId"] == "e2e-ecdsa"


def test_build_signed_and_sign_agree(govplane_cli: str, project: Path) -> None:
    """Two CLI paths, one signature, and this SDK accepts both."""
    signed_at_build = build(
        govplane_cli,
        project,
        "at-build.json",
        "--signed",
        "--signing-algorithm",
        "HMAC_SHA256",
        "--hmac-secret-env",
        "GP_E2E_SECRET",
        "--signing-key-id",
        "k",
        env={"GP_E2E_SECRET": SECRET_HEX},
    )
    signed_after = build(govplane_cli, project, "after.json")
    run(
        govplane_cli,
        "sign",
        "--bundle",
        str(signed_after),
        "--signing-algorithm",
        "HMAC_SHA256",
        "--hmac-secret-env",
        "GP_E2E_SECRET",
        "--signing-key-id",
        "k",
        cwd=project,
        env={"GP_E2E_SECRET": SECRET_HEX},
    )

    assert load(signed_at_build)["signature"]["value"] == load(signed_after)["signature"]["value"]

    key = HmacKey(secret=SECRET_HEX)
    for path in (signed_at_build, signed_after):
        with create_local_client(path, verify=key) as client:
            assert client.status().signature["status"] == "verified"


# --- Tampering -----------------------------------------------------------


def test_editing_a_cli_signed_bundle_is_detected(govplane_cli: str, project: Path) -> None:
    path = build(
        govplane_cli,
        project,
        "bundle-hmac.json",
        "--signed",
        "--signing-algorithm",
        "HMAC_SHA256",
        "--hmac-secret-env",
        "GP_E2E_SECRET",
        env={"GP_E2E_SECRET": SECRET_HEX},
    )

    document = load(path)
    document["policies"][0]["rules"][0]["effect"] = {"type": "allow"}
    # Recomputed, so the checksum still matches and only the signature can catch it.
    document["checksum"] = compute_checksum(document)
    path.write_text(json.dumps(document), encoding="utf-8")

    with pytest.raises(BundleSignatureError) as excinfo:
        create_local_client(path, verify=HmacKey(secret=SECRET_HEX))
    assert excinfo.value.code == "BUNDLE_SIGNATURE_INVALID"


# --- The other direction -------------------------------------------------


def test_the_cli_validates_a_scoped_bundle_this_sdk_accepts(
    govplane_cli: str, project: Path
) -> None:
    """Agreement in both directions, not just ours."""
    path = build(
        govplane_cli,
        project,
        "scoped.json",
        "--org-id",
        "org_1",
        "--project-id",
        "proj_1",
    )

    with create_local_client(path, allow_unsigned=True) as client:
        assert client.status().policies == 1

    run(govplane_cli, "validate", str(path), "--type", "bundle", cwd=project)


def test_the_cli_and_the_sdk_agree_about_scope_on_a_local_bundle(
    govplane_cli: str, project: Path
) -> None:
    """A locally built bundle is accepted by both, and by the same reasoning.

    ``govplane build`` with no ``--org-id`` produces an unscoped bundle -- the
    documented shape for a locally built one, and exactly what the
    ``minimal-local`` signing fixture represents. ``govplane validate`` used to
    reject that same file with ``MISSING_SCOPE_FIELDS`` errors, so the CLI
    refused its own output; CLI 1.1.0 infers the profile from the document and
    reports the absent scope as a warning instead.

    Version-gated rather than simply inverted: the assertion below describes
    1.1.0 and later, and an older binary is skipped rather than failed. See
    ``specs/new-sdk/python-port.md`` section 5.
    """
    if _cli_version(govplane_cli) < (1, 1, 0):
        pytest.skip("`govplane validate` infers the scope profile from 1.1.0 onwards")

    path = build(govplane_cli, project, "unscoped.json")

    with create_local_client(path, allow_unsigned=True) as client:
        assert client.status().policies == 1

    result = subprocess.run(
        [govplane_cli, "validate", str(path), "--type", "bundle", "-w", str(project)],
        cwd=project,
        capture_output=True,
        text=True,
        timeout=120,
    )
    combined = f"{result.stdout}{result.stderr}"

    assert result.returncode == 0, combined
    # Reported, not silently accepted -- an unscoped bundle still cannot be used
    # in Isolated Mode, and `--strict` turns this back into a failure.
    assert "MISSING_SCOPE_FIELDS" in combined


def test_the_cli_recognises_an_unsigned_local_bundle_as_a_bundle(
    govplane_cli: str, project: Path
) -> None:
    """The second defect the same release fixed.

    An unscoped, unsigned bundle carries none of the markers detection used to
    look for, so it was read as a *draft* and checked against the draft rules --
    reported as valid for the wrong reasons.
    """
    if _cli_version(govplane_cli) < (1, 1, 0):
        pytest.skip("bundle detection recognises an unsigned local bundle from 1.1.0 onwards")

    path = build(govplane_cli, project, "unscoped.json")

    result = subprocess.run(
        [govplane_cli, "validate", str(path), "-w", str(project)],
        cwd=project,
        capture_output=True,
        text=True,
        timeout=120,
    )

    assert result.returncode == 0
    assert "Type:     bundle" in result.stdout

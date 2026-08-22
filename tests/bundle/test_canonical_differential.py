"""Differential test: this canonicaliser against a real JavaScript engine.

The shared fixtures prove the SDK still agrees with the CLI on four documents.
They do not prove it agrees on the *next* document, and measurably so: a naive
``json.dumps(..., sort_keys=True, separators=(",", ":"), ensure_ascii=False)``
passes all four vectors while getting numbers and key ordering wrong.

This test closes that gap by generating documents the fixtures do not contain
-- floats from random bit patterns, large integers, non-ASCII and astral keys,
deep nesting -- and comparing against ``JSON.stringify`` in whatever Node is on
PATH. It is skipped where Node is absent, so it strengthens a developer machine
and CI without becoming a hard dependency of the test suite.
"""

from __future__ import annotations

import json
import random
import shutil
import struct
import subprocess

import pytest

from govplane_sdk._internal.jsonio import format_number
from govplane_sdk.bundle.canonical import canonical_payload

NODE = shutil.which("node")

requires_node = pytest.mark.skipif(NODE is None, reason="`node` is not on PATH")

# The projection, in JavaScript, so the comparison is against JSON.stringify
# rather than against a second Python opinion.
PROJECT_AND_STRINGIFY = """
const isRecord = (v) => typeof v === 'object' && v !== null && !Array.isArray(v);
const project = (bundle) => {
  const source = isRecord(bundle) ? bundle : {};
  const policies = Array.isArray(source.policies) ? source.policies : [];
  return {
    schemaVersion: 1,
    orgId: source.orgId, projectId: source.projectId, env: source.env,
    policies: policies.map((p) => {
      const e = isRecord(p) ? p : {};
      return { policyKey: e.policyKey, activeVersion: e.activeVersion,
               defaults: e.defaults, rules: e.rules };
    }),
  };
};
const sortDeep = (v) => {
  if (Array.isArray(v)) return v.map(sortDeep);
  if (isRecord(v)) return Object.keys(v).sort().reduce((a, k) => {
    a[k] = sortDeep(v[k]); return a; }, {});
  return v;
};
const input = JSON.parse(require('fs').readFileSync(process.argv[2], 'utf8'));
const out = input.map((b) => JSON.stringify(sortDeep(project(b))));
require('fs').writeFileSync(process.argv[3], JSON.stringify(out));
"""


def _random_float(rng: random.Random) -> float:
    while True:
        value = struct.unpack("<d", struct.pack("<Q", rng.getrandbits(64)))[0]
        if value == value and value not in (float("inf"), float("-inf")):
            return value


def _random_scalar(rng: random.Random) -> object:
    return rng.choice(
        [
            _random_float(rng),
            rng.uniform(-1e6, 1e6),
            rng.uniform(-1, 1) * 10 ** rng.randint(-25, 25),
            rng.randint(-(10**22), 10**22),
            float(rng.randint(-(10**15), 10**15)),
            rng.choice([True, False, None]),
            rng.choice(["", "a", "ñ", "日本", "🔐", "", 'quote"back\\slash', "\n\t"]),
        ]
    )


def _random_key(rng: random.Random) -> str:
    return rng.choice(["a", "Z", "_", "0", "policyKey", "ñ", "日本", "🔐", "", "￿", "A"])


def _random_value(rng: random.Random, depth: int = 0) -> object:
    if depth >= 3 or rng.random() < 0.4:
        return _random_scalar(rng)
    if rng.random() < 0.5:
        return [_random_value(rng, depth + 1) for _ in range(rng.randint(0, 3))]
    return {_random_key(rng): _random_value(rng, depth + 1) for _ in range(rng.randint(0, 4))}


def _random_bundle(rng: random.Random) -> dict[str, object]:
    bundle: dict[str, object] = {"schemaVersion": 1, "env": "prod"}
    if rng.random() < 0.5:
        bundle["orgId"] = rng.choice(["org_1", "org_ñ", None])
    if rng.random() < 0.5:
        bundle["projectId"] = "proj_1"
    bundle["policies"] = [
        {
            "policyKey": f"p{index}",
            "activeVersion": _random_scalar(rng),
            "defaults": _random_value(rng),
            "rules": [_random_value(rng) for _ in range(rng.randint(0, 2))],
        }
        for index in range(rng.randint(0, 3))
    ]
    return bundle


@requires_node
def test_canonical_bytes_match_javascript_over_random_documents(tmp_path) -> None:
    rng = random.Random(20260821)
    bundles = [_random_bundle(rng) for _ in range(400)]

    script = tmp_path / "canonical.js"
    script.write_text(PROJECT_AND_STRINGIFY, encoding="utf-8")
    source = tmp_path / "input.json"
    source.write_text(json.dumps(bundles, ensure_ascii=False), encoding="utf-8")
    target = tmp_path / "output.json"

    assert NODE is not None
    subprocess.run(
        [NODE, str(script), str(source), str(target)],
        check=True,
        capture_output=True,
        timeout=60,
    )
    expected = json.loads(target.read_text(encoding="utf-8"))

    mismatches = [
        (index, canonical_payload(bundle).decode("utf-8"), expected[index])
        for index, bundle in enumerate(bundles)
        if canonical_payload(bundle).decode("utf-8") != expected[index]
    ]
    assert mismatches == []


@requires_node
def test_number_formatting_matches_javascript_over_random_doubles(tmp_path) -> None:
    """The single most divergent area, given its own larger sample."""
    rng = random.Random(4884)
    values: list[float] = [_random_float(rng) for _ in range(1500)]
    values += [rng.uniform(-1, 1) * 10 ** rng.randint(-30, 30) for _ in range(1000)]
    values += [float(rng.randint(-(10**18), 10**18)) for _ in range(500)]
    values += [0.0, -0.0, 1.0, 1e-6, 1e-7, 1e20, 1e21, 1e22, 2**53 - 1, 2**53, 0.1, 1 / 3]

    source = tmp_path / "numbers.json"
    source.write_text(json.dumps(values), encoding="utf-8")
    script = tmp_path / "numbers.js"
    script.write_text(
        "const v=JSON.parse(require('fs').readFileSync(process.argv[2],'utf8'));"
        "require('fs').writeFileSync(process.argv[3],"
        "JSON.stringify(v.map((n)=>JSON.stringify(n))));",
        encoding="utf-8",
    )
    target = tmp_path / "numbers.out.json"

    assert NODE is not None
    subprocess.run(
        [NODE, str(script), str(source), str(target)],
        check=True,
        capture_output=True,
        timeout=60,
    )
    expected = json.loads(target.read_text(encoding="utf-8"))

    mismatches = [
        (value, format_number(value), expected[index])
        for index, value in enumerate(values)
        if format_number(value) != expected[index]
    ]
    assert mismatches == []

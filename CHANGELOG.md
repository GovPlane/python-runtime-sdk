# Changelog

All notable changes to this project are documented here, following
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [2.0.0] — 2026-08-21

**This is a rewrite, not an increment on 0.1.0.** The package name is the same
and the version jumps to match the Node SDK's 2.x line; nothing else carries
over unchanged. Read [`docs/migration.md`](docs/migration.md) before upgrading.

### The reason for it

Version 0.1.0 contained **two different canonicalisers**, and neither matched
what actually signs a bundle. `client/bundle_verifier.py` hashed the whole
response body; `isolated/safe_bundle_validator.py` hashed the whole document
minus `signature`. Both `gp-worker` and `@govplane/cli` sign a *field
projection*. A bundle produced by `govplane sign` therefore verified nowhere —
which defeated the point of an open runtime you can use without Govplane
infrastructure.

### Added

- `create_local_client()` and `create_remote_client()`, replacing one
  constructor that required cloud credentials whatever you were doing.
- One canonicaliser, asserted byte-for-byte against the shared signing
  fixtures every Govplane implementation is checked against. A copy travels
  with this package, in `tests/fixtures/signing/`.
- One verification path for both sources, with four distinct outcomes:
  verified, unsigned, missing and unverified.
- Evaluate by rule id: `evaluate(rule_id=..., policy_key=...)`, raising
  `RuleNotFoundError` rather than returning a denial.
- Shorter answers: `as_boolean`, `as_binary`, `effect_only`.
- `WatchOptions` for local files, and working exponential backoff with jitter
  for the cloud — 0.1.0 documented backoff settings that nothing ever read.
- `py.typed`, so downstream type checkers see the annotations.
- A test that builds and signs a bundle with the real `govplane` binary and
  verifies it here. Its absence is what let the Node SDK drift.

### Changed

- **Canonicalisation now matches the signers.** Every signature issued against
  the 0.1.0 form is correctly rejected.
- JSON is written by this package rather than by `json.dumps`, which disagrees
  with `JSON.stringify` about number formatting (`0.000001` becomes `1e-06`) and
  about key order above the Basic Multilingual Plane. See
  [`docs/canonicalisation.md`](docs/canonicalisation.md).
- Context validation is enforced only when a context policy is configured. The
  built-in default is a seven-key sample and enforcing it broke every real
  bundle.
- Ordering comparisons (`gt`, `gte`, `lt`, `lte`) are false for missing or
  non-numeric values. 0.1.0 coerced them to `0`, which made `gte` and `lte`
  *true* for a context key that was not sent at all.
- `in` and `eq` use JavaScript strict equality, so `true` no longer equals `1`.
- Policy defaults apply only when the policy governs the target. Without this,
  one deny-by-default policy denied every target in the bundle.
- Errors carry stable codes shared with the CLI and the Node SDK.

### Removed

- **Ed25519 bundle signatures.** Nothing produced them and AWS KMS cannot, so
  they could never sit behind the FIPS 140-3 Level 3 claim. Rejected by name,
  with a message pointing at the replacement.
- **HMAC from Govplane Cloud.** Verifying an HMAC signature requires the secret
  that produced it, and a cloud signature is produced inside a FIPS 140-3 Level
  3 HSM by a key that never leaves the module. Accepting HMAC from the cloud
  would silently void that guarantee.
- Isolated mode, its trigger file and the "safe bundle" vocabulary. A local
  bundle is a local bundle wherever it came from.
- `RuntimeClient`, `RuntimeClientConfig` and the requirement for `base_url` and
  `runtime_key` when evaluating a file on disk.

## [0.1.0] — 2026-03-08

Initial, unreleased. Superseded entirely by 2.0.0.

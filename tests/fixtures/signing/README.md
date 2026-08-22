# Bundle signing test vectors

Canonical bytes, checksums and signatures for Govplane runtime bundles.

These fixtures are the **contract between implementations**. Four codebases must
agree on exactly which bytes a bundle signature covers:

| Implementation | Role |
| -------------- | ---- |
| `gp-worker` | signs cloud-materialised bundles |
| `@govplane/cli` | signs locally built bundles (`build --signed`, `sign`) |
| `@govplane/runtime-sdk` | verifies both |
| Java / Python / PHP ports | verify both |

They previously did not agree, which is what these fixtures exist to prevent
recurring. See [`../../new-sdk/refactor.md`](../../new-sdk/refactor.md) and
[`../../compliance/fips-140-3.md`](../../compliance/fips-140-3.md).

## What is covered

The signature covers a **projection** of the bundle, deep key-sorted and
serialised as compact UTF-8 JSON:

```text
{ schemaVersion, orgId, projectId, env,
  policies[] → { policyKey, activeVersion, defaults, rules } }
```

`generatedAt`, `bundleVersion`, `checksum`, `etag` and `signature` are
deliberately outside it, so a bundle can be re-materialised or re-versioned
without invalidating its signature.

## Files

| File | Contents |
| ---- | -------- |
| `vectors.json` | Expected canonical bytes, checksum and signatures per bundle |
| `*.bundle.json` | The input bundles |
| `ecdsa-public-key.pem` | Verification key for the ECDSA vectors |
| `ecdsa-private-key.pem` | Signing key, for regenerating the vectors |

## The bundles, and what each one traps

| Bundle | Catches |
| ------ | ------- |
| `minimal-local` | A bundle with **no `orgId` or `projectId`** — as `govplane build` produces. Absent fields must stay absent, not become `null`. An implementation that emits `"orgId":null` fails here. |
| `scoped-cloud` | The ordinary cloud shape, with scope, rules and a condition. |
| `all-effects` | Every effect type — `allow`, `deny`, `kill_switch`, `throttle`, `custom` — plus a nested `and`/`not`/`in` condition tree. |
| `ordering-and-unicode` | Keys written in deliberately wrong order, and non-ASCII in values (`ñ`, `日本`, `🔐`). Catches a sort that is not applied deeply, and any implementation that serialises as anything other than UTF-8 or escapes non-ASCII. |

## Using them

Verification, in any language:

1. Read `<name>.bundle.json`.
2. Project, deep-sort, serialise compactly as UTF-8.
3. Assert the result equals `vectors[name].canonicalUtf8` **byte for byte**.
4. Assert SHA-256 of those bytes equals `vectors[name].canonicalSha256Hex`.
5. Verify each signature in `vectors[name].signatures` against the same bytes.

Step 3 is the one that matters. A checksum can match by coincidence of a
different but equivalent serialisation; the bytes cannot.

## Key material

**The keys here are test-only and deliberately committed.** They exist so every
implementation signs and verifies identical vectors. They sign nothing real, and
must never appear in a bundle that reaches a runtime.

## Regenerating

Vectors are generated from `@govplane/cli`'s own implementation
(`src/domain/canonical.ts`), so they record what the CLI actually produces
rather than a second opinion about what it should.

Regenerate only when the canonical form changes deliberately — which is a
breaking change to every signature ever issued, and needs the reasoning written
down in `refactor.md` first. Changing these fixtures to make a failing test pass
is almost always the wrong fix: the test is telling you an implementation has
drifted.

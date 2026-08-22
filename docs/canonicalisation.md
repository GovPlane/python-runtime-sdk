# Canonicalisation in Python

> The document that stops the next port repeating the mistake.

A bundle signature covers *bytes*. Those bytes were first produced by
`JSON.stringify` in `gp-worker` and `@govplane/cli`, so anywhere Python's `json`
module disagrees with `JSON.stringify`, **Python is wrong** — however reasonable
its output looks on its own.

## The finding that drives the implementation

Govplane keeps a set of shared signing fixtures so every implementation can
prove it agrees with the signers, and its porting guidance says to get those
fixtures green before writing anything else. A copy of them travels with this
package, in `tests/fixtures/signing/`. That advice is necessary but **not
sufficient in Python**, and measurably so:

```python
json.dumps(projection, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
# minimal-local True / scoped-cloud True / all-effects True / ordering-and-unicode True
```

The naive one-liner passes **all four vectors**. Every number in the fixtures is
a small integer, and every *key* is ASCII — the non-ASCII in
`ordering-and-unicode` is in values only. So a port that stops at
"fixtures green" ships a canonicaliser that looks correct, and then rejects a
bundle months later because somebody wrote `"limit": 100.0` or used a non-ASCII
metadata key.

That is why this package writes its own JSON rather than calling `json.dumps`,
and why `tests/bundle/test_canonical_differential.py` compares against a real
JavaScript engine over generated documents.

## Every divergence, and whether a fixture catches it

Measured against Node 24.

| Case | `JSON.stringify` | `json.dumps` | Caught by a fixture? |
| ---- | ---------------- | ------------ | -------------------- |
| `orgId` absent | key omitted | `"orgId":null` | ✅ `minimal-local` |
| `ñ`, `日本`, `🔐` in a value | literal UTF-8 | `ñ` | ✅ `ordering-and-unicode` |
| Whitespace | none | `", "` / `": "` | ✅ all four |
| `1.0` | `1` | `1.0` | ❌ |
| `1e2` | `100` | `100.0` | ❌ |
| `1e16` | `10000000000000000` | `1e+16` | ❌ |
| **`0.000001`** | `0.000001` | `1e-06` | ❌ |
| `1e-7` | `1e-7` | `1e-07` | ❌ |
| `-0.0` | `0` | `-0.0` | ❌ |
| `10**22` (int) | `1e+22` | 23 digits | ❌ |
| `NaN` / `Infinity` **literal in the file** | `JSON.parse` throws | accepted | ❌ |
| Key order above the BMP | UTF-16 code unit | code point | ❌ |
| Lone surrogate in a string | escaped | raw → `UnicodeEncodeError` | ❌ |
| `schemaVersion` pinned to `1` | literal | — | ❌ |

`0.000001` is the case that should end any debate about whether this is
over-engineering. It is an ordinary decimal, it could appear as a throttle rate
tomorrow, and `json.dumps` gets it wrong.

## How each is closed

**Absent versus null** — `govplane_sdk.bundle.canonical.ABSENT`, a sentinel that
the writer skips. It cannot be `None`, because a bundle may legitimately carry
`"orgId": null` and that null is *inside* the signed bytes. `dict.get(key)`
collapses the two cases; `dict.get(key, ABSENT)` does not.

**Numbers** — `_internal.jsonio.format_number` implements ECMAScript
`Number::toString` (the `k`/`n` decomposition from the specification), plus
`JSON.stringify`'s rule that a non-finite number serialises as `null`. Integers
beyond 2⁵³ are routed through the double a JavaScript engine would already have
parsed them as. Verified against Node over 10,020 random doubles — random 64-bit
bit patterns, uniform samples, scaled values and integral values — with zero
mismatches.

**Key order** — `_internal.jsonio.utf16_sort_key`. Python's `sorted()` orders by
code point; `Object.keys().sort()` orders by UTF-16 code unit. A non-BMP
character encodes as a surrogate pair beginning at U+D800, which sorts *below*
U+E000–U+FFFF as code units and *above* them as code points. JavaScript orders
`["a", "🔐", ""]`; Python's `sorted()` gives `["a", "", "🔐"]`. The
projection carries `defaults` and `rules` wholesale, so arbitrary user metadata
keys land inside the signed bytes and this is reachable.

**Lone surrogates** — escaped, as well-formed `JSON.stringify` does (ES2019).
Python emits them raw, which then raises `UnicodeEncodeError` at
`.encode("utf-8")`.

**`NaN` and `Infinity` literals** — `_internal.jsonio.loads` rejects them, as
`JSON.parse` does. Guarding at *parse* rather than at write gives parity in both
directions: a document carrying one is not JSON and never reaches the
canonicaliser. Should one arrive as an in-memory Python float instead, the
writer emits `null` — which is what `JSON.stringify` does.

## Advice for the next port

1. Write the serialiser. Do not reach for the language's JSON library on the
   signing path unless you have checked it against a JavaScript engine over
   something wider than the fixtures.
2. Get fixture byte-equality green first — it is necessary.
3. Then write a differential test against a real JavaScript engine over
   *generated* documents. That is the test that catches what the fixtures
   cannot, and it is cheap: a few dozen lines and a `node` subprocess.
4. Check the three traps the porting guidance names — absent-is-not-null, the
   pinned `schemaVersion`, and canonical number serialisation — and then check
   number formatting specifically, because that section understates it.

Consider extending the shared fixtures with a fifth bundle carrying floats,
large integers and non-ASCII **keys**. It would turn most of the ❌ rows above
into ✅ for every implementation at once.

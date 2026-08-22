# Contributing

Thanks for helping. This package evaluates authorisation decisions in
production, so the bar is deliberately high in a few specific places and
ordinary everywhere else.

## Getting set up

```bash
python -m venv .venv && source .venv/bin/activate
pip install -e '.[dev]'
pytest
```

Python 3.11 or newer. The suite runs in about two seconds.

Some tests need extra tools and **skip cleanly** without them, so a plain
`pytest` is always green:

| Test | Needs |
| ---- | ----- |
| `tests/integration/test_cli_interop.py` | the `govplane` CLI, with the free Toolkit activated |
| `tests/bundle/test_canonical_differential.py` | `node` on `PATH` |
| `tests/*/test_*_differential.py` | the built Node SDK, in this monorepo |

If you are changing anything under `bundle/`, `verify/` or `engine/`, install
those tools. They are the tests that catch the mistakes that matter.

## Before opening a pull request

```bash
ruff check . && ruff format --check .
mypy
pytest --cov
```

Coverage must stay at or above 80%.

## Things that are not ordinary changes

**Canonicalisation** (`src/govplane_sdk/bundle/canonical.py` and
`_internal/jsonio.py`) is a wire format shared with Govplane Cloud, the
`govplane` CLI and the Node SDK. Changing the bytes invalidates every signature
ever issued. If you think it needs to change, open an issue first and let the
reasoning be agreed there — this is not a change that can land in one
implementation alone.

**Decision semantics** (`src/govplane_sdk/engine/`) are the policy language's
contract, and `govplane simulate` reports them to users. A change here silently
changes what the toolkit tells people about their own policies. The differential
tests against the Node engine exist to make that impossible by accident.

**Error codes** are a public interface. Applications and alerting match on them.
Improve the messages freely; add codes rather than renaming them.

## Writing tests

- Name what the test asserts, not the function it calls:
  `test_a_signature_with_no_key_is_refused`, not `test_verify_bundle_3`.
- Where behaviour is surprising, say why in the docstring. Future readers should
  not have to guess whether something is deliberate.
- **Never sleep on the wall clock.** Drive polls directly, or wait on a
  `threading.Event` a fake sets. The 0.1.0 suite slept against live threads and
  was flaky for it.

## Reporting a security issue

See [`SECURITY.md`](SECURITY.md). Please do not open a public issue for
anything affecting signature verification.

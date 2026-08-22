# govplane-runtime-sdk

Evaluate Govplane policy bundles in your Python application, from a local file
or from Govplane Cloud.

The runtime is open source and works offline. You can build a bundle with
`govplane build`, sign it with `govplane sign`, ship it however you ship
configuration, and evaluate it here — without an account, a credential or a
network call.

```bash
pip install govplane-runtime-sdk
```

Requires Python 3.11 or newer.

## Two ways in

### Local — no account, no credentials, no network

```python
from govplane_sdk import EcdsaKey, Target, create_local_client

with create_local_client(
    "policy-bundle.json",
    verify=EcdsaKey(public_key=open("public-key.pem").read()),
) as govplane:
    decision = govplane.evaluate(
        Target("api", "orders", "read"),
        context={"plan": "pro", "failedAttempts": 2},
    )
    print(decision.decision)  # "allow"
```

The bundle is read and verified **before** the client exists, so a client you
are holding always has a bundle it has checked.

For an HMAC-signed bundle, pass `HmacKey(secret=...)` with the 64-hexadecimal
-character shared secret instead.

### Remote — Govplane Cloud

```python
from govplane_sdk import EcdsaKey, create_remote_client

govplane = create_remote_client(
    base_url="https://runtime.govplane.io/bundle",
    runtime_key=os.environ["GOVPLANE_RUNTIME_KEY"],
    org_id="org_...",
    project_id="proj_...",
    env="prod",
    verify=EcdsaKey(public_key=public_key_pem),
)
```

`org_id`, `project_id` and `env` address the bundle within the control plane and
are required here alone — a local client asks for none of them.

## Unsigned bundles

Both factories refuse to run without a verification key. To evaluate a bundle
whose provenance is not checked, say so explicitly:

```python
create_local_client("policy-bundle.json", allow_unsigned=True)
```

A policy bundle decides who may do what. Running one of unknown provenance
should be a decision somebody made on purpose and can find again in code review,
not something that happens because a key was forgotten.

## Decisions

`evaluate()` returns a `Decision`:

| Field | Meaning |
| ----- | ------- |
| `decision` | `allow`, `deny`, `kill_switch`, `throttle` or `custom` |
| `reason` | `rule` if a rule decided it, `default` if a policy default did |
| `policy_key`, `rule_id` | What decided it. `rule_id` is absent for a default |
| `kill_switch`, `throttle`, `value` | Detail carried by that kind of effect |

`decision.to_dict()` gives the camelCase wire shape, matching the Node SDK and
`govplane simulate`.

### Shorter answers

For call sites that only branch on the outcome:

```python
govplane.evaluate(target, as_boolean=True)  # True / False
govplane.evaluate(target, as_binary=True)  # 1 / 0
govplane.evaluate(target, effect_only=True)  # "allow"
```

`allow` and `custom` are true; `deny`, `kill_switch` and **`throttle`** are
false. A throttle permits the action only within a limit that a boolean cannot
carry, so anything that needs the limit must read the full decision.

At most one of the three may be set — they are three answers to the same
question.

## Evaluating a single rule

```python
govplane.evaluate(rule_id="deny-after-five-failures", context={"failedAttempts": 6})
govplane.evaluate(rule_id="r1", policy_key="login-protection", context={})
```

An unknown rule raises `RuleNotFoundError` rather than returning a denial: a
caller naming something that does not exist is a typo, and reporting it as
`deny` would hide it as a decision nobody investigates.

> Rule ids are unique **within a policy**, not within a bundle. Without
> `policy_key`, the first match in bundle order wins.

## Verification

| Algorithm | Local | Cloud | Encoding |
| --------- | ----- | ----- | -------- |
| `ECDSA_SHA_256` | ✅ | ✅ | base64 DER, P-256, SHA-256 |
| `HMAC_SHA256` | ✅ | ❌ | lowercase hex, 64-character secret |
| `Ed25519` | ❌ | ❌ | rejected; re-sign with ECDSA_SHA_256 |

**HMAC is refused from Govplane Cloud.** Verifying an HMAC signature requires
the secret that produced it, and a cloud signature is produced inside a
FIPS 140-3 Level 3 HSM by a key that never leaves the module. Accepting HMAC
from the cloud would silently void that guarantee.

Verification runs `structure → checksum → signature`, and has four outcomes:

| Outcome | Result |
| ------- | ------ |
| A configured key checked the signature and it matched | `verified` |
| No signature, and `allow_unsigned` was set | `unsigned` |
| A key is configured but the bundle has no signature | **raises** |
| A signature exists but no key was configured | **raises** unless opted in |

The last is the subtle one. A signature nobody checked proves nothing, and
reporting it as verified would be the most dangerous thing an SDK of this kind
could do.

### What a signature does and does not tell you

A verified signature says the bundle is unchanged since a key signed it. It does
**not** say the key lived in a hardware module. A bundle signed with `govplane
sign` on a developer machine is software-signed by design — that is what "no
network dependency, no vendor lock-in" means in practice. Only bundles signed by
Govplane Cloud sit inside the FIPS boundary.

## Configuration

### Context validation

Off unless you configure a policy:

```python
from govplane_sdk import ContextPolicy, EngineConfig

engine = EngineConfig(
    context_policy=ContextPolicy(
        allowed_keys=("plan", "country", "failedAttempts"),
    )
)
```

The engine's built-in `DEFAULT_CONTEXT_POLICY` is a seven-key **sample**.
Enforcing it against a real application would reject the very keys that
application's own rules read, so it is not enforced unless you pin a policy of
your own. `EngineConfig(validate_context=...)` overrides in either direction.

Keys that look like personal data (`email`, `phone`, `name`, `address`, …) are
blocked even when allowed, unless `block_likely_pii_keys=False`. The heuristic
deliberately over-matches — `ip` also matches `recipient` — because a false
positive costs one rename and a false negative puts personal data in a trace.

### Watching for changes

```python
from govplane_sdk import WatchOptions

create_local_client(path, verify=key, watch=WatchOptions(interval_ms=5000))
```

Change is detected from modification time and size, not `inotify`: `govplane
build` writes by atomic rename, which native watchers miss on some platforms.

**A failed reload never replaces a good bundle with nothing.** A file that stops
parsing, or a cloud fetch that fails, is reported through `on_error` while the
last verified bundle stays in force. Fail closed on trust, fail open on
availability.

### Polling Govplane Cloud

`PollOptions` controls the interval, exponential backoff with jitter, and how
many consecutive failures mean *degraded* — which means "serving the last
verified bundle and no longer confident it is current", never "serving nothing".
`status().degraded` reports it.

### Traces

```python
from govplane_sdk import TraceConfig, TraceLevel, TraceOptions, format_trace

trace = TraceConfig(
    defaults=TraceOptions(level=TraceLevel.SAMPLED, sampling=0.01),
    on_decision_trace=lambda event: log.info(event.to_dict()),
)
decision, explanation = govplane.evaluate_with_trace(target, context=ctx)
if explanation:
    print(format_trace(explanation))
```

Levels are `off`, `errors` (denials only), `sampled` and `full`. A trace budget
caps the volume per window. A sink that raises is reported to `on_trace_error`
and never fails the decision — a logging mistake must not turn a successful
authorisation into an exception.

## Threads and shutdown

Watching and polling run on **daemon** threads, so they can never be the reason
a process refuses to exit. `close()` is still worth calling — it stops the
thread at a moment you chose and flushes pending traces — and the client is a
context manager so `with` does it for you.

## Errors

Every error carries a stable `code`. Match on the code, not the message.

| Class | Codes |
| ----- | ----- |
| `BundleValidationError` | `DOCUMENT_NOT_OBJECT`, `INVALID_SCHEMA_VERSION`, `MISSING_SCOPE_FIELDS`, `CHECKSUM_MISMATCH`, `BUNDLE_READ_ERROR`, `BUNDLE_PARSE_ERROR`, … |
| `BundleSignatureError` | `BUNDLE_UNSIGNED`, `BUNDLE_SIGNATURE_MISSING`, `BUNDLE_SIGNATURE_UNVERIFIED`, `BUNDLE_SIGNATURE_INVALID`, `BUNDLE_SIGNATURE_ALGORITHM_MISMATCH`, `BUNDLE_SIGNATURE_ALGORITHM_UNSUPPORTED`, `BUNDLE_SIGNATURE_ALGORITHM_REMOVED`, `BUNDLE_SIGNATURE_CONFIG_ERROR` |
| `ConfigurationError` | `INVALID_CONFIGURATION`, `INVALID_EVALUATE_OPTIONS`, `INVALID_EVALUATE_INPUT` |
| `RuleNotFoundError` | `RULE_NOT_FOUND` |
| `HttpError` | `HTTP_ERROR`, plus `.status` |

The codes are shared with `@govplane/cli` and the Node SDK, so one runbook
covers all of them.

## Migrating from 0.1.0

See [`docs/migration.md`](docs/migration.md). In short: `RuntimeClient` becomes
`create_remote_client`, isolated mode becomes `create_local_client`, and
**signatures produced against the 0.1.0 canonical form no longer verify** — that
form disagreed with what the CLI and the control plane actually sign, which is
the defect this release exists to fix.

## Contributing

See [`CONTRIBUTING.md`](CONTRIBUTING.md).

## Licence

MIT. See [`LICENSE`](LICENSE).

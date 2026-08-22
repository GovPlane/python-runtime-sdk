# Migrating to 2.0.0

Two audiences: teams on the Python `0.1.0` SDK, and teams already running the
Node SDK who want the same names.

## The one thing that will surprise you

**Signatures issued against the 0.1.0 canonical form no longer verify.** This is
deliberate and it is the reason for the release.

Version 0.1.0 hashed either the whole response body or the whole document minus
`signature`. Both `gp-worker` and `@govplane/cli` sign a *projection*:

```text
schemaVersion, orgId, projectId, env,
policies[] → policyKey, activeVersion, defaults, rules
```

So the old SDK verified bytes that nothing ever signed. If a bundle "verified"
under 0.1.0, it verified against the SDK's own idea of the bytes rather than the
signer's. Re-sign with `govplane sign`, or fetch a fresh bundle from the control
plane; both already produce the correct form.

`generatedAt`, `bundleVersion`, `checksum`, `etag` and `signature` sit outside
the signed bytes, which is what lets a bundle be re-materialised or re-versioned
without invalidating a signature already issued.

## From Python 0.1.0

### Constructing a client

```python
# 0.1.0 — cloud credentials required even to read a file
config = RuntimeClientConfig(base_url=..., runtime_key=...)
client = RuntimeClient(config)
client.start()
client.warm_start(timeout_secs=10)

# 2.0.0 — a local bundle needs neither
from govplane_sdk import EcdsaKey, create_local_client

client = create_local_client("policy-bundle.json", verify=EcdsaKey(public_key=pem))
```

There is no `start()` and no `warm_start()`. The first bundle is loaded and
verified **during construction**, so a client that exists always holds a bundle
it has checked — the state `warm_start` existed to wait for cannot occur.

### Isolated mode

```python
# 0.1.0
IsolationModeConfig(safe_bundle_path=..., public_key=...)
# plus GOVPLANE_MODE=isolated, or a trigger file at /etc/govplane/isolated.mode

# 2.0.0
create_local_client(path, verify=EcdsaKey(public_key=pem))
```

Isolated mode is gone, along with the trigger file and the environment variable.
The distinction it drew — control-plane-signed versus not — was the wrong axis.
What matters is whether a bundle verifies against a key you configured, and that
is the same question wherever the file came from.

The `Ed25519` algorithm isolated mode required is **rejected**. Re-sign with
`ECDSA_SHA_256`, or `HMAC_SHA256` for a bundle you sign locally.

### Evaluating

```python
# 0.1.0
client.evaluate(Target("api", "orders", "read"), {"plan": "pro"})

# 2.0.0 — context is keyword-only
client.evaluate(Target("api", "orders", "read"), context={"plan": "pro"})
```

### Decisions

`Decision` is one dataclass rather than a class hierarchy. Instead of
`isinstance(decision, Deny)`, read `decision.decision == "deny"`.

| 0.1.0 | 2.0.0 |
| ----- | ----- |
| `Allow()`, `Deny(reason=...)`, … | `Decision(decision="allow", reason=...)` |
| `decision.get_decision()` | `decision.decision` |
| `decision.get_reason()` | `decision.reason` |
| `throttle.limit` on a `Throttle` | `decision.throttle["limit"]` |

### Behaviour that changed on purpose

These are corrections. Each one alters decisions, so check any rule that relies
on them.

| Case | 0.1.0 | 2.0.0 |
| ---- | ----- | ----- |
| `gte`/`lte` against a **missing** context key | **true** | false |
| `gt`/`gte`/`lt`/`lte` against a non-numeric value | 0 was substituted | false |
| `{"op": "in", "values": [1]}` against `true` | matched | does not match |
| `{"op": "eq", "value": 1}` against `true` | matched | does not match |
| `exists` on a key present and `null` | true | false |
| A policy default | applied to every target | applies only where the policy governs the target |
| Context validation | on, against a seven-key sample | on only when you configure a policy |
| Unspecified `max_string_len` | 64 | 80 |

The `gte`/`lte` row is the one most likely to be load-bearing: a rule reading
`{"op": "lte", "path": "ctx.age", "value": 18}` used to fire for every request
that carried no `age` at all.

### Configuration

| 0.1.0 | 2.0.0 |
| ----- | ----- |
| `RuntimeClientConfig(base_url, runtime_key)` | arguments to `create_remote_client` |
| `poll_ms`, `burst_poll_ms`, `degrade_after_failures` | `PollOptions(...)` |
| `backoff_base_ms`, `backoff_max_ms`, `backoff_jitter` | same names on `PollOptions` — and now actually used |
| `signing=HmacSha256Config(secret=...)` | `verify=HmacKey(secret=...)` |
| `signing=EcdsaSha256Config(public_key=...)` | `verify=EcdsaKey(public_key=...)` |
| `incident_env_flag` | removed |
| `client.get_status()` | `client.status()`, returning a `ClientStatus` |
| `client.stop()` | `client.close()`, or a `with` block |

The incident kill switch is gone: an SDK that denies everything because an
environment variable is set is a deployment mechanism, not a policy one, and it
belongs in the layer that sets the variable.

## From the Node SDK

Same architecture, same codes, same decisions. The names follow Python
convention.

| Node | Python |
| ---- | ------ |
| `await createLocalClient({ bundlePath, verify })` | `create_local_client(bundle_path, verify=...)` |
| `await createRemoteClient({ baseUrl, runtimeKey, orgId, projectId, env })` | `create_remote_client(base_url=..., runtime_key=..., org_id=..., project_id=..., env=...)` |
| `{ algorithm: 'ECDSA_SHA_256', publicKey }` | `EcdsaKey(public_key=...)` |
| `{ algorithm: 'HMAC_SHA256', secret }` | `HmacKey(secret=...)` |
| `client.evaluate({ target, context })` | `client.evaluate(target, context=...)` |
| `client.evaluate({ ruleId, policyKey, context })` | `client.evaluate(rule_id=..., policy_key=..., context=...)` |
| `client.evaluate(input, { asBoolean: true })` | `client.evaluate(target, as_boolean=True)` |
| `client.evaluateWithTrace(input, options)` | `client.evaluate_with_trace(target, options=...)` |
| `await client.reload()` | `client.reload()` |
| `client.close()` | `client.close()`, or a `with` block |
| `watch: { intervalMs }` | `watch=WatchOptions(interval_ms=...)` |
| `poll: { intervalMs, backoffBaseMs, … }` | `poll=PollOptions(interval_ms=..., backoff_base_ms=...)` |

The factories are **synchronous** here. Node's are `async` only because
`readFile` and `fetch` are; the Python equivalents block, so there is no event
loop to arrange and the SDK works from ordinary synchronous application code.

Two deliberate differences, both recorded in `specs/new-sdk/python-port.md`:

- A public key of the wrong type raises `BUNDLE_SIGNATURE_CONFIG_ERROR`, where
  Node reports `BUNDLE_SIGNATURE_INVALID`. Pasting an RSA key is a
  configuration mistake, and reporting it as a bad signature tells an operator
  their bundle was tampered with.
- Tie-breaking orders `policy_key` and `rule_id` by code point. Node uses
  `String.localeCompare`, which depends on the ICU version. Identical for the
  ASCII identifiers real bundles use.

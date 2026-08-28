# Changelog

All notable changes to this project are documented here, following
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [2.1.0] — 2026-08-22

Additive. Every existing call site behaves exactly as it did in 2.0.0, and the
whole 2.0.0 test suite passes untouched. Nothing below is imported unless you
configure it.

Mirrors the Node SDK's 2.2.0 release, feature for feature and name for name.

### Added

- **Ingestion switches on `ObserveConfig`.** Data ingestion is metered and
  billed, so what leaves your process is something you name rather than
  something that follows from configuring an endpoint:

  ```python
  ObserveConfig(
      endpoint="https://<tenantId>.ingest.govplane.com",
      enabled=True,
      ingest_decision_tracing=True,      # what your policies decided
      ingest_custom_metrics=True,        # what your application reports
      ingest_performance_metrics=False,  # what this process is doing
  )
  ```

  `enabled` is required rather than defaulted. Configuring an ingest endpoint is
  not the same as consenting to be billed for what goes to it, and a flag
  defaulting either way would make one of those two things happen silently.

  `enabled=True` honours the categories exactly as written, each **off** until
  named — a master switch that turned everything on by itself would be a cost
  control that increases costs. `enabled=False` sends nothing whatever else is
  set, and returns before the observability module is imported: no thread, no
  allocation.

  `ingest_performance_metrics` is the expensive one. Its metrics are
  per-instance by nature, so the cost scales with replica count rather than with
  metric count.

  Calling `client.observe.event()`, `.metric()` or `.record()` with
  `ingest_custom_metrics` off records nothing and raises one message through
  `on_error`. It never raises at your application, and it warns **once per
  method** rather than once per call — `event` is designed to be called at
  request rate, and a warning per call would be a worse outage than the one it
  reports. Enabling ingestion with no category raises once at construction.

- **`on_decision`** on every client, local or remote. Fires on each evaluation,
  unsampled, through both `evaluate()` and `evaluate_with_trace()`:

  ```python
  client = create_local_client(
      "bundle.json",
      allow_unsigned=True,
      on_decision=lambda d: statsd.increment("policy.decision", tags=[d.decision]),
  )
  ```

  The counting companion to `trace.on_decision_trace`, and deliberately a
  different thing. A trace carries full detail, so it is sampled and budgeted —
  `evaluate()` emits none at all and `evaluate_with_trace()` emits 1% by
  default. That describes decisions but cannot count them. `on_decision` is the
  reverse: cheap, complete, and carrying only identifiers.

  It receives the decision **before** output shaping, so `policy_key` and
  `rule_id` are present even where the call site asked for a bare boolean via
  `as_boolean`. It runs on the hot path; anything raised is swallowed rather
  than allowed to fail an evaluation.

  Generic and vendor-neutral: point it at StatsD, Prometheus or a log line. No
  account required.

- **Observability for Govplane Cloud subscribers**, via `observe=` on
  `create_remote_client`:

  ```python
  from govplane_sdk.observe import ObserveConfig

  client = create_remote_client(
      ...,
      observe=ObserveConfig(
          endpoint="https://<tenantId>.ingest.govplane.com",
          source="checkout-api",
          health_monitor=True,
      ),
  )
  ```

  Decisions are aggregated in-process and shipped as counts, keyed by policy,
  rule, outcome, reason and bundle version, on a wall-clock-aligned 300-second
  interval. One evaluation costs a dict increment; one interval costs a handful
  of data points regardless of traffic.

  **Nothing from the evaluation input is sent** — not the context, not the
  target, not a user id. There is no setting that adds it.

  The aggregator is lock-guarded, unlike its Node counterpart: a Python
  application typically serves requests on many threads, and an unguarded
  increment would lose counts silently.

  Guarantees, each with a test: it cannot slow `evaluate()`, cannot raise at the
  application, cannot grow without bound, cannot keep the process alive, and
  cannot become a dependency of evaluation. Every background thread is a daemon.
  If the endpoint is unreachable or the project's quota is exhausted, policies
  keep evaluating and only telemetry stops.

  `client.observe.flush()` ships the current bucket; `close()` — including the
  context-manager exit — stops threads and makes a best-effort final flush.

  **No new dependency.** The transport uses `urllib` from the standard library.
  The SDK has exactly one runtime dependency and it is load-bearing for
  signature verification; telemetry is not a good enough reason to add a second.

- **Custom application metrics** on `client.observe`, so a rule can correlate a
  policy's behaviour with its consequences:

  ```python
  client.observe.event("payment.failed", category="error_rate",
                       tags={"provider": "stripe"})
  client.observe.metric("checkout.queue_depth", depth, unit="count")
  ```

  `event` counts and sums; `metric` measures and reduces (`last` by default, or
  `avg`/`min`/`max`/`sum`). Both aggregate on the decision interval and ship in
  the same request.

  Limits — 10 tags, 200-character values, 500 distinct series — are enforced
  client-side and deliberately tighter than gp-data's. gp-data validates a batch
  all-or-nothing, so one malformed custom point would otherwise discard every
  decision counter travelling with it. Rejected points are reported through
  `on_error` with the reason; the rest of the interval still ships. `bool` is
  refused as a measurement value, since it is an `int` subclass and would
  otherwise silently record as 1 or 0.

- **`client.observe.record()`** for correlated occurrences — the drill-down that
  aggregated metrics cannot express:

  ```python
  decision, trace = client.evaluate_with_trace(target, context=ctx)
  client.observe.record("payment declined at capture",
                        trace_id=trace.trace_id, level="error",
                        code="card_declined")
  ```

  A trace id is high-cardinality and cannot be a tag on a summed series, so this
  keeps whole entries and ships them to the log endpoint, in their own request
  sent before the metric batch.

  It does **not** aggregate: one call is one stored entry. Bounded hard at 200
  records per interval, 1,000-character messages and 8 KB of metadata, because
  a `record()` left in a hot path would otherwise consume a project's storage
  quota. Overflow is reported once per interval, not once per dropped record,
  and the message says to use `event()` instead.

- **`health_monitor`**, off by default, sampling every 60 seconds: resident
  memory (normalised to bytes across platforms — `ru_maxrss` is kilobytes on
  Linux and bytes on macOS), memory against the *container* limit, CPU, uptime,
  and how stale the bundle in force is.

  The metric names are a contract shared with the Node SDK, so an alert rule
  written once behaves the same on either runtime.

  Two names in that contract, `gp.runtime.memory.heap_used_ratio` and
  `gp.runtime.saturation.lag_ms`, are **declared but never emitted here**: there
  is no V8 heap to measure, and a synchronous application has no event loop to
  measure lag on. A rule written against either will not fire on a Python
  service. That is a documented gap rather than a silent one, and there is a
  test asserting it stays documented.

- **`govplane_sdk.observe`**, importable directly for callers driving the
  aggregator or health sampler themselves. Importing it is the only way to load
  this code: `import govplane_sdk` does not, and a test asserts so.

### Notes

`evaluate_with_trace` is unchanged and remains the way to obtain a trace as a
return value. `on_decision` does not replace it: it is a side effect that leaves
every return type alone, which is why counting could be added without touching a
single existing signature.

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

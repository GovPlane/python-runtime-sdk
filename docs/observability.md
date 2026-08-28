# Observability

> Available from 2.1.0. Requires a Govplane Cloud subscription and a remote
> client. Optional, off by default, and not even imported until configured.

The SDK can report what your policies are actually deciding — how often each
rule fires, what it decides, and under which bundle version — so that a policy
change which starts denying traffic it never denied before is something you find
out about rather than something your customers report.

```python
from govplane_sdk import create_remote_client
from govplane_sdk.observe import ObserveConfig

client = create_remote_client(
    base_url=os.environ["GOVPLANE_BUNDLE_URL"],
    runtime_key=os.environ["GOVPLANE_RUNTIME_KEY"],
    org_id="org_...",
    project_id="proj_...",
    env="prod",
    verify=EcdsaKey(public_key=PUBLIC_KEY_PEM),
    observe=ObserveConfig(
        enabled=True,
        endpoint="https://<tenantId>.ingest.govplane.com",
        source="checkout-api",
        ingest_decision_tracing=True,
    ),
)
```

Evaluation is unchanged and every existing call site keeps working exactly as it
did.

---

## Choosing what to send

Ingestion is metered and billed, so nothing is sent until you name it. `enabled`
is required — configuring an ingest endpoint is not the same as consenting to be
billed for what goes to it — and each category below it is off until you turn it
on.

| Switch | Sends | Cost shape |
|---|---|---|
| `ingest_decision_tracing` | What your policies decided, aggregated in-process | Scales with your **policy estate**, not your traffic. One evaluation costs a counter increment |
| `ingest_custom_metrics` | What your application reports: `event`, `metric`, `record` | Scales with **how many distinct names and tags** you use |
| `ingest_performance_metrics` | Memory, CPU, uptime, bundle age | Scales with **replica count**. See the warning below |

```python
ObserveConfig(
    enabled=True,
    endpoint="https://<tenantId>.ingest.govplane.com",
    ingest_decision_tracing=True,
    ingest_custom_metrics=True,
    ingest_performance_metrics=False,
)
```

**`ingest_performance_metrics` is the expensive one, by a wide margin.** These
metrics are per-instance by nature — each process has its own memory — so the
cost scales with how many replicas you run rather than with how many metrics you
collect. A handful of metrics across a hundred instances at sixty-second
sampling is many times a default project's sustained storage budget. Turn it on
deliberately, start with a longer `health_interval_seconds`, and watch your
quota gauge for a day before rolling it out fleet-wide.

### Turning it off

`enabled=False` sends nothing, whatever else is set, and returns before the
observability module is even imported — no thread, no allocation. Leave the rest
of the config in place and flip the one boolean back when you want it again.

### If you enable ingestion and no category

Nothing is sent, and `on_error` is told once at construction. That state is
almost always a mistake, and it is the kind that looks fine until somebody opens
an empty dashboard a week later.

### Calling a stream you did not enable

`client.observe.event()` with `ingest_custom_metrics` off records nothing,
raises one message through `on_error`, and returns. It never raises at your
application — telemetry configuration is not allowed to be the reason a request
handler fails — and it warns once per method rather than once per call, because
`event` is designed to be called at request rate.

---

## What it will not do

These are guarantees, not intentions. Each has a test.

| | |
|---|---|
| **It will not slow down `evaluate()`** | Recording a decision is one dict increment under a lock held for that increment alone. |
| **It will not raise at your application** | No exception from this module can reach `evaluate()`. Failures go to `on_error` and nowhere else. |
| **It will not grow without bound** | Series are capped. Past the ceiling, counters fold into an `__overflow__` bucket rather than accumulating. |
| **It will not keep your process alive** | Every background thread is a daemon. |
| **It will not become a dependency of evaluation** | If Govplane Cloud is unreachable, or your quota is exhausted, policies keep evaluating. Telemetry is the only thing that stops. |
| **It will not add a dependency** | The transport is `urllib` from the standard library. |
| **It will not send your request data** | See below. |

---

## What is sent

Decisions are aggregated **in your process** and shipped as counts, not as
individual records. One evaluation costs a counter increment; one interval costs
a handful of data points regardless of how much traffic you serve.

Each counter is keyed by `policy_key`, `rule_id`, `decision`, `reason` and
`bundle_version`.

**Nothing from the evaluation input is included.** Not the context, not the
target, not a user id, not an IP address. The identifiers describe *which rule
decided*, never *who it decided about*. This is an invariant rather than a
default: there is no configuration that adds request context, because the point
of aggregating locally is that the raw material never travels.

The aggregator is lock-guarded. Node's equivalent is not, and does not need to
be — but a Python application typically serves requests on many threads, and an
unguarded increment would lose counts silently.

### Why `bundle_version` is on every counter

It turns "did the change I published this morning make things worse?" into a
comparison between two versions rather than between two time ranges. Instances
pick up a new bundle gradually, so a purely time-based before/after compares a
mixture against a mixture. Comparing by version is exact even mid-rollout.

---

## Custom metrics

Decision telemetry says what your policies decided. Custom metrics say whether
they were right -- and they are what an automated rule can actually be trusted
with. "Rule X denied 12% of checkouts" is a curiosity on its own; "...and payment
failures tripled" is a reason to act.

```python
client.observe.event(
    "payment.failed",
    category="error_rate",
    tags={"provider": "stripe", "code": "card_declined"},
)

client.observe.metric("checkout.queue_depth", depth, unit="count")
```

Two shapes, because counting a thing and measuring a thing aggregate
differently:

| | | |
|---|---|---|
| `event(name, ...)` | how many times it happened | summed over the interval |
| `metric(name, value, ...)` | what the level was | reduced over the interval |

Both aggregate in-process on the same interval as decision counters, and ship in
the same request. Calling `event()` on every request costs a dict increment, not
a network call.

`metric` reduces with `last` by default; pass `aggregation=` for `avg`, `min`,
`max` or `sum`. The SDK reduces *within* an interval and gp-data's alert rules
reduce *across* intervals.

### Categories

`category` scopes which alert rules can match the series:

`custom` (default) · `error_rate` · `http_error_rate` · `request_latency` ·
`resource_consumption` · `security` · `cost`

A payment failure count under `error_rate` can be matched by a rule written for
error rates generally; under `custom` it cannot.

### Tags are dimensions, not detail

Tags are for grouping -- provider, region, tier, error code. They are **not** a
place for request detail, and the limits are enforced client-side:

| | |
|---|---|
| Tags per metric | 10 |
| Tag value length | 200 characters |
| Distinct custom series | 500 |

A user id, an email or a request id as a tag value is both a privacy problem and
a cardinality bomb. Past 500 series new ones are **refused** rather than folded,
because an unbounded name set is a bug in the calling code and folding would
hide it.

**Why the limits are enforced here rather than by the server.** gp-data
validates a batch all-or-nothing: one point with too many tags rejects every
other point in the same request, including the decision counters that had
nothing to do with it. So an invalid custom metric is dropped locally, reported
through `on_error`, and the rest of the interval still ships.

Note that `bool` is rejected as a measurement value. It is an `int` subclass in
Python, so it would otherwise be recorded as 1 or 0 and look deliberate.

## Correlating an outcome with the decision that caused it

Aggregated metrics cannot answer "which decision caused *this* one?" — a trace
id is by definition high-cardinality and cannot be a tag on a summed series. For
that, `record()` keeps whole entries:

```python
decision, trace = client.evaluate_with_trace(target, context=ctx)

if payment_failed:
    client.observe.record(
        "payment declined at capture",
        trace_id=trace.trace_id if trace else None,
        level="error",
        code="card_declined",
        metadata={"provider": "stripe"},
    )
```

The `trace_id` is what joins the outcome back to the exact evaluation, so the
denial and its consequence can be read together rather than inferred from
timestamps.

### It does not aggregate, and that is the whole point

Five calls are five stored entries. `event()` costs a dict increment; `record()`
costs storage. So:

| | |
|---|---|
| Records per interval | **200**, then dropped and reported |
| Message length | 1,000 characters, truncated |
| Metadata | 8 KB, dropped past it |

**This is not a logging facility.** Keep using `logging` for logs. Use
`record()` for the small number of outcomes you need to drill into — a failed
payment, a rejected onboarding — not for anything at request rate. The cap
exists so that a `record()` left in a hot path is a dropped-telemetry warning
rather than an exhausted quota.

`metadata` is the one field on this path that carries free-form application
data, and all of it leaves your process. Put the few fields you need to
understand the outcome in it, not a request dump.

Records travel to the log endpoint in their own request, sent **before** the
metric batch: if the metrics are what exhaust the quota, the records explaining
why have already landed.

## Rollup interval

Counters flush every **300 seconds** by default, on wall-clock-aligned
boundaries so buckets from separate replicas line up and sum correctly.

```python
ObserveConfig(endpoint="…", rollup_seconds=60)
```

300 is a storage default, not a performance one: a finer interval multiplies
stored data points by the same factor, and observability storage is metered per
project. The minimum is 10 seconds.

---

## Health monitoring

```python
ObserveConfig(endpoint="…", enabled=True, ingest_performance_metrics=True)
```

Off by default. Samples every 60 seconds:

| Metric | |
|---|---|
| `gp.runtime.memory.rss_bytes` | Resident memory, normalised to bytes |
| `gp.runtime.memory.limit_ratio` | Resident memory over the **container** limit, where one is set |
| `gp.runtime.cpu.percent` | CPU, as a share of available cores |
| `gp.runtime.uptime_seconds` | Process uptime |
| `gp.runtime.bundle.age_seconds` | How long the bundle in force has been loaded |

The last is the one no APM can give you: *which policy version is this instance
actually enforcing, and how stale is it?*

### Two names this runtime does not emit

The metric-name table is shared across every Govplane SDK, and it includes two
names Python has nothing to measure for:

- `gp.runtime.memory.heap_used_ratio` — there is no V8 heap.
- `gp.runtime.saturation.lag_ms` — a synchronous application has no event loop.

They stay in the shared vocabulary so the contract is one table rather than two
overlapping ones, but **an alert rule written against either will never fire on
a Python service.** Prefer `memory.limit_ratio` and `cpu.percent` for rules that
must hold across a mixed-runtime estate.

### Why it is opt-in

Health metrics are inherently per-instance, so their storage cost scales with
replica count — a fleet of a hundred is a hundred times the data of one. That
should be a decision you make, not one you discover.

`limit_ratio` is omitted rather than guessed when no container limit can be
read. Total system memory is deliberately not used as a fallback: inside a
container it reports the *host's* memory, which would look plausible and be
wrong.

---

## Instance identity

Health metrics are tagged with an instance id, resolved from
`GOVPLANE_INSTANCE_ID`, then `HOSTNAME` (the pod name, under Kubernetes), then
the system hostname.

Decision counters are **not** tagged with it by default. Adding it multiplies
your stored series by the size of your fleet, and a fleet total is usually the
question:

```python
ObserveConfig(endpoint="…", per_instance=True)
```

---

## Handling failure

```python
ObserveConfig(endpoint="…", on_error=lambda e: log.warning("govplane telemetry: %s", e))
```

- **Quota exhausted.** The transport stops for 15 minutes and reports once,
  rather than retrying into a full quota on every interval. The message says
  explicitly that policy evaluation is unaffected, because that is the first
  thing you want to know at 03:00.
- **Endpoint unreachable.** Retried with jittered backoff, then dropped. The
  buffered interval is lost; nothing else is.
- **Runtime key rejected.** Not retried — a 401 will be a 401 again.

---

## Shutting down

```python
with client:
    ...
# the context-manager exit stops threads and flushes
```

Or explicitly:

```python
client.observe.flush()
client.close()
```

`close()` is best-effort and does not block on a slow endpoint.

---

## Sending decisions somewhere that is not Govplane

`on_decision` is a plain hook on any client, local or remote, with no
subscription involved:

```python
client = create_local_client(
    "bundle.json",
    verify=EcdsaKey(public_key=PUBLIC_KEY_PEM),
    on_decision=lambda d: statsd.increment(
        "policy.decision", tags=[f"policy:{d.policy_key}", f"outcome:{d.decision}"]
    ),
)
```

It fires on every evaluation, unsampled, through both `evaluate()` and
`evaluate_with_trace()`, and receives the decision before output shaping — so
`policy_key` and `rule_id` are present even when the call site asked for a bare
boolean.

This is the counting companion to `trace.on_decision_trace`, and the two answer
different questions. A trace carries full detail and is therefore sampled and
budgeted: `evaluate()` emits none at all, and `evaluate_with_trace()` emits 1%
by default. It can describe a decision; it cannot count one. `on_decision` is
the reverse.

Govplane's own observability module is one consumer of this hook. Nothing stops
you pointing it at Prometheus, StatsD or a log line instead.

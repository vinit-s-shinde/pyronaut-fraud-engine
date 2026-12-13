# Pyronaut Fraud Engine

Real-time fraud and risk scoring where the **statistical rules are Python** and the
**concurrency, state, and I/O are Micronaut** — running together in a single
process, on a single heap, with no network hop between them.

The application ingests transactions over HTTP, maintains per-account and per-IP
sliding windows (1m / 5m / 1h), enriches them from Caffeine caches, scores every
event with eight Python rules, returns an `ALLOW` / `CHALLENGE` / `BLOCK`
decision, and broadcasts risk alerts over WebSocket. Python runs on GraalPy
embedded in the JVM via [Pyronaut](https://github.com/micronaut-projects/micronaut-pyronaut),
so the rules are ordinary Python modules — not a sidecar, not a subprocess, not
a gRPC service.

## Why Pyronaut

| Requirement | Pure Python | Pure Java | Split microservice | **Pyronaut** |
| --- | --- | --- | --- | --- |
| High-concurrency HTTP/WS ingestion | GIL-bound | Yes | Yes | Yes — Micronaut + Netty |
| Fast iteration on scoring logic | Yes | No | Yes | Yes — Python rules |
| State and rules in the same memory space | Yes | n/a | **No** (network hop) | **Yes** (in-process GraalPy) |
| Thread-safe shared windows + scheduled eviction | Hard | Yes | Extra service | Yes — Java layer |
| One deployable, native startup/memory | No | No | No | Yes — GraalVM Native Image |

Everything in the table is exercised by this repository: the Python rules read
live Java-owned windows directly, and benchmark scripts compare JVM and native
builds of the same code.

## Architecture

```mermaid
flowchart LR
    subgraph JVM["Micronaut / Netty (JVM threads)"]
        HTTP["HTTP ingestion<br/>POST /api/v1/transactions/score"]
        WS["WebSocket alerts<br/>/ws/alerts"]
        WINDOWS["SlidingWindowStore<br/>per-account &amp; per-IP deques"]
        CACHE["Caffeine caches<br/>profiles · blocklist · merchants"]
        SCHED["@Scheduled maintenance<br/>1h eviction every 10s"]
    end

    subgraph PY["GraalPy (same process, same heap)"]
        RULES["8 Python risk rules<br/>composite 0–100 score"]
        SIM["Synthetic fraud simulator<br/>labeled bursts"]
    end

    HTTP --> WINDOWS
    WINDOWS --> RULES
    CACHE --> RULES
    RULES --> HTTP
    RULES --> WS
    SCHED --> WINDOWS
    SIM --> RULES
```

### Design invariants

- **One process, one heap.** Windows, caches, rules, and the simulator share
  memory. There is no Redis, no database, no HTTP/gRPC call between Java and
  Python.
- **Java owns concurrency and state.** Netty handles I/O; a `@Singleton`
  `SlidingWindowStore` keeps per-account and per-IP deques under a lock so
  append + feature extraction is atomic; `@Scheduled` evicts expired entries and
  updates active-account metrics; Caffeine caches account profiles, the
  blocklist, and merchant risk weights with TTLs and hit-ratio statistics.
- **Python owns decisioning.** Stateless rule objects read a `WindowFeatures`
  snapshot and a `ScoringContext`, then add weighted hits. Thresholds and
  weights hot-reload at runtime.
- **Native-image friendly.** Pure Python stdlib (`math`, `statistics`, `time`,
  `dataclasses`) and compile-time Micronaut beans/serde only. No dynamic
  reflection shortcuts, no NumPy/pandas.

## Quick start

Prerequisites: **GraalVM JDK 25.6.5.1** (the release that matches the GraalPy
interpreter Pyronaut provisions) and the **Pyronaut CLI**. On Windows, verify
the toolchain first:

```powershell
pyronaut doctor
```

Then install dependencies and start the app with live reload:

```powershell
pyronaut install
pyronaut dev
```

The server listens on `http://localhost:8080`. Score a transaction:

```powershell
curl.exe -X POST http://localhost:8080/api/v1/transactions/score `
  -H "Content-Type: application/json" `
  -d '{"tx_id":"tx-1","account_id":"acct-42","amount":120.0,"card_hash":"card-abc","currency":"USD","merchant_category":"electronics","ip":"203.0.113.7","country":"US","lat":40.7128,"lon":-74.006}'
```

```json
{
  "tx_id": "tx-1",
  "account_id": "acct-42",
  "decision": "ALLOW",
  "risk_score": 0,
  "reasons": [],
  "features": { "tx_count_1m": 1, "tx_count_5m": 1, "tx_count_1h": 1, "...": "..." },
  "model_version": "pyronaut-risk-1.0.0",
  "latency_us": 812,
  "timings_us": { "window_extraction": 190, "python_scoring": 402 }
}
```

## HTTP API

| Method | Path | Purpose |
| --- | --- | --- |
| `POST` | `/api/v1/transactions/score` | Score one transaction; returns decision, score, reasons, window features, and a latency breakdown. |
| `GET` | `/api/v1/rules` | Snapshot of thresholds, weights, and rule metadata. |
| `POST` | `/api/v1/rules/reload` | Validate and atomically apply partial threshold/weight overrides. |
| `GET` | `/api/v1/stats` | Decisions, latency percentiles (`p50/p95/p99`), rule hits, window counts, cache stats, maintenance counters, runtime heap. |
| `POST` | `/api/v1/simulate` | Run the labeled synthetic fraud stream and return event/burst-level accuracy. |
| `WS` | `/ws/alerts` | Live `CHALLENGE` / `BLOCK` alerts with rule details. |
| `GET` | `/health` | Liveness plus model version, runtime kind, and enabled features. |

### Hot-reload rules

Only the fields you send are changed; validation happens before the new config
is swapped in, so a bad override returns `400` and leaves the old config intact.

```powershell
# Raise the block bar and relax 1-minute velocity for this experiment
curl.exe -X POST http://localhost:8080/api/v1/rules/reload `
  -H "Content-Type: application/json" `
  -d '{"block_threshold":80,"velocity_count_1m":20}'

# Restore every shipped default
curl.exe -X POST http://localhost:8080/api/v1/rules/reload `
  -H "Content-Type: application/json" `
  -d '{"reset_to_defaults":true}'
```

Reloadable fields: velocity counts/weight, z-score threshold/min-history/weight,
travel speed/min-distance/weight, IP fan-out threshold/weight, account IP-jump
threshold/weight, `challenge_threshold`, and `block_threshold`.

### Synthetic fraud simulator

`POST /api/v1/simulate` scores a deterministic stream (**85% normal, 15%
labeled fraud**) through the exact same pipeline as live traffic. Warm-up events
establish per-account baselines before live scoring begins; fraud bursts are
labeled so the response can report both event-level precision/recall and
burst-level recall (the share of fraud bursts where at least one event was
flagged).

```powershell
curl.exe -X POST http://localhost:8080/api/v1/simulate `
  -H "Content-Type: application/json" `
  -d '{"count":1000,"fraud_ratio":0.15,"seed":42,"reset_windows":true}'
```

The response includes a confusion matrix, per-fraud-type recall
(`velocity_burst`, `impossible_travel`, `amount_spike`), a score histogram, and
latency percentiles for the in-process scoring path.

## Risk rules

| Rule | Default trigger | Weight | Notes |
| --- | --- | --- | --- |
| `velocity_burst` | `> 12` tx/1m, or `> 5` tx/1m when the amount is micro (`≤ 5.0`), or `> 30` tx/5m | 70 | Card-testing pattern; the micro-amount branch catches low-value probes. |
| `amount_zscore` | `≥ 3.0σ` above the 1h baseline after `≥ 5` prior events | 45 | Uses running mean/stddev with a variance floor. |
| `impossible_travel` | implied speed `> 900 km/h` over `≥ 100 km` | 65 | Haversine distance between consecutive geo points. |
| `ip_fanout` | `≥ 5` accounts or `≥ 5` cards from one IP in 5m | 38 | Shared-IP / botnet signal. |
| `account_ip_jump` | `≥ 4` distinct IPs for one account in 5m | 22 | Account takeover signal. |
| `high_risk_merchant` | cached merchant risk `≥ 2.0` or category in `crypto`, `gambling`, `wire_transfer`, `gift_cards`, `adult` | 18 | Reads the Caffeine merchant cache. |
| `high_risk_country` | country in `KP, IR, SY, CU, AF` | 28 | |
| `nighttime_activity` | `00:00–05:59 UTC` | 8 | Weak contextual signal. |

The composite score is `min(100, sum(weights of triggered rules))`:

| Score | Decision |
| --- | --- |
| `0–34` | `ALLOW` |
| `35–69` | `CHALLENGE` |
| `70–100` | `BLOCK` |

A blocklisted account, card, or IP short-circuits to score `100` / `BLOCK` with
a `blocklist` reason.

## Tests

The suite covers window math, cache TTL/statistics, every rule, scoring
thresholds, rule hot-reload validation, the simulator's accuracy gates, the
HTTP API, and a live WebSocket alert:

```powershell
pyronaut validate-config
pyronaut test
```

At the time of writing: **69 tests pass** in roughly 75 seconds.

## Performance

<!-- PERF -->

## Packaging

```powershell
# Runnable fat JAR (includes GraalPy and the production runtime)
pyronaut build --jar
java -jar dist/pyronaut-fraud-engine-1.0.0.jar

# JVM wheel
pyronaut build --jvm

# Standalone native executable (AOT)
pyronaut build --native -- `
  --no-sbom `
  "-H:Preserve=package=com.github.benmanes.caffeine.*"
```

JVM and native builds of this project contain the same Python rules and the same
Micronaut stack; only the execution mode differs. The production runtime bundles
`micronaut-management`, whose health endpoint would collide with this
application's `/health` route, so `config/application.toml` disables
`endpoints.health`.

GraalPy calls Caffeine through reflection-based host interop, so the Caffeine
package has to be preserved at image build time with
`-H:Preserve=package=com.github.benmanes.caffeine.*`. Native Image accepts that
option only on the command line, not in `META-INF/native-image` properties, so
the checked-in workflow passes it explicitly together with `--no-sbom` (GraalVM
Community does not ship an SBOM generator). A build without the flag still
starts: the cache reports `"backend": "python-ttl"` on `/health` and
`/api/v1/stats` instead of failing at startup.

Native Image on Windows links with the Microsoft C++ toolchain, which GraalVM
does not bundle. A local `pyronaut build --native` therefore also needs Visual
Studio 2022 Build Tools with the *Desktop development with C++* workload and
`vswhere.exe` on `PATH`, in addition to a GraalVM Community release matching the
GraalPy runtime (`25.6.5.1` here). On a machine without MSVC, run the checked-in
workflow instead, which needs no local toolchain, Docker, or database:

```powershell
gh workflow run native-image.yml --ref master
gh run watch
gh run download <run-id> -n pyronaut-fraud-engine-native -D native-out
```

The workflow builds the pinned Pyronaut CLI from source (the `0.2.0.dev0`
release is not on PyPI), compiles the executable with GraalVM Community
`25.6.5.1` on a `windows-latest` runner, smoke-tests `/health` and
`/api/v1/stats`, and uploads `__pyronaut__/native/**`.

## Project layout

```
src/
  main.py                      # logging bootstrap
  fraud_engine/
    controllers.py             # scoring, rules, stats, simulate + /health
    scoring_service.py         # in-process pipeline: windows -> cache -> rules -> alerts
    window_store.py            # thread-safe 1m/5m/1h sliding windows (Java-backed state)
    cache.py                   # Caffeine caches with a native-safe TTL fallback
    maintenance.py             # @Scheduled eviction + active metrics
    metrics.py                 # decisions, rule hits, latency percentiles
    rules.py                   # eight Python rules + composite score + hot reload
    simulator.py               # deterministic labeled traffic generator
    simulation_service.py      # accuracy / confusion matrix reporting
    alerts.py                  # WebSocket CHALLENGE/BLOCK fan-out
    domain.py                  # serde DTOs
    geo.py                     # Haversine + implied speed
tests/                         # pytest integration/unit suite, incl. WebSocket
scripts/benchmark.py           # stdlib load/accuracy/footprint harness
config/application.toml        # Micronaut configuration
pyproject.toml                 # Pyronaut project metadata
```

## Benchmark harness

`scripts/benchmark.py` is deliberately stdlib-only (no `wrk`, `hey`, or
`locust`) so results are reproducible on any Python 3.11+ machine. It measures
cold start (spawn → healthy), idle and peak working set, concurrent throughput
and client-side latency percentiles, and labeled-simulation accuracy; it exits
non-zero when the error rate or accuracy gates fail. Raw results and server logs
are written to `benchmarks/`.

```powershell
python scripts/benchmark.py --label jvm `
  --launch "C:\path\to\graalvm\bin\java.exe -jar dist/pyronaut-fraud-engine-1.0.0.jar" `
  --port 8080 --requests 2000 --concurrency 24 --warmup 200 --accuracy-count 1000

python scripts/benchmark.py --label native `
  --launch "__pyronaut__\native\pyronaut-fraud-engine.exe" `
  --port 8081 --requests 2000 --concurrency 24 --warmup 200 --accuracy-count 1000
```

## Notes and limitations

- Sliding state is in-memory by design. A restart resets windows and caches;
  multiple replicas would each own a partition of the stream unless a routing
  layer is added.
- The global window lock makes append + feature extraction atomic. It is the
  main contention point under high concurrency; benchmarks report both
  client-side and server-side latency so queueing is visible.
- The synthetic simulator is a demonstration of the rules, not a claim about
  real-world fraud performance.

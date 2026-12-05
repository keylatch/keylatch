---
title: Performance budgets
description: What the gateway and the placeholder tunnel may add to a request, how it is measured, and what CI enforces.
---

# Performance budgets

Keylatch sits between an agent and the API it calls, so it must cost little. These are the budgets
the repository measures and enforces. The owner may change them; the numbers below are what the
tests assert by default.

| Budget | Limit | Measured by |
|---|---|---|
| Latency the gateway adds to a 1 KiB request | p99 at most 5 ms | `TestPerfBudget_GatewayAddedLatency` |
| Latency a placeholder tunnel adds to a 1 KiB request, inside an established tunnel | p99 at most 10 ms | `TestPerfBudget_PlaceholderAddedLatency` |
| Streaming time to first byte, against the upstream's first chunk | at most 20 ms | `TestPerfBudget_PlaceholderStreamingTTFB`, `TestPerfBudget_GatewayStreamingTTFB` |
| Memory over a two-hour run with one request a second and the session token renewed every ten minutes | no growth | `tests/soak` |

## How it is measured

**Added latency.** Each test sends the same 1 KiB request to an in-process TLS stand-in upstream
twice, alternating: once straight to the stand-in, and once through the gateway handler (or through
a placeholder tunnel session, which carries the placeholder where the direct request carries the
credential). Both use keep-alive connections that are warmed up first, so the numbers describe an
established connection, not a handshake. Added p50 is p50(through Keylatch) - p50(direct). Added p99
is p99(through Keylatch) - p50(direct): the tail of a request through Keylatch against what the
same request costs without it. The default is 2000 requests per distribution.

**Streaming.** The stand-in sends one event, flushes, and holds the rest for 300 ms. The test
measures the time until the caller reads its first byte, directly and through Keylatch, and compares
the two.

- The placeholder tunnel relays the stream as it arrives, and the test asserts the budget.
- The gateway relays an event stream (`text/event-stream`) or newline-delimited JSON
  (`application/x-ndjson`, `application/jsonl`) one frame at a time: it redacts each complete frame, withholds only
  the trailing bytes that could still grow into an encoding of the injected credential, and flushes
  after every frame. `TestPerfBudget_GatewayStreamingTTFB` asserts the budget. Plain JSON responses, other
  responses that are not streams, and routes with the `metadata_only` masking profile, are still read whole before they are
  written.

**Soak.** `tests/soak` starts the gateway in-process behind a stand-in upstream, sends one 1 KiB
request a second, and replaces the session token every ten minutes (a new token is minted, the old
one is revoked, and the test checks that the old one is refused). Every request must succeed. After
each garbage collection it samples heap in use and the goroutine count. The test compares the median
of the last tenth of the samples with the median of the first tenth, both taken after a warm-up
(a tenth of the run, at most ten minutes). It fails when the heap grew by more than 20% and more
than 1 MiB, or when the goroutine count ended more than 5 above the count before any traffic.

**Audit log.** The gateway writes each audit event before it responds and fsyncs in the background,
within 100 ms or 64 events. A power cut can lose events from the last 100 ms; a crash of the process
cannot. A failed write or fsync makes audited operations answer `503` until the gateway restarts.
When the log rotates, the request that crosses the size limit waits for one fsync of the old file,
which holds at most the last 100 ms of events. `BenchmarkAuditLogSerial` reports the cost of one `Log` call.

## Run it locally

```bash
# Benchmarks: ns/op, allocations, p50_ms / p99_ms, and added_p50_ms / added_p99_ms.
go test -run '^$' -bench . -benchmem ./internal/gateway/ ./internal/placeholder/

# The budget assertions.
KEYLATCH_PERF_BUDGET=1 go test -count=1 -run TestPerfBudget -v ./internal/gateway/ ./internal/placeholder/

# A short soak (30 seconds, token renewal every 5 seconds).
KEYLATCH_SOAK_DURATION=30s KEYLATCH_SOAK_RENEW_INTERVAL=5s \
  go test -tags soak -count=1 -timeout 10m -v ./tests/soak/

# The full soak: two hours, renewal every ten minutes.
go test -tags soak -count=1 -timeout 145m -v ./tests/soak/
```

Compare two runs the way CI does:

```bash
# on the base (a checkout of main, for example)
go test -run '^$' -bench . -benchmem -count=10 ./internal/gateway/ ./internal/placeholder/ > base.txt
# switch to the change
go test -run '^$' -bench . -benchmem -count=10 ./internal/gateway/ ./internal/placeholder/ > head.txt
go run golang.org/x/perf/cmd/benchstat@v0.0.0-20250813145418-2f7363a06fe1 base.txt head.txt | go run ./scripts/ci/benchgate -threshold 20
```

## Settings

All of these are read by the tests only.

| Variable | Default | Meaning |
|---|---|---|
| `KEYLATCH_PERF_BUDGET` | unset | Set to `1` to run the budget assertions. They are skipped under `-short`. |
| `KEYLATCH_PERF_GATEWAY_P99_MS` | `5` | Added p99 budget for the gateway, in ms. |
| `KEYLATCH_PERF_PLACEHOLDER_P99_MS` | `10` | Added p99 budget for the placeholder tunnel, in ms. |
| `KEYLATCH_PERF_TTFB_MS` | `20` | Streaming time-to-first-byte budget, in ms. |
| `KEYLATCH_PERF_SAMPLES` | `2000` | Requests per distribution. |
| `KEYLATCH_SOAK_DURATION` | `2h` | Soak length, as a Go duration. |
| `KEYLATCH_SOAK_RENEW_INTERVAL` | `10m` | How often the session token is replaced. |
| `KEYLATCH_SOAK_REQUEST_INTERVAL` | `1s` | Time between requests. |
| `KEYLATCH_SOAK_HEAP_GROWTH_PCT` | `20` | Heap growth that fails the soak, in percent. |
| `KEYLATCH_SOAK_HEAP_SLACK_KIB` | `1024` | Heap growth below this size is ignored, in KiB. |
| `KEYLATCH_SOAK_GOROUTINE_SLACK` | `5` | Goroutines allowed above the count before traffic. |

On a slow or shared machine, raise the budgets with the `*_MS` variables. In CI they come from the
repository variables of the same names, so a budget can change without a code change.

## What CI enforces

The `Performance` workflow (`.github/workflows/perf-nightly.yml`) runs nightly, on demand, and on
pull requests that touch `internal/gateway`, `internal/placeholder`, `tests/soak`, the benchmark
gate or the workflow itself.

- **benchmarks.** Runs the benchmarks ten times on the base (the pull request's base, or the commit
  from 24 hours earlier on a nightly run) and ten times on the head, on the same runner, and compares
  them with `benchstat`. `scripts/ci/benchgate` reads the comparison and fails the job when a
  benchmark's time per operation is more than 20% slower and the difference is statistically
  significant (p below 0.05). Allocation counts and the p50/p99 metrics appear in the job summary
  but do not fail the job.
- **budget.** Runs the budget assertions above.
- **soak.** Runs the two-hour soak with a 150-minute job limit. It runs on the nightly schedule and
  on manual dispatch, not on pull requests. Manual runs can set a shorter `soak_duration`.

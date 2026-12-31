# Performance and reliability review

**Decision — keep a single writer and measure the remaining scaling limits before commissioning.** Measurements below use a development Mac with an Apple M1, synthetic data and disposable peers. No production throughput or availability claim follows from them.

## Results

| Path | Before | Candidate | Scope |
|---|---:|---:|---|
| 32-entry snapshot | 806 µs | 12 µs | Median of three Go benchmark runs |
| 512-entry snapshot | 12.59 ms | 0.196 ms | Same payload mix |
| 2,048-entry snapshot | 42.60 ms, 92.24 MB | 0.682 ms, 1.48 MB | Allocations per operation, decimal MB |
| Sites audit, 100 purchases | 24.14 ms | 1.86 ms | Equal amounts and times |
| Sites audit, 500 purchases | 552.16 ms, 446 matched | 28.69 ms, 500 matched | Median of three local calls |
| Default Caddy rehearsal | 7.29 s | 7.33 s | Single paired runs with fixed delays. Both produced 36 entries, three writes, three receipt lookups and two catalog reads. No end-to-end improvement established. |

The [snapshot benchmark](../go/internal/store/store_test.go) uses 10,500-character signature fields. Old reads decoded every byte on each call. The store now retains decoded values, copies mutable containers and shares immutable strings. `TestSnapshotsDoNotAlias` checks both input and output mutation. There is more resident state in exchange for less allocation on each read. The benchmark excludes disk, signature verification and IPC.

[Typical audit replay](../go/internal/office/operations_test.go) covered 365 synthetic obligations and 1,095 rows. A check of an already built view took about 7 µs, compared with 293 µs for rebuilding and checking in one initial run. These timings exclude signatures, I/O and the cost of incorporating the next row. The test compares every prefix with clean replay, repeats delivery, restarts, passes time without a write and refuses gaps. This view never authorizes a payment.

[The billing join](../go/internal/office/sites.go) reuses invariant parts of the canonical commitment. The 1,000-purchase case also completed locally in about 120 ms. Matching hidden identifiers can still be quadratic. The comparison budget is finite. Exhaustion must leave visible unresolved rows.

## Other bottlenecks and decisions

- **Storage and verification.** Replaying the entire signed prefix at every supplier step scales poorly. Verify on startup, enforce a single writer and check the live checkpoint, file revision, history and current authority during service. Explicit full verification remains available. Both the process and application retain history. Full snapshots, projections and cold starts still scale with history. No pruning or partial trust of old signatures was introduced.
- **Concurrency.** Writes and durable flushes serialize. The pipe handles slow reservation evaluations and supplier work with a bounded shared worker allowance. Policy evaluation runs outside the critical section and rechecks the original head. A competing append can invalidate the result. Timeouts can invalidate other in-flight work. Inspect unknowns before restart.
- **Provider I/O.** In the [settlement check](../go/internal/treasury/settlement_test.go) 1, 32 and 128 prior discharges required 10, 196 and 772 serial reads. The revised check uses 7, 69 and 261. It checks the asset and finalized head once per call, then each receipt and its canonical block, with a fresh inventory check at the end. No cached result survives the call. At an assumed 389 ms per read, the 128-line case takes 101.53 seconds of modeled waiting, down from 300.31 seconds. This excludes signing, sending, wallet work and provider variability. Set a schedule limit only after measuring those costs and expiry margins.
- **Public reads and review.** Up to four journal pages can be copied concurrently. Each page has an 8 MiB target with one complete row guaranteed. A ten-second write deadline renews after each 128 KiB up to 90 seconds. An interrupted mirror read tries smaller pages. In loopback tests through the commerce handler, a mirror completed in 15.07 seconds after four readers stalled, and a throttled reader received 8,388,372 bytes in 19.33 seconds. A single large row still needs to fit the deadline. Sustained contention can starve a reader. Set per-client limits at the edge. Reviews paginate contiguous Manager activity. [Service limits](service.md) describe both protocols. The Rust writer still copies decoded history during some operations. The snapshot results above only describe Go. A Director decision can still occupy the application lock through multiple calls. Automatic anchoring now waits for network receipts outside that lock. Inspect the log after a caller timeout.
- **Workspace.** A no-op supervisor trial with 0, 500 and 5,000 small files took 10, 32 and 226 ms respectively (medians of five). Adding one 12 MiB file raised the last case to 231 ms. A local Worker double published 1 or 64 files of 12 KiB each in 0.28 and 2.80 ms respectively. Edge latency, quotas, contention and the cost of a browser were excluded.
- **Limits.** The model client allows a 2 MiB request, a 512 KiB answer, a 256 KiB receipt and 64 KiB of endpoint description, each up to 48 containers deep. Larger documents require a smaller request or independent evidence review. These limits leave space for the result, a prior refusal and metadata but cannot ensure a durable append. A 32 MiB pipe frame and an 8 MiB append limit are individual bounds, not memory budgets. The [pipe client](../go/internal/core/client.go) checks nesting on the complete encoded message before writing. Its limit of 120 containers leaves room for additional metadata. Workspaces, logs, request queues and retained openings still need aggregate quotas. Include startup with a production-sized record, sustained concurrent readers and writes, slow and unavailable vendors, lost acknowledgments, blocked storage and interrupted policy checks in the commissioning trial. Capture resident memory, tail latency and recovery time on the intended machine.

## Reproduce

```sh
make build
export OFFICE_CORE="$PWD/target/bin/office-core"
go test -run '^$' -bench BenchmarkRecordSnapshot -benchmem -benchtime=500ms -count=3 ./go/internal/store
go test -count=1 -v -run '^TestSettlementReadBudget$' ./go/internal/treasury
go test -run '^$' -bench BenchmarkOperatingYear -benchmem ./go/internal/office
go test -run 'Test(Sites|OperatingYear|IncompleteEgress)' ./go/internal/office
make check-gateway
bash deploy/ci/test.sh
node --test ops/sites/worker.test.mjs
(cd ops/manager-computer && node --experimental-strip-types --test test/*.test.ts)
sh ops/manager-computer/test/privileges.sh
```

Use the external binaries described in the [README](../README.md). The Linux privilege test needs the matching cached container image. For browser exercises set `OFFICE_TEST_NODE` and `OFFICE_TEST_CHROME` to absolute executables and run the workspace suite with `-v`. Inspect skips. A synthetic client, a real local browser and a live provider establish different things.

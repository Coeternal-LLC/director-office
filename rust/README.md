# Office authority

`office-core` is the companion process for the [Go server](../go/server/). It accepts versioned JSON messages over pipes inherited from its parent. It has no HTTP listener, public tool registry, model client or application UI.

Build the pair with `make build` in the repository root. `make test` runs both language suites. To run only the Rust checks use `cargo test --locked --release --manifest-path rust/Cargo.toml`. Six additional tests require the pinned L4 evaluator and run with `make check-l4 L4_BIN=/absolute/path/to/l4`.

## Where to review

| Path | What it checks |
| --- | --- |
| [ipc.rs](src/ipc.rs), [lib.rs](src/lib.rs) | Version 1 frames, startup, serial writes, exact prefixes, reserved gateway entries and bounded concurrent supplier calls |
| [entry.rs](src/entry.rs), [signing.rs](src/signing.rs) | Canonical commitments, ordered links and signatures. Intent references bind the screened input. |
| [store.rs](src/store.rs), [checkpoint.rs](src/store/checkpoint.rs) | Durable records, writer lock, file continuity and comparison to the separately held gateway head |
| [gateway](src/gateway.rs) | Origin and account, Manager, charter, mandate, exact request body, withdrawal and expiry. A consumed operation cannot be submitted again. |
| [l4](src/l4.rs) | Charter and Office restrictions, discretion and institutional effect against explicit evidence, including the [79 inventory rows](src/l4/capabilities.tsv) |
| [mandate](src/mandate.rs), [services](src/services.rs), [trust](src/trust.rs), [calendar](src/calendar.rs) | Deterministic replay for admitted purchases, service orders, Trust events and obligations |

| [operations](src/operations.rs) | Exact signed plan, decision evidence, reservations, cumulative limits, distinct witness and restart |
| [commerce](src/sale/commerce.rs) | Private sales journal, stock, receipts, cancellation, closure and fulfillment |

## Limits

The server sends a single `open` frame and passes the validated gateway credential through that pipe. Each frame carries `v`, `id`, `op` and `args`. The limit is 32 MiB. The core reports failures without echoing request data. If the pipe fails, reconcile the record before retrying. The service never falls back to an in-process signing key. Development without dstack starts unsigned and cannot reopen a signed log.

The Go application, the Caddy supervisor, their paths and their configuration are trusted. Shared OS privileges do not isolate the signing process from a malicious parent. A signed application observation alone cannot authenticate a model response or hardware quote. An independent witness is needed to detect coordinated rollback of both storage volumes. Publication of a public entry can precede a failure to seal its private evidence.

Only the local supplier fixture has a Caddy gateway route. [Controlled operations](../docs/operations.md) and [commerce](../docs/commerce.md) have separate, optional profiles. Legacy Go integrations have separate checks. The replay libraries and pinned L4 trials do not place every legacy effect under Rust control. They also require independent evidence of identity, completeness and current authority. No production configuration or permission is included.

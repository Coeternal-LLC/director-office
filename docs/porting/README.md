# Office migration review

The existing Go module supplies every application command. The service launches one `office-core` companion. Start with the [branch index](../branch-index.md), then [authority limits](../../rust/README.md). A source file, a rehearsal, a mounted route and a commissioned service represent different levels of evidence.

| Review order | Public change | How to check it |
| --- | --- | --- |
| 1 | [Layout #49](https://github.com/Coeternal-LLC/director-office/pull/49) | Compare the six original command paths and build inputs. Only the Go release is in this step. |
| 2 | [Application and authority #50](https://github.com/Coeternal-LLC/director-office/pull/50) | Review [startup](../../go/server/main.go), [pipes](../../go/internal/core/client.go), [commit rules](../../rust/src/lib.rs), [Caddy](../../go/internal/gateway/) and [supplier admission](../../rust/src/gateway/). Run `make test` and `make check-gateway`. |
| 3 | Calendar, template review, checkout and correspondence | Follow the individual paths below. These are offline and local checks. |

## Reproduce the third step

Run `make build` and `make test` first. The tools are in `target/bin`. The signed calendar test starts an isolated Office with a simulated guest agent and rejects a changed prefix.

| Source | Exercise | Remaining work |
| --- | --- | --- |
| [Calendar](../../go/deadlinescmd/) | `deadlines obligations.json YYYY-MM-DD [signed-office.jsonl]`. The Go reader passes data to the core without opening a writer. An optional log must be nonempty and signed. | Establish the calendar source, current head, external proof and reminder delivery independently. |
| [Site grants](../../go/grantcheckcmd/) | `grant-check go/grantcheckcmd/testdata/reserved.json --strict` must return 2. The read-only example still needs runtime evidence. | This inspects a template. It grants no access and establishes no actual account permissions. |
| [Customer support](../../go/supportdraftcmd/) | Check a synthetic individual answer and each allowed template in [Go](../../go/internal/correspondence/). Check the [Rust outbox](../../rust/src/reply.rs) for altered drafts, withdrawal, retries and provider receipts. | Supply verified inbox and archive evidence, persist the reservation, then connect credentials and delivery. Connected drafting remains disabled. |
| [Store and counter](../../go/internal/storefront/README.md) | Test [order intake](../../go/internal/storefront/), [payment observation](../../go/internal/counter/) and [private order replay](../../rust/src/sale.rs). | Supply a verified catalog, a durable authority and independent payment evidence. The new handlers are unmounted. |
| [Wallet checkout #46](wallet-store.md) | Run the print quote, payment timing and interrupted hold scenarios in the storefront tests. | Offline comparison only. Print orders remain USD only and no wallet authority is installed. |

## Remaining source work

The [79 capability rows](../../rust/src/l4/capabilities.tsv) are inputs to decision tests. The earlier application's completion count does not carry over to this assembly. Use the table to locate earlier commands without bringing back a second application.

| Earlier source commands | Current destination or gap |
| --- | --- |
| `director-office`, `mirror`, `observe`, `record-import`, `record-op`, `verify` | Existing Go command paths. The new service path uses the Rust writer. Compare remaining operator and observation formats independently. |
| `support-draft`, `correspondence`, `counter`, `storefront`, `deadlines`, `grant-check` | Scoped implementations above. |
| `browser`, `director-browser`, `director-machine` | [Director transport](../../go/internal/directorbrowser/) and [routing](../../go/internal/routing/) have fixtures. Browser worker, session persistence and machine enrollment remain separate. |
| `merchant`, `seat-eval`, `x402`, `compute-credit` | Reconcile legacy Go provider tools with bounded purchases, fulfillment, service receipts and refunds. |
| `sites`, `registrar`, `switch-site`, `switch-tech`, `siwe` | Template review only. Site, domain, provider migration and wallet sessions remain open. |
| `bulletin`, `archive`, `sanctions`, `watch-office` | Go collectors are present. Add independent publication, external archive, sanctions freshness and outage checks. |
| `treasury`, `withdrawal`, `charity`, `crypto-trust`, `trust-channel`, `trust-desk` | The core replays mandates and Trust evidence. Payment channels, receipts and recovery remain open. |
| `engage`, `word-step` | Core service-order rules only. No real assignment. |
| `continuity`, `office-stop`, `rehearsal`, `release`, `relocate`, `settlement` | Integrate stop, recovery, annual replay, exit and release checks for the combined build. |

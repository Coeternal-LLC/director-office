# Migration index

[Layout #49](https://github.com/Coeternal-LLC/director-office/pull/49) and [Go release #52](https://github.com/Coeternal-LLC/director-office/pull/52) form the baseline. Use the [79 checks](../review.md) for the combined candidate. The [branch inventory](../branch-index.md) preserves historical revisions and the [wallet comparison](wallet-store.md) explains an earlier checkout proposal.

## Where the 42 commands went

The application has ten Go entry points. Operations sharing approval, persistence and recovery now use [one protocol](../operations.md). Several older commands became tests or read-only inspections. This map identifies replacements and limits. It makes no claim of command-line compatibility or live readiness.

| Earlier commands | Current destination and remaining checks |
| --- | --- |
| `director-office`, `mirror`, `observe`, `record-import`, `record-op`, `verify` | [Go commands](../../cmd/) retain the six entry points. The running service starts [one Rust writer](../../rust/README.md). Check record pins and historical imports [separately](../record.md). |
| `support-draft`, `correspondence`, `counter`, `storefront`, `deadlines`, `grant-check` | [Drafting](../../go/supportdraftcmd/), [deadlines](../../go/deadlinescmd/) and [grant checks](../../go/grantcheckcmd/) remain commands. [Mail](../../go/internal/records/mail.go) handles templates and individual replies. [Commerce](../commerce.md) includes the store and payment counter. Real transactions and delivery are held. |
| `browser`, `director-browser`, `director-machine` | [Managed workspace](../workspace.md), [Director transport](../../go/internal/directorbrowser/) and [model routing](../../go/internal/routing/). Check session survival after withdrawal and endpoint identity separately. |
| `merchant`, `seat-eval`, `x402`, `compute-credit` | [Merchant](../../go/internal/merchant/), [compute](../../go/internal/compute/) and [obligations](../obligations.md) split purchase, service and proof. Provider doubles do not establish delivery or settlement. |
| `sites`, `registrar`, `switch-site`, `switch-tech`, `siwe` | [Workspace](../../go/internal/workspace/) adapters and [Sites](../../ops/sites/) enforce scoped operations. Domain ownership, effective grants, session withdrawal and production cutover require independent evidence. |
| `bulletin`, `archive`, `sanctions`, `watch-office` | [Publication and encrypted archives](../../go/internal/records/), `office-check lists`, `refresh` and `watch` in [inspection](../../go/inspectcmd/). Check external provenance, cutoffs, availability and retention. |
| `treasury`, `withdrawal`, `charity`, `crypto-trust`, `trust-channel`, `trust-desk` | [Obligations and settlement](../obligations.md) with [Go adapters](../../go/internal/treasury/) and [Rust mandates](../../rust/src/mandate.rs). No bank integration, live signing or transfer authority. |
| `engage`, `word-step` | [Rules](../../rust/src/services.rs) and [service orders](../obligations.md) cover synthetic engagements only. Stop before an actual Word assignment. |
| `continuity`, `office-stop`, `rehearsal`, `release`, `relocate`, `settlement` | [Operational stop](../operations.md), [release review](../../go/internal/records/release.go), [replay tests](../../go/internal/office/operations_test.go) and `office-check` recovery, successor and settlement checks. Verify fencing, image identity and outstanding debt before any transition. |

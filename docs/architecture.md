# Director Office architecture

The Director is a model. The Office is the software that supplies context, requests decisions, admits work and preserves the evidence. Review from the journal outward. A signature establishes a statement under a key. Every further conclusion needs its own evidence.

## 1. Record integrity

```text
  reader ← public entries ← company journal ← office-core ← private pipes ← Go service
                            separate head ↗      │                         │
                      private sales journal ←────┘                         ├─ encrypted openings
                         and its own head                                  └─ provider clients
```

Go owns HTTP, models, vendor protocols, the Manager runtime and inspection commands. Rust owns one authority process, the writer lease, entry sealing, durable append and admission for controlled operations, orders and the supplier gateway. Only [core/client.go](../go/internal/core/client.go) starts it. The [pipe protocol](../rust/src/ipc.rs) uses numbered JSON frames, no network port, no inherited credential environment and no fallback signer. The public [Go verifier](../go/internal/entry/entry.go) stays usable without a running Office. Both verifiers consume existing signatures in sequence.

[Store](../rust/src/store.rs) checks the leased file and its revision, verifies a supplied separate checkpoint, flushes the journal and publishes the next head. A torn unterminated tail is distinct from a complete divergent row. Losing a checkpoint, replacing it during service or finding a longer log than its checkpoint requires investigation. Preserve both copies. Never repair by selecting whichever is newer. The in-process Go view copies mutable JSON containers for readers and refreshes from the writer before serving a page. It has no independent authority.

Trust includes Go, the Rust binary, the operating system, charter and policy files, clocks and supervisors. Pipes reduce the public interface. Running under the same OS identity cannot contain a compromised parent. A separate directory alone cannot detect rollback of both volumes. Independently retain the writer identity, expected heads and time. The sales journal has a separate key and head for private orders. Monitor both.

## 2. Authority and discretion

Read [operations.rs](../rust/src/operations.rs), [office.rs](../rust/src/l4/office.rs) and the [policy inputs](../rust/src/l4/capabilities.tsv). A review covers one plan, exact journal prefix, evidence cutoff, time window, charter edition and policy. Known prohibitions, missing facts, failed verification and an open legal interpretation have different meanings. A genuine open reading permits a Director or Manager choice within existing authority. Keep the original answer, alternatives, choice and reasons. A choice cannot create authority. The six institutional cases preserve the actual events and assess consequences separately.

A Director or Manager can impose narrower binding restrictions on themselves and delegates within their authority. Binding Office text needs a verified Proviso English translation. Ordinary preferences remain advice. The current L4 checks evaluate supplied findings and include selected formal examples. They do not compile or verify every charter sentence. The unresolved-condition wording in the Office charter draft still needs reconciliation with discretion. Per-operation review and specific approvals here are conservative design choices. The charter alone does not establish a universal prior approval requirement.

## 3. Execution and isolation

The [operations protocol](operations.md) binds one private request to one reservation. An approved callback may still fail. Withdrawal before dispatch, an uncertain dispatch, an adapter report and separately witnessed evidence have distinct log states. The Caddy gateway repeats admission against the current record after upload. It covers the supplier fixture. Ordinary browser sessions have wider effects. Review the [workspace limits](workspace.md), the independent billing checks and what logout fails to retract. Neither screenshots nor input records show everything a provider did.

## 4. Obligations and funds

[Obligations](obligations.md) separate a mandate, the obligation it created, a transfer instruction and independent settlement. An accepted debt can survive withdrawal. Check the payer, payee, fees, chain, purpose, time and priority. Rebuild deadlines and outstanding work from admitted evidence. The annual simulation is a replay test, not a year of operation. Missing lists, missing receipts or an incomplete observation window cannot support a clean bill of health.

## 5. Store and fulfillment

[Commerce](commerce.md) uses signed revisions, durable inventory holds, an encrypted opening, separate payment observation and one disposition per accepted order. A stop blocks new intake. A customer can inspect a prior store order. Fulfillment and refunds require separate authority. Test processor, test chain and synthetic orders are distinct from live sales.

## 6. Communications and sites

Read [mail.go](../go/internal/records/mail.go) alongside [work.go](../go/internal/records/work.go). A specific recipient, disclosure authority and fresh thread matter even for a template. Delivery needs more than acceptance by the mail service. Treat inbound messages, scans, HTML and repository content as untrusted input. A static publication, account change and production release each have separate grants.

## 7. Continuity and release

Read [continuity](continuity.md), [outage checks](watch.md) and the [deployment guide](../deploy/README.md). Recovered files do not elect a successor. Verify both prior heads, fresh writer identities, preserved obligations, fencing and externally observed deployment before activation. A temporary stop cannot authorize final settlement. No part of this review grants a Word assignment, deployment, Handover or real spending.

## How to audit the design

Start with the [security review](security.md) and [measurements](performance.md), then use the [79 checks](review.md). The [command map](porting/README.md) accounts for the earlier application. The goals are a small trusted writer, ordinary Go clients, explicit opt-in authority and reproducible evidence. Historical code remains in scope. In particular, the compatibility profile, third-party infrastructure, secrets and operating procedures need their own review.

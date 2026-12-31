# Controlled operations

## Start with the local proofs

```sh
make build
export OFFICE_CORE="$PWD/target/bin/office-core"
go test -count=1 -run 'Test(StopBefore|DispatchChecks|MailCases|WorkScope|ReleaseOnly|ArchiveRound)' ./go/internal/action ./go/internal/records
# For the paired run, export L4_BIN to the pinned executable first.
test -x "$L4_BIN" && go test -count=1 -v -run 'TestOperatorJournal|TestCommerce' ./go/server
```

Use the [operator test](../go/server/operations_test.go) as a working client. It creates disposable keys and a local guest-agent peer. It checks changed input, an obsolete head, an incomplete disclosure, a lost reply, durable encrypted evidence, a restart without the required policy, a wrong witness and a duplicate receipt. No manual signing, real customer or live credentials are required.

## Enablement boundary

Do not commission from an example. A deployment needs verified image and identity, trusted time, separate persistent state, an external head witness, a reviewed charter edition, encrypted storage and a limited account for each adapter. Confirm the effective scopes at the provider. The deployment image defaults to a compatibility service with operations disabled. The [optional evaluator image](../deploy/README.md) needs separate verification.

| Input | Constraint |
|---|---|
| `OFFICE_CONTROLS`, `OFFICE_CONTROLS_SHA256` | Absolute policy file, digest of its exact bytes. Make its directory unwritable by delegates. |
| `OFFICE_OPERATOR_SHA256` | SHA-256 of a high-entropy, dedicated bearer token of at least 32 bytes. Do not share it with Director callers. |
| `GATEWAY_STATE_DIR` | Separately held, absolute checkpoint directory. Only an independently verified existing head may initialize the first checkpoint via `GATEWAY_BOOTSTRAP_HEAD`. |
| dstack, charter and `RECORD_RECIPIENTS` | Identity quote, persistent signing material and authorized age recipients. Independently verify attestation and restore a test opening. |
| `evaluator`, `reviewer`, `witness` | Pinned absolute L4 executable, approver and receipt witness. Both are OpenSSH Ed25519 public keys. The writer, reviewer and witness must differ. Check real custody separately. |
| `rules` | Explicit company, account, capability, operation, unit and ceiling. No wildcard. Empty unit requires zero ceiling. Amounts are integer units. The cumulative ceiling is shared across operations for that company/account/unit. There is no automatic reset. |

Optional routes are [merchant](commerce.md), [workspace](workspace.md), [obligations](obligations.md), records and appointment. Use a private channel to `POST /operations` and never put the bearer into a public log. Omission of a provider profile disables its route. Absence of all controls at first startup leaves separately configured compatibility routes available. After controlled records exist, restart without controls fails.

## Follow one request

1. **Prepare** with `{"mode":"prepare","adapter":"appoint","input":{"role":"manager","model":"fixture"}}` or its adapter-specific counterpart. The model must exactly match the current parameters. A read-only command may query its provider at this step. On success the Office archives an encrypted copy of the request and observation before returning the result to the operator. A proposed write returns a private payload, plan and proposed public fields. Check the literal input SHA-256 and the canonical payload and plan hashes. Preparations do not spend reservations.
2. **Review** the proposal and all supporting facts. Use the original [inventory](../rust/src/l4/capabilities.tsv) for capability-specific facts. The [Rust types](../rust/src/l4/office.rs) define `applicable_rule`, `power`, `separate_power`, `eligibility`, `combined_access`, `conditions`, `restrictions`, `specific`, `after_handover` and `choice`. Status values are `Verified`, `Missing`, `Contradicted` or `Failed`. Where discretion is allowed, preserve actor, selected reading, alternative, reason and decision to proceed.
3. **Reserve** with the identical input bytes, `mode` set to `reserve` and `proof` containing `body` and `signature`. The body includes the exact `proposal`, `sources_sha256`, `cutoff`, `expires` and `evidence`. Timestamps are Unix seconds and the interval lasts at most 900 seconds. The reviewer signs the lowercase hexadecimal SHA-256 of the canonical JSON body with SSHSIG namespace `coeternal-operation-v1`. Provider-specific signatures are separate.
4. **Inspect the result**. A 200 can report refusal, withholding before callback, a recorded response, an unknown effect or a need to reconcile. An absent response or 409 is unconfirmed. Read the signed prefix before acting. Only a durable `withheld` result proves the callback was never entered. The remaining reservations, including unknowns, keep their identity and capacity. Reconciliation cannot run a provider write.
5. **Reconcile** once using `mode=reconcile`, the reservation `id` and `seq`, `receipt_sha256` and witness proof. The witness signs a body containing `reservation` (the signed entry hash) and `receipt_sha256` in the same namespace. Retain the source receipt independently. A valid signature establishes a witness report. Check its provenance, provider account, identifier and finality separately.

The receipt callback and role-specific approval checks live in trusted Go code. The Rust writer checks the reviewed plan and evidence claims. Neither component discovers omitted obligations or authenticates a third party merely from a digest. Plans, responses and reviews are encrypted under `private/operations`. Staged traditional openings under `private/pending` need recovery inspection after interruption. Keep these directories private and back them up separately from the public mirror.

## Records

`OFFICE_RECORDS` and `OFFICE_RECORDS_SHA256` select the [private profile](../go/internal/evidence/evidence.go). Use a restricted file with a company, project, account, disjoint role keys and selected routes. Each job specifies `op`, `id`, `body` and `proofs`. Verify the exact role statement returned by `Office.Statement`, including the current profile pin. The signature covers the canonical statement itself under `coeternal-office-obligation-v1`. A sibling `.halt` stops the profile.

| Route | Evidence and limits |
|---|---|
| [Mail](../go/internal/records/mail.go) | Separate receive/send credentials, allowlisted download hosts, authenticated thread, assigned inbox, one recipient, encrypted original and scans. PDF, PNG and JPEG signatures are format checks only. Both templates and individual replies need current assignment and disclosure. Re-read the thread before dispatch. |
| [Repository and public work](../go/internal/records/work.go) | Dedicated repository, identified issue or discussion, exact body, constrained document branch and provider readback. Publication without agreed authority remains held. |
| [Archive](../go/internal/records/archive.go) | Company-scoped encrypted object, conditional creation and readback. Custody and durability need independent checks. |
| [Release](../go/internal/records/release.go) | Creator-only review of an exact image pin. A merged change, a deployed digest and a recognized successor require separate evidence. |

## Stop and recover

Place a regular file at the controls path plus `.stop` to block ordinary work. The special exact contents `settlement\n` permit only the separate 8.7 route, subject to its own permissions. Removing a marker is privileged. An existing network request may finish. Record the time, both heads and receipts before authorizing a restart. Preserve disputed files and verify the [independent handoff](continuity.md). Restore service only after resolving discrepancies. Use [offline settlement](obligations.md) with a fenced predecessor and a separately held head. Never run the two processors concurrently.

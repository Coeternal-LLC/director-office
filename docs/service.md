# Service reference

These are the compatibility routes. Check [controlled operations](operations.md) before combining profiles. In controlled mode the GitHub App, independent gas anchor, card shop and testnet shop stay disabled. The Manager receives a narrower tool set. The Rust companion signs and writes the running service journal. An entry or attestation is a statement whose contents still need independent verification.

## What it does
- `POST /decide` with `{"question": ..., "context": {...}}`, by a named caller
  - each caller has its own bearer token; the office knows only each token's sha256, listed publicly in `TRIGGER_TOKENS_SHA256` in the compose file, so adding, removing or rotating a caller is an ordinary deploy
  - the caller's name is recorded in the intent entry's `input`, not shown to the model
  - `.github/workflows/decide.yml` calls as `claude`, with the environment’s own `CLAUDE_TRIGGER_TOKEN` or `STAGING_CLAUDE_TRIGGER_TOKEN`
- The Director uses the model, routing constraints and inference endpoint in the reviewed configuration. Verify the actual serving environment independently.
- Writes the company log (below) to `/data/entries.jsonl` on the CVM's encrypted disk
- `GET /entries?from=<seq>&limit=<n>` serves a JSONL page of up to 8 MiB or one larger legacy row. Follow `X-Entry-Count` to the initial observed cutoff even after a short page. Four requests can hold pages concurrently. The server allows ten seconds to write each 128 KiB chunk and up to 90 seconds for a page. With all slots busy it returns 503 and `Retry-After: 1`. The Go reader retries that page after 1, 2, 4 and 8 seconds. An interrupted body restarts at the same sequence with a quarter as many rows, down to one. Upgrade old mirrors that stop at the first short page. `GET /entries/latest` returns the current last entry.
- Sells certificate products for testnet USDC when `SHOP=testnet` (staging only): `GET /shop/products`, `POST /shop/orders`, `GET /shop/orders/{id}`; see `docs/toolsets/certificate.md`
- `GET /health`, `GET /identity` (TEE identity, signing keys, anchor account and its status, whether private files are on and to whom)
- `GET /private` lists the seqs that have a private file; `GET /private/<seq>` serves it, encrypted
- Anchors log heads on Base (below); `POST /anchor`, by a named caller, anchors now if anything changed
- The manager (below): `POST /manager/task` gives it a task; `POST /review` has the Director retain or replace it
- The [company-log](https://github.com/Coeternal-LLC/company-log) mirror pulls and checks entries. A mirror may lag or omit entries. Compare the head and cutoff to a separately preserved observation.

## Company log v1
One entry per thing the company does or attests to; schema `coeternal.company.entry/v1`.
Same fields and meanings as the [operator log](https://github.com/Coeternal-LLC/operator-log) where they overlap.
- `seq`, `prev_entry_sha256`, `entry_sha256`: hash chain; `entry_sha256` is sha256 over the [RFC 8785](https://www.rfc-editor.org/rfc/rfc8785) canonical JSON of every field except `entry_sha256` and `signatures`. Other commitments may cover raw bytes, including a file or credential identifier. Check the specified encoding at the producer.
- `time`: when it happened; `recorded_at`: when the entry was written
- `kind`: `intent` (written before acting), `result` (written after; `refers_to` the intent with `completes`), `attestation`
- `operation`: same verbs as the operator log; `action`: short fixed description
- `role`: `director`, `manager`, `auditor`, `service`; this replaces the operator log's `operator` and `agent`
- `system`, `via`, `amount`, `outcome`, `refers_to`, `reference`: as in the operator log. For a model call, `reference` is the provider's receipt id; for a Director intent, the hash of its `input`
- `input`: what an intent acts on (for the Director: charter text and hash, the request, the office's own context, and the caller's name)
- `output`: what a result produced (answer and reasoning text)
- `model_call` can include the request and its digest, timing, response and receipt. Verify the source of the `provider` attribution. A self-reported response and an endpoint label are weaker evidence than a separately verified receipt. Private requests can have a public redaction and a separate encrypted opening. Failures can retain only a digest or a short diagnostic. A refused or missing receipt leaves the serving environment unverified.
- `evidence`: for attestations: the signing keys (`signing_keys`, one per algorithm), the accounts the office holds (`accounts`), the TEE app identity, and a dstack attestation whose report data is sha256 of the canonical `{"accounts": [...], "signing_keys": [...]}` (of the signing key list alone in attestations without accounts)
- `service`: service version, app id, compose hash
- attestations: one on every boot, each with a fresh quote. `action` is `service identity` when the keys, accounts, app or service changed since the last one, otherwise `boot`, with `evidence.unchanged_since_seq` naming that last one
- `signatures`: one signature per algorithm over the `entry_sha256` hex string, each `{alg, public_key, sig}`; empty outside a TEE
  - `ssh-ed25519`: SSH signature, namespace `coeternal-company`; key derived inside the TEE from the dstack key service
  - `slh-dsa-sha2-128s` uses the context `coeternal-company`. The service generates the key in the TEE and keeps it on the encrypted volume.
  - a verifier requires a valid signature for every algorithm, each by a key an attestation entry names
  - more algorithms can be added to the list without changing the format
- Entry time records the Office’s observation. It need not be the time of the underlying event. A later correction supplements the history.

- An intent with no result is still open: in flight, or interrupted by a crash
- Inside a TEE the office refuses to write anything if it cannot set up both signing keys; `/health` then says why
- Log heads are anchored on Base by the office itself (below), so history stays provable even if every signature algorithm breaks

## Vendor records
- `POST /collect` (a named caller; `?source=` for one) has the office fetch its vendors' records itself, over TLS, from inside the TEE; `.github/workflows/collect.yml` triggers it, and the outside scheduler can run that on a clock
- Each source's run is one `attestation` (`operation` `read`, `action` `vendor record: <source>`): for every fetch the endpoint, time, status, the server's TLS certificate chain and the response's sha256 and size; a summary that names no one; the cursor the next run resumes from; and `gaps`, what that API cannot show. The response bodies go into the entry's private file
- This binds each response to the vendor's certificate as far as a client can: attested code made the request over TLS to that server. TLS does not sign responses, so it is not the vendor's signature
### Collection limits

The vendor check reports separate sequence lists for GitHub organization audit gaps, unspecified organization coverage and other failures. A full first page cannot prove coverage. A legacy success with only a status code leaves that question open. A run with multiple problems contributes once to the total. An omitted organization check alone does not establish an incident or supply evidence.


Check enabled sources via `/identity` and inspect each run’s outcome, cursor, coverage and private files. A failed read retains its prior cursor. A partial read can advance while preserving unresolved evidence. Do not equate silence with absence.

- [OpenRouter](../go/internal/collect/openrouter.go) compares Manager generation records with aggregate key usage. Investigate differences, including delayed evidence and other callers. Each pass budgets 33 fetches and 30 seconds of network time. A generation unresolved on the third observation remains a gap.
- [GitHub](../go/internal/collect/github.go) reads configured repositories with a restricted `GITHUB_READ_TOKEN`. Check deployment permissions, Actions, secret names and available audit history. Successful routine company-log monitors retain metadata only. Inspect unfinished runs, missing archives and permissions gaps. Reconcile any terminal gaps independently.
- [Phala and Cloudflare](../go/internal/collect/platforms.go) use `PHALA_READ_API_KEY` and `CLOUDFLARE_AUDIT_TOKEN` when configured. Restrict access to the Office and a dedicated company account. Do not give the Office power to redeploy itself. Ten minutes of overlap cannot cover arbitrary reporting delays.
- [Sites billing](../go/internal/collect/cloudflare_billing.go) needs separate evidence that the billing account is the one purchasing services. A matching price or the presence of an audit token cannot establish this. See [workspace checks](workspace.md).

Each source has its own limits. A last response may take the total beyond a byte budget. Monitor collection lag, unresolved items and the oldest outstanding evidence.

## Anchors
- The office derives an Ethereum account inside the TEE (dstack key domain `coeternal/company/anchor/v1`, secp256k1). No person ever holds its key; its address is in the attestation's `accounts`, bound into the quote
- When anything changed, at most every 6 hours, it sends a zero-value transaction from that account to itself whose data is `coeternal-anchor/v1:` followed by the 32-byte sha256 of an anchor record
  - the record (`coeternal.anchor/v1`): chain id, the company log head (`seq`, `entry_sha256` of the newest entry that is not itself part of an anchor), and the `main` head commit of [company-log](https://github.com/Coeternal-LLC/company-log) (the record), [operator-log](https://github.com/Coeternal-LLC/operator-log) and [ledger](https://github.com/Coeternal-LLC/ledger) (fetched from GitHub; the anchor timestamps those hashes, it does not vouch for their contents)
  - logged as an `intent` (`operation` `publish`, `action` `anchor log heads`, the record in `input`, its hash in `reference`) and a `result` (transaction hash in `reference`, receipt and fee in `output`, fee in `amount`)
- Repo heads seen: at most hourly, when any of those heads changed, the office writes an `attestation` (`action` `repo heads seen`, the heads in `evidence.heads`), funded or not. It is the office's signed statement of what the record repo held when it looked, and the next anchor covers it. Not more often, since each one changes the record repo again
- To check an anchor: hash the intent's `input` with RFC 8785 and sha256, find the transaction in `output.explorer`, and compare its input data and sender with the record hash and the attested address. `cmd/verify` checks everything but the chain itself
- The account needs a little ETH on Base for gas (well under a cent per anchor). Unfunded, the office writes nothing and `/identity` says how much to send where
- Whoever can approve code on the app contract can deploy code that spends this account, the same trust as for everything else the office does; keep its balance small
- Staging anchors to Base Sepolia every 10 minutes from its own, different account

## Manager
- The Manager runs a task under `charter/MANAGER_BRIEF.md`, the configured model and the current set of tools. Verify provider retention and routing separately.
- Tools come in toolsets, one per feature, each in `go/internal/toolsets/<name>`: it registers itself, reads its own settings, and is off until they are set. Each toolset's notes are appended to the brief. How to add one, and how feature branches stay out of each other's way: [docs/FEATURES.md](FEATURES.md)
- Inspect [the registry](../go/internal/toolsets/) and the tools actually offered by the [service](../go/server/main.go). A compiled tool may be disabled.
- Tasks and tool calls have intents and results. An intent hash provides a reference for idempotency. Verify that the individual provider honors it within the relevant time window. After an unconfirmed response, preserve the original reference and reconcile before any new instruction.
- Toolsets mark customer details with `tools.Private`. Both the model and the public log receive only a salted commitment in place of each private value. The Manager can still use public fields such as order status. Earlier records may include `request_body_public` for calls that sent private values to the model.
- Private files: what an entry withholds (each value with its salt, and any withheld request body) goes into that entry's private file, `<data>/private/<seq>.age`, encrypted with [age](https://age-encryption.org) to the post-quantum recipients in `charter/RECORD_RECIPIENTS`: the people who may read the private record. The office writes them but cannot read them back. The mirror copies them to `private/company/` in the log repo, beside the entries. A reader decrypts one and checks it against its entry (`go/internal/private.Check`); without a recipients file, private files are off and `/identity` says why
- The secret guard redacts recognized values in protected fields. It cannot detect every secret, encoding, inference or private detail. Keep raw credentials out of model inputs, signed public fields, runtime diagnostics and exported reviews. See [logging limits](security.md#logging-pass).
- [Board review](../go/internal/office/board.go) presents the Director with the oldest unreviewed activity of **one recorded Manager**. A page is bounded to 64 items or 32 KiB of activity plus bounded audit context. Oversized items are explicitly summarized by sequence and hash. Defer the decision and inspect the full evidence if the summary is insufficient. Missing identity stops review.
- Only an unambiguous `DECISION: retain` or `DECISION: replace` on a successful response advances that page. Repeat `POST /review` for the next page. A replacement suspends the current delegation. Editing a brief or subsequently retaining the Manager does not renew authority. Use a new operating decision and, where configured, a fresh appointment. Inspect the effective parameters and any replacement in the signed log as well as `/identity`.
- Off unless `MANAGER_API_KEY` is set and at least one toolset is on; `/identity` lists the model, the toolsets that are on, and why the others are off
- After a review attempt, `next` gives the first unreviewed Manager sequence and `remaining` counts unreviewed Manager entries. Both reflect a fresh observation. When caught up they are -1 and 0. If `backlog_unknown` is true, disregard the numbers. Inspect `backlog_problem` before requesting another decision. A Manager with missing identity requires investigation. Every review can incur a model call.
- In `/identity`, `manager.standing.replaced` refers to that Manager alone. `suspended_by_seq` identifies the replacement decision suspending this delegation across Manager changes, or -1 when none is observed. Check `last_decision` for unavailable evidence before relying on either value.
- `.github/workflows/manager.yml` runs a task or a review as `claude`

## Availability

On SIGTERM or interrupt, the HTTP service closes intake and allows up to 195 seconds for active handlers to finish while the writer is available. The proposed Compose file requests 210 seconds before forced termination. Confirm that setting with the actual supervisor. The separate gateway closes, and scheduled shop and anchor loops stop starting new cycles. A process crash, forced shutdown or interrupted background job can leave unresolved effects. Inspect the signed history, actual accounts and sessions before resuming.

- The mirror (in the log repo's Actions) records after each run whether it found the office up: `mirror -observe mirror` probes `/health` and appends the result and the run's outcome to `observations/mirror/YYYY-MM-DD.jsonl`
- Each line carries a GitHub OIDC token whose audience is the sha256 of the observation: GitHub's signature, naming the repository, workflow, commit and run, covers what was seen. No key of the company's or a person's is involved, which is the point: the office cannot report its own downtime
- Each line also names the hash of the line before it, so lines cannot be dropped from the middle unnoticed; GitHub's token keys are saved in `observations/github-jwks/` when they change, so old tokens stay checkable
- `verify -observations <log repo>` checks every token and the chain

## Keeping personal data out of the public record
- The Office withholds selected fields in private files. The leak scanner checks for known patterns. Inspect successful model output, free text and metadata independently before release.
- It flags email addresses, card numbers or their last digits, private mailbox references, links to Claude sessions or chats, links to Drive or Docs files, and Ethereum addresses that are not the company's: those the office's own attestations name, or those listed in the log repo's `public-allowlist.json`. Private files are not scanned; they are meant to hold these
- Buyer wallets are public by decision (Rachel, Dec 5 2026): a buyer pays from their wallet on a public chain, so the record repeating that address reveals nothing new. Every address in the shop's own entries (`action` starting `shop `) is allowed; buyers' inscriptions stay withheld, and the other checks still apply to those entries
- The mirror runs it on every new entry and refuses to publish one that leaks. A signed entry cannot be changed, so this stops the mirror until a person decides; `verify -leaks <log repo>` runs it on a whole repo

## Checking a log
```
go run ./cmd/verify -signatures "$ENTRIES_OR_RECORD_OR_URL"
```
Use a trusted checkout. [Record verification](record.md) explains operator roots and rechecking adoption. CI runs [a second implementation](../tools/crosscheck.py) against a generated sample using Python rfc8785, PQClean and OpenSSH.

A passing check establishes the structure and signatures of the supplied prefix under the attested keys. Verify the expected keys, hardware quote, approved image, all writer heads and time separately. The prefix alone cannot show whether a withdrawal, correction or later entry is missing.

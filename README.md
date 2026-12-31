# Director office

The always-on service that houses Coeternal's Director: it receives requests, calls the Director model, and writes the company log. The Director is the model; this is its office. Dry-run stage.

The Go application handles HTTP, model calls, vendor integrations and Caddy. One [Rust core](rust/) signs and checks the company log and authorizes the local supplier gateway. The two run together in the candidate image. This branch is under review and has no deployment approval.

## Build and check

Use Go from `go.mod` and Rust 1.100.1 on Linux or macOS. Run these commands from the repository root.

```sh
make build
make test
make check-gateway CADDY=/absolute/path/to/caddy
```

`target/bin/` contains `director-office`, its sibling `office-core`, the Go verifier and the [offline review tools](docs/porting/README.md). Set `OFFICE_CORE` to an absolute path if you keep the pair in different directories. For manual `go test ./...` runs, build the pair first and set `OFFICE_CORE="$PWD/target/bin/office-core"`.

The gateway checks use Python 3 and stock Caddy 2.11.9. They create temporary local services for the model, dstack and supplier and use synthetic credentials. They cover concurrent approval use, a dropped response, restart, withdrawal and expiry. They do not publish a product or place an order. See the [branch index](docs/branch-index.md) and [core limits](rust/README.md#limits) before reviewing a deployment.

## What it does
- `POST /decide` with `{"question": ..., "context": {...}}`, by a named caller
  - each caller has its own bearer token; the office knows only each token's sha256, listed publicly in `TRIGGER_TOKENS_SHA256` in the compose file, so adding, removing or rotating a caller is an ordinary deploy
  - the caller's name is recorded in the intent entry's `input`, not shown to the model
  - `.github/workflows/decide.yml` calls as `claude`, with the token in the `CLAUDE_TRIGGER_TOKEN` secret
- Calls an OpenAI-compatible model: by default Phala's confidential API, `qwen/qwen4-35b-a3b`, reasoning effort high, `provider: {"aci_verified": true}` so only verified TEE serving answers
- Writes the company log (below) to `/data/entries.jsonl` on the CVM's encrypted disk
- `GET /entries?from=<seq>&limit=<n>` serves the log as JSONL; `GET /entries/latest`
- Sells certificate products for testnet USDC when `SHOP=testnet` (staging only): `GET /shop/products`, `POST /shop/orders`, `GET /shop/orders/{id}`; see `docs/toolsets/certificate.md`
- `GET /health`, `GET /identity` (TEE identity, signing keys, anchor account and its status, whether private files are on and to whom)
- `GET /private` lists the seqs that have a private file; `GET /private/<seq>` serves it, encrypted
- Anchors log heads on Base (below); `POST /anchor`, by a named caller, anchors now if anything changed
- The manager (below): `POST /manager/task` gives it a task; `POST /review` has the Director retain or replace it
- Pushes nothing. The public [company-log](https://github.com/Coeternal-LLC/company-log) repo is a mirror: a scheduled job there pulls `/entries`, checks every entry, and commits. The mirror can delay entries but cannot change one without detection, so it holds no trust and anyone can run their own.

## Company log v1
One entry per thing the company does or attests to; schema `coeternal.company.entry/v1`.
Same fields and meanings as the [operator log](https://github.com/Coeternal-LLC/operator-log) where they overlap.
- `seq`, `prev_entry_sha256`, `entry_sha256`: hash chain; `entry_sha256` is sha256 over the [RFC 8785](https://www.rfc-editor.org/rfc/rfc8785) canonical JSON of every field except `entry_sha256` and `signatures`. Every other hash in the log is sha256 over RFC 8785 JSON too, so any language with an RFC 8785 library can recompute them
- `time`: when it happened; `recorded_at`: when the entry was written
- `kind`: `intent` (written before acting), `result` (written after; `refers_to` the intent with `completes`), `attestation`
- `operation`: same verbs as the operator log; `action`: short fixed description
- `role`: `director`, `manager`, `auditor`, `service`; this replaces the operator log's `operator` and `agent`
- `system`, `via`, `amount`, `outcome`, `refers_to`, `reference`: as in the operator log. For a model call, `reference` is the provider's receipt id; for a Director intent, the hash of its `input`
- `input`: what an intent acts on (for the Director: charter text and hash, the request, the office's own context, and the caller's name)
- `output`: what a result produced (answer and reasoning text)
- `model_call`: the full request body and `request_sha256` (the hash of the exact bytes sent), the response, timing, the provider's signed receipt with the serving route it names, and `provider`: who served the call (`name`, `model`, `verified`) and how that is known (`from`: `receipt`, the response's own `provider` field, or only the `endpoint` called)
- `evidence`: for attestations: the signing keys (`signing_keys`, one per algorithm), the accounts the office holds (`accounts`), the TEE app identity, and a dstack attestation whose report data is sha256 of the canonical `{"accounts": [...], "signing_keys": [...]}` (of the signing key list alone in attestations without accounts)
- `service`: service version, app id, compose hash
- attestations: one on every boot, each with a fresh quote. `action` is `service identity` when the keys, accounts, app or service changed since the last one, otherwise `boot`, with `evidence.unchanged_since_seq` naming that last one
- `signatures`: one signature per algorithm over the `entry_sha256` hex string, each `{alg, public_key, sig}`; empty outside a TEE
  - `ssh-ed25519`: SSH signature, namespace `coeternal-company`; key derived inside the TEE from the dstack key service
  - `slh-dsa-sha2-128s`: FIPS 205 hash-based signature, context `coeternal-company`; relies only on SHA-256, so it survives a break of elliptic curves or lattices; key generated inside the TEE and kept on its encrypted disk
  - a verifier requires a valid signature for every algorithm, each by a key an attestation entry names
  - more algorithms can be added to the list without changing the format
- No `basis` or `time_quality`: the service observes everything it logs, when it happens
- An intent with no result is still open: in flight, or interrupted by a crash
- Inside a TEE the office refuses to write anything if it cannot set up both signing keys; `/health` then says why
- Log heads are anchored on Base by the office itself (below), so history stays provable even if every signature algorithm breaks

## Vendor records
- `POST /collect` (a named caller; `?source=` for one) has the office fetch its vendors' records itself, over TLS, from inside the TEE; `.github/workflows/collect.yml` triggers it, and the outside scheduler can run that on a clock
- Each source's run is one `attestation` (`operation` `read`, `action` `vendor record: <source>`): for every fetch the endpoint, time, status, the server's TLS certificate chain and the response's sha256 and size; a summary that names no one; the cursor the next run resumes from; and `gaps`, what that API cannot show. The response bodies go into the entry's private file
- This binds each response to the vendor's certificate as far as a client can: attested code made the request over TLS to that server. TLS does not sign responses, so it is not the vendor's signature
- Sources, on keys the office already holds:
  - `openrouter`: for each manager call in the log, OpenRouter's generation record (cost, provider, model), and a snapshot of the manager key's total usage; usage above what the logged calls cost means someone else used the key. Generations OpenRouter does not show yet stay pending for the next run
  - `phala` (`PHALA_READ_API_KEY`): the office's own CVM as Phala reports it (status, compose hash) and its operations log (compose updates, power on/off, resizes, with who triggered them in the private file). Off in production: Phala has no read-only API keys, and a full key would let the office change or redeploy its own CVM, so the office does not hold one. Its lifecycle is still seen from outside: compose hash approvals and KMS events on Base (the ledger) and the mirror's availability observations
  - `github` (`GITHUB_READ_TOKEN`, fine-grained and read-only: Administration, Secrets, Actions, Metadata on the org's repos): deploy keys, branch protection, Actions secret names (never values), and Actions runs with each run's log archive kept before GitHub expires it; the org audit log where the plan serves it. Repos: director-office and company-log (`GITHUB_REPOS`); operator-log and the ledger fold into company-log, so the token does not cover them
  - `cloudflare` (`CLOUDFLARE_AUDIT_TOKEN`, Audit Logs Read): the account audit log, every change (including to the coeternal-cron Worker) and view; actors' emails stay in the private file. Off until the company has its own Cloudflare account, so the log never takes in a person's unrelated activity; the account id in `deploy/docker-compose.yml` changes with it
  - each is off while its key is empty, and `/identity` lists the sources that are on
- A failed run is recorded too, and the next one resumes from the last good cursor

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
- The hired operator: an outside model (default `google/gemini-4-carbon` through OpenRouter, providers barred from keeping data) that works one task at a time under `charter/MANAGER_BRIEF.md`, with tools
- Tools come in toolsets, one per feature, each in `go/internal/toolsets/<name>`: it registers itself, reads its own settings, and is off until they are set. Each toolset's notes are appended to the brief. How to add one, and how feature branches stay out of each other's way: [docs/FEATURES.md](docs/FEATURES.md)
- Toolsets now: `printify`, `printful`, `certificate` and `limits` (docs/toolsets, docs/operating-parameters.md)
- Logged as it happens: the task (`intent`, role `manager`, with the brief, tools and caller), each tool call (`intent` before it runs, with the model call that asked for it; `result` after, with what the tool returned), and the outcome (`result`, with the manager's report). A call's idempotency key is its intent's `entry_sha256`, so a retry cannot pay twice
- Toolsets mark customer details with `tools.Private`. Both the model and the public log receive only a salted commitment in place of each private value. The Manager can still use public fields such as order status. Earlier records may include `request_body_public` for calls that sent private values to the model.
- Private files: what an entry withholds (each value with its salt, and any withheld request body) goes into that entry's private file, `<data>/private/<seq>.age`, encrypted with [age](https://age-encryption.org) to the post-quantum recipients in `charter/RECORD_RECIPIENTS`: the people who may read the private record. The office writes them but cannot read them back. The mirror copies them to `private/company/` in the log repo, beside the entries. A reader decrypts one and checks it against its entry (`go/internal/private.Check`); without a recipients file, private files are off and `/identity` says why
- Office secrets (API keys, tokens and key material: environment values whose names say they are secret, the TEE-derived signing and anchor keys) are replaced with `[office secret withheld]` in every entry and private file before it is written. A secret inside a logged model request would so break that call's `request_sha256` check: visibly, rather than leaking
- Board review: `POST /review` gives the Director everything the manager did since the last decided review (from the log) and asks it to retain or replace the manager under the charter. The review is an ordinary Director call; its context names the reviewed range and the manager's id
  - a review counts only when the Director answers `DECISION: retain` or `DECISION: replace`; otherwise the next review covers the same range again
  - after `replace`, the office refuses that manager's tasks and logs each refusal. The manager's id is a hash of its model, settings, brief and tools, so configuring a new manager is what lets work resume
  - `/identity` shows the manager's id and its standing with the board
- Off unless `MANAGER_API_KEY` is set and at least one toolset is on; `/identity` lists the model, the toolsets that are on, and why the others are off
- `.github/workflows/manager.yml` runs a task or a review as `claude`

## Availability
- The mirror (in the log repo's Actions) records after each run whether it found the office up: `mirror -observe mirror` probes `/health` and appends the result and the run's outcome to `observations/mirror/YYYY-MM-DD.jsonl`
- Each line carries a GitHub OIDC token whose audience is the sha256 of the observation: GitHub's signature, naming the repository, workflow, commit and run, covers what was seen. No key of the company's or a person's is involved, which is the point: the office cannot report its own downtime
- Each line also names the hash of the line before it, so lines cannot be dropped from the middle unnoticed; GitHub's token keys are saved in `observations/github-jwks/` when they change, so old tokens stay checkable
- `verify -observations <log repo>` checks every token and the chain

## Keeping personal data out of the public record
- Entries are written public-safe at the source (withheld markers, private files); `go/internal/leaks` checks that the source did its job
- It flags email addresses, card numbers or their last digits, private mailbox references, links to Claude sessions or chats, links to Drive or Docs files, and Ethereum addresses that are not the company's: those the office's own attestations name, or those listed in the log repo's `public-allowlist.json`. Private files are not scanned; they are meant to hold these
- Buyer wallets are public by decision (Rachel, Dec 5 2026): a buyer pays from their wallet on a public chain, so the record repeating that address reveals nothing new. Every address in the shop's own entries (`action` starting `shop `) is allowed; buyers' inscriptions stay withheld, and the other checks still apply to those entries
- The mirror runs it on every new entry and refuses to publish one that leaks. A signed entry cannot be changed, so this stops the mirror until a person decides; `verify -leaks <log repo>` runs it on a whole repo

## Checking a log
```
go run github.com/Coeternal-LLC/director-office/cmd/verify@latest -signatures <entries.jsonl | company-log clone | office URL>
```
Also checks a record repo (company and operator entries together, [docs/record.md](docs/record.md)) when given its directory. Needs only Go. `tools/crosscheck.py` checks the same things with independent code (Python `rfc8785`, PQClean's SLH-DSA, OpenSSH); CI runs it on every change.
- What a pass means: the log is complete, in order, and signed by the keys its own attestations name
- What it does not yet mean: that those keys are Coeternal's office. Neither checker verifies the hardware quote itself or matches it to the code approved on chain; until one does, compare the attested keys with a source you trust. The verifier prints this with every pass

## Layout

The Go module stays at the repository root to preserve the published `go run` commands. Run `go test ./...` from here. The `cmd/` directories contain the public entry points. Their implementations live under [go/](go/), with shared packages in `go/internal/`. The [Rust workspace](rust/) has its own build and test commands. Charter inputs, deployment files, operational scripts and documentation stay at the root.

- `go/server`: the HTTP service; `main.go` sets it up, `routes.go` holds the routes, `toolset_*.go` switch toolsets in
- `cmd/verify`: check a log; `cmd/mirror`: copy new entries into a company-log clone after checking them
- `go/internal/office`: the Director's decisions and log writing (`office.go`), what the Director sees and its read tools (`director.go`, [docs/director.md](docs/director.md)), the manager (`manager.go`), board reviews (`board.go`), anchoring (`anchor.go`)
- `go/internal/tools`: the toolset interface and registry; `go/internal/toolsets/<name>`: one package per toolset
- `go/internal/eth`: Base and Ethereum calls for anchoring
- `go/internal/feed`, `go/internal/mirror`: reading a running office's log and copying it into the public repo
- `go/internal/entry`: company log format, chain and signature checks
- `go/internal/record`: the company record, company and operator entries in one repo ([docs/record.md](docs/record.md))
- `go/internal/jcs`: RFC 8785 canonical JSON
- `go/internal/signing`: entry signatures (Ed25519 SSH signatures and SLH-DSA)
- `go/internal/dstack`: the three dstack guest agent calls the office uses
- `go/internal/model`: OpenAI-compatible backend with Phala receipts
- `go/internal/store`: the append-only log file
- `charter/`: what the Director reads as its rules: `CHARTER.md`, built by `tools/charter_prompt.py` from the office protocol and the governing documents at a pinned commit
- `deploy/`: Dockerfile and Phala compose
- `tools/crosscheck.py`: independent check, run in CI

## Config
All environment variables; see `go/internal/config/config.go`.

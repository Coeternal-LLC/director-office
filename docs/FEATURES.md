# Features and branches

How the office grows one feature at a time, with each feature on its own branch, workable in any order.

## Branches
- `main`: what production runs
  - a push here that changes code, the charter or the compose file redeploys production (ship.yml, with the on-chain approval)
  - so features land on `main` only by pull request, when ready to ship
- `base`: merged into `main` (#6); no longer used
- `feature/<name>`: one feature set each, branched from `main`
  - merge `main` into it from time to time; never merge one feature branch into another
  - a pull request into `main` runs the tests without deploying
- `staging`: the integration branch, and what the staging office runs
  - every feature branch in progress is merged into `staging`; a push to `staging` redeploys the staging office (staging.yml)
  - so the staging office always runs all current features together, and one feature's deploy never replaces another's
  - merge a feature branch into `staging` again after each change to it; don't run the staging workflow on a single feature branch
  - nothing flows from `staging` into `main` or into feature branches; features reach `main` by their own pull requests
  - a push cancels a staging deploy still in progress, so check the Actions tab first

## Adding a toolset
A toolset is one feature's tools for the manager. The manager loop, the log format and the other toolsets stay untouched.
- Package `internal/toolsets/<name>`, implementing `tools.Toolset` (internal/tools)
  - `init()` calls `tools.Register("<name>", New)`
  - `New` reads its own settings through the `tools.Env` it is given, prefixed with the toolset's name (`PRINTIFY_API_KEY`), and returns `nil, "<why>"` when they are absent, so the toolset is off by default
  - `Notes()` is the toolset's rules for the manager, appended to the brief under its name
- One file `cmd/director-office/toolset_<name>.go` that imports the package
- Tests in the package, with the outside service faked by `httptest`
- Docs in `docs/toolsets/<name>.md`, not the README
- Secrets, if any, as one block under `# toolset: <name>`, in name order, in each of:
  - `deploy/docker-compose.yml`
  - `.github/workflows/staging.yml` (the step's env and the `staging.env` block)
  - these are the only shared lines a toolset edits; each planned toolset already has its labeled slot, so branches add lines in different places and merge cleanly
  - a new toolset adds its slot label in base first (or in `main` once base is merged), then fills it on its branch

## Rules every toolset follows
- Off until its settings are set; nothing changes behaviour for the toolsets already on
- Test or sandbox hosts only, refused in code otherwise, until switching to the real service is its own reviewed change
- Limits in code, not only in the notes: per-call caps on money, items created, messages sent
- Anything that changes something outside passes `Call.IdempotencyKey` along, so a retried call cannot happen twice
- Customer details are wrapped in `tools.Private`: both the model and the public log see only commitments
- Tool names are unique across toolsets; `tools.Build` refuses duplicates at startup
- A call's `Operation` is `read` unless it changes something; then a verb from the log's vocabulary (`entry.Vocab`: `create`, `update`, `publish`, `transfer`, `share` and so on). `tools.Build` refuses any other at startup, since the office would refuse to log it

## Feature sets
- `feature/records`: two layers of company records
  - a complete private record (encrypted, available to the state on request) and the public log derived from it
  - the only branch that changes the office core (internal/office, internal/entry, internal/store, the mirror)
  - toolsets need no change: whatever they mark `tools.Private` moves into the private record
- `feature/design`: designs from an image model, stored by the office and referenced by id
- `feature/printify`: print on demand through Printify's API, products unpublished until allowed
- `feature/certificate`: a digital certificate product, sold by the office for testnet USDC and issued as a signed log entry
  - adds the shop (internal/office/shop.go, /shop routes) and the order-scoped private record, so it touches the office core in new files only
- `feature/browser`: a hosted browser (Cloudflare Browser Run), read only first, then handoff to Word for steps that need a person
- `feature/computer`: a Linux shell for the manager (Cloudflare Sandbox in Coeternal Core, `ops/manager-computer`)
  - every step reports workspace hashes, changed paths, leftover processes and outgoing requests
  - the sandbox holds no credentials; its egress proxy adds the Manager's short-lived Cloudflare token
  - adds `tools.UsesLog` exactly as `feature/certificate` does, so the two merge cleanly
- `feature/stripe`: card payments in USD through Stripe's hosted Checkout, Word as seller of record (docs/cards.md)
  - not a toolset: buyer-facing routes (cmd/director-office/cards.go) and the order entries (internal/office/cards.go), new files only, plus a `cards` block in the secret slots
- `feature/wallet-store`: printed products for testnet USDC from a buyer's wallet (docs/wallet-store.md)
  - extends the certificate shop: same orders, addresses, payment watcher and sweep; adds buyer-facing routes (cmd/director-office/wallet.go) and the toolset `storefront`
  - takes the place of `thin-store-demo`, `printify-confirm-staging` and `staging-wallet-printed-product`, which are not to be merged
- `feature/approvals`: how the office reads the Director's say over the manager (internal/approval)
  - per-action approvals: a Director decision of exactly "authorize" on a proposal, matched to the call's terms, used once
  - operating parameters: the Director's standing limits; the manager loop offers and runs only the tools they permit, and passes each its limits
  - shop limits: the manager sets the shops' price caps (toolset `limits`) within ceilings in the parameters; a shop with none set refuses to sell
  - adds `tools.LogReader` and `UsesLog`, identical to `feature/certificate`'s
  - with no parameters in force the manager can use no tool, so production needs a parameters decision right after this merges
  - `feature/printify-orders` carries an identical copy, since its product approvals use it; once this is in `main`, merging `main` into that branch is clean

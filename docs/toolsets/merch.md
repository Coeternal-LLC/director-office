# Print-on-demand drafts (StableMerch)

The manager can make unpaid t-shirt and mug drafts through [StableMerch](https://stablemerch.dev), which builds a real Printify product and a manual-approval order behind them. The paid step is not built: nothing here can spend money or start printing.

## Tools
- `merch_catalog`: products, sizes, colors, prices
- `merch_create_draft`: `product_slug`, `design`, optional `size`, `color`, `placement`
  - `design` is one of the company's own designs, built into the office (`internal/designs`); nothing else can be printed
  - the call's intent hash is the draft's `client_request_id`, so a retried call finds the same draft
- `merch_get_draft`, `merch_list_drafts`: status, preview images, price
- `merch_prepare_order`: `draft_id`, `ship_to: "test"`; makes the unpaid order
- `merch_retry_draft`: for a draft that failed in a retryable way
- `merch_cancel_draft`

## Sign-in
- StableMerch has no accounts: each request is signed in with x402 Sign-In-With-X (an EIP-4361 message, EIP-191 signature, in the `SIGN-IN-WITH-X` header)
- the office signs with an account it derives in the TEE (dstack domain `coeternal/company/merch-identity/v1`), named in the startup attestation; it holds no money
- `internal/stablemerch` is checked against viem and `@x402/extensions` 2.33.0 (`testdata/`)

## Addresses
- ship-to addresses never pass through the manager: it can only say `"test"`, and the toolset reads `MERCH_TEST_SHIP_TO` (a JSON destination) itself
- anything StableMerch echoes back of the address or buyer is withheld from the log; address errors keep only their code

## Settings
- `MERCH_STABLEMERCH=on` (staging only for now), `STABLEMERCH_BASE_URL`, `MERCH_TEST_SHIP_TO`, or the shared `TEST_SHIP_TO` in Printful's fields (staging secret `STAGING_TEST_SHIP_TO`)
- off without a TEE to derive the sign-in key in

# Certificate products and the shop

A digital certificate sold for testnet USDC and issued as a signed company log entry. Nothing printed or shipped. The first product the whole path runs on: Director authorization, manager action, payment, private record, public log.

## Path
- Director authorizes
  - `/decide` with `context.product_proposal`: `{"kind": "certificate", "parameters_seq", "expires_ms", "title", "description", "price_cents", "max_supply"}`
  - the question asks for `DECISION: authorize` or `DECISION: decline`
- Manager creates the product
  - include the current operating parameters decision sequence as `parameters_seq` and a future Unix millisecond deadline as `expires_ms`. A replacement edition ends this grant, even if its terms are identical.
  - tool `create_certificate_product` with `authorization_seq` (the Director's result) and the title, price and supply
  - refused in code unless that seq is a successful Director result deciding `authorize`, on a certificate proposal, with matching terms, not used before
  - the product id is `cert-` plus the start of the call's intent hash; the log is the catalog
  - `read_authorization` shows the manager the authorized terms, the Director's conditions, and the fixed notice the shop prints
  - `delist_certificate_product` takes a product off sale; open orders are still honored
- Buyer orders
  - `POST /shop/orders` `{"product_id", "inscription"}`; public, no account
  - the office derives a receiving address for the order inside the TEE (`HMAC(root, order id)`, root from dstack domain `coeternal/company/shop-pay/v1`)
  - the inscription goes to the private record; the log gets `{"withheld": "private", "commitment": <hmac>}`
  - the buyer gets a status token once; `GET /shop/orders/{id}?token=` returns the inscription
  - supply is reserved by open orders; at most `SHOP_MAX_OPEN_ORDERS` open at once
- Buyer pays
  - the price in USDC to the order's address on Base Sepolia, before `expires_at`
  - the office scans Transfer events (200 blocks per call, Base's cap), `SHOP_CONFIRMATIONS` deep
- Office issues the certificate
  - the order's result entry, signed like every entry: `output.certificate` (`coeternal.certificate/v1`) with serial, product, authorization seq, holder (first payer), each transfer, and the inscription commitment
  - unpaid orders expire into a failed result a minute after `expires_at`

## Sweeping into the treasury
- the treasury is an account the office derives in the TEE (dstack domain `coeternal/company/treasury/v1`), named in the startup attestation and `/identity`
- after a certificate is issued, the office moves the order's USDC to the treasury with EIP-3009 `transferWithAuthorization`
  - the order address signs the authorization; the treasury submits it and pays the gas, so order addresses never need ETH
  - one nonce per order (`keccak256("coeternal/shop/sweep/v1/" + order id)`), so a retry can never pay twice
  - the destination is always the treasury; logged as intent and result (`shop sweep`), naming the transaction
- off unless the token's on-chain `DOMAIN_SEPARATOR()` matches the one computed from `SHOP_TOKEN_NAME` and `SHOP_TOKEN_VERSION` (USDC, 2)
- the treasury needs a little ETH for gas; `/identity` shows `shop.treasury.note` when it is short
- at most three failed attempts per order before the office stops trying on its own

## Private record
- `go/internal/shop/private.go`: one AES-256-GCM file per order under `/data/private/orders`, key from dstack domain `coeternal/company/private-record/v1`
- commitments are HMACs under a second key from the same seed, so short texts cannot be guessed against the public log
- the order-scoped start of feature/records; that branch widens it to every withheld value and adds export

## Limits in code
- testnet only: `SHOP=testnet`, and the RPC must report chain 84532; anything else leaves the shop off
- price at most the shop limit `certificate_max_price_cents`, which the manager sets within the Director's operating parameters (docs/operating-parameters.md); with none set, no product can be created
- supply 1 to 100; inscription 1 to 280 characters
- every listing and certificate carries a fixed notice: sample, testnet only, no monetary value, no rights

## Not built yet
- spending from the treasury; a Safe in front of it with rotatable owners
- sweeping late payments to expired orders
- refunds, overpayment and late payment handling (late funds stay at the order address)
- a storefront page; the API is the checkout
- mirroring: staging's log is not mirrored; production runs the shop only once it is merged and SHOP is set there

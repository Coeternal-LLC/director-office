# Wallet store

Printed products sold for test USDC, paid from the buyer's crypto wallet. It runs beside the Stripe card store (docs/cards.md) and shares the certificate shop's orders, payment addresses, payment watcher and sweep (docs/toolsets/certificate.md).

Off by default. Base Sepolia and test USDC only: any other chain, or any value of `SHOP_WALLET` but `testnet`, is refused. Real money is its own reviewed change.

## Putting a product on sale
- The Director authorizes a `printify_product` proposal, and the manager makes it with `printify_create_product` (docs/toolsets/printify.md)
- The manager sets the shop limit `wallet_max_cost_cents` (docs/operating-parameters.md); with none set, nothing printed is sold
- The manager lists each variant with `list_print_product`: the approved title and price, and how many may be sold
  - no second approval; `unlist_print_product` takes it off, listing again puts it back
- `publish_storefront` writes the store's public page, when a bucket is set

## Closing and reopening
- A Director decision of exactly "authorize" on `{"kind": "wallet_store", "open": false, "reason": "..."}` stops new printed orders; the same with `"open": true` reopens the store
- The latest authorized decision is in force; with none, the store is open
- Orders already placed are still honored, and certificates are not affected
- The public page changes only when the manager publishes it again; checkout refuses at once

## An order
- `POST /shop/orders` with `{"product_id": "print-...", "ship_to": {"name", "email", "address1", "address2", "city", "state", "zip"}}`; United States only
- The office asks Printify what the item and its shipping cost, adds an allowance for tax, and refuses the order if the total is above the limit. All this is before payment
  - the shop is not locked while Printify answers; over all buyers, at most `SHOP_QUOTES_PER_MINUTE` orders a minute are priced, the rest get 429
- The order gets its own payment address and an hour to be paid (`SHOP_ORDER_TTL`)
- `GET /shop/orders/{id}` shows its state, never the address: `awaiting payment`, `expired`, `paid`, `on hold`, `needs a person`, `resolved`

## Paying
- `GET /shop/checkout?product=<id>` is a page that does all of this in a browser with a wallet
- `POST /shop/orders/{id}/payment` follows x402 version 2 and works for certificate orders too
  - with no signature: 402, with what to sign in `PAYMENT-REQUIRED`
  - with `PAYMENT-SIGNATURE`: 202 once submitted, 200 once its block is `SHOP_CONFIRMATIONS` deep, 402 again with the reason if it cannot be used, 410 if the order is closed
  - the buyer signs one transfer (EIP-3009) and needs no ETH; smart contract wallets, whose signatures differ, must send the USDC themselves
  - over all buyers, at most `SHOP_PAYMENTS_PER_MINUTE` signed payments a minute are looked up on the chain, the rest get 429. Asking how a submitted payment is doing does not count
- Sending the exact amount to the order's address works as well
- The checkout account submits signed payments and pays their gas. It is derived in the TEE and attested at startup, apart from the treasury. `/identity` shows its address, balance, and how much test ETH it needs
  - the signed transaction is logged before it is sent; after a lost answer, a restart or a dropped block, the same one is sent again, so nobody pays twice
  - when the network's base fee has risen past what that transaction offers, the same payment is signed, logged and sent again at a higher fee, so that it does not hold up the ones after it. Both have the same transaction number, so the chain takes only one
- Only the payment watcher marks an order paid. A printed order, or one with a submitted payment, does not expire while its address holds USDC the watcher has not counted yet; if that is less than the price, it waits ten more minutes at most, and then expires with the amount in its entry, as a refund owed

## Printing
- Each paid order gets one Printify order, created on hold. The office never sends it to production, since printing costs real money and the payment was test USDC; buyers are told so before they pay. A person can send one from Printify. Doing it here is a later reviewed change
- The office then reads the order back, and flags one that costs more than the limit it was sold under, has no cost yet, or is not on hold

## When something goes wrong
- A paid order is never dropped and never holds up the next one; a slow Printify or a busy checkout does not hold up the payment watcher
- One that cannot be printed, one Printify did not answer about, and one that expired with a part payment are logged with `needs`, and are listed in
  - `/identity` (`shop.wallet.needs_attention`); while the store or the whole shop is off, with every paid order that has no print order yet
  - the manager's `read_store`
  - every audit, as the check "paid store orders settled", until resolved
- An order paid more than its price is printed like any other, and the rest is listed as a refund owed. Amounts under a cent are only shown in the payment
- `resolve_store_order` records how it was settled: `retry` (the office places the print order once more), `refunded`, `fulfilled`, `other` or `reopen`
  - a paid order that has no print order yet can be settled too, and is then not printed
  - when a refund of an overpayment is owed, the first record settles only that, and the order goes on; a second one settles the order
  - an order already settled must be reopened before a retry, so that nobody gets a refund and the goods by mistake
  - before a retry, look in Printify for the order's external id, `coeternal-shop-<order id>`
- The office cannot send a refund yet: paid USDC goes to the treasury, whose key is only in the TEE

## In the log
- `shop order`: the product, its approval and listing, the cost worked out and the limit, the payment address; then paid, or expired
- `shop payment`: a payment the office submitted, with the signed transaction, then its result. One sent again at a higher fee has an entry of its own with `replaces_seq`, and the one the chain did not take gets a result with `mined_instead`
- `shop print order`: the Printify order, then its id, status and real cost, or what went wrong
- Buyers' names, emails and addresses are withheld: the log has a commitment, the office keeps the private record (encrypted), and the print order's encrypted private file has a copy. Printify gets the name and address, not the email
- Printify's error texts are never logged or shown, since they can repeat the address
- Buyers' wallet addresses are public, as for certificates

## Settings
- `SHOP_WALLET=testnet`, with `SHOP=testnet` and its settings (cmd/director-office/shop.go)
- `OFFICE_URL`: this office's https address
- `PRINTIFY_API_TOKEN`, `PRINTIFY_SHOP_ID`, and `PRINTIFY_MANUAL_APPROVAL=on`, set only once a person has set the Printify shop to manual order approval
- `SHOP_PRINT_TAX_PERCENT` (default 15, 0 to 30), `SHOP_QUOTES_PER_MINUTE` (default 10), `SHOP_PAYMENTS_PER_MINUTE` (default 60)
- Publishing, all or none: `STOREFRONT_ACCOUNT_ID`, `STOREFRONT_BUCKET`, `STOREFRONT_PUBLIC_URL`, `STOREFRONT_ACCESS_KEY_ID`, `STOREFRONT_SECRET_ACCESS_KEY` (a Cloudflare R2 token for that bucket only)
- Staging: variables `STAGING_SHOP_WALLET`, `STAGING_STOREFRONT_ACCOUNT_ID`, `STAGING_STOREFRONT_BUCKET`, `STAGING_STOREFRONT_PUBLIC_URL`; secrets `STAGING_STOREFRONT_ACCESS_KEY_ID`, `STAGING_STOREFRONT_SECRET_ACCESS_KEY`
- A wrong setting turns off the wallet store only, and `/identity` says why

## Later
- Refunds from the treasury, before any real money
- Who the seller is for wallet sales; none is recorded now
- Checks on what the manager spends at Cloudflare
- When to delete the private records of orders that were never paid

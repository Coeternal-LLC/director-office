# Card payments (Stripe)

Shirts paid for in US dollars through Stripe's hosted Checkout. Coeternal Word LLC is the seller of record and holds the Stripe account; the designs are licensed from Coeternal Spirit LLC. USDC sales by Spirit are separate and do not pass through here.

Sandbox only: `go/internal/stripe` refuses any key that is not a test key and any object Stripe returns in live mode. Switching to live is its own reviewed change.

## Flow
- The storefront posts `price_id` to `POST /cards/checkout`
  - only prices listed in `CARDS_PRICES` can be bought; the price is read from Stripe and must be active, one-time, USD, and at most the shop limit `card_max_price_cents`, which the manager sets within the Director's operating parameters (docs/operating-parameters.md); with none set, the shop sells nothing
  - the office writes the order's intent entry, then opens a Checkout Session with that entry's hash as the idempotency key, then writes the completion (the session id, or why not)
  - the buyer's browser is sent to Stripe with a 303
- Checkout collects a US shipping address and calculates tax with Stripe Tax (`automatic_tax`)
- Stripe calls `POST /cards/webhook`
  - the signature is checked on the raw body (`Stripe-Signature`, five minute tolerance)
  - the event only names the session: the office retrieves it fresh from Stripe and checks it against the log (order id on both `client_reference_id` and metadata, the session it opened, the subtotal it recorded)
  - a paid session gets one `card order paid` entry; duplicates and late events write nothing
  - an expired session, or a delayed payment that failed, gets one `card order closed` entry
  - the response is 503 when the order's own entries are not written yet, so Stripe retries
- Stripe returns the buyer to `CARDS_SUCCESS_URL` or `CARDS_CANCEL_URL` with `?order=<id>`; `GET /cards/return` is a plain page that can serve as both
  - the page says paid only once the webhook has recorded it

## In the log
- intent `card order` (operation `create`): order id, price, product, unit amount, expiry, seller of record
- result `card order` completing it: session id, or failure; `unknown` when Stripe did not answer twice in a row (the session may exist, and a payment on it is still recorded)
- result `card order paid` following it (operation `pay`, with `amount`): payment intent, subtotal, tax, shipping, total
  - the buyer's name, email, phone, billing and shipping address are withheld: the public entry carries a commitment, the opening goes to the entry's private file
  - `outcome: other` and a `problem` when the paid subtotal is not the one the log recorded; nothing is fulfilled then
- result `card order closed` following it (operation `cancel`)

## Printing (Printify)
- off unless `CARDS_PRINT=printify`, which also needs `PRINTIFY_API_TOKEN` and `PRINTIFY_MANUAL_APPROVAL=on`
  - new Printify shops send orders to production, and charge for them, after 24 hours on their own; `PRINTIFY_MANUAL_APPROVAL=on` says a person has set the shop to manual order approval
  - orders are created on hold and never sent to production here; that step stays with a person or a later reviewed change
- while printing is on, only listed prices whose Stripe metadata has `printify_product_id` and `printify_variant_id` can be bought (one price per size or color); the order's intent records both, so what is printed is what the log says was sold
- a paid order gets one print order, to the shipping address the buyer gave at checkout
  - intent `card print order` following the `card order paid` entry; the address is withheld into the private file
  - result completing it: the Printify order id (`external_id` is the order id), or why not
  - `unknown` when Printify did not answer: it is not retried, since Printify may have taken it; a person checks by external id
- paid orders that never got a print order (the office stopped in between) are placed at startup by `PrintPending`
- printing uses its own small client (go/internal/printorder), since the Printify toolset is not on main yet; once it is, this can move onto that client
- `Cards.OnPaid` is still called once per paid order, after printing

## Settings
- `CARDS=sandbox`; anything else but off is refused
- `STRIPE_SECRET_KEY`: a restricted test key (`rk_test_`) with write access to Checkout Sessions and read access to Prices only
- `STRIPE_WEBHOOK_SECRET`: the signing secret of the endpoint for `/cards/webhook`, subscribed to `checkout.session.completed`, `checkout.session.async_payment_succeeded`, `checkout.session.async_payment_failed`, `checkout.session.expired`
- `CARDS_PRICES`, `CARDS_SHIPPING_RATES`: comma-separated Stripe ids
- `CARDS_SUCCESS_URL`, `CARDS_CANCEL_URL`: https
- `CARDS_MAX_OPEN` (default 20), `CARDS_TTL` (default 1h, 30m to 24h)
- `CARDS_PRINT` (`printify` or off); staging variable `STAGING_CARDS_PRINT`
- staging: secrets `STAGING_STRIPE_SECRET_KEY`, `STAGING_STRIPE_WEBHOOK_SECRET`; variables `STAGING_CARDS_PRICES`, `STAGING_CARDS_SHIPPING_RATES`, `STAGING_CARDS_RETURN_URL`; on once the key is set
- the office's own secrets guard keeps both Stripe secrets out of entries and private files

## Stripe account (sandbox)
- head office and Stripe Tax settings: 922 E Capitol St NE, Washington DC; default tax behavior exclusive
- tax codes: `txcd_30011000` Clothing & Footwear for shirts, `txcd_92010001` Shipping for shipping rates
- before live: real tax registrations, the store's statement descriptor, and the AI-operation and USDC disclosures

# Printify (print-on-demand), short of payment

The manager can search Printify's catalog, upload the company's designs, make unpublished products (which come with mockup images), quote shipping, and place orders that wait on hold. Printify charges an order when it is sent to production; that step is not built.

## Tools
- `printify_search_catalog` (blueprints by title, brand, model), `printify_print_providers`, `printify_variants`
- `printify_read_authorization`: reads a Director decision that approves a product, its proposal, and whether it is still unused
- `printify_create_product`: a company design on chosen variants at a price; unpublished; returns mockups. Needs `authorization_seq` (see Approval). The design is uploaded once per office run, named with its SHA-256
- `printify_get_product`, `printify_delete_product`
- `printify_shipping_cost`: one item to the test address, in cents
- `printify_create_order`: one item to the test address; `external_id` is the call's intent hash prefix; no shipping emails
- `printify_get_order`, `printify_cancel_order` (unpaid orders)

## Approval
- each product needs a Director decision, checked by `go/internal/approval`, the office's shared approval check
- the request to the Director (`POST /decide`, or the decide workflow) puts the proposal in `context.proposal`:
  - `kind: "printify_product"`, `parameters_seq`, `expires_ms`, `title`, `description` (optional), `blueprint_id`, `print_provider_id`, `variant_ids`, `price_cents`, `design`, `position`
  - price at most the operating parameters' `max_price_cents` for `printify_create_product` (see docs/operating-parameters.md); design one of the company's
- only `DECISION: authorize` approves; a conditional yes, a decline or no DECISION line does not
- the manager's call repeats the proposal's terms exactly (variant ids in any order); any difference is refused before Printify is called
- bind the current operating parameters decision sequence in `parameters_seq` and a future Unix millisecond deadline in `expires_ms`. A new edition or expiration before creation blocks the product, including after a design upload.
- one approval makes one product. Any manager write citing it spends it unless the Office records an explicit pre-dispatch refusal. A missing result, an ambiguous failure or a timeout needs separate reconciliation.
- other Printify tools are not gated yet: product deletion, held orders (uncharged) and cancellation

## Before orders
- new Printify shops send orders to production, and charge for them, after 24 hours on their own
- so orders stay off until `PRINTIFY_MANUAL_APPROVAL=on`, set only after a person switches the shop to manual order approval

## Addresses
- the manager can only say `ship_to: "test"`; the toolset reads `TEST_SHIP_TO` itself (name, address1, address2, city, state_code, country_code, zip)
- `address_to` in Printify's answers is withheld from the log; the address's own words are removed from errors

## Settings
- `PRINTIFY_API_TOKEN` (staging secret `STAGING_PRINTIFY_API_TOKEN`), `PRINTIFY_SHOP_ID` (optional when the token sees one shop), `PRINTIFY_MANUAL_APPROVAL`, `TEST_SHIP_TO` (staging secret `STAGING_TEST_SHIP_TO`)

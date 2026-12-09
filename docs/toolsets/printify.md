# Printify (print-on-demand), short of payment

The manager can search Printify's catalog, upload the company's designs, make unpublished products (which come with mockup images), quote shipping, and place orders that wait on hold. Printify charges an order when it is sent to production; that step is not built.

## Tools
- `printify_search_catalog` (blueprints by title, brand, model), `printify_print_providers`, `printify_variants`
- `printify_create_product`: a company design on chosen variants at a price; unpublished; returns mockups. The design is uploaded once per office run, named with its SHA-256
- `printify_get_product`, `printify_delete_product`
- `printify_shipping_cost`: one item to the test address, in cents
- `printify_create_order`: one item to the test address; `external_id` is the call's intent hash prefix; no shipping emails
- `printify_get_order`, `printify_cancel_order` (unpaid orders)

## Before orders
- new Printify shops send orders to production, and charge for them, after 24 hours on their own
- so orders stay off until `PRINTIFY_MANUAL_APPROVAL=on`, set only after a person switches the shop to manual order approval

## Addresses
- the manager can only say `ship_to: "test"`; the toolset reads `TEST_SHIP_TO` itself (name, address1, address2, city, state_code, country_code, zip)
- `address_to` in Printify's answers is withheld from the log; the address's own words are removed from errors

## Settings
- `PRINTIFY_API_TOKEN` (staging secret `STAGING_PRINTIFY_API_TOKEN`), `PRINTIFY_SHOP_ID` (optional when the token sees one shop), `PRINTIFY_MANUAL_APPROVAL`, `TEST_SHIP_TO` (staging secret `STAGING_TEST_SHIP_TO`)

### Office confirmation

On Base Sepolia the named caller can POST an existing held order ID and an all-in USD ceiling (`order_id`, `max_total_cents`) to `/printify/decision`. The token-backed connector requires manual approval, an explicit shop ID and `PRINTIFY_CONFIRM_CURRENCY=USD` (the operator verifies the shop currency). The office reads the order for the proposal, then the Director can authorize it with a structured act. The manager's `printify_confirm_order` tool checks the recorded grant and rereads the order before recording confirmation. Only one unit of the exact product and variant is eligible. Item, shipping and tax must fit both the Director's ceiling and the 2,000-cent code ceiling. A second confirmation for that shop and order is refused. Confirmation is an office record; the vendor order stays on hold.

The staging workflow sets `PRINTIFY_CONFIRM_REHEARSAL=on`. This selects an isolated fixture transport with no outbound network or vendor credentials, in place of vendor operations. Dispatch the manager workflow on the rehearsal branch with action `printify-confirm` and office `staging`. The models review a simulated mug at 1,404 cents all-in against a 1,500-cent ceiling and exercise the unauthorized shirt and duplicate mug cases. A successful approval exercises the vendor-shaped send-to-production POST against the fixture, which returns HTTP 202. The token-backed connector never performs this write. The signed tool results identify the scope as `staging-fixtures`.

For a real held order on staging, use a USD shop with manual order approval and an existing on-hold order containing exactly one unit. Set the staging environment secret `STAGING_PRINTIFY_API_TOKEN` (orders.read) and variable `STAGING_PRINTIFY_SHOP_ID`. Dispatch the staging deployment with `printify_mode=held-read-only`, then the manager workflow with `action=printify-held`, `office=staging`, the API order ID, and the all-in ceiling in cents. This mode exposes only the office confirmation tool. It reads the order before authorization, before confirmation, and once more after the manager returns to verify the hold. The default deployment mode continues to use fixtures.

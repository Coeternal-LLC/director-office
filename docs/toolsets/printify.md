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

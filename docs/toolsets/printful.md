# Printful (print-on-demand), in drafts

The manager can browse Printful's catalog, render mockups, quote shipping and costs, and make draft orders. Printful neither charges nor produces a draft; confirming an order (which charges the account and starts production) is not built.

## Tools
- `printful_catalog`, `printful_product` (variants: sizes and colors; placements; techniques)
- `printful_mockup`: preview images of a company design on a product
- `printful_shipping_rates`, `printful_estimate`: to the test address
- `printful_create_draft_order`: one item to the test address; `external_id` is the call's intent hash prefix, so a retry cannot make a second order
- `printful_get_order`, `printful_delete_draft_order` (refuses anything not still a draft)

## Designs
- only the company's designs, built into the office (`internal/designs`), can be printed
- Printful fetches them by URL from the office's own route, `GET /designs/<name>.png`; its ETag and the tool output carry the file's SHA-256

## Addresses
- the manager can only say `ship_to: "test"`; the toolset reads `TEST_SHIP_TO` itself (a JSON recipient in Printful's fields: name, address1, address2, city, state_code, country_code, zip)
- recipients in Printful's answers are withheld from the log; the address's own words are removed from errors

## Settings
- `PRINTFUL_API_KEY` (staging secret `STAGING_PRINTFUL_API_KEY`), `PRINTFUL_STORE_ID` (optional when the token sees one store), `PRINTFUL_DESIGN_BASE_URL`, `TEST_SHIP_TO` (staging secret `STAGING_TEST_SHIP_TO`, shared with the merch toolset)

The manager can use `printful_stores` and `printful_select_store` before its first
catalog or draft-order call. A successful selection is recorded in the company
log and survives an office restart. If staging sets the optional repository
variable `STAGING_PRINTFUL_STORE_ID`, the manager can only select that store.

# Operating parameters

Standing limits the Director sets on the manager. The charter does not provide for them yet.

## Setting them
- a Director decision (`POST /decide`, or the decide workflow) with `context.proposal`:
  - `kind: "operating_parameters"`
  - `tools`: an object; each key is a manager tool the manager may use, its value that tool's limits (an object, possibly empty)
- only `DECISION: authorize` sets them; a decline or conditional answer changes nothing
- the latest authorized set is in force and replaces the earlier one entirely
  - an empty `tools` object permits nothing
  - a malformed set permits nothing; the office does not fall back to an older one
- read and checked by `internal/approval` (`InForce`), the same code that reads per-action approvals

## What the office does
- with none in force, nothing is permitted
- at the start of a task: offers the model only the permitted tools; the task intent names the parameters' seq (`input.operating_parameters`)
- at each tool call: checks the parameters in force again; refuses an unlisted tool; otherwise passes the tool its limits (`tools.Call.Limits`) and names the parameters' seq in the call's intent (`input.parameters_seq`)
- limits only narrow what code allows; checks in code still apply

## Limits read today
- `printify_create_product`: `max_price_cents` (required; the tool refuses without it)
- `set_shop_limit`: one ceiling per shop limit the manager may set, by name (see Shop limits)

## Shop limits
- figures the manager sets for the shops, with `set_shop_limit` (toolset `limits`, on with `LIMITS=on`)
  - `card_max_price_cents`: the most a card checkout charges for one item
  - `certificate_max_price_cents`: the most a certificate product may cost
- each value must be at or below the ceiling the operating parameters give `set_shop_limit` for that name; a name with no ceiling cannot be set
- the latest successful call is the value in force (`approval.ShopLimit`); each change is the tool call's own log entry
- a shop with no value set refuses to sell; there is no fallback in code

## Example
```json
{"kind": "operating_parameters", "tools": {
  "printify_search_catalog": {}, "printify_print_providers": {}, "printify_variants": {},
  "printify_read_authorization": {}, "printify_get_product": {},
  "printify_create_product": {"max_price_cents": 20000},
  "set_shop_limit": {"card_max_price_cents": 50000, "certificate_max_price_cents": 10000},
  "read_shop_limits": {}
}}
```

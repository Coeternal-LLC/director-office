# Operating parameters

Standing limits and choices the Director sets: what the manager may do, which models the manager and the auditor run on, and the limits on audits. The charter does not provide for them yet.

## Setting them
- a Director decision (`POST /decide`, or the decide workflow) with `context.proposal`:
  - `kind: "operating_parameters"`
  - `tools`: an object; each key is a manager tool the manager may use, its value that tool's limits (an object, possibly empty)
  - `manager` (optional): `model`, the manager model's id at the manager endpoint; `max_steps`, the most model calls one task may make (default 12)
  - `audit` (optional): `model`, the auditor model's id; `max_requested_per_day`, `max_requested_cost_usd_per_day`, `max_focus_chars` (limits on requested audits, none by default); `open_intent_minutes` (default 60)
- only `DECISION: authorize` sets them; a decline or conditional answer changes nothing
- the latest authorized set is in force and replaces the earlier one entirely
  - an empty `tools` object permits nothing
  - a malformed set permits nothing; the office does not fall back to an older one
  - an unknown `manager` or `audit` key, or a value of the wrong type, makes the set malformed
  - a set without `manager.model` stops the manager; one without `audit` leaves audits checks-only and unlimited
- read and checked by `go/internal/approval` (`InForce`), the same code that reads per-action approvals

## What the office does
- with none in force, nothing is permitted
- at the start of a task: offers the model only the permitted tools; the task intent names the parameters' seq (`input.operating_parameters`)
- at each tool call: checks the parameters in force again; refuses an unlisted tool; otherwise passes the tool its limits (`tools.Call.Limits`) and names the parameters' seq in the call's intent (`input.parameters_seq`)
- limits only narrow what code allows; checks in code still apply

## Models
- the office holds each endpoint and its key (`MANAGER_*`, `AUDITOR_*`); which model runs is not configuration
- a new manager model is a new manager: its id changes, so it starts with its own standing in board reviews

## Limits read today
- `printify_create_product`: `max_price_cents` (required; the tool refuses without it)
- `list_print_product`: `max_supply` (optional; the most of one listing that may be sold)
- `set_shop_limit`: one ceiling per shop limit the manager may set, by name (see Shop limits)

## Shop limits
- figures the manager sets for the shops, with `set_shop_limit` (toolset `limits`, on with `LIMITS=on`)
  - `card_max_price_cents`: the most a card checkout charges for one item
  - `certificate_max_price_cents`: the most a certificate product may cost
  - `wallet_max_cost_cents`: the most one printed order in the wallet store may cost the company: item, shipping and a tax allowance
- each value must be at or below the ceiling the operating parameters give `set_shop_limit` for that name; a name with no ceiling cannot be set
- the latest successful call is the value in force (`approval.ShopLimit`); each change is the tool call's own log entry
- a shop with no value set refuses to sell; there is no fallback in code

## Example
```json
{"kind": "operating_parameters",
 "manager": {"model": "google/gemini-4-carbon", "max_steps": 12},
 "audit": {"model": "openai/gpt-6.2-sol-20261117"},
 "tools": {
  "printify_search_catalog": {}, "printify_print_providers": {}, "printify_variants": {},
  "printify_read_authorization": {}, "printify_get_product": {},
  "printify_create_product": {"max_price_cents": 20000},
  "set_shop_limit": {"card_max_price_cents": 50000, "certificate_max_price_cents": 10000},
  "read_shop_limits": {}
}}
```

# Operating parameters

Standing limits the Director sets on the manager: charter 2.6 (draft, governing-documents PR 6).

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

## Example
```json
{"kind": "operating_parameters", "tools": {
  "printify_search_catalog": {}, "printify_print_providers": {}, "printify_variants": {},
  "printify_read_authorization": {}, "printify_get_product": {},
  "printify_create_product": {"max_price_cents": 20000}
}}
```

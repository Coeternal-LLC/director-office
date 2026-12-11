# Compliance calendar

The filings, taxes, fees and renewals Word, Creator and Spirit owe, kept by the manager in the company log. Nothing outside the office is called.

## Why in the log
- the calendar has to survive a change of manager, so it never lives in a manager's own memory
- every obligation cites where its duty and date come from, so the auditor and the Director can check it
- the record job turns it into GitHub issues; the log stays the source of truth, and the issues can be rebuilt from it

## Tools
- `add_obligation` (create): `id`, `entity` (`word`, `creator`, `spirit`), `title`, `due` (YYYY-MM-DD), `repeat` (`none`, `monthly`, `quarterly`, `yearly`), `lead_days` (1 to 180, default 30), `owner` (`word` when a person must sign, pay or file; `manager` otherwise), `source`, `proof` (what counts as done), `notes`
- `update_obligation` (update): any of those but `id` and `entity`, or `retire: true`; always with a `reason`
  - a repeating obligation with proofs cannot have its `due` moved; retire it and add a new one
- `record_proof` (update): `id`, `due` of the open occurrence, `evidence`, `summary`
  - `seq:N`: a company log entry; the office checks it exists, did not fail, and is not itself a calendar entry
  - `record:operator/<name>#N`: an operator's entry in the public record; checked by the record job
  - `tx:0x...`: a Base transaction; checked on chain by the record job
  - nothing else is accepted, so a manager cannot mark an item done by saying so
- `list_obligations` (read): each obligation's next due date, days left, status (`upcoming`, `due soon`, `overdue`, `done`) and proofs

## In the log
The calendar is rebuilt on every call from the manager's successful results, in log order:
- `action` `manager tool: add_obligation` or `manager tool: update_obligation`: `output.result.obligation` is the whole obligation after the call; the latest one wins
- `action` `manager tool: record_proof`: `output.result.proof` is `{id, due, evidence, summary}`
- a repeating obligation's open occurrence is the earliest one, counting from `due`, without a proof

## Issues
`Coeternal-LLC/company-log` `compliance/` reads these entries from the record, together with the obligations Word seeded there, and keeps one issue per open occurrence:
- opened `lead_days` before the due date, labelled `compliance`, the entity and the owner
- labelled `overdue` once the date passes
- closed only when a proof's evidence checks out; an issue closed by hand without one is reopened

## Settings
`COMPLIANCE=on`. Staging turns it on; production has no manager yet.

## Not yet
- the Director's review packet does not list overdue obligations; until it does, the manager reports them in its task answers

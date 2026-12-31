# Manager calendar

The calendar tracks public reminders for Word, Creator and Spirit. Dates and sources are claims to review. The owner field is a reminder label. Nothing here assigns work, files a document, pays a fee, contacts a provider or changes a GitHub issue.

The toolset defaults to off. Local use requires `COMPLIANCE=on`, a signing Office, a configured manager and current Director operating parameters. Include an empty object for each permitted tool in the tools map. Unknown limits are refused. No deployment or staging setting enables this feature.

| Tool | What the manager can do |
| --- | --- |
| `add_obligation` | Supply id, entity, title, due, owner, source and proof criterion. Optional repeat, `lead_days` and notes. |
| `update_obligation` | Correct fields by ID with a reason. Entity and ID stay fixed. Retirement is unavailable. |
| `claim_evidence` | Cite the current due date, evidence and a public summary. The claim remains unverified. |
| `list_obligations` | Read manager reminders ordered by next due date with UTC status, claim count and latest claim. |

Go records the manager intent. Rust reads the exact arguments from the signed head, checks the task and current delegation, and rechecks the result under the journal writer lock. An intervening entry invalidates the preview, even an identical reissue of operating parameters. Inspect the journal before trying again.

A `seq:N` claim must identify an earlier successful non-calendar result. References of the form `record:operator/name#N` and `tx:0x` followed by 64 lowercase hex digits receive syntax checks only. A claim never closes an item or advances a recurring date. The earlier `record_proof` tool advanced the schedule on submission. This manager cannot call it. Offline replay still checks legacy proofs against matching prior log evidence. A history with a legacy closure or retirement needs review before using the manager tools.

Changing the date, recurrence, proof criterion, title or source moves prior claims to `earlier_claims`. Restoring old terms does not revive them. The offline view keeps the original occurrence, proof requirement and change history. A lead-time correction leaves claims current.

The manager view starts from an empty seed and covers only reminders recorded in this journal. Keep private details out of every field. Limits are 200 reminders, 16 distinct claims per reminder and 8 KiB of arguments per call. Use the `deadlines` command with an empty obligations array and a signed log to inspect the complete edit and claim history. The Office signature authenticates the supplied record. It cannot establish that the calendar is complete or that an outside duty was fulfilled.

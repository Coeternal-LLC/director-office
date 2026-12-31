# What the Director sees

Every Director call (`POST /decide`, board reviews) gets three things. All are recorded in the log.

## System prompt: `charter/CHARTER.md`
- the office protocol: how requests arrive, what `office_context` is, the tools, and the answer format (`DECISION:` first line; only an exact `authorize` approves)
- then the governing documents (Coeternal-LLC/governing-documents: charter and compliance policy) at one commit, prose only, without the Lean definitions
- rebuild with `python3 tools/charter_prompt.py <governing-documents checkout> > charter/CHARTER.md`; the protocol text lives in that script
- a change to `charter/` on `main` redeploys production, like code

## User message: `{request, office_context}`
- `request`: the question and context, as the asker wrote them
- `office_context`: built by the office's code (`officeContext` in go/internal/office/director.go), never by the asker
  - `now`; `office` (version, app id, compose hash)
  - `operating_parameters` in force (or why none are)
  - `shop_limits` and the seq that set each
  - `proposal`, when the request carries one (`context.proposal` or `context.product_proposal`):
    - `enforced_by_code`: the rules registered for its kind (`approval.RegisterKind`)
    - `earlier_decisions`: the last five Director decisions on that kind
    - for operating parameters: each named tool's description, operation and `limits_enforced_by_code` (from `tools.Spec.Limits`), tools named that do not exist, and the office's tools left out
  - `latest_audit`: the newest audit in brief (who asked, period, failed checks, overall verdict), or "none yet"
  - `recent_log`: the last 15 entries, in brief
- the intent's `input.office_context` is exactly what the model got

## Read tools
- standard function calling: each tool is its definition (name, description, JSON Schema for its input) and its code, side by side
- the office's own:
  - `read_log` (filtered list of entries in brief)
  - `read_entry` (one entry in full; model call records shortened)
  - `read_operating_parameters` (in force, and every decision on them)
  - `read_approvals` (decisions on one proposal kind, each with its proposal and the manager calls that cited it)
  - `read_shop_limits`
- audits (docs/auditor.md):
  - `list_audits`: the newest audits in brief with each one's cost, total audit spend over the last day and 30 days, and the audit settings in force
  - `read_audit`: one audit in full, its checks, the auditor's findings and its cost, by either seq
  - `request_audit`: run an audit now and get the findings, with an optional period (`from_seq`, `to_seq`), `checks` and a `focus` question for the auditor
    - the one Director tool that adds to the log: the audit's own entries, inside the decision; it changes nothing outside the office
    - logged with operation `run`; the auditor model and any limits are operating parameters (`audit`), not code
- every manager tool whose operation is `read`, with the same definition the manager sees; write tools are never offered
- outputs go through `tools.Withhold`: the Director sees what the public log shows, not private values
- each call is logged as an intent and result (`role: director`, `operation: read`, `action: director tool: <name>`, `input.decision_seq`), between the decision's intent and its result
- at most `DirectorMaxSteps` (8) model calls with tools; then one more without tools for the answer
- a backend that cannot call tools gets the office context and no tools

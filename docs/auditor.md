# Auditor

The third role, beside the Director and the manager. It checks that the record explains what
happened; it decides nothing.

## How an audit runs
- `POST /audit` by a named caller (`.github/workflows/audit.yml`; the outside scheduler can run it daily)
- a routine audit (empty body) reconciles every entry after the last routine audit, deterministically (`office.Reconcile`), so
  anyone can recompute the checks from the public log
  - **open intents**: started over an hour ago, no result recorded
  - **manager tool failures**: by tool; fails when more than a quarter failed
  - **workspace continuity**: the computer toolset's hash chain broke, or a step was interrupted;
    timeouts and killed leftovers listed alongside
  - **vendor records collected**: collection runs that failed, so the audit has a gap
  - **OpenRouter key usage explained**: the manager key's usage grew by more than the logged calls cost
  - **Cloudflare changes attributed**: changes in the Cloudflare audit log made by a token the log
    doesn't know (Manager session tokens come from the computer toolset's reports)
- the checks are the intent (role `auditor`, action `audit`); the auditor model's findings, ending
  `OVERALL: clean | concerns | serious`, are the result
- without `AUDITOR_API_KEY` and `AUDITOR_MODEL`, the result records the checks alone
- the next board review gets every audit since the last review as `auditor_findings`

## Requested audits
- `POST /audit` takes an optional JSON body; every field is optional
  - `from_seq`, `to_seq`: the period, inclusive (default: after the last routine audit, up to the latest entry)
  - `checks`: only these checks, by name (an unknown name is refused with the list)
  - `focus`: a question for the auditor, at most 1,000 characters, answered alongside the checks
- logged with `scope: requested` and the request in the intent's input; a requested audit does not move where the next routine audit starts
- the Director can request one from inside a decision (`request_audit`), at most 6 in 24 hours (`DirectorAuditsPerDay`), and read audits at any time (`read_audits`, `read_audit`); see docs/director.md once that branch lands
- `office.ListAudits` and `office.ReadAudit` give the brief list and one audit in full (checks and findings), by either seq

## Settings
- `AUDITOR_API_KEY` (secret; staging: `STAGING_AUDITOR_API_KEY`)
- `AUDITOR_MODEL`: no default in code; set in deploy/docker-compose.yml to `openai/gpt-6.2-sol-20261117`
  (GPT-6.2 Sol, pinned snapshot), a different family from the manager (Gemini) and the Director (Qwen)
- `AUDITOR_BASE_URL` (default OpenRouter), `AUDITOR_PARAMS` (default high reasoning effort, 8,000
  output tokens, providers that don't collect data)

## Not yet
- bank transfers against Increase records (the collector's summary has totals, not transfer ids)
- egress records in the Core archive against the steps that made them (needs the archive readable
  by the office)
- deployed Worker bundles against workspace hashes
- keeping or replacing the auditor: a Director act, after decision forms
- the Cloudflare collector still reads the personal account; point it at Coeternal Sites

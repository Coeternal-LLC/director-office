# Auditor

The third role, beside the Director and the manager. It checks that the record explains what
happened; it decides nothing.

## How an audit runs
- `POST /audit` by a named caller (`.github/workflows/audit.yml`; the outside scheduler can run it daily)
- the office reconciles every entry after the last audit, deterministically (`office.Reconcile`), so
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

## Settings
- `AUDITOR_API_KEY` (secret), `AUDITOR_MODEL` (no default: pick one from a different family than
  the manager), `AUDITOR_BASE_URL` (default OpenRouter), `AUDITOR_PARAMS`

## Not yet
- bank transfers against Increase records (the collector's summary has totals, not transfer ids)
- egress records in the Core archive against the steps that made them (needs the archive readable
  by the office)
- deployed Worker bundles against workspace hashes
- keeping or replacing the auditor: a Director act, after decision forms
- the Cloudflare collector still reads the personal account; point it at Coeternal Sites

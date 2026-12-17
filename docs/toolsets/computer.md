# Toolset: computer

A Linux shell for the manager: the manager-computer Worker in Coeternal Core ([ops/manager-computer](../../ops/manager-computer/README.md)).
The manager's loop stays in the office; the sandbox only runs what the office sends it, so every
command is logged before it runs and its report after.

## Tools
- `run_command` (`run`): a bash command in `/workspace`, up to `COMPUTER_STEP_TIMEOUT_S` (default 300)
- `write_file` (`update`): one text file, as a step of its own
- `read_file`, `list_files` (`read`): not steps; they change nothing

## What each step's result carries
- `workspace.before`, `workspace.after`, `workspace.continuity`, `changed`: the workspace hash chain
  - the toolset sends the hash it expects (the last logged `after`, recovered from the log on boot)
  - `continuity: false` means the workspace changed between logged steps
- `exit_code`, `timed_out`, `killed`: how it ended and what it left behind
- `stdout`, `stderr`: first 16 KiB each, with `bytes`, `sha256` and `archive_key` of the whole
- `egress`: requests made during the step, and how many were refused; each is in the archive
- `backup`: the workspace backup taken after the step, if it changed anything
- `cloudflare_changes`: the Cloudflare API calls the step made that can change something, as method and path; purchases and billing changes show here
- `cloudflare_token`: id and name of the session's Manager token, to match against the Sites audit log, and its `permissions`

Personal data in a command or its output, such as the email addresses in a `git log`, is redacted in the public entry. The manager still sees it, and the original goes in the entry's private file.

## What the manager may do
It publishes the company's sites itself and may spend on Cloudflare from the company account.
- **The list**: `ops/manager-computer/token-template.json`; the hosts it can reach are `EGRESS_ALLOW` in `wrangler.jsonc`
- **What it had at any step**: `cloudflare_token.permissions` in the log
- **What it did with it**: `cloudflare_changes` in the log, and the request records in the archive
- **To change it**: edit the template, redeploy manager-computer, then `POST /token/revoke` so the next request gets a new token
- **To turn the tools off or on**: the Director's operating parameters

## Settings
- `COMPUTER_URL`: the Worker's https address; off without it
- `COMPUTER_TOKEN` (secret): the Worker's `OFFICE_TOKEN`
- `COMPUTER_STEP_TIMEOUT_S`: default and cap per command, 1 to 900

## Not yet
- checks on what the manager spends on Cloudflare
- payments: card numbers held in Core, card forms filled by the harness (needs the browser toolset)
- the Director's `freeze_manager` act calling `POST /token/revoke` (needs decision forms)

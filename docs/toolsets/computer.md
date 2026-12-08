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
- `cloudflare_token`: id and name of the session's Manager token, to match against the Sites audit log

## Settings
- `COMPUTER_URL`: the Worker's https address; off without it
- `COMPUTER_TOKEN` (secret): the Worker's `OFFICE_TOKEN`
- `COMPUTER_STEP_TIMEOUT_S`: default and cap per command, 1 to 900

## Not yet
- payments: card numbers held in Core, card forms filled by the harness (needs the browser toolset)
- the Director's `freeze_manager` act calling `POST /token/revoke` (needs decision forms)

In the sandbox, `webfront init` creates an editable index.html in the working
directory. Use inline styles and scripts for this single-file site. Run
`webfront preview` and check localhost:8787 in the same shell step. With the
Sites dispatcher and a routed hostname provisioned, `webfront publish HOST`
uploads the page as a user Worker in the dispatcher's sites namespace. Supply
the manager's deployed sandbox URL in the repository variable STAGING_COMPUTER_URL.

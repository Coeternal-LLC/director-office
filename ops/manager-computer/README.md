# manager-computer

The Manager's Linux computer: a Cloudflare Sandbox (Container plus Durable Object) in Coeternal Core.
The office drives it through the `computer` toolset ([docs/toolsets/computer.md](../../docs/toolsets/computer.md));
the Manager never calls it directly and never holds a credential.

## What it guarantees
- **Every step reported.** `step.sh` runs each command in its own session with a time limit and reports
  - workspace hashes before and after, and the paths added, modified or deleted
  - continuity: a before-hash different from the one the office expects means something changed the
    workspace between logged steps
  - every process left running, killed and listed
- **Full output kept.** stdout and stderr go whole to the archive bucket (`outputs/`); the office gets
  the first 16 KiB of each, with size and SHA-256 of the whole
- **Every request recorded.** All HTTP and HTTPS from the sandbox passes the `Egress` entrypoint
  (TLS intercepted with a per-container CA). It allows `EGRESS_ALLOW` hosts, refuses the rest, and
  writes one record per request to `egress/`: method, host, path, query hash, status, body sizes
  and hashes. No headers, so no credentials
- **No secrets in the sandbox.** For `api.cloudflare.com` the proxy adds the Manager's token; the
  sandbox's own `CLOUDFLARE_API_TOKEN` is a placeholder. Token, member and role APIs are refused
- **Short-lived Manager tokens.** The broker mints one account-owned token on Coeternal Sites per
  session (`SESSION_TTL_MINUTES`, default 120) from `token-template.json`, and revokes the previous
  one. A replaced Manager gets no tasks, so no new token; `POST /token/revoke` ends one at once
- **Workspace backed up.** After every step that changed it, `/workspace` is saved to the archive
  (`workspace/`, DirectoryBackup) and restored on the next cold start
- **Idempotent steps.** The office's intent hash is the step key; a retry returns the stored result.
  A step interrupted mid-run is reported, never run again

Not covered: `node_modules`, `.wrangler`, `.cache`, `.npm` (rebuilt from lockfiles, which are covered),
and anyone with Core dashboard access acting on the container directly; the continuity check shows
the effect of the latter on the workspace at the next step.

## Deploying (Rachel, once)
1. In Coeternal Core: create the R2 bucket `coeternal-archive`; add bucket lock rules (for example
   `egress/`, `outputs/`, `events/` retained indefinitely)
2. In Coeternal Sites: create an account-owned token with **Account API Tokens Write** only
3. Here, with a Core token that can deploy Workers and Containers:
   ```
   npm ci
   npx wrangler deploy
   npx wrangler secret put OFFICE_TOKEN     # a long random string; the office holds it as COMPUTER_TOKEN
   npx wrangler secret put BROKER_TOKEN     # the Sites token from step 2
   ```
4. Put the Worker's URL in `COMPUTER_URL` (deploy/docker-compose.yml) and the same random string in the
   office's `COMPUTER_TOKEN` secret (`STAGING_COMPUTER_TOKEN` for staging)
5. Check `GET /status` with the office token

Workers Paid is needed for Containers. The image builds from `Dockerfile` (Docker needed for `wrangler deploy`).

## Changing it
`EGRESS_ALLOW`, `token-template.json` and the image are the Manager's limits: change them by pull request.
`npm run check` typechecks and runs the tests (`test/`), including `step.sh` outside a container.

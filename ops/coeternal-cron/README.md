# coeternal-cron

Cloudflare Worker that starts company-log's mirror, chain watcher and health check every 10 minutes.
GitHub's own `schedule` triggers fire only a few times a day for these repos.

- Deployed as `coeternal-cron` with cron `*/10 * * * *`; `worker.js` here is the deployed source
- Acts as the GitHub App `coeternal-cron` (App ID 6088555), owned by the Coeternal-LLC org and
  installed only on company-log (ledger is being folded into it, so it isn't granted), permission Actions: read and write only. Each run it
  swaps a short JWT for a one-hour installation token. It can start workflows; it cannot push code
  or read secrets. No personal GitHub token is involved
- Secret `GH_APP_PRIVATE_KEY`: the app's .pem as GitHub downloads it (PKCS#1 or PKCS#8 both work).
  Set it in the Cloudflare dashboard (Workers → coeternal-cron → Settings → Variables and
  Secrets), never in this repo
- Runs on Rachel's personal Cloudflare account for now; moving it to a company account means
  redeploying this file with the same cron, setting the secret there, and deleting the old copy
- Logs: Workers → coeternal-cron → Logs

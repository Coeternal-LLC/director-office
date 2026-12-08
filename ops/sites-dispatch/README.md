# sites-dispatch and sites-control

The Director's side of the company's websites. The Manager builds sites as user Workers in the
`sites` dispatch namespace of Coeternal Sites; these Workers decide what is served and record what
those sites send out.

## Workers
- **sites-dispatcher** (Sites, `wrangler.dispatcher.jsonc`): every request to a company zone
  - routes `shop.example.com` to the user Worker `shop--example--com` (a leading `www.` dropped);
    no routing table to edit, so none the Manager could rewrite
  - serves a maintenance page for a disabled site, or for every site during a freeze
  - reads the switches from sites-control every 30 seconds, and serves nothing if it can't
- **sites-outbound** (Sites, `wrangler.outbound.jsonc`): every `fetch()` a site makes
  - refuses hosts not on `EGRESS_ALLOW` (all allowed for now: record-only)
  - sends one record per request to sites-control: site, method, host, path, query hash, status,
    body sizes and hashes; no headers
  - not covered by Cloudflare: fetches from Durable Objects and mTLS bindings; `connect()` is off
- **sites-control** (Core, `../sites-control`): the switches and the archive
  - `GET /disabled` (public), `POST /disabled` (office token): `{site, disabled}` or `{all: true, disabled}`
  - `POST /egress` (sites-outbound's token): stored under `sites-egress/` in `coeternal-archive`

The Director's acts (`disable_site`, `enable_site`, `freeze_manager`) will reach `POST /disabled`
through the office once decision forms land.

## Deploying (Rachel, once)
1. Sites: subscribe to Workers for Platforms; create the dispatch namespaces `sites` and `staging`
2. Core: create a KV namespace for sites-control and put its id in `../sites-control/wrangler.jsonc`;
   deploy sites-control; set its secrets `OFFICE_TOKEN` and `SITES_LOG_TOKEN`
3. Put sites-control's URL in `CONTROL_URL` in both wrangler files here
4. Sites: `npm ci && npm run deploy`; set sites-outbound's secret `SITES_LOG_TOKEN`
5. For each company zone, add the route `*/*` to sites-dispatcher (the Manager can add routes for
   zones it creates)

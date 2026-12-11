# GitHub tokens from the office

The office holds the private key of one GitHub App and hands out short-lived tokens. Nothing else holds the key: not GitHub secrets, not a person's machine after setup.

## Limits, outermost first
- **The App's own permissions**, enforced by GitHub: everything but administration (code, pull requests, issues, workflows, actions, packages, checks, statuses, deployments, pages, discussions). Installed on the Coeternal-LLC repositories it should reach.
- **The code's ceiling** (`internal/ghapp.Ceiling`): the same list. Administration, secrets, environments, webhooks, custom properties, security events and every organization or member scope are refused before GitHub is asked, whatever the App was given.
- **Grants**, approved by the Director: one requester, some repositories, some permissions within the ceiling, until a date at most 180 days away, at most N tokens a day (N ≤ 100). Code checks a proposal against these limits before the Director sees it.
- **Tokens**: one hour each, inside one grant, for that grant's requester only. Each issue is an intent and result in the company log naming the requester, grant, repositories and permissions; the token itself is never written.

The Director can be persuaded to grant something unwise. The limits above bound what any grant can reach.

## Requesters
- callers (`TRIGGER_TOKENS_SHA256`): `rachel`, `claude`, and `astra` once added
- Actions jobs, by their OIDC identity (`GITHUB_OIDC_REQUESTERS`): `ship` is ship.yml on main in the production environment, asking with audience `coeternal-office`

## Routes
- `GET /github/grants`: the grants in force, the ceiling, the requesters
- `POST /github/grants` (caller): `{"requester","repositories","permissions","until","per_day","purpose"}`; the Director answers `DECISION: grant` or `deny`
- `POST /github/grants/revoke` (caller): `{"grant_seq","reason"}`; the Director answers `revoke` or `keep`
- `POST /github/token` (the grant's requester): `{"grant_seq"}`, optionally narrower `repositories` and `permissions`; returns the token and its expiry

## Setup
1. Create the App on Coeternal-LLC with the permissions above, no webhook; install it on the repositories it should reach
2. Put its client ID in `GITHUB_APP_CLIENT_ID` in deploy/docker-compose.yml (public). The App is `coeternal-office`, App ID 6163910, client ID Iv23liUIT93tgPaqvOZS
3. Generate a private key and set it as the CVM's encrypted secret `GITHUB_APP_PRIVATE_KEY` in Phala (PEM, or base64 of the PEM on one line); delete every other copy
4. Deploy; `/identity` shows `github.on`
5. Propose grants; the Director decides

## Open
- Recovery when a bad build stops the office from issuing the token that would deploy its fix: a person merges the pin by hand (Protect Main allows that)
- Where the charter's 72-hour publication rule waits, once it binds
- How finely the charter constrains the Director's grants

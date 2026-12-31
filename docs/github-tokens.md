# GitHub tokens from the office

The office holds the private key of one GitHub App and hands out short-lived tokens. The key went from GitHub to the office only: no person, GitHub secret or settings file has held it.

## How the office got its key
- The office serves `/github/app/setup`: a button that sends GitHub a manifest (the App's name, permissions, and the office's callback URL)
- An org owner approves the App on GitHub. GitHub sends the browser back to `/github/app/callback` with a one-time code
- The office trades the code with GitHub itself (`POST /app-manifests/{code}/conversions`). The answer holds the App's private key
- The office checks the App belongs to the organization and stays within the ceiling. It logs the creation with the key's fingerprint, never the key. It seals the key with AES-256-GCM under a key derived inside the TEE (`coeternal/github-app/seal/v1`), so only this app's TEE can open it, across restarts and upgrades
- A code works once. If anyone traded it before the office, the office's trade fails and the log says so
- The office takes one App only. A second one needs a deliberate change to its code or data

**What this proves, and what it doesn't.** The log shows the office received the App's key, and its fingerprint. GitHub's App settings page lists the fingerprint of every key the App has. If that page shows only the logged fingerprint, the only key in existence is the one the office holds. An org owner can still generate another key there at any time. That can't be prevented, but it shows on that page. Checking it is the auditor's job.

## Limits, outermost first
- **The App's own permissions**, enforced by GitHub: the ceiling below, set by the manifest
- **The code's ceiling** (`go/internal/ghapp.Ceiling`): read-only access on the Office repository. Other permitted repositories allow selected writes, with read-only Actions and metadata and no workflow permission. Never administration, secrets, environments, webhooks, custom properties, security events, or any organization or member scope
- **Grants**, approved by the Director. Each names one requester, some repositories, permissions within the ceiling, a date at most 180 days away, and at most N tokens a day (N ≤ 100). Code checks a proposal against these limits before the Director sees it
- **Tokens**: each lasts one hour, comes from one grant, and goes only to that grant's requester. Each issue is an intent and result in the company log, naming the requester, grant, repositories and permissions. The token itself is never written

The Director can be persuaded to grant something unwise. The limits above bound what any grant can reach.

## Requesters
- Callers (`TRIGGER_TOKENS_SHA256`): `rachel`, `claude`, and `astra` once added
- Actions jobs, by their OIDC identity (`GITHUB_OIDC_REQUESTERS`): `ship` is ship.yml on main in the production environment, asking with audience `coeternal-office`

## Routes
- `GET /github/app`: the App the office holds and its key fingerprint
- `GET /github/app/setup`: the button that creates it, used once
- `GET /github/grants`: the grants in force, the ceiling, the requesters
- `POST /github/grants` (caller): `{"requester","repositories","permissions","until","per_day","purpose"}`. The Director answers `DECISION: grant` or `deny`
- `POST /github/grants/revoke` (caller): `{"grant_seq","reason"}`. The Director answers `revoke` or `keep`
- `POST /github/token` (the grant's requester): `{"grant_seq"}`, optionally with narrower `repositories` and `permissions`. Returns the token and its expiry

## Setup
1. Deploy. `/identity` shows `github.why`: no App yet
2. Use an authenticated Office caller to retrieve `<office>/github/app/setup` while signed in to GitHub as an org owner. Never send the Office bearer to GitHub. Click the button and approve
3. On the page the office shows next, install the App on the repositories it should reach
4. Check that the App's settings page lists one key, with the fingerprint the office logged
5. Propose grants. The Director decides

Staging does the same through its own URL, as `coeternal-office-staging`. Install that App only on a sandbox repository: staging runs unreviewed branches.

## Open
- Recovery when a bad build stops the office from issuing the token that would deploy its own fix: a person merges the pin by hand (Protect Main allows that)
- Where the charter's 72-hour publication rule waits, once it binds
- How finely the charter constrains the Director's grants
- Checking the App's key list regularly (the auditor)

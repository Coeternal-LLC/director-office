# Independent Office outage check

`office-check watch REPO STATE POLICY_SHA256` evaluates one local checkout of an independent observer’s log. Run it on a separate host with a trusted clock. It makes no network call, accesses no Office key and sends no alert. The checker, mirror refresh, independent scheduling, notification and escalation need separate supervision.

Create an owner-only state directory outside the checkout. Supply a reviewed `jwks.json` containing the combined historical public signing keys needed for this observation stream. Obtain keys and the observation anchor through independent verification. Do not bootstrap trust from an unverified checkout. Pin the exact file bytes in `watch-policy.json` and obtain the policy file’s lowercase SHA-256 separately for the command. Use one state directory per observer and edition.

```json
{
  "observer": "mirror",
  "health_url": "https://office.example.test/health",
  "repository": "example/company-log",
  "workflow": ".github/workflows/mirror.yml",
  "ref": "refs/heads/main",
  "jwks_sha256": "<verified public key set digest>",
  "minimum_count": 100,
  "minimum_head": "<digest of observation 100>",
  "max_age_seconds": 900,
  "max_gap_seconds": 1200
}
```

The checker replays `observations/<observer>/*.jsonl` in filename and line order. The first line counts as one. The anchor digest covers the RFC 8785 observation object. [Shared verification](../go/internal/observe/observe.go) checks the GitHub issuer, RS256 signature, repository, workflow ref and exact `coeternal-observation:<digest>` audience. The checker also requires a continuous predecessor chain, increasing observation times, signed validity at observation, a bounded token lifetime, the expected health endpoint and a nondecreasing reported entry count. Historical tokens may now be expired. A pinned observation head is evidence about an observer’s history. It does not verify the Office’s own signed journal, authorize operations or prove every dependency is up.

Read JSON even on exit zero. `incident` signals an outage, a mirror failure or incomplete evidence. `state.feed` distinguishes current, stale, unavailable, invalid, counter regression, fork and truncation. `state.last_probe` preserves the last verified finding. Inspect `new_events` and the numbered `state.history` for gaps, short outages within a delivery batch and recovery. Retain results externally. The locked, atomically updated `watch-state.json` keeps the last accepted head and up to 256 transitions. Missing or inconsistent input cannot replace a prior good head. A repeated identical incident produces no duplicate transition. Nonzero exit means the checker itself needs attention, including bad local configuration, lock contention, clock rollback or storage failure. The input limit is 128 MiB per scan.

Keep an external copy of the accepted count and head. Re-anchor independently at that head or later for key rotation, a new policy or recovery after state loss. Whole-host rollback is outside this local check.

Proof **OW-01** is `go test -count=1 ./go/inspectcmd -run Watch`. It uses synthetic keys and observations for an outage, repeated check, delayed recovery, missing data, stale history, changed order, fork, wrong workflow or audience, timing and key substitution. No live monitor was installed.

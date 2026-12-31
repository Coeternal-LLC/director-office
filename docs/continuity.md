# Offline successor check · 10.1 and 9.2

Use `office-check successor STANDBY ACTIVE PROOF` with frozen, private evidence exports. The command reports an observation. It cannot start a process, grant access, consume a lease, release a hold, select a host or initiate a deployment. A second check of the same fresh packet is safe. No network, recovery identity or production credentials are needed for this step.

1. Obtain the current fence digest, distinct Creator and witness OpenSSH public keys and the SHA-256 of the independently approved canonical plan outside the exports. Set `OFFICE_CURRENT_FENCE`, `OFFICE_CREATOR_KEY`, `OFFICE_WITNESS_KEY` and `OFFICE_SUCCESSOR_PLAN` respectively. Never derive these pins from a candidate.
2. Retain separate `creator` and `spirit` subdirectories and their sibling `.standby` markers from [the encrypted transfer](../go/inspectcmd/continuity.go). Use the same names under ACTIVE for the isolated successor exports. Keep each company directory 0700, files 0600. Each export includes the exact predecessor log and private files, plus the [operations register](../go/inspectcmd/successor.go). Only ACTIVE's company log and its head may advance. Require exactly one new signed service identity per company. Any commerce log, key and head remain unchanged.
3. Supply PROOF as a private JSON file. [TestSuccessor](../go/inspectcmd/successor_test.go) builds two complete examples. Fields are case-sensitive. Creator and witness separately sign RFC 8785 canonical `Body` under SSHSIG namespace `coeternal-office-successor-v1`. The packet is `{Body,Creator,Witness}`. Digests are lowercase SHA-256, times are integer UTC Unix seconds. The witness observation lasts at most 180 seconds. The signed startup must be within the preceding 180 seconds.
4. Require `successor_verified:true`, the expected heads, `pending:"held"` and `execution:false`. For a release also require `deploy_observed:true` and the intended image, merge and run. Any error leaves both writers stopped pending independent investigation.

## Evidence boundary

* The approved plan binds the epoch, source, destination, fence, lease digest, image and compose file digests, service version and each company's manifest, charter, model, hybrid age recipient, measured app hash and signing key list hash. The verifier reconstructs each standby binding. It verifies both company chains and the keys/accounts binding in the dstack report data. It compares raw signing material across histories, successors and reviewers. Changes to immutable files, missing private permissions or changed snapshots at the second read fail the check.
* The retained register names its lowercase principal and predecessor head and sequence. It records revocation, checked grants, disabled launch and digests for charter, grants, assets, holds, obligations and adoption. Include each operations reservation without an independent receipt under `pending` with its exact ID, intent entry hash and status `held`. A successful adapter report alone cannot clear it. The verifier checks the signed record of a receipt. The receipt proofs and completeness of other outstanding duties remain with the reviewers.
* For a move without a new release set `Build:0`, `Merge:""` and `Deploy:null`. For 9.2 use the reviewed build run, merged commit from [the release action](../go/internal/records/release.go) and the independently observed ship job. The deployment projection must match the approved main-branch merge, workflow and repository and include a unique successful registration step and health check. The examiner must verify the complete run list, job identity, build provenance, exact recipe and runtime image before signing. A green build or accepted merge alone is insufficient.
* The signatures attest to independent quote reviews, model continuity, exclusive writer, lease, withdrawal and credential checks. This tool cannot authenticate a hardware quote, query GitHub, establish freshness of the external pins, enforce an external fence or recover hardware-bound secrets. Repeated reads assume immutable snapshots. Keep launch, production cutover, reissuing credentials and releasing work separately controlled.

## Local evidence

```sh
GOPROXY=off go test -race -count=1 -timeout 3m -run '^(TestOfflineStandby|TestSuccessor)' ./go/inspectcmd
GOPROXY=off go vet ./go/inspectcmd
```

The fixtures use disposable signers, encrypted local transfers and synthetic quotes. They cover two companies, both move and release, withdrawn or stale evidence, mismatched heads and release data, skipped health checks, altered exports, missing holds, public file permissions and reuse of an old key with another comment.

# Deploy

`docker-compose.yml` contains the intended production YAML. CI updates its image digest when a push to main changes the image's build inputs. Retain exact bytes including comments and final newlines. The dstack application envelope has its own compose hash.

## Confirming a release

After a single update the pinned Phala CLI reads the app with `cvms get --include-compose` and `cvms attestation`. The [updater](ci/update.sh) compares the exact submitted YAML against both the configured compose document and the online TCB's embedded `app_compose.docker_compose_file`. Staging uses its isolated caller map. The CLI may omit the resulting compose hash on some update paths. When present it must agree with the hash on the pinned app. CI records that hash separately from the submitted YAML's SHA-256.

The [health check](ci/health.sh) then requires the expected version and an error-free TEE identity reporting that app ID and compose hash. A compose-only release can have an unchanged image version. Missing readbacks, a stale document, missing app hash or inconsistent identity keep the rollout unconfirmed. Inspect the existing app and preserve evidence before any further action. Retry observation only. These checks rely on the provider and served identity. Independent verification of attestation, environment values, contract authority, signing keys and journal continuity remains necessary.

Run `bash deploy/ci/test.sh` with Bash, jq and shasum for the synthetic provider and service cases. The tests include a stale configuration behind a healthy version and do not contact Phala.

## Reproducing the image
This branch builds a static Go application, the Rust authority, Caddy, its license,
CA certificates and the charter on `scratch`. The two builders and Caddy release are
pinned. Go and Rust dependencies use `go.sum` and `rust/Cargo.lock`. Rebuild the
candidate image on Linux/amd64 with the most recent build input revision. The
checked-in compose file continues to identify the previously deployed release.

```
git checkout <commit>
rev=$(git log -1 --format=%H -- go.mod go.sum cmd go rust/Cargo.toml rust/Cargo.lock rust/src charter deploy/Dockerfile .dockerignore)
export SOURCE_DATE_EPOCH=$(git log -1 --format=%ct $rev)
docker buildx build --no-cache --provenance=false --sbom=false -f deploy/Dockerfile \
  --build-arg SERVICE_VERSION=$rev \
  --output type=oci,dest=image.tar,rewrite-timestamp=true .
mkdir image && tar -xf image.tar -C image && jq -r '.manifests[0].digest' image/index.json
```

Keep `SOURCE_DATE_EPOCH` exported. Buildx uses it for image metadata and passes
it to the Rust stage through the declared build argument. The `age` library
embeds translations with file creation and modification times. This argument
makes those values depend on the build revision instead of the time Cargo
extracted a dependency. The build log also shows the Rust executable digest.

CI builds twice from scratch and requires identical image digests. If publication
is enabled, the pushed image must also match.

## Previously recorded production target

Treat these as historical identifiers. Recheck the active instance, identity, compose and contract ownership independently before deployment.
- Phala workspace: coeternal-spirit
- Key provider: on-chain KMS on Base; app contract owned by the CI deploy key 0x4c79Fcd2a4fbdBcd72458A1CFAB9b9A3BD907DC2 (transferred from 0x3C001df9765d2B8e7a99053D11141b4207101c32 on 2026-12-04)
- Instance: tdx.small (1 vCPU, 2 GB), 40 GB disk, dstack OS 0.6.5, event log v1
- App contract (DstackApp, Base): 0x3e3b98d2063fe0568e0ad99763e49527023dac72, deployed 2026-12-02 16:01:37 ET, tx 0x14c5157f72853fcfaa40d55f860099d56982f0bb51a72605ada669d28786aead
- Allowlisted device: c4691f9c88f44e05cbc45521678e72b99fcd54fa35d302f13e8f9fa9727f33a6
- Use the [compose configuration](docker-compose.yml) to identify requested runtime inputs. The presence of a variable says nothing about its configured value or effective grant.

Changing anything in the compose file means a new compose hash, which the app contract owner must
approve on-chain before the CVM will get its keys.

The mirror pulls the public journal. It does not require an Office deploy key. Credentialed publication and controlled operations have their own authorization paths.

## Release controls

A pull request runs checks and two image builds. A merge that changes build inputs can trigger publication, an on-chain approval and a CVM update. Review the production environment, protected branches, permitted callers and the release plan before merging. The [updater](ci/update.sh) requires the expected already existing application, name, state and exact compose image. Lookup failure stops the job. A timeout needs investigation of the existing application before retry. Compare the served version, actual attestation, approved digest, retained journal and independently observed heads after release.

Run `bash deploy/ci/test.sh` and `bash ops/staging-power/test.sh` to exercise failure cases with disposable commands. These tests do not check real credentials, KMS, provider access or protected environment settings.

## Staging

[Staging](../.github/workflows/staging.yml) updates `director-office-staging` on a push to `staging`. Use the separate staging environment, provider credential `STAGING_PHALA_CLOUD_API_KEY`, caller `STAGING_CLAUDE_TRIGGER_TOKEN` and `STAGING_MODEL_API_KEY`. The updater replaces the production caller map and rejects reuse of a production caller. There is no production fallback. The optional Phala collection route uses `STAGING_PHALA_READ_API_KEY`. Other optional adapters likewise need their own restricted staging inputs. Leave them disabled if a sufficiently narrow grant is unavailable. Review which empty inputs will clear existing settings before applying a staging update.

Verify isolation of staging from production and rotate any previously shared credentials under separate approval. Staging uses a different KMS and separate history. Idle and wake jobs operate on the pinned staging application. A stopped CVM will not receive webhooks. Check downtime, missed work, chain continuity and the latest attestation after start.


### Optional rules evaluator

The default scratch release leaves signed operations unconfigured. Build the controlled variant on Linux/amd64 against a separately verified Office image. The L4 check in CI also verifies the release asset and runs the same executable before the paired Office tests. The controlled variant adds only the pinned interpreter, its runtime libraries and notices. Its digest needs its own approval.

```sh
ctx=$(mktemp -d)
tools/linux-l4.sh "$ctx"
docker buildx build --platform linux/amd64 --build-arg OFFICE_IMAGE="$VERIFIED_OFFICE_DIGEST_REF" -f deploy/evaluator.Dockerfile "$ctx"
```

Use `/usr/bin/l4` in the signed operations policy. Neither an arbitrary binary path nor an operator-selected hash can change the permitted build. The executable and libraries must reside on immutable storage.

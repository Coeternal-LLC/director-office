# Deploy

`docker-compose.yml` is byte-for-byte the compose file deployed to Phala (no comments, since
comments change the compose hash). The image is pinned by digest; CI updates the pin when a push
to main changes the image's build inputs.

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

CI builds every change twice from scratch and fails if the digests differ, and fails if the
pushed digest differs from the rebuilt one.

## Current deployment
- Phala workspace: coeternal-spirit
- Key provider: on-chain KMS on Base; app contract owned by the CI deploy key 0x4c79Fcd2a4fbdBcd72458A1CFAB9b9A3BD907DC2 (transferred from 0x3C001df9765d2B8e7a99053D11141b4207101c32 on 2026-12-04)
- Instance: tdx.small (1 vCPU, 2 GB), 40 GB disk, dstack OS 0.6.5, event log v1
- App contract (DstackApp, Base): 0x3e3b98d2063fe0568e0ad99763e49527023dac72, deployed 2026-12-02 16:01:37 ET, tx 0x14c5157f72853fcfaa40d55f860099d56982f0bb51a72605ada669d28786aead
- Allowlisted device: c4691f9c88f44e05cbc45521678e72b99fcd54fa35d302f13e8f9fa9727f33a6
- Secrets (encrypted to the CVM): MODEL_API_KEY; TRIGGER_TOKEN is listed but no longer read

Changing anything in the compose file means a new compose hash, which the app contract owner must
approve on-chain before the CVM will get its keys.

The office no longer pushes to GitHub, so it holds no deploy key; the company-log repo mirrors it
instead (see that repo's `.github/workflows/mirror.yml`).

## Staging
`.github/workflows/staging.yml` deploys any commit pushed to the `staging` branch to a second CVM,
`director-office-staging`, in a few minutes. It uses Phala's own KMS instead of the app contract,
so there is no on-chain approval: good for iterating, worthless as evidence. Its log is separate,
unmirrored and signed by different keys. Production deploys only from main, through the contract.
Staging anchors to Base Sepolia; fund its anchor address (see its `/identity`) from a Base Sepolia faucet.

Staging sleeps when idle, because it costs about $0.058/hour while running:
- `staging-idle.yml` checks hourly (GitHub often runs it late) and shuts staging down after 2 hours without a log entry that somebody caused
- `staging-wake.yml` starts it, in a few minutes; run it by hand before using staging in a browser
- `decide`, `manager`, `audit` and `collect` wake it themselves, and so does a push to `staging`
- asleep, its web addresses do not answer: the public chat, the testnet shop, card checkout and Stripe's sandbox webhook
- its log, keys and address survive; each start adds one attestation entry
- company-log's health check does not watch it; a failed `staging-idle` run is its down alert

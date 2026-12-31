# Offline Sites grant review

`grant-check TEMPLATE.json [--strict]` reviews the permission names and resource shapes of a draft Sites token template. It reads one UTF-8 regular file of at most 256 KiB. Use the placeholder account in the fixtures and keep actual tokens and account data out of templates. The command has no provider client, account lookup, credential generation, or operational authorization.

From the repository root, run the two synthetic examples and tests.

```sh
GOPROXY=off go run ./cmd/grant-check go/grantcheckcmd/testdata/zone-read.json --strict
GOPROXY=off go run ./cmd/grant-check go/grantcheckcmd/testdata/reserved.json
GOPROXY=off go test -race -count=1 ./go/grantcheckcmd ./cmd/grant-check
GOPROXY=off go vet ./go/grantcheckcmd ./cmd/grant-check
```

| Example | Expected recommendation | Meaning |
| --- | --- | --- |
| [Zone read](testdata/zone-read.json) | `needs_runtime_evidence` | Assignment, visibility and other controls still need independent evidence. |
| [Reserved permissions](testdata/reserved.json) | `withhold` | Service changes, domain custody and spending need separate review. |

The SHA-256 covers the original file bytes, including whitespace. Counts include repeated allow groups. Findings list each recognized permission once per rule. Unknown names and resource identifiers are withheld. Any unresolved allow scope, unclassified group or unevaluated deny policy yields `withhold`. A deny never silently cancels an allow. The reviewer does not resolve real provider policy semantics.

The command exits with 1 for invalid input or I/O failure. A completed review exits with 0 except when `--strict` sees `withhold`, which exits with 2. Use the built command directly when the calling script needs that exact exit status. No exit code grants permission.

The eleven `synthetic_project_checks` exercise fixed fictional examples independently of the template. They cover a limited release, narrower delegation, excessive delegation, other sites, indirect recovery access, Office deployment, budget and renewal boundaries, replacement and withdrawal. They establish nothing about active sessions, current assignments, service isolation, held costs, cached permissions, pending jobs or actual revocation. The adverse tests also cover expiry, overflow, malformed and duplicate fields, file bounds and redaction.

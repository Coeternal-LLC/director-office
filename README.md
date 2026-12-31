# Director Office

Director Office runs Coeternal’s Director and Manager, records their decisions and checks delegated operations. It is a dry-run service. A Go application handles requests, models and providers. One Rust process owns the signed journal and admission of controlled work.

## Review the system

Read the [architecture](docs/architecture.md) from the journal out to deployment. The [mobile checklist](docs/review.md) maps 79 capabilities to source, tests and limits. For a self-contained review with code, diffs and exportable notes, run `make review` in a full Git checkout and open `target/office-review.html`. It uses Python 3.9+ and a modern browser. No server or package install is needed.

- [Security findings](docs/security.md) and [performance measurements](docs/performance.md)
- [Operator protocol](docs/operations.md) and [compatibility routes](docs/service.md)
- [Managed workspaces](docs/workspace.md), [obligations](docs/obligations.md) and [commerce](docs/commerce.md)
- [Record verification](docs/record.md), [recovery](docs/continuity.md) and [deployment](deploy/README.md)

## Build and test

Use Go 1.25, Rust 1.100.1 and Make on Linux or macOS. Commands run from the repository root.

```sh
make build
make test
```

Keep `target/bin/director-office` and `target/bin/office-core` together. To run individual Go integration tests, export `OFFICE_CORE="$PWD/target/bin/office-core"`. Set `L4_BIN` before running the paired policy tests. The extended checks use the pinned L4 evaluator, Python 3 and stock Caddy 2.11.9.

```sh
export L4_BIN=/absolute/path/to/l4
export CADDY=/absolute/path/to/caddy
make check-l4
make check-gateway
OFFICE_CORE="$PWD/target/bin/office-core" go test -race -count=1 -timeout 30m ./...
```

The gateway tests start disposable local peers. A passing test does not commission a provider. Inspect the [configuration](go/internal/config/config.go), [Rust trust assumptions](rust/README.md) and [release checks](deploy/README.md) before operating a service.

## Repository layout

| Path | Responsibility |
|---|---|
| [cmd](cmd) | Stable entry points for the service and operator commands |
| [go/server](go/server) and [go/internal](go/internal) | Service assembly, protocols, model context, adapters and independent verification |
| [rust/src](rust/src) | Journal authority, replay, policy checks and supplier admission |
| [charter](charter) | Inputs delivered to the Director |
| [ops](ops) and [deploy](deploy) | Isolated worker, site controls, scheduling and release tooling |

The [migration index](docs/porting/README.md) accounts for the previous implementation and archived branches.

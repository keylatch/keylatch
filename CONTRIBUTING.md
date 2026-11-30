# Contributing to Keylatch

Thank you for your interest in contributing to Keylatch.

## Repository layout

| Path | What it holds |
|---|---|
| `cmd/` | Entry points: `keylatch` (CLI), `keylatchd` (desktop sidecar), `keylatch-relay`, `docker-credential-keylatch` |
| `internal/` | The Go implementation: gateway, proxy, backends, policy, approvals, crypto, audit and the CLI commands |
| `web/` | The product UI (React and Vite), shared by the desktop app and `keylatch ui` |
| `src-tauri/` | The desktop app (Tauri, Rust) |
| `docs/` | The documentation (Mintlify), including the CLI reference and the integration pages |
| `templates/` | Provider templates and their JSON schema |
| `schemas/` | JSON schemas for configuration and command output |
| `contrib/agent-guards/` | Hooks and guards for coding agents |
| `packaging/` | Homebrew, Scoop and release-manifest packaging |
| `installers/` | The `install.sh` script and its tests |
| `release-checks/` | Scripts the release workflow and CI run against built artifacts and docs |
| `scripts/` | Build and CI helper scripts |
| `services/` | Service units and configuration for running keylatch as a service |
| `tests/` | Integration, containment, end-to-end and harness tests |
| `examples/` | Runnable examples |
| `actions/` | GitHub Actions that wrap keylatch |
| `Formula/` | The Homebrew formula |

### The three install paths

| Path | Built from |
|---|---|
| Container and CLI | `Dockerfile`, `cmd/keylatch`, `internal/`, `web/` (embedded in the binary) |
| CLI only | `cmd/keylatch`, `internal/`, `web/` (embedded in the binary), `.goreleaser.yml`, `installers/`, `packaging/` |
| App | `src-tauri/`, `web/`, `cmd/keylatchd`, `internal/` |

## Prerequisites

- **Go** at the version in `go.mod` ([go.dev/doc/install](https://go.dev/doc/install)).
- **Bun 1.3 or newer** for `web/` ([bun.sh](https://bun.sh)).
- **Rust** (stable) and the [Tauri prerequisites](https://v2.tauri.app/start/prerequisites/) for your platform, only to work on the desktop app. The Debian and Ubuntu
  packages are listed in the `linux` job of `.github/workflows/desktop-installers.yml`.
- **cosign** for provider bundle signing ([docs.sigstore.dev](https://docs.sigstore.dev/cosign/overview/)).
- **yq** for YAML validation in release gates.

`mise.toml` pins the Go, Node and Bun versions the project is tested with.

## Local Setup

```bash
git clone https://github.com/keylatch/keylatch.git
cd keylatch
go mod download
```

For the web UI, run `bun install --cwd web` as well (see [Run one test](#run-one-test)).

## Running Tests

```bash
# All unit tests
go test ./...

# With race detection
go test -race ./...

# Vet all packages
go vet ./...

# Full pre-commit suite (build + lint + test + security scan)
make ci

# Canary leak tests
make test-canary
```

### Run one test

Run a single test while you work, then the wider suite before you open a pull
request.

| Area | Command |
|---|---|
| Go | `go test ./internal/cli -run '^TestDocsLinksResolve$' -count=1` |
| Web UI | `bun install --cwd web`, then `bun run --cwd web test src/components/RiskLabel.test.tsx` |
| Desktop app | `cargo test --manifest-path src-tauri/Cargo.toml --lib test_redact_sk_prefix` |

For Go, `-run` takes a regular expression; anchor it with `^` and `$` so it
matches one test. For the web UI, the path after `run test` is a file filter.
For the desktop app, the text after `--lib` is a substring of the test name.

## Documentation checks

Before a documentation pull request, run:

```bash
go test ./internal/cli -run '^TestDocsLinksResolve$|^TestDocsContract$' -count=1
bash release-checks/naming-scan.sh --docs
```

- `TestDocsLinksResolve` fails on a relative link to a file that does not exist.
- `TestDocsContract` fails on a `keylatch` command or flag in the docs that the command tree does not have.
- `naming-scan.sh --docs` fails when a document names an internal work label.

Use placeholders in examples, never a real credential. The `docs` workflow also
validates the Mintlify build when `docs/mint.json` changes.

## Running Coverage Locally

```bash
# Run the tests and check the floors the way CI does
make coverage

# Check the floors against an existing profile
bash release-checks/coverage-threshold.sh coverage.out

# Print the per-package table even when every floor is met
bash release-checks/coverage-threshold.sh --report coverage.out

# Open an interactive HTML coverage view in the browser
go tool cover -html=coverage.out
```

`release-checks/coverage-floors.txt` sets the floors: 85% for the whole module,
85% for security-critical packages (guard, agent detection, backends, gateway,
broker, approvals, policy, crypto, audit, vault) and 80% for every other
package. A new package gets the default floor; add tests rather than an
exemption. Exemptions are only for main packages and code that needs real
hardware, and each one names its reason. When a package's coverage rises, raise
its floor in the same change.

## Adding a Provider Template

Provider templates live in `templates/providers/`. Each template is a YAML file
validated against `templates/providers/schema.json` (JSON Schema draft-07).

1. Copy an existing template as a starting point.
2. Fill in all required fields: `provider`, `display_name`, `category`,
   `secret_fields`, `auth_flow`, `storage_path_tpl`, `trust_level`.
3. Validate your template:
   ```bash
   keylatch registry validate templates/providers/my-provider.yaml
   ```
4. Run the full provider template validation gate:
   ```bash
   bash release-checks/provider-template-validate.sh
   ```
5. Open a pull request. The CI pipeline runs validation automatically.

See [`docs/provider-templates.md`](docs/provider-templates.md) for field
descriptions and [`templates/providers/schema.json`](templates/providers/schema.json)
for the schema.

## Pre-commit Hooks

The hook scripts live in `.husky/` and run through
[Husky](https://typicode.github.io/husky/). Run `bun install` once at the
repository root: its `prepare` script installs Husky and commitlint and points
`core.hooksPath` at `.husky/`. CI runs the same checks on every pull request.

`make lint` runs `go vet` and golangci-lint at the version and with the config
CI uses (`.golangci.yml`, 10 minute timeout). `mise.toml` is the one source of
the version: the `Makefile` reads it, and `make tool-versions` fails when
`.github/workflows/ci.yml` pins a different one (`make tool-versions BUN=1`
also checks the bun pins). The first `make lint` builds golangci-lint from
source and needs network access; `mise install` gives you the prebuilt binary.

The `pre-commit` hook runs:
- `scripts/ci/check-no-home-dotfiles.sh`, which fails when a home-directory dotfile such as `.bashrc` is staged at the repository root
- `go vet ./...`
- a check that the `KEYLATCH_CANARY_` sentinel does not appear in production Go files
- provider template validation for staged files in `templates/providers/`

The `commit-msg` hook enforces the commit convention below via `commitlint`.

## Commit convention

Commit messages and pull request titles follow
[Conventional Commits](https://conventionalcommits.org/), for example
`docs(contributing): describe the repository layout`. The configuration is in
`commitlint.config.js`:

- Types: `feat`, `fix`, `docs`, `style`, `refactor`, `perf`, `test`, `chore`, `ci`, `revert`.
- A lower-case scope, a subject of at most 100 characters, and body lines of at most 200.
- Describe what the change does. The `naming` check fails commit subjects, pull request titles, code and docs that carry internal work labels such as numbered phases or rounds.

## Building the Desktop App

For installers and the app's behaviour, see [Desktop app](docs/desktop-app.md).
Maintainers who cut releases need [Release signing](docs/release-signing.md).

The Tauri desktop app requires `keylatchd` to be built and staged before the Tauri bundle step:

1. Build the sidecar: `go build -o src-tauri/binaries/keylatchd-aarch64-apple-darwin ./cmd/keylatchd` (adjust triple for your platform)
2. Build web assets: `cd web && bun run build`
3. Build the app: `cd src-tauri && cargo tauri build`

Or use goreleaser to build and stage automatically: `goreleaser release --snapshot --clean`

## Org-Scoped Registry

An organisation-scoped provider registry will allow teams to host
private provider templates. Contributing private templates back to the public
registry is encouraged via a separate template review process — details TBD.

## Code Style

- `gofmt` — all Go files must be formatted with `gofmt`.
- `go vet` — no vet warnings.
- No `any` types — use concrete types or `interface{}` with a comment.
- Canary values only in test and example files — never real credentials.

## Pull Request Process

1. Fork the repository and create a feature branch.
2. Write or update tests for any behaviour change.
3. Run `make ci` and confirm it passes.
4. Open a pull request against `main`. The title is a Conventional Commit; the
   template asks for tests, docs, a "Changelog" entry and a confirmation that no
   secrets are included.
5. At least one maintainer review is required before merge.

Issues suited to a first contribution carry the `good first issue` label.

### Required checks

`.github/branch-protection.json` lists the checks that must pass before a pull
request merges into `main`, including `coverage` (the floors above), `lint`,
`naming`, the three `go-test` jobs and `govulncheck`. The release workflow
reads the same list to refuse tags whose commit has not passed them.
Maintainers apply it with:

```bash
gh api -X PUT repos/keylatch/keylatch/branches/main/protection --input .github/branch-protection.json
```

## License

By contributing, you agree that your contributions will be licensed under the
[Apache-2.0 License](LICENSE).

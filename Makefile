# Keylatch Makefile

.PHONY: build test lint tool-versions product-language retired-names security-grep check test-e2e-op test-e2e-bw test-core-packages test-canary test-canary-meta test-containment test-hook test-security-suite test-prop test-bench test-ui test-team test-team-e2e ci coverage test-integration-examples docker-build govulncheck

## build: compile all packages
build:
	go build ./...

## test: run all unit tests (excludes e2e build tags)
test:
	go test -tags keylatch_testhooks ./...

# mise.toml is the one source of the golangci-lint version; `make tool-versions` checks CI against it.
GOLANGCI_LINT_VERSION ?= v$(shell sed -n 's/^golangci-lint[[:space:]]*=[[:space:]]*"\([^"]*\)".*/\1/p' mise.toml)

## tool-versions: fail when the CI workflows pin a different golangci-lint than mise.toml (BUN=1 adds the bun pins)
tool-versions:
	scripts/ci/check-tool-versions.sh --self-test
	scripts/ci/check-tool-versions.sh $(if $(BUN),--bun)

## lint: vet all packages and run golangci-lint with the CI version and config
lint:
	go vet ./...
	go run github.com/golangci/golangci-lint/v2/cmd/golangci-lint@$(GOLANGCI_LINT_VERSION) run --config=.golangci.yml --timeout=10m

## coverage: run the tests with the CI profile and check the coverage floors
coverage:
	go test -tags keylatch_testhooks -race -count=1 -coverprofile=coverage.out ./...
	bash release-checks/coverage-threshold.sh --report coverage.out

## security-grep: no session token format-string interpolation
security-grep:
	bash scripts/security-grep.sh

## check: full pre-commit check (build + test + lint + security-grep)
check: build lint test security-grep

## test-e2e-op: run 1Password E2E tests (requires KEYLATCH_E2E_OP=1 and op CLI)
test-e2e-op:
	KEYLATCH_E2E_OP=1 go test -v -tags=e2e_op ./cmd/keylatch/ -run TestE2E_OP

## test-e2e-bw: run disposable Vaultwarden collections and restore tests
test-e2e-bw:
	KEYLATCH_E2E_BW_REQUIRED=1 go test -race -count=1 -timeout 12m -tags=e2e ./tests/e2e/... -run '^Test(VaultwardenCollections|RestoreDrill)' -v

## test-core-packages: run core package tests with race detection
test-core-packages:
	go test -race -count=1 \
		./internal/registry/... \
		./internal/connections/... \
		./internal/validate/... \
		./internal/mcp/... \
		./internal/agentsnippet/... \
		./internal/agent/... \
		./cmd/keylatch/...

## test-canary: run canary leak-detection tests with race detection
test-canary:
	go test -race -count=1 -run TestCanary ./...

## test-containment: run the thin client inside a bubblewrap sandbox (skips when bwrap is unavailable)
test-containment:
	go test -tags containment -count=1 ./tests/containment/...

## test-canary-meta: run meta coverage check for canary AssertNoLeak usage
test-canary-meta:
	go test -tags meta -race -count=1 ./internal/canary/...

## test-hook: run the Go guard tests and the shell agent-guard hook tests (the last two run the guard without jq)
test-hook:
	go test -count=1 ./internal/guard/...
	bash contrib/agent-guards/claude-code/block-keylatch-exfiltration.test.sh --verbose
	bash contrib/agent-guards/harness-contract.test.sh
	bash contrib/agent-guards/deny-corpus.test.sh
	bash contrib/agent-guards/guard-edge.test.sh
	bash contrib/agent-guards/install-scripts.test.sh
	KEYLATCH_TEST_NO_JQ=1 bash contrib/agent-guards/harness-contract.test.sh
	KEYLATCH_TEST_NO_JQ=1 bash contrib/agent-guards/deny-corpus.test.sh

## test-security-suite: run the security regression tests (memory-heavy; CI runs it, not `make ci`)
test-security-suite:
	bash scripts/ci/security-suite.sh

## test-prop: run property-based tests in internal/vault
test-prop:
	go test -tags prop -race -count=1 ./internal/vault/...

## test-bench: run benchmarks for keychain, crypto, and audit packages
test-bench:
	go test -bench=. -benchmem ./internal/backend/keychain/... ./internal/crypto/... ./internal/audit/...

## test-ui: run browser UI tests (Go + web, requires bun)
test-ui:
	go test -race -count=1 \
		./internal/ui/... \
		./internal/cli/...
	cd web && bun run test

## build-web: build the SPA for embedding
build-web:
	bash scripts/sync-embedded-ui.sh

## test-team: run team governance tests with race detection
test-team:
	go test -race -count=1 \
		./internal/team/... \
		./internal/policy/... \
		./internal/gateway/... \
		./internal/grant/... \
		./internal/ui/api/... \
		./internal/cli/... \
		-v

## test-team-e2e: run team E2E multi-member tests
test-team-e2e:
	go test -race -count=1 \
		./cmd/keylatch/ \
		-run "TestTeamE2E|TestTwoPersonApprovalE2E|TestSharedSecretE2E|TestTeamNotConfiguredE2E|TestInviteBundle|TestOrgPolicy_Integration" \
		-v

## docker-build: build the local (source) Dockerfile image, stamping version metadata
## NOTE: does not run/push the image — see README for `docker run` usage.
docker-build:
	docker build \
		--build-arg VERSION=$$(git describe --tags --always --dirty 2>/dev/null || echo dev) \
		--build-arg COMMIT=$$(git rev-parse --short HEAD 2>/dev/null || echo unknown) \
		--build-arg BUILD_DATE=$$(date -u +%Y-%m-%dT%H:%M:%SZ) \
		-t keylatch:dev \
		.

## govulncheck: scan all packages for known Go vulnerabilities
govulncheck:
	go run golang.org/x/vuln/cmd/govulncheck@v1.8.0 ./...

## test-integration-examples: smoke-test all integration example scripts (syntax + dry-run)
test-integration-examples:
	@echo "==> Syntax-checking shell integration examples"
	@find docs/integrations/examples -name "*.sh" -exec bash -n {} \; && echo "  shell: OK"
	@echo "==> Syntax-checking Python integration examples"
	@find docs/integrations/examples -name "*.py" -exec python3 -m py_compile {} \; && echo "  python: OK"
	@echo "==> Syntax-checking JS integration examples"
	@find docs/integrations/examples -name "*.js" -exec node --check {} \; 2>/dev/null && echo "  js: OK" || echo "  js: (no .js examples found)"
	@echo "==> All integration example syntax checks passed"

## product-language: no unfinished-work markers or planning vocabulary in tracked files
product-language:
	scripts/ci/check-product-language.sh --self-test
	scripts/ci/check-product-language.sh --all

## retired-names: no retired runtime or tier names in tracked files
retired-names:
	scripts/ci/check-retired-names.sh --self-test
	scripts/ci/check-retired-names.sh

## ci: full CI pipeline (lint + product language + retired names + test + canary meta + hook)
ci: lint product-language retired-names test test-canary-meta test-hook

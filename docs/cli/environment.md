---
title: Environment Variables
---

# Keylatch Environment Variables

This document lists every `KEYLATCH_*` environment variable that Keylatch reads, its purpose, whether it is security-sensitive, and whether it is forwarded to child processes.

**Child-env policy**: No `KEYLATCH_*` variable is *inherited* by child processes — the parent env is never passed through as-is. A small, explicitly re-injected set is written into the child env per runtime mode: `KEYLATCH_GATEWAY_TOKEN` + `KEYLATCH_GATEWAY_URL` + `KEYLATCH_RUNTIME` in `gateway` mode. The other runtimes are served by keylatchd, which returns the child's environment with the session. See [Child-env policy summary](#child-env-policy-summary). This prevents an agent from learning the vault path or backend configuration by running `env | grep KEYLATCH`.

---

## Configuration Variables

These variables configure the Keylatch runtime. They are read by the CLI process and are **never** passed to child processes.

| Variable | Purpose | Security-sensitive | Child-env |
|----------|---------|-------------------|-----------|
| `KEYLATCH_MODE` | Override operating mode for process lifetime (`standard`, `canary`, `custom`). Takes precedence over config file value. | No | Never |
| `KEYLATCH_BACKEND` | Backend type (`file`, `op`, `bw`, …; see `keylatch setup vault`). Used only when `backend` is unset in `config.json`: config wins over this variable. | No | Never |
| `KEYLATCH_CONFIG` | Path to the main `config.json` file | No | Never |
| `KEYLATCH_CONFIG_DIR` | Override the configuration directory (`~/.keylatch/`) | No | Never |
| `KEYLATCH_DATA_DIR` | Override the vault data directory (`~/.keylatch/vault/`) | No | Never |
| `KEYLATCH_VAULT_PATH` | Override the file backend vault path | No | Never |
| `KEYLATCH_CUSTOM_SECRETS_PATH` | Override the custom-secret rules file (`~/.keylatch/custom-secrets.json`); holds hosts, paths and injection rules, never values | No | Never |
| `KEYLATCH_NAMESPACE` | Override the default namespace (`default`) | No | Never |
| `KEYLATCH_LOG_LEVEL` | Log verbosity (`debug`, `info`, `warn`, `error`) | No | Never |
| `KEYLATCH_CI_SESSION` | Path to the session record `keylatch setup ci` wrote. While set, `run`, `run --action` and the MCP server refuse connections outside the record and stop at its expiry. | No | Never |
| `KEYLATCH_CI_ID_TOKEN` | Default variable `keylatch setup ci --provider gitlab` reads the job's ID token from (`--token-env` names another). | Yes | Never |
| `KEYLATCH_EXPERIMENTAL` | Set to `1` to enable all experimental features, including the UI `/experimental` endpoint. Equivalent to setting `experimental_gated = true` in a custom-mode config. | No | Never |
| ~~`KEYLATCH_EXPERIMENTAL_BACKENDS`~~ | **Deprecated — ignored.** Previously gated the (now-removed) NordPass backend stub. | No | Never |

---

## Crypto / Keyring Variables

These variables configure cryptographic operations. They are **security-sensitive** — exposure of these paths may assist an attacker.

| Variable | Purpose | Security-sensitive | Child-env |
|----------|---------|-------------------|-----------|
| `KEYLATCH_AGE_IDENTITY` | Path to the age identity file for KEK derivation (age-env fallback) | Yes | Never |
| `KEYLATCH_KEYRING_DIR` | Override the keyring directory (`~/.keylatch/keyring/`) | Yes | Never |
| `KEYLATCH_KEYRING_PATH` | Override the keyring JSON path (`~/.keylatch/keyring.json`) | Yes | Never |
| `KEYLATCH_KEYRING_IDENTITY_PATH` | Override the age identity file path (`~/.keylatch/keyring/identity`) | Yes | Never |
| `KEYLATCH_GATEWAY_SIGNING_KEY` | Override path for the gateway signing key (the wrapped key is stored beside it with a `.enc` suffix) | Yes | Never |
| `KEYLATCH_IPC_KEY_FD` | File descriptor for passing the daemon IPC HMAC key between processes (Unix, pipe-based) | Yes | Never |
| `KEYLATCH_IPC_KEY` | Windows equivalent of `KEYLATCH_IPC_KEY_FD` — the daemon IPC HMAC key passed as a hex string (Windows cannot inherit a pipe FD the same way). Set by the Tauri desktop shell (`src-tauri/src/sidecar.rs`) when spawning `keylatchd`. **Note**: the Windows desktop shell is not shipped in the current release, so this path is compile-only today — no Go-side reader currently consumes it. | Yes | Never |
| `KEYLATCH_GRANT_ACCESSOR_KEY_PATH` | Path to the grant accessor HMAC key file | Yes | Never |
| `KEYLATCH_PKCS11_PIN` | **SECRET.** PKCS#11 module PIN, read only when a trust root's `PINSource` is configured as `env:KEYLATCH_PKCS11_PIN`. **Blocked inside LLM sessions** — `Open()` returns `ErrLLMSessionBlocked` before reading this var if `IsLLMSession()` is true (see `internal/trust/pkcs11/pkcs11.go`). Prefer `PINSource: "prompt"` or `"keychain"`. | Yes | Never |

---

## Audit Variables

| Variable | Purpose | Security-sensitive | Child-env |
|----------|---------|-------------------|-----------|
| `KEYLATCH_AUDIT_PATH` | Override the audit log directory | No | Never |
| `KEYLATCH_AUDIT_SALT_PATH` | Override the audit chain MAC salt file path | Yes | Never |
| `KEYLATCH_AUDIT_KEY_PATH` | Override the path of the KEK-wrapped secret the audit chain key is derived from (`audit-key.enc` beside the audit log) | Yes | Never |

---

## Gateway Variables

These variables configure the gateway server and are written by `keylatch gateway up`. They are **read by the CLI process** to locate the running gateway and are never passed to child processes as-is.

In gateway modes, the child process receives `KEYLATCH_GATEWAY_TOKEN` and `KEYLATCH_GATEWAY_URL` — **explicitly re-injected** by the gateway driver, never inherited from the parent env.

| Variable | Purpose | Security-sensitive | Child-env |
|----------|---------|-------------------|-----------|
| `KEYLATCH_GATEWAY_ADDR` | Gateway listen address override | No | Never |
| `KEYLATCH_GATEWAY_LISTEN` | Explicit non-loopback bind address for `keylatch gateway up` (e.g. `0.0.0.0:7878`), for Docker/container reachability. Opt-in only — an alternative to `--unsafe-bind-all` that lets the operator pick the exact advertised address. A non-loopback bind is refused unless callers are limited by `allow_source` or `KEYLATCH_GATEWAY_ALLOW_SOURCE` (or `allow_any_source` is set in the operator config). Precedence: `gateway.service.listen` in the operator config (`gateway apply`) > `KEYLATCH_GATEWAY_LISTEN` > default (`--unsafe-bind-all` → `0.0.0.0:<port>`, else `127.0.0.1:<port>`). Still refused (fail-closed) when an LLM session is detected — see `internal/gateway/bind_resolve.go`. | No | Never |
| `KEYLATCH_GATEWAY_ALLOW_SOURCE` | Comma-separated CIDRs callers of `keylatch gateway up` must come from (e.g. `172.30.0.0/24`), checked against the TCP peer address before authentication; `X-Forwarded-For` is never read; the one exception is a `GET` or `HEAD` for `/health` from the gateway's own address, such as a health check run inside the container. For a container configured through its environment, next to `KEYLATCH_GATEWAY_LISTEN`. Used only when the operator config has no `allow_source`; an invalid CIDR stops the gateway. | No | Never |
| `KEYLATCH_GATEWAY_CONFIG` | Gateway config file path | No | Never |
| `KEYLATCH_GATEWAY_DIR` | Gateway state directory | No | Never |
| `KEYLATCH_GATEWAY_LOG` | Gateway log file path | No | Never |
| `KEYLATCH_GATEWAY_PID` | Gateway PID file path | No | Never |
| `KEYLATCH_GATEWAY_RULES` | Gateway policy rules file path | No | Never |
| `KEYLATCH_GATEWAY_TOKENS` | Gateway token store path | No | Never |
| `KEYLATCH_GATEWAY_TOKEN` | **Child-env only** — session token for the gateway (re-injected, not inherited) | Yes | `gateway` mode only |
| `KEYLATCH_GATEWAY_URL` | **Child-env only** — gateway base URL (re-injected, not inherited) | No | `gateway` mode only |

### Control socket

`keylatchd serve` listens on a Unix socket only the current user can open. The `keylatch` client holds no key material: `status`, `list`, `doctor`, `describe`, `explain`, `call` and `run` are answered by the daemon when it is reachable, so they work by bare name inside an agent sandbox that hides Keylatch state and exposes only the socket. `get`, `export`, `backup` and `mint` are refused for agent and host callers.

| Variable | Purpose | Security-sensitive | Child-env |
|----------|---------|-------------------|-----------|
| `KEYLATCH_SOCKET` | Control socket path. Default: `$XDG_RUNTIME_DIR/keylatch/keylatchd.sock`, else `<tmp>/keylatch-<uid>/keylatchd.sock`. Naming one makes the client ignore the system broker | No | Never |
| `KEYLATCH_BROKER_SOCKET` | System broker socket. Default: `/run/keylatch/broker.sock`. The client uses it when it exists and `KEYLATCH_SOCKET` is unset | No | Never |
| `KEYLATCH_LOCAL` | `1` makes the client act on local state instead of asking the daemon. The daemon sets it for the verbs it runs for a caller; it never widens what a caller may do | No | Never |

---

## Backend Variables

These variables configure specific credential backends. They are read by the parent Keylatch process and are never inherited by child commands.

Several cloud/SaaS backends also accept **non-`KEYLATCH_*` aliases** — the
conventional env vars used by each provider's own SDK/CLI — via
`setIfEnv()` in `internal/backend/dispatch/dispatch.go`. Resolution order for
every settings field is: **config.json field → `KEYLATCH_*` var → alias var
→ backend-internal default.** The alias is only consulted if both the config
field and the `KEYLATCH_*` var are empty.

| Variable | Purpose | Security-sensitive | Child-env | Non-`KEYLATCH_*` alias |
|----------|---------|-------------------|-----------|--------------------------|
| `KEYLATCH_OP_BIN` | Override path to the `op` CLI binary | No | Never | — |
| `KEYLATCH_OP_VAULT` | 1Password vault name | No | Never | — |
| `KEYLATCH_OP_SERVICE_ACCOUNT_TOKEN_FILE` | File holding the 1Password service account token (a Docker secret); read for each `op` call, refused together with `OP_SERVICE_ACCOUNT_TOKEN` | Yes | Never | — |
| `KEYLATCH_BW_BIN` | Override path to the `bw` CLI binary | No | Never | — |
| `KEYLATCH_BW_SERVER` | Bitwarden/Vaultwarden server URL | No | Never | — |
| `KEYLATCH_BW_FOLDER` | Bitwarden folder filter | No | Never | — |
| `KEYLATCH_BW_COLLECTION` | Bitwarden collection filter | No | Never | — |
| `KEYLATCH_BW_CLIENTID_FILE` | File holding the Bitwarden API key `client_id`, for a headless login (set with the two below) | Yes | Never | — |
| `KEYLATCH_BW_CLIENTSECRET_FILE` | File holding the Bitwarden API key `client_secret`, for a headless login | Yes | Never | — |
| `KEYLATCH_BW_PASSWORD_FILE` | File holding the Bitwarden master password; `bw unlock` reads it with `--passwordfile`. The session stays in memory | Yes | Never | — |
| `KEYLATCH_BW_SESSION_DIR` | Directory for the sealed Bitwarden session and its expiry metadata (default: `<config dir>/sessions`) | Yes | Never | — |
| `KEYLATCH_TEST_GITHUB_API_URL` | GitHub API root for GitHub App requests; read only by the conformance test build (`mint_test_endpoint`), ignored by every other build | No | Never | — |
| `KEYLATCH_E2E_NO_OS_KEYRING` | Turns the OS keyring off; read only by the end-to-end test build (`keylatch_e2e`), ignored by every other build | No | Never | — |
| `KEYLATCH_TEST_OS_KEYSTORE` | Set to `1` to let `go test` reach the real OS keychain; without it, tests are refused access. Read only by test binaries; the `keylatch` binary ignores it | No | Never | — |
| `KEYLATCH_VAULT_ADDR` | HashiCorp Vault address | No | Never | `VAULT_ADDR` |
| `KEYLATCH_VAULT_TOKEN` | HashiCorp Vault token | Yes | Never | `VAULT_TOKEN` |
| `KEYLATCH_VAULT_ROLE_ID` | HashiCorp Vault AppRole role ID | No | Never | — |
| `KEYLATCH_VAULT_SECRET_ID` | HashiCorp Vault AppRole secret ID | Yes | Never | — |
| `KEYLATCH_VAULT_MOUNT` | HashiCorp Vault KV mount | No | Never | — |
| `KEYLATCH_VAULT_KV_VERSION` | HashiCorp Vault KV version (`1` or `2`) | No | Never | — |
| `KEYLATCH_VAULT_NAMESPACE` | HashiCorp Vault Enterprise namespace | No | Never | `VAULT_NAMESPACE` |
| `KEYLATCH_AWS_SM_REGION` | AWS Secrets Manager region | No | Never | `AWS_REGION`, then `AWS_DEFAULT_REGION` |
| `KEYLATCH_AWS_ACCESS_KEY_ID` | AWS access key ID for static credentials | Yes | Never | `AWS_ACCESS_KEY_ID` |
| `KEYLATCH_AWS_SECRET_ACCESS_KEY` | AWS secret access key for static credentials | Yes | Never | `AWS_SECRET_ACCESS_KEY` |
| `KEYLATCH_AWS_SM_FORCE_DELETE` | AWS Secrets Manager force-delete flag | No | Never | — |
| `KEYLATCH_AWS_SM_ENDPOINT` | AWS Secrets Manager endpoint override (VPC endpoint, emulator); `https` unless loopback. `AWS_ENDPOINT_URL` is ignored | No | Never | — |
| `KEYLATCH_GCP_PROJECT_ID` | GCP project ID for Secret Manager (read only by an experimental build) | No | Never | `GOOGLE_CLOUD_PROJECT`, then `GCLOUD_PROJECT` |
| `KEYLATCH_GCP_CREDENTIALS_JSON` | Path to a GCP service-account JSON file (read only by an experimental build) | Yes | Never | `GOOGLE_APPLICATION_CREDENTIALS` |
| `KEYLATCH_AZURE_KV_URL` | Azure Key Vault URL (read only by an experimental build) | No | Never | — |
| `KEYLATCH_AZURE_VAULT_URL` | Alias for `KEYLATCH_AZURE_KV_URL` (read only by an experimental build) | No | Never | — |
| `KEYLATCH_AZURE_TENANT_ID` | Azure tenant ID (read only by an experimental build) | No | Never | `AZURE_TENANT_ID` |
| `KEYLATCH_AZURE_CLIENT_ID` | Azure client ID (read only by an experimental build) | No | Never | `AZURE_CLIENT_ID` |
| `KEYLATCH_AZURE_CLIENT_SECRET` | Azure client secret (read only by an experimental build) | Yes | Never | `AZURE_CLIENT_SECRET` |
| `KEYLATCH_DOPPLER_TOKEN` | Doppler API/service token (read only by an experimental build) | Yes | Never | `DOPPLER_TOKEN` |
| `KEYLATCH_DOPPLER_PROJECT` | Doppler project name (read only by an experimental build) | No | Never | `DOPPLER_PROJECT` |
| `KEYLATCH_DOPPLER_CONFIG` | Doppler config name (read only by an experimental build) | No | Never | `DOPPLER_CONFIG` |
| `KEYLATCH_DOPPLER_BASE_URL` | Doppler API base URL override (read only by an experimental build) | No | Never | — |
| `KEYLATCH_INFISICAL_BASE_URL` | Infisical API base URL override (read only by an experimental build) | No | Never | `INFISICAL_API_URL` |
| `KEYLATCH_INFISICAL_CLIENT_ID` | Infisical Universal Auth client ID (read only by an experimental build) | No | Never | `INFISICAL_CLIENT_ID` |
| `KEYLATCH_INFISICAL_CLIENT_SECRET` | Infisical Universal Auth client secret (read only by an experimental build) | Yes | Never | `INFISICAL_CLIENT_SECRET` |
| `KEYLATCH_INFISICAL_WORKSPACE_ID` | Infisical workspace ID (read only by an experimental build) | No | Never | `INFISICAL_WORKSPACE_ID` |
| `KEYLATCH_INFISICAL_ENVIRONMENT` | Infisical environment name (read only by an experimental build) | No | Never | `INFISICAL_ENVIRONMENT` |
| `KEYLATCH_INFISICAL_SECRET_PATH` | Infisical secret path (read only by an experimental build) | No | Never | `INFISICAL_SECRET_PATH` |
| `KEYLATCH_OP_CONNECT_URL` | 1Password Connect server URL (read only by an experimental build) | No | Never | `OP_CONNECT_HOST` |
| `KEYLATCH_OP_CONNECT_TOKEN` | 1Password Connect bearer token (read only by an experimental build) | Yes | Never | `OP_CONNECT_TOKEN` |
| `KEYLATCH_OP_CONNECT_VAULT_ID` | 1Password Connect vault UUID (read only by an experimental build) | No | Never | `OP_CONNECT_VAULT_ID` |

---

## Actor / Session Variables

| Variable | Purpose | Security-sensitive | Child-env |
|----------|---------|-------------------|-----------|
| `KEYLATCH_ACTOR` | Actor identifier for audit events (HMAC'd before use) | No | Never |
| `KEYLATCH_ACTORS_PATH` | Path to the actors definition file | No | Never |
| `KEYLATCH_SESSIONS_PATH` | Path to the sessions store | No | Never |
| `KEYLATCH_DAEMON_STATE_PATH` | Override the path to `keylatchd`'s daemon-state JSON file (default `daemon-state.json` in the config dir), which stores lifecycle flags such as `first_launch_done`. Read/written by `paths.DaemonState()` and loaded in `cmd/keylatchd/main.go` to gate the first-launch notification. | No | Never |
| `KEYLATCH_SESSION_TICKET` | Session ticket `keylatch run --agent` passes to the harness it starts. Signed, valid for 12 hours, and bound to the launching process; a valid ticket marks every descendant as an agent session. An absent, forged or foreign ticket changes nothing. | Yes | Set by `keylatch run --agent` only |
| `KEYLATCH_AGENT_SESSION` | Set to `1` to mark a shell as an agent session by hand. | No | Never |

---

## Team / Policy Variables

| Variable | Purpose | Security-sensitive | Child-env |
|----------|---------|-------------------|-----------|
| `KEYLATCH_POLICY_PATH` | Override the policy YAML path | No | Never |
| `KEYLATCH_PROJECTS_PATH` | Path to the projects definition file | No | Never |
| `KEYLATCH_GRANTS_DIR` | Path to the grants directory | No | Never |
| `KEYLATCH_GRANTS_PATH` | Path to the grants JSON file | No | Never |
| `KEYLATCH_TEAM_DIR` | Team configuration directory | No | Never |
| `KEYLATCH_ORG_POLICY_DIR` | Org-level policy directory | No | Never |
| `KEYLATCH_APPROVALS_DIR` | Approval records directory | No | Never |

---

## Miscellaneous Variables

| Variable | Purpose | Security-sensitive | Child-env |
|----------|---------|-------------------|-----------|
| `KEYLATCH_UI_ADDR` | Override the UI server listen address | No | Never |
| `KEYLATCH_UI_LISTEN` | Explicit non-loopback bind address for `keylatch ui` (e.g. `0.0.0.0:7890`), for Docker/container reachability. Opt-in only, and a non-loopback value also needs `--insecure-listen` because the UI serves plain HTTP. An alternative to `--unsafe-bind-all` that lets the operator pick the exact advertised address. Precedence: `--listen` flag > `KEYLATCH_UI_LISTEN` > default (`--unsafe-bind-all` → `0.0.0.0:<port>`, else `127.0.0.1:<port>`). Still refused (fail-closed) when an LLM session is detected — see `internal/ui/bind_resolve.go`. | No | Never |

---

## Runtime Identification (child-env only)

The runtime mode identifier `KEYLATCH_RUNTIME` is **written to** the child env (never inherited). It always contains the string name of the current runtime mode.

| Variable | Value in child env | Notes |
|----------|-------------------|-------|
| `KEYLATCH_RUNTIME` | `gateway`, `placeholder`, `adapter`, `minted`, `contained` | Always present in child env in all runtime modes |

---

## Child-env policy summary

```
# Gateway mode (gateway):
#   Child receives: KEYLATCH_GATEWAY_TOKEN, KEYLATCH_GATEWAY_URL, KEYLATCH_RUNTIME,
#                   plus, when the template declares SDK routes, the SDK base URL
#                   variable and the provider key variables (set to the session token)
#   Stripped:       ALL other KEYLATCH_* vars
```

This is enforced by `runtime.FilterChildEnv` in the gateway driver; the placeholder, adapter and contained runtimes are served by keylatchd, which builds the child's environment from the session it returns.

## Test-only variables

Read only by a `keylatch` built with the `dockersmoke` tag for the Docker end-to-end test. A release build does not contain them and ignores them.

| Variable | Purpose | Security-sensitive | Child-env |
|----------|---------|--------------------|-----------|
| `KEYLATCH_SMOKE_PROJECT` | Name for every Docker resource `setup docker` makes, so the test removes only its own | No | Never |
| `KEYLATCH_SMOKE_IMAGE` | Keylatch image the test runs instead of the release image | No | Never |
| `KEYLATCH_SMOKE_PROBE_IMAGE` | Image that sends the test request | No | Never |
| `KEYLATCH_SMOKE_COMPOSE` | One more compose file the test adds to the recipe | No | Never |

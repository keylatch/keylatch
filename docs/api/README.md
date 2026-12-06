# keylatchd HTTP API

The `openapi.yaml` file in this directory documents the HTTP routes served by
`keylatch ui` and by the sidecar the desktop app starts. `keylatch ui` listens
on `127.0.0.1:7890` by default. The desktop app starts its sidecar on an
ephemeral loopback port.

## What this spec covers

| Path | Methods | Purpose |
|------|---------|---------|
| `/health` | GET | Liveness probe (no auth required) |
| `/v1/health` | GET | Liveness probe, versioned alias |
| `/v1/health/readiness` | GET | Readiness probe with per-check detail |
| `/v1/status` | GET | Session status and backend info |
| `/v1/connections` | GET | List stored credential connections (metadata only) |
| `/v1/backends` | GET | List registered backends and availability |
| `/v1/providers` | GET | List provider templates with connection status |
| `/v1/connect` | POST | Store a credential (CSRF required) |
| `/v1/agent/setup` | POST | Write agent profile config (CSRF required) |
| `/v1/approvals` | GET | List approval requests |
| `/v1/approvals/stream` | GET | SSE stream of approval requests |
| `/v1/approvals/{id}` | GET, POST | Get or decide a specific approval |
| `/v1/approvals/{id}/approve` | POST | Approve shorthand (no body required) |
| `/v1/approvals/{id}/deny` | POST | Deny shorthand (no body required) |
| `/metrics` | GET | Metrics (needs the session) |

## Stability

Every endpoint carries `x-stability: internal`. The API belongs to the keylatch
UI and the desktop app, and it can change in any release. Do not build
integrations on it; use the [CLI](../cli-reference.md).

## Host and Origin policy

Every route, including `/health`, answers `421` when the `Host` header is not
the server's own address: `127.0.0.1`, `localhost` or `[::1]` on the listen
port, plus the `--listen` host (any IP literal for a wildcard bind). A write
(anything but GET, HEAD, OPTIONS) with an `Origin` header must carry the same
origin as its `Host`, otherwise it gets `403`. Requests without `Origin`, such
as native clients, are not refused on that ground. `/metrics` needs the session.

## Authentication

- **Session cookie** (`KEYLATCH_SESSION`): required on all endpoints except
  `GET /health` and `GET /v1/health`.
- **CSRF token** (`X-Keylatch-CSRF`): required on all state-mutating `POST`
  endpoints. Obtain a token from `GET /api/csrf`.

Both are issued automatically by `keylatch ui` when the browser session is
established via the bootstrap URL.

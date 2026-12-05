# keylatchd HTTP API

The `openapi.yaml` file in this directory documents every HTTP route exposed by
the `keylatchd` sidecar process (bound to `127.0.0.1:7890` by default).

## What this spec covers

| Path | Methods | Purpose |
|------|---------|---------|
| `/health` | GET | Liveness probe (no auth required) |
| `/v1/health` | GET | Liveness probe — versioned alias |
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

## Stability warning

**Unstable: subject to change pre-1.0.**

All endpoints carry `x-stability: internal`. The API surface is internal to the
keylatchd process and the Keylatch browser UI. No backwards-compatibility
guarantees are made before the 1.0.0 release.

## Render locally

To render the spec as interactive HTML documentation using Redoc:

```bash
npx @redocly/cli preview-docs docs/api/openapi.yaml
```

This starts a local server (typically at `http://localhost:8080`) with full
request/response examples.

Alternatively, use the Swagger UI:

```bash
npx @stoplight/spectral-cli lint docs/api/openapi.yaml
```

## Linting

The spec is linted in CI using Spectral. To lint locally:

```bash
npx --yes @stoplight/spectral-cli lint docs/api/openapi.yaml
```

A zero-exit means the spec is valid OpenAPI 3.1 and passes all built-in rules.

## Host and Origin policy

Every route, including `/health`, answers `421` when the `Host` header is not
the server's own address: `127.0.0.1`, `localhost` or `[::1]` on the listen
port, plus the `--listen` host (any IP literal for a wildcard bind). A write
(anything but GET, HEAD, OPTIONS) with an `Origin` header must carry the same
origin as its `Host`, otherwise it gets `403`. Requests without `Origin`, such
as native clients, are not refused on that ground. `/metrics` needs the session.

## Authentication

- **Session cookie** (`kl_session`, HttpOnly) and **session proof**
  (`X-Keylatch-Proof` header): both required on every `/api` and `/v1`
  endpoint and on `/metrics`, except `GET /health`, `GET /v1/health`,
  `GET /v1/config/experimental` and `GET /api/csrf`. Browsers send loopback
  cookies to every port, so the cookie alone is refused with `401`.
- **CSRF token** (`X-CSRF-Token` header, matching the `kl_csrf` cookie):
  required on state-changing requests. Obtain a token from `GET /api/csrf`.

The bootstrap exchange sets both cookies and hands over the proof once: in the
page `GET /__bootstrap` returns, which stores it in the tab's
`sessionStorage`, or in the JSON body `{"proof": "..."}` of the desktop
`POST /__bootstrap`. The proof is never set as a cookie, put in a URL, or
returned by any other endpoint. A tab opened by hand has no proof; run
`keylatch ui` again to sign in.

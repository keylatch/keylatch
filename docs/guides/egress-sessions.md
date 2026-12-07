---
title: Give a job network access through an egress session
description: Run keylatch gateway egress serve for one job so it reaches an allowlist of hosts, gets a real credential only toward hosts a provider names, and ends at a lifetime and a request cap.
---

# Give a job network access through an egress session

A job (an agent in a VM, a build, a one-off script) often needs the network but should hold neither a credential nor an open internet connection. `keylatch gateway egress serve` runs one egress session for one job. The job connects to a unix socket and asks for hosts with `CONNECT`; the session decides for each connection:

| Host | What happens |
|---|---|
| Not on the allowlist | Refused with 403 `egress_denied`. |
| On the allowlist, bound to a credential by a provider | The session terminates TLS with its own CA, swaps the job's placeholder for the real credential and forwards the request ([placeholder runtime](../runtime-modes.md)). |
| On the allowlist, bound to nothing | An opaque tunnel: the session carries bytes and never reads them. |

There is one session per process and one process per job. The session lives until its TTL, until the supervisor closes it, or until a placeholder or decoy credential is sent where it must not go.

## Start a session

```bash
keylatch gateway egress serve \
  --policy /etc/keylatch/job.yaml \
  --listen unix:/run/keylatch/job.sock \
  --control unix:/run/keylatch/job-control.sock
```

The command runs in the foreground for a service manager to supervise. When both sockets are ready it prints one line:

```json
{"event":"ready","session":"4f1c...","expires_at":"2026-12-01T14:00:00Z"}
```

When the session ends it prints the final [stats document](#stats-document) on one line and exits 0, or 3 when the session was suspended. SIGINT and SIGTERM close the session cleanly.

Linux and macOS only. On Windows the command exits with an error. The session refuses to start without an audit log, so the account that runs it needs an audit key (`keylatch setup`, an OS keystore, or `KEYLATCH_AGE_IDENTITY` in a unit without a terminal).

## The policy file

YAML, or JSON. Unknown keys are an error.

```yaml
version: 1
ttl: 2h                  # 1m to 8h, default 2h; must cover the job's wall clock
max_substitutions: 2000  # requests that get a credential, all providers together; default 2000
allow:                   # host[:port]; the port defaults to 443
  - registry.npmjs.org
  - api.anthropic.com
credentials:
  - provider: anthropic
    fields:
      oauth_token: claude-oauth-token   # a file; a relative path resolves under $CREDENTIALS_DIRECTORY
```

- `allow` entries are exact hosts, or `*.suffix` for the labels below a suffix. A bare `*`, a wildcard over a public suffix such as `*.com`, and a public suffix itself are refused. A bare host means port 443; write `host:8443` for another port. Write internationalised names in their ASCII (`xn--`) form; a non-ASCII pattern never matches. There is no plain HTTP, no private-range allowance and no deny list.
- `credentials` names a provider with host bindings and, for each secret field, the file that holds the value. The field must have a slot in the provider's bindings and an environment variable the job reads the placeholder from. Two providers cannot bind the same host. A bound host must also be on `allow`; a policy that binds a host the allowlist does not name is refused when it loads.
- A credential file must be a regular file that group and others cannot read (mode 0600 or 0400). It is read again for every substituted request, so a rotated file takes effect without a restart, and no value is kept in memory between requests.
- `max_substitutions` counts requests that carry a real credential. When it is reached, further requests to credential hosts get 429 `placeholder_unavailable`; tunnels keep working, because the cap bounds credential use and not traffic. One cap covers every provider listed under `credentials`.

### Claude setup tokens

The Anthropic template has an opt-in `oauth_token` field for a Claude setup token. Its placeholder looks like a setup token (the `sk-ant-` family prefix with an `oat` kind marker, 108 characters) and the session sends the real token as `Authorization: Bearer`. A connection that only has `api_key` never receives an `oauth_token` placeholder.

## Sockets

- `--listen` carries the job's connections; `--control` carries the supervisor's requests. They must be different paths.
- Each socket is created with mode 0600 inside a private directory, and the parent directory must exist and not be writable by group or others. An existing path is replaced only if it is a socket nobody answers on.
- The listening socket is the session's only identity. There is no proxy token to hand to the job: whoever can open the socket is the job. If a VM monitor bridges the socket to the guest, it must run as the same user as `gateway egress serve`.
- A unix socket path is limited to 103 bytes. Keep the directory short.
- Put the control socket in a directory the job cannot reach, apart from the listen socket's. A VM monitor that bridges a vsock to a unix path connects to `<vsock base>_<port>`; never name the control socket like that, or the guest can reach it.
- The socket directory must be owned by the user that runs `gateway egress serve` and not writable by group or others. Do not loosen the 0600 mode when the monitor runs as another user; run the monitor as the same user instead.

## What the job needs

Ask the control socket for `session` once, then give the job the CA, the environment and a proxy address that reaches the listen socket (for example a vsock-to-unix bridge, or `socat` listening on a loopback port in the guest):

- `ca_pem`: the session CA certificate. The job must trust it for hosts listed in `intercept`.
- `env`: the placeholder variable (for example `CLAUDE_CODE_OAUTH_TOKEN`) and a decoy variable. Both are worthless outside this session.
- `intercept`: the hosts that get a credential. Every other allowed host is a tunnel and keeps its real certificate.

The job must use `CONNECT` through HTTPS_PROXY. Plain HTTP requests are refused with 403 `plain_http`.

## Control protocol

Newline-delimited JSON on the control socket: one request and one response per line, several per connection. A request is capped at 64 KiB. Every request may carry `"session": "<id>"`; a different id is refused with `session_mismatch`.

```json
{"method": "stats"}
```

A response is `{"ok": true, ...}` or `{"ok": false, "error": "<code>", "message": "..."}`. Error codes: `bad_request`, `unknown_method`, `session_mismatch`, `invalid_policy`, `closed`.

| Method | Parameters | Result |
|---|---|---|
| `session` | none | `session`, `opened_at`, `expires_at`, `ca_pem`, `env`, `intercept` |
| `policy` | none | `version`, `allow`, `intercept`, `ttl_seconds`, `max_substitutions`, `plain_http` (always false), `blocked_ranges` |
| `check` | `host` (`host[:port]`), `resolve` (bool) | `host`, `port`, `decision` (`intercept`, `tunnel` or `deny`), `reason`, `addresses`, `blocked` |
| `set_policy` | `allow` (the complete new list) | `version`, `added`, `removed`, `closed` |
| `stats` | none | the stats document |
| `close` | `reason` (kept in the stats) | the final stats document; the session then exits |

`set_policy` replaces the allowlist. It takes effect for every later connection, and at once for connections that are open: any tunnel or intercepted connection whose host is no longer allowed is closed, and `closed` says how many. Each change is recorded as an `egress.policy` audit event. `check` never connects; with `resolve` it also reports what the session's own lookup returned and which of those addresses are in a blocked range (private, loopback, link-local, metadata).

`keylatch gateway egress inspect` is a read-only client: it prints `stats` by default, `--policy` prints `policy`, and `--check host[:port] [--resolve]` prints `check`. Switching the policy and closing stay on the control socket, for the supervisor to speak JSON directly.

## Stats document

`stats`, `close` and the final line of `gateway egress serve` use one schema:

```json
{
  "schema": "keylatch.egress.session/v1",
  "session": "4f1c...",
  "state": "open",
  "opened_at": "2026-12-01T12:00:00Z",
  "expires_at": "2026-12-01T14:00:00Z",
  "policy_version": 2,
  "totals": {
    "connections": 9, "allowed": 7, "denied": 2, "intercepted": 3, "tunnels": 4,
    "requests": 11, "substitutions": 11, "max_substitutions": 2000, "cap_reached": false,
    "bytes_in": 48210, "bytes_out": 912033, "closed_by_policy": 1
  },
  "hosts": [
    {"host": "api.anthropic.com:443", "mode": "intercept", "connections": 3, "requests": 11,
     "substitutions": 11, "bytes_in": 20410, "bytes_out": 90312, "closed_by_policy": 0}
  ],
  "denied": [
    {"host": "evil.example.com", "reason": "not_allowed", "count": 2, "last_at": "2026-12-01T12:31:07Z"}
  ],
  "policy_changes": [
    {"at": "2026-12-01T12:20:00Z", "version": 2, "allow": ["registry.npmjs.org"], "closed": 1}
  ]
}
```

- `state` is `open`, `closed`, `expired` or `suspended`. A closed session also has `closed_at` and, when given, `close_reason`.
- Bytes are counted on the job's side of the connection: `bytes_in` is what the job sent, `bytes_out` what it received.
- Denial reasons include `not_allowed`, `ip_literal`, `blocked_range`, `plain_http`, `bad_host`, `bad_request` and `sni_mismatch`.
- `hosts` and `denied` hold at most 1024 entries each. Beyond that, counts still reach `totals` and the document sets `"truncated": true`.
- No placeholder, decoy or credential value appears in the document or in the audit log. Host names a job sends are shortened, cleaned of control characters and scrubbed of any placeholder or decoy before they are kept.

## Audit events

| Action | When |
|---|---|
| `egress.session` | `opened`, `cap_reached`, then `closed`, `expired` or `suspended`, each with the running totals |
| `egress.policy` | every `set_policy`, with `version`, `allow`, `added`, `removed` and `closed` |
| `egress.denied` | every refused destination, with host and reason |
| `placeholder.misuse`, `canary.tripped` | a placeholder or decoy seen where it must not be; the session is suspended |

## Run it under systemd

```ini
# /etc/systemd/system/keylatch-job@.service
[Unit]
Description=Keylatch egress session for %i

[Service]
User=keylatch-job
RuntimeDirectory=keylatch/%i
RuntimeDirectoryMode=0700
LoadCredentialEncrypted=claude-oauth-token:/etc/keylatch/credentials/%i/claude-oauth-token
Environment=KEYLATCH_AGE_IDENTITY=/etc/keylatch/audit-identity
ExecStart=/usr/local/bin/keylatch gateway egress serve \
  --policy /etc/keylatch/jobs/%i.yaml \
  --listen unix:/run/keylatch/%i/job.sock \
  --control unix:/run/keylatch/%i/control.sock
TimeoutStopSec=10
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
```

`LoadCredentialEncrypted=` decrypts the token into `$CREDENTIALS_DIRECTORY`, readable only by the service, which is why the policy can name it as the relative path `claude-oauth-token`. Stopping the unit sends SIGTERM and the session closes and prints its final stats.

## Routes a credential may use

A request that would carry the real credential must match the template's route lists: `allow_routes` (when set, the only routes allowed) and `deny_routes` (always refused). Entries are `METHOD /path`; `*` matches within one segment and a final `**` matches the rest. The path is matched after normalisation, ignoring the query, case and a trailing slash; a path with `.` or `..` segments, `//`, a backslash, `;`, or percent-encoding beyond the default is refused. A refusal is `403 route_not_allowed`, is audited as `egress.denied`, never reaches the provider and does not use a substitution. Requests that carry no placeholder are not affected.

The Anthropic template allows only the inference routes:

```yaml
allow_routes:
  - POST /v1/messages
  - POST /v1/messages/count_tokens
  - GET /v1/models
  - GET /v1/models/*
```

The Admin API (`/v1/organizations/**`), key routes and OAuth token routes are refused. To allow another route, add a `METHOD /path` entry to the template's `allow_routes` and run `keylatch gateway egress serve` again; the new entry applies to the next session.

## Credentials the job chooses

On a host that gets a credential, the session forwards a request only when it carries this session's placeholder in the bound position. A request with no placeholder is refused (`no_placeholder`). A request carrying a credential the job chose itself (for example an `x-api-key` the job made up) is refused (`guest_credential`), a header listed twice or two credential headers are refused (`multiple_credentials`), and a credential header the template knows beside a placeholder is dropped. Otherwise a job could upload data into an account of its own through a host that is allowed on purpose.

## Treat stats as data, and allowed hosts as open channels

- Host names in `stats` and in the audit log come from the job. They are shortened and cleaned, but a consumer must treat them as untrusted text, not as markup or commands.
- Every allowlisted host is a channel the job can send data through: an opaque tunnel is not inspected, and a bound host accepts whatever the real credential allows. Allow only what the job needs.
- After the denied table holds 1024 entries, new (host, reason) pairs are still audited from a separate budget of 256, and `totals.denied_untracked` counts the refusals that did not fit.

## Limits

- No plain HTTP, and no WebSocket or other upgraded connection through an intercepted host. A tunnel carries anything, because the session does not read it.
- No allow-everything entry, no deny list and no private-range allowance in a policy file.
- Redirects are never followed by the session, and a redirect target stays barred from substitution for 30 seconds.
- One session serves one job. The substitution cap and the TTL are per session; to give a job a longer life or a larger cap, set `ttl` and `max_substitutions` in its policy.

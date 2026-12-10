---
title: Gateway desired state (gateway apply)
description: Describe everything the gateway serves in one versioned file and apply it idempotently.
---

# Gateway desired state: `keylatch gateway apply`

`keylatch gateway apply -f FILE` reads one file that describes everything the gateway serves
and makes the operator config (`~/.config/keylatch/config.json`) match it exactly:

- the listen address and the sources callers may come from;
- the github-app connection behind `POST /mint/github`, and its mint policy (allowed
  repositories and owners, permission ceiling, callers, lifetime);
- the placeholder listeners for GitHub, each with its installations (one per GitHub account), their
  repositories and their permissions.

It prints what changes, writes the config atomically (mode 0600), and restarts
`keylatch-gateway.service` when the unit is installed, running, and something changed. Run it
again with the same file and it prints `gateway apply: no changes`, writes nothing and
restarts nothing.

```bash
keylatch gateway apply -f gateway.json --dry-run   # show the difference only
keylatch gateway apply -f gateway.json
keylatch gateway apply -f - < gateway.json         # from stdin
```

## Approval

A change to any setting the file manages needs a human at an interactive terminal to approve
it: the listen address, the sources callers may come from, the mint policy, the proxy
listeners, their installations, repositories and permissions, and `allow_private_host`. Only a
real difference counts, compared setting by setting against the current config, so a file that
is reordered or reformatted but means the same asks for nothing and writes nothing. An AI
session is refused before it is asked, and nothing is written or restarted. `--dry-run` never
needs approval. The prompt reads the terminal, so give a change as a file rather than `-f -`.
The prompt lists additions and changes before removals, and the settings that open the most
first (sources, `allow_private_host`, permissions, installations, repositories, owners,
callers), at most 40 lines of at most 160 characters; a summary says what the hidden lines are,
and `--dry-run` shows them all. Text
from the file is shown with control characters escaped. If the config changes while the prompt
is open, nothing is written and the command asks you to run it again.
Each decision (granted, refused for an AI session, or refused for no approval) is recorded in
the audit log with the names of the settings that changed, never their values, and so is how
an approved change ended (applied, or failed with its class). An approval that cannot be
recorded in the audit log is not acted on.

`--no-restart` writes the config without restarting. Without a systemd unit (a foreground
`gateway up`, or macOS), restart the gateway yourself: it reads its settings at start.

## Schema, version 1

The file is JSON. It is checked against
[`schemas/gateway-apply.schema.json`](https://github.com/keylatch/keylatch/blob/main/schemas/gateway-apply.schema.json)
before anything else, and unknown keys are refused, so a misspelt key fails instead of being
ignored.

```json
{
  "schema_version": 1,
  "listen": "10.0.2.2:7878",
  "allow_source": ["10.0.2.0/24"],
  "github_mint": "github-app",
  "connections": {
    "github-app": {
      "mint_policy": {
        "allow_repos": ["octo/app"],
        "permission_ceiling": { "contents": "write", "pull_requests": "write", "metadata": "read" },
        "callers": ["service", "host"],
        "max_ttl": "1h"
      },
      "proxies": [
        { "listen": "10.0.2.2:7879", "host": "github.com", "installations": [
          { "owner": "octo", "repositories": ["octo/app", "octo/tools"] },
          { "owner": "otherorg", "repositories": ["otherorg/service"],
            "permissions": { "contents": "write", "pull_requests": "write", "metadata": "read", "actions": "read" } }
        ] }
      ]
    }
  }
}
```

| Key | Meaning |
|---|---|
| `schema_version` | Required, `1`. A change that existing files cannot satisfy gets a new version; additive keys stay in version 1. |
| `listen` | `address:port`, an IP literal. A wildcard (`0.0.0.0`, `::`) or a hostname is refused. Omitted binds loopback. |
| `allow_source` | CIDRs callers must come from, stored masked (`10.0.2.9/24` becomes `10.0.2.0/24`). Required for a non-loopback `listen` and for any non-loopback proxy listener. |
| `allow_any_source` | `true` accepts any caller that can reach a non-loopback `listen`; cannot be combined with `allow_source`. |
| `github_mint` | The connection `POST /mint/github` is served from; it must be listed under `connections`. Omitted, the endpoint is off. |
| `proxy_static_token` | Whether the GitHub proxy still accepts the static `proxy-token` file next to session tokens with `github.proxy`. Omitted: only while the file exists. See [one credential per guest](gateway-service.md#one-credential-per-guest-the-session-token-is-the-proxy-credential). |
| `connections.NAME.mint_policy` | That connection's `mint.github_app` policy. Omitted or `{}` means the defaults: callers `service` and `host`, ceiling `contents:write`, `pull_requests:write`, `metadata:read`, `max_ttl` 1h. `max_ttl` is a duration in whole seconds from `1s` to `1h`. Also accepted: `allow_owners`, `deny_owners`, `placeholder_callers`. |
| `connections.NAME.proxies[]` | One placeholder listener: `listen` (IP literal, distinct from the gateway's and every other listener), `host` (`github.com` by default, `SUBDOMAIN.ghe.com`, or a GitHub Enterprise Server hostname), `allow_private_host` (optional, GitHub Enterprise Server only; lets that exact hostname resolve to a private RFC 1918 or unique-local address, while loopback, link-local and metadata addresses stay refused; see [the gateway service guide](gateway-service.md)), `repository_tokens_only` (default `false`; when `true` the listener takes only gateway tokens with the capability `github.proxy.repository`, limited in their signed claims to repositories that include all of the listener's, and refuses the static proxy token and unlimited tokens), `installations`. |
| `installations[]` | `owner` (the account login the caller names as its proxy user), `repositories` (`owner/name`, all of that owner), optional `permissions` (default `contents:write`, `pull_requests:write`, `metadata:read`) and `allow_admin_permissions` (needed for `administration`, other organization-level administrative permissions and any `admin` level). |

The same rules as `gateway up` apply, and they are checked
before anything is written: a refused file changes nothing.

## What apply owns, and what it leaves alone

`apply` replaces:

- `gateway.service`: `listen`, `allow_source`, `allow_any_source`, `github_mint` and
  `proxy_static_token`. A key
  missing from the file is cleared;
- for every connection in the file: its `mint.github_app` policy and its `proxy.github`
  listeners, with exactly the installations listed. An installation or listener that is not in
  the file is removed;
- the `proxy.github` listeners of every connection that is **not** in the file, which are
  removed. The proxy is gateway-only, so a listener the file does not name should not run.

`apply` keeps everything else: the backend, `gateway.endpoint`, `gateway.max_body`, other
mint policies (`aws`, `vault`, ...), and the `mint.github_app` policy of a connection that is
not in the file (`keylatch run` uses it too). The connection's credentials (app id,
installation ids, key) stay in the backend; the file holds no secret.

The difference is printed one setting per line, keyed by listener address and owner rather
than position:

```
- connections.github-app.proxies[10.0.2.2:7879].installations[otherorg].repositories = ["otherorg/service"]
+ connections.github-app.mint_policy.max_ttl = "30m0s"
- connections.github-app.mint_policy.max_ttl = "1h0m0s"
```

## Adding a host to the placeholder listener

The listener's CA is name-constrained to the configured hosts. When the file adds a host, apply
says so: remove `proxy-ca.pem` and `proxy-ca.key` in the gateway directory and re-trust the new
CA in guests if `keylatch gateway status` reports a mismatch.

## Starting from what you have

`keylatch gateway status --json` reports what is configured today as its `config` member, in
the form `apply` takes. To manage the gateway from a file, extract it and apply it:

```bash
keylatch gateway status --json | jq .config > gateway.json
keylatch gateway apply -f gateway.json      # gateway apply: no changes
```

From then on edit `gateway.json` and run `apply`. `gateway up --service` needs only
`--backend-credential`; the listen address, sources and mint connection are set only in the file.

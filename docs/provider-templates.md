---
title: Provider templates
description: What a provider template declares, and how to add a service that has no template.
---

# Provider templates

A provider template says how keylatch stores, validates and uses the credential for one service: which secret fields it has, which hosts the secret may be sent to, and where in a request it goes. Templates ship in `templates/providers/` and are checked against `templates/providers/schema.json` (JSON Schema draft-07). The [provider index](providers/index.md) lists them all.

## See what a connection allows

```bash
keylatch connection show openrouter
keylatch policy explain openrouter
```

`connection show` prints the connection's provider, secret fields, hosts and request positions. `policy explain` prints the modes available for it.

## Template format

```yaml
provider: openrouter                    # machine-readable ID (kebab-case)
display_name: OpenRouter                # shown in CLI output
category: llm                           # llm | storage | search | communication | ...
auth_flow: api_key                      # api_key | oauth2 | service_account
trust_level: medium                     # low | medium | high
multi_account: false                    # true if provider supports multiple accounts

secret_fields:
  - name: api_key
    description: OpenRouter API key
    env_var: OPENROUTER_API_KEY         # injected into the subprocess environment

storage_path_tpl: "default/ai/openrouter/{{ .Account }}/{{ .Field }}"

validate:
  endpoint: https://openrouter.ai/api/v1/auth/key
  method: GET
  auth_header: "Authorization: Bearer {{ .api_key }}"
  expect_status: 200
```

| Field | Required | Description |
|-------|----------|-------------|
| `provider` | yes | Machine-readable provider identifier (kebab-case) |
| `display_name` | yes | Human-readable name shown in CLI output |
| `category` | yes | Provider category (`llm`, `storage`, `search`, `communication`, ...) |
| `auth_flow` | yes | Authentication flow (`api_key`, `oauth2`, `service_account`) |
| `trust_level` | yes | Trust level (`low`, `medium`, `high`) |
| `multi_account` | no | Whether multiple accounts per provider are supported (default: `false`) |
| `secret_fields` | yes | The credential fields this provider accepts |
| `storage_path_tpl` | yes | Go template for the backend storage path |
| `validate` | no | Live validation endpoint, used by `keylatch connection test` |

Each `secret_fields` entry has a `name` (the field you pass as `-f NAME=...` to `keylatch connection add`), a `description` shown at the prompt and an `env_var` that `keylatch run` sets in the subprocess.

## Host bindings

A template declares where a secret may be substituted into outgoing requests.

| Field | Description |
|-------|-------------|
| `hosts` | Authorities (`host[:port]`, port defaults to 443) the secret may be sent to. A leading `*.` matches one or more labels below the suffix, never the suffix itself. |
| `slots` | Request positions per secret `field`: `in: header` (with `name`, optional `scheme`), `in: query` (with `name`) or `in: basic` (with `part: user` or `password`), each with its own `hosts` subset of the template `hosts`. |
| `placeholder_shape` | `prefix` and `min_length` so a placeholder passes client-library format checks. |
| `adapter` | Protocol adapter (`postgres`, `mysql`, `redis`, `ssh_agent`, `git_credential`, `docker_credential`) with the secret `field` and `hosts` it authenticates to. |
| `env_class` | `default` (`test`, `dev`, `prod`) and optional `by_prefix` overrides keyed on the secret value prefix. |

## Denied routes and forwarded headers

| Field | Description |
|-------|-------------|
| `deny_routes` | Provider routes that create, read or list credentials or keys (create, roll or list API tokens, key and secret endpoints, token exchange). Each entry is a path, optionally prefixed by an HTTP method and a space (`PUT /v1/tokens/*/value`); each segment is a glob (`*` matches within one segment) and a final `**` matches the rest. The gateway answers `403 route_denied` for a route that matches, and `keylatch run --action` refuses an action that does. |
| `allow_routes` | When set, the only routes a request may use while it carries the real credential in a placeholder session (`placeholder`, `contained`, egress sessions); `METHOD /path` entries with the same globs as `deny_routes`. Others get `403 route_not_allowed`. `deny_routes` also applies there. |
| `forward_headers` | Extra inbound header names the gateway forwards to the provider, beyond its built-in list (`Accept`, `Content-Type`, `User-Agent`, SDK version headers). Names that look like credentials (`key`, `token`, `auth`, `secret`, `cookie`, ...) are never forwarded. |

## `trust_level` values

| Level | Meaning |
|-------|---------|
| `low` | Public API with rate limits only. No payment or data exposure risk. |
| `medium` | API with billing or limited data access (most AI provider keys). |
| `high` | Full account access, PII, financial data, or infrastructure credentials. |

## A service with no template

A connection without a template declares its own bindings:

```bash
keylatch connection add billing-internal --provider custom \
  --provider-ref api_key=op://Dev/Billing API/credential \
  --host api.billing.internal.example:443 \
  --slot "header:Authorization:Bearer" --env BILLING_API_KEY
```

- `--host` is repeatable; `--slot` is `header:Name[:Scheme]`, `query:name` or `basic:user|password`; `--env` is `NAME`, or `field=NAME` when the connection has several secret fields.
- `--placeholder-prefix` and `--placeholder-min-length` set the placeholder shape (default length 32).
- Validation matches templates: no bare `*`, no wildcard over a public suffix (`*.com`, `*.co.uk`), and each slot host must be one of the connection's hosts.
- Creating or widening a binding (a new host or slot) is refused inside an agent session. Narrowing is allowed from any caller. Every change is audited as `binding.created`, `binding.widened`, `binding.narrowed` or `binding.refused` with the before and after host sets.
- A connection with no binding is reported as `no_binding`.

See [Connections](get-started/connections.md#custom-services).

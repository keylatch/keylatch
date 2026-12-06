---
title: Gateway mode
description: The default mode for API-key HTTP services. The process you run holds a gateway URL and a short-lived session token, never the provider key.
---

# Gateway mode

`gateway` is the default for HTTP APIs that use an API key. The child process receives a short-lived Keylatch session token and a gateway URL. The gateway, listening on `127.0.0.1:7878`, sends the provider key only to the allowlisted provider hosts.

```bash
keylatch gateway up --detach
keylatch run openrouter -- python3 script.py
```

For OpenAI, Anthropic, OpenRouter and custom connections the child also gets the SDK base-URL variable and the one key variable that holds the connection's auth secret (the value is the session token), so an unmodified SDK works. No other provider gets a key variable set to the token: CLIs such as `gh` and `git` read `GITHUB_TOKEN` and would send it to the real host. Those children use `KEYLATCH_GATEWAY_URL` and `KEYLATCH_GATEWAY_TOKEN`, and the [placeholder mode](placeholder.md) serves git and `gh`.

## Session tokens

The token that `keylatch gateway token create` prints is a constrained bearer token:

- **Lifetime**: it expires after `--ttl` (default `10m`, at most `1h`); an expired token returns `401 token_expired`. `--renewable-for` lets a token live on while it is used, up to a limit you set.
- **Scope**: a token names the capabilities it may use, such as `openrouter.chat.completion`; a route outside that scope returns `403 capability_mismatch`. A capability is `<provider>.<action>`, so a token for `openrouter` cannot be used on another provider's routes.
- **Use limit**: with `--max-uses N` the token is accepted at most N times; the next request returns `401 token_exhausted`.
- **Revocation**: `keylatch gateway token revoke` ends a token; a revoked token returns `401 token_revoked`.

Creating a token with a capability needs your approval at a terminal.

```bash
keylatch gateway token create ci-bot --allow openrouter.chat.completion --ttl 1h
keylatch gateway token list
keylatch gateway token revoke ci-bot
```

## SDK routes

For providers whose template sets `runtime_support.sdk_routes: true` or declares a gateway action with an explicit `sdk_path`, the gateway registers the route at `/sdk/<provider>` followed by that path, so an SDK whose base URL is `/sdk/<provider>` reaches it with its own request paths. Without an `sdk_path` it synthesizes `/sdk/<provider>/v1/<action>`; the synthesized path is not registered when an explicit one exists.

```text
sdk_path: /v1/chat/completions  ->  POST /sdk/openai/v1/chat/completions
sdk_path: /v1/models            ->  GET  /sdk/openai/v1/models
sdk_path: /api/v1/models        ->  GET  /sdk/openrouter/api/v1/models
```

## One action, no child process

`keylatch run <connection> --action <name>` calls one named action of the provider's catalog and prints the response. No child process runs.

```bash
keylatch connection show openrouter
keylatch run openrouter --action list-models
keylatch run openrouter --action list-models --json
keylatch run openai --action list-files --param purpose=fine-tune
```

`connection show` lists the actions a connection offers. The credential is read, used as the provider's auth and discarded after the request. The response passes through a redactor that replaces credential-shaped strings (provider keys, bearer tokens, JWTs) with `[REDACTED:<pattern>]`. `--json` prints one JSON line with `status_code`, `duration_ms` and `body`; `--include-headers` appends the response headers with `Authorization` removed. Exit status is `0` for a 2xx answer, `1` for another status or a bad argument, `3` when no credential is stored and `5` when dispatch failed.

An action is defined in the provider template under `actions:` with a method, a path and optional parameters located `in` the `path`, the `query` or the `body`. See [Provider templates](../provider-templates.md).

## Budgets and limits

Rules in the policy can cap how often a request is let through (`budget.max_requests` and `budget.window`); an over-budget request gets `429` with a `Retry-After` header. Counts survive restarts. See [Policy](../policy.md#request-budgets). `keylatch gateway up --service` runs the gateway as an OS service; see [Gateway service](../gateway-service.md).

## Audit

Every request writes a gateway event with the capability, host, method and path, and never a value or a query string. While the audit log cannot record, the gateway refuses every request with `503 audit_unavailable`. See [Audit log](../reference/audit-log.md).

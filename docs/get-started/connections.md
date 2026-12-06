---
title: Connections
description: Connect a provider, a catalog app or your own service, and list, test, show, roll back and remove connections. No command prints a value.
---

# Connections

A connection is a stored credential for a provider or a custom service, plus the rules that decide where it may be sent. Every command here shows metadata only, never a value.

## Add a connection

```bash
keylatch connection add
```

On a terminal with no id, `connection add` opens a search over the provider templates and the app catalog. Matching ignores case and punctuation, accepts prefixes and substrings, and tolerates a small typo (`stirpe` finds `stripe`). Results are ranked: an exact id or name first, then a prefix, an alias, a substring and last a typo. At the same rank a provider template comes before a catalog app.

| Column | Meaning |
|--------|---------|
| `ID` | What to give `keylatch connection add`. |
| `NAME` | Display name. |
| `CATEGORY` | The group the entry is listed under. |
| `KIND` | `template` for a provider template; `catalog` for a catalog app whose hosts and header were checked against the vendor's documentation; `catalog (unverified)` when they were not. |

`keylatch help providers` lists every provider template with its category and preferred mode without a terminal, and shows which templates are live-proven and which are community. The [provider catalog](../providers/index.md) has the same list.

Connect one directly by id:

```bash
keylatch connection add openai
keylatch connection add groq --ref op://Private/groq/key
```

| You have | Use |
|---|---|
| The key to paste | The hidden prompt. Nothing is shown as you type. |
| The key in an environment variable | `--from-env`, which reads the provider's own variable (for example `OPENAI_API_KEY`). |
| The key piped in | `-f api_key=@-` or `--stdin-field api_key=@-`. |
| The key already in your vault | `--provider-ref api_key=op://vault/item/field` for a provider, or `--ref` for a catalog app. Keylatch stores the reference and resolves it on use. Supported references are `op://`, `bw://`, `aws-sm://` and `hashivault://`. |
| A credential that should never be stored | `--local-only FIELD=ephemeral\|operation\|contained` on an existing connection. Weakening the delivery needs a human. |

`connection add` runs one test call after it stores the key. `--no-test` skips it, and `--expires-at` records when the credential expires, which `connection list` shows. An unverified catalog app asks for a `y` on a terminal, or `--accept-unverified` without one; neither replaces approval. A catalog id never shadows a provider template id.

## Custom services

A custom connection lets the gateway call any HTTPS API with a key you hold, without a provider template. It is the value (or a reference to it), the hosts and paths it may be sent to, and how it is injected into the request.

```bash
keylatch connection add acme --custom --value-stdin \
  --host api.acme.example --path /v1 --method GET --method POST \
  --header "Authorization: Bearer {value}" --base-url-env ACME_BASE_URL

keylatch connection add acme --custom --ref op://Private/acme/key \
  --host api.acme.example --query api_key

keylatch connection add --custom
```

With no name, `--custom` asks for the name, hosts and rule step by step. Exactly one of `--header`, `--query` and `--basic` is required, and exactly one of `--value-stdin` and `--ref`.

| Flag | Meaning |
|------|---------|
| `--host <host>` | Allowed upstream host, repeatable, at most 16. HTTPS only, exact DNS names, no wildcards. The first host receives `/sdk/<name>/v1/` requests, and every listed host is reachable at `/sdk/<name>/h/<host>/`. |
| `--path <prefix>` | Allowed path prefix, repeatable, default `/`. A prefix matches whole segments: `/v1` allows `/v1` and `/v1/x`, not `/v1beta`. |
| `--method <M>` | Allowed HTTP method, repeatable. The default is GET, HEAD, POST, PUT, PATCH, DELETE and OPTIONS. TRACE and CONNECT are never allowed. |
| `--header "<Name>: <format>"` | Put the value in a header; `{value}` marks the place. |
| `--query <param>` | Put the value in this query parameter. |
| `--basic <user>` | Send HTTP basic auth with this user name and the value as the password. |
| `--base-url-env <ENV>` | The variable that `keylatch run` sets to the gateway URL for this connection. It must look like `*_BASE_URL`, `*_API_URL`, `*_URL`, `*_ENDPOINT` or `*_HOST`. |
| `--replace` | Change an existing connection. Give all rule flags again; add `--value-stdin` or `--ref` to rotate the value, or omit both to keep the stored one. |

Adding, replacing or removing a custom connection needs a human at a terminal and presence: the approver passphrase without the broker, or the broker's prompt with it. A value piped into `--value-stdin` does not work, and an agent session is refused (exit 2).

### How requests are served

The gateway serves a custom connection at `/sdk/<name>/v1/<path>` and forwards it to `https://<first host>/<path>`. Another listed host must match exactly, otherwise the answer is 404 and nothing is sent upstream.

- The path must match an allowed prefix and the method an allowed method, or the answer is 404.
- The caller's `Authorization` header (the session token), `x-keylatch-*` headers, cookies and any credential-looking header or query parameter are dropped or refused, and the stored credential is injected per the rule.
- Redirects are not followed, so the credential cannot go to another origin.
- Every listed host passes the same SSRF check as provider hosts on each request and must resolve to a public address.
- If the upstream echoes the credential back, the gateway replaces it with `****`. A response over the size limit is answered with 502 rather than cut short.
- Every request writes the usual gateway audit event with the capability (`<name>.request`), host, method and path. The query string and the value are never logged.

`keylatch run` sets the `--base-url-env` variable (default `<NAME>_BASE_URL`) to `http://<gateway>/sdk/<name>/v1`. Custom connections allow no commands by default; pass `--allow <command>` to `keylatch run`. Restart the gateway after you add or remove one.

Custom connections inject one static credential. They do not do OAuth or other token exchange, request signing, mTLS or multi-field credentials. Use a [provider template](../provider-templates.md) for those.

## Inspect, test and remove

```bash
keylatch connection list
keylatch connection show openai
keylatch connection test openai
keylatch connection rollback openai
keylatch connection remove openai
```

| Command | What it does |
|---|---|
| `connection list` | Provider, account, status, when each was last tested, when its credential expires and whether it is usable in this session. |
| `connection show <name>` | The fields (masked), the template, the modes and the actions. A custom connection shows its hosts, paths and injection rule, and the gateway path for each host. |
| `connection test [name]` | One test call against the provider. With no name, every connection is checked against its provider schema. |
| `connection rollback <name>` | Writes a new version of each field with the value of the version before the current one. Version numbers only increase. Needs a human terminal. Rolling back does not revoke a credential at its provider. |
| `connection remove <name>` | Removes the fields, config and metadata, and a custom connection's stored value. It cannot be undone. |

The value is stored at `<namespace>/<category>/<provider>/<field>` in the vault, for example `default/ai/openrouter/api_key`. The rules of a custom connection live in `custom-secrets.json` in the configuration directory, which never holds the value; [a backup](../backup.md) carries the rules and never the value.

## Agent sessions

An agent may use a connection within its rules, and gets 404 for anything else. An agent cannot add, replace or remove a custom connection: the command is refused in an agent session (exit 2) and nothing is saved. Start the agent yourself with `keylatch run <name> --allow <command> -- <command>`, or create a token with `keylatch gateway token create <agent> --allow <name>.request` and give it to the agent.

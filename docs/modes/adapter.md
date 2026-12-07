---
title: Adapter mode
description: Databases and credential helpers. The process you run talks to a local endpoint or helper and holds no credential.
---

# Adapter mode

Some credentials are not HTTP headers: a database password is spoken to a server in the database's own protocol, and a registry login goes through a helper program. Adapter mode serves them without giving the child the real value. The child talks to a protocol adapter or credential helper, and `keylatchd` authenticates upstream. It covers Postgres, MySQL, Redis and Valkey, and the git and Docker credential helpers. There is no SSH agent adapter.

The template picks the mode when it binds a protocol adapter and no host slots. Force it with `--runtime adapter`.

## Postgres

```bash
keylatch run --runtime adapter supabase --target db.abc.supabase.co:5432 --db-user app_owner --database prod -- psql
```

The daemon opens an adapter session and the client starts a loopback listener that relays to it. The child's environment holds only the adapter:

| Variable | Value |
|----------|-------|
| `PGHOST`, `PGPORT` | the loopback listener |
| `PGUSER` | the role named by `--db-user` (default `postgres`) |
| `PGPASSWORD` | the session token, `klph_...` |
| `PGDATABASE` | `--database` (default `postgres`) |
| `PGSSLMODE` | `disable`: the listener is on loopback |
| `DATABASE_URL` | `postgresql://<role>:<token>@127.0.0.1:<port>/<database>?sslmode=disable` |

`PGPASSFILE`, `PGSERVICE`, `PGHOSTADDR`, `PGSSLROOTCERT` and the variables the template names for the password are removed, so nothing reaches a database around the adapter.

The adapter terminates the client's login. The client authenticates with the session token as a cleartext password over loopback; any other password, including the real one, is refused, and five wrong attempts end the session's service. It then connects to the target, negotiates TLS and verifies the server certificate against the system roots, logs in as the role with the stored password (SCRAM-SHA-256, or cleartext over TLS as the server asks; MD5 is refused) and relays the rest of the stream. The password is read from the store for each connection and wiped after the login. A server that does not offer TLS is refused.

- `--target` must match a host the template's `adapter.hosts` lists, and the daemon dials it with the same address checks as the placeholder proxy: loopback, private, link-local and metadata addresses are refused.
- Replication connections and cancel requests for backends the session did not start are refused.
- The child can run every statement the role allows until the session ends. The role's grants and the audit log bound that; the adapter does not parse SQL.
- SCRAM channel binding (`SCRAM-SHA-256-PLUS`) and non-ASCII passwords (SASLprep) are not supported upstream.

## MySQL

Templates declare `adapter.kind: mysql`, a stored password field and allowed upstream `adapter.hosts`. Use `--target db.example:3306 --db-user app --database appdb`. The child receives `MYSQL_HOST=127.0.0.1`, `MYSQL_TCP_PORT`, `MYSQL_PWD=<session-token>` and the same `mysql://<user>:<token>@127.0.0.1:<port>/<database>` in `MYSQL_URL` and `DATABASE_URL`. The template's credential variables and ambient MySQL settings are removed. For the MySQL command-line client use `--no-defaults --no-login-paths --protocol=TCP` to avoid its per-user option files.

The adapter supports `caching_sha2_password` (fast, full and switched authentication) and requires verified TLS upstream. Legacy password plugins, compression, local-file loading, multi-statement negotiation and replication extensions are not enabled. The client cannot select another upstream user or change the database named during login; statements remain subject to the upstream role's grants. The default role is `root`, so choose a restricted application role with `--db-user`.

## Redis and Valkey

Templates declare `adapter.kind: redis`, a stored password field and exact upstream `adapter.hosts`. Run with `--runtime adapter --target cache.example:6379 --db-user app`; the default ACL user is `default`. The adapter requires verified TLS upstream and accepts the session token through RESP2 `AUTH` or RESP3 `HELLO ... AUTH`. The client's user name cannot change the upstream ACL user; after login, that user's ACL permissions bound its commands.

The child receives `REDIS_URL=redis://<user>:<token>@127.0.0.1:<port>`, `REDIS_HOST`, `REDIS_PORT`, `REDIS_USERNAME`, and the token in `REDISCLI_AUTH` and `VALKEYCLI_AUTH`. Ambient Redis credentials and every injection variable the template declares are cleared. Inline command login, unauthenticated connections and a stored password presented to the adapter are refused. Five incorrect tokens disable authentication for the session, and expiry closes active connections.

## Credential helpers

A helper answers a process the agent controls, and the agent can call it itself, so every helper returns a placeholder bound like a placeholder-mode placeholder: for hosts the connection's adapter lists, a placeholder password the proxy substitutes in flight, and nothing for any other host.

| Helper | Template adapter | Child setup |
|--------|------------------|-------------|
| `keylatch git-credential` | `git_credential` | `GIT_CONFIG_*` selects the helper for the adapter's hosts |
| `docker-credential-keylatch` | `docker_credential` | `DOCKER_CONFIG` points at a temporary config with `"credsStore": "keylatch"`, and a wrapper named `docker-credential-keylatch` is first on `PATH` |

`docker-credential-keylatch get` reads a server URL on standard input and prints `{"ServerURL","Username","Secret"}` with the placeholder as the secret; `store` and `erase` do nothing and `list` prints `{}`. A registry outside the adapter's hosts, a missing session or a missing daemon answers `credentials not found in native keychain` and exits 1. The temporary Docker config replaces your `~/.docker/config.json` for the child, and the wrapper is Unix only.

## Cloud metadata

For Google Cloud and Azure connections `keylatch run` starts a loopback metadata endpoint for the length of the run, which answers with a placeholder token. See [Minted mode](minted.md).

## Package registries

The `npm`, `pypi` and `cargo` connections declare host-bound registry slots. The child receives only a session placeholder, and the proxy substitutes the stored token in the declared `Authorization` position for the registry host. A placeholder in a query, a body, another header or another host is refused. Cargo download and index hosts have no credential slot.

| Connection | Placeholder environment | Client setup |
|------------|-------------------------|--------------|
| `npm` | `NPM_TOKEN`, `NODE_AUTH_TOKEN` | A user npm config containing `//registry.npmjs.org/:_authToken=${NPM_TOKEN}` |
| `pypi` | `TWINE_PASSWORD` | `twine upload --username __token__ dist/*` |
| `cargo` | `CARGO_REGISTRY_TOKEN` | `cargo publish` with the `cargo:token` credential provider |

```bash
keylatch run --runtime placeholder npm -- npm publish
```

For npm or pnpm, point `NPM_CONFIG_USERCONFIG` at a config file that holds the environment-variable reference, so authentication does not depend on an ambient home-directory configuration. Publishing permissions and package scopes are determined by the token configured at the registry.

## Policy and audit

Policy treats adapter mode like gateway and placeholder: a caller that needs an approval collects one before the session opens, and `run.decided` records the target. Each adapter connection writes an `adapter.connection` event with the provider, adapter, host and a reason (`opened`, `connected`, `bad_token`, `refused`, `upstream_failed`, `cancel` or the close reason). Neither the token nor the password is ever logged.

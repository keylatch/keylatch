# Protocol adapters

Some credentials are not HTTP headers: a database password is spoken to a server in the
database's own protocol, and a registry login goes through a helper program. The adapter runtime serves them
without giving the child the real value.

## Postgres

```
keylatch run --runtime adapter supabase --target db.abc.supabase.co:5432 --db-user app_owner --database prod -- psql
```

The daemon opens an adapter session and the client starts a loopback listener that relays to it.
The child's environment holds only the adapter:

| Variable | Value |
|----------|-------|
| `PGHOST`, `PGPORT` | the loopback listener |
| `PGUSER` | the role named by `--db-user` (default `postgres`) |
| `PGPASSWORD` | the session token, `klph_...` |
| `PGDATABASE` | `--database` (default `postgres`) |
| `PGSSLMODE` | `disable`: the listener is on loopback |
| `DATABASE_URL` | `postgresql://<role>:<token>@127.0.0.1:<port>/<database>?sslmode=disable` |

`PGPASSFILE`, `PGSERVICE`, `PGHOSTADDR`, `PGSSLROOTCERT` and the variables the template names for
the password (for example `SUPABASE_DB_PASSWORD`) are removed, so nothing reaches a database around
the adapter.

The adapter terminates the client's login. The client authenticates with the session token as a
cleartext password over loopback; any other password, including the real one, is refused, and five
wrong attempts end the session's service. It then connects to the target, negotiates TLS and
verifies the server certificate against the system roots, logs in as the role with the stored
password (SCRAM-SHA-256, or cleartext over TLS, as the server asks; MD5 is refused) and relays the rest of the stream.
The password is read from the store for each connection and wiped after the login. A server that
does not offer TLS is refused.

Limits, by design:

- `--target` must match a host the template's `adapter.hosts` lists, and the daemon dials it with
  the same address checks as the placeholder proxy: loopback, private, link-local and metadata
  addresses are refused.
- Replication connections and cancel requests for backends the session did not start are refused.
- The child can run every statement the role allows until the session ends. The role's grants and
  the audit log bound that; the adapter does not parse SQL.
- SCRAM channel binding (`SCRAM-SHA-256-PLUS`) and non-ASCII passwords (SASLprep) are not
  supported upstream. The SSH agent adapter is not implemented.

Policy treats the adapter runtime like gateway and placeholder: `enforce.Decide` is asked for runtime `adapter`, a caller that
needs an approval collects one before the session opens, and `run.decided` records the target.
Each adapter connection writes `adapter.connection` with the provider, adapter, host and a reason
(`opened`, `connected`, `bad_token`, `refused`, `upstream_failed`, `cancel`, the close reason);
neither the token nor the password is ever logged.

## MySQL

Templates can declare `adapter.kind: mysql`, a stored password field and allowed upstream
`adapter.hosts`. Use `--target db.example:3306 --db-user app --database appdb` with the adapter runtime.
The child receives `MYSQL_HOST=127.0.0.1`, `MYSQL_TCP_PORT`, `MYSQL_PWD=<session-token>`, and
the same `mysql://<user>:<token>@127.0.0.1:<port>/<database>` in `MYSQL_URL` and `DATABASE_URL`.
The template's credential injection variables and ambient MySQL environment settings are removed.
For the MySQL command-line client, use `--no-defaults --no-login-paths --protocol=TCP` to avoid
its per-user option files; applications can use `DATABASE_URL` directly.

The adapter supports `caching_sha2_password`, including fast, full and switched authentication,
and requires verified TLS upstream. Legacy password plugins, compression, local-file loading,
multi-statement negotiation and replication-specific protocol extensions are not enabled.
The client authenticates with a fresh challenge and the session token; it cannot select another
upstream user or change the database named during login. Subsequent statements and database
selection remain subject to the upstream role's grants. Prepared queries are relayed unchanged.
The default role is `root`; explicitly choose a restricted application role with `--db-user`.

## Redis and Valkey

Templates can declare `adapter.kind: redis`, a stored password field and exact upstream
`adapter.hosts` entries. Run with `--runtime adapter --target cache.example:6379 --db-user app`;
the default ACL user is `default`. The adapter requires verified TLS upstream and accepts a
session token through RESP2 `AUTH` or RESP3 `HELLO ... AUTH`. The client's user name cannot
change the upstream ACL user. After login, the user's ACL permissions bound its commands.

The child receives `REDIS_URL=redis://<user>:<token>@127.0.0.1:<port>`, `REDIS_HOST`,
`REDIS_PORT`, `REDIS_USERNAME`, and the token in `REDISCLI_AUTH` and `VALKEYCLI_AUTH`.
Use `redis-cli -u "$REDIS_URL"` or a client that reads `REDIS_URL`. Ambient Redis credentials
and every injection variable declared by the template are cleared. Inline command login,
unauthenticated connections and a stored password presented to the adapter are refused.
Five incorrect tokens disable authentication for that session; expiry closes active connections.
Upstream AUTH failures are sanitized and never return a server's credential-bearing message.

## Credential helpers

A helper answers a process the agent controls, and the agent can call it itself, so every helper
returns a placeholder bound like a placeholder-runtime placeholder: for hosts the connection's adapter lists, a
placeholder password the proxy substitutes in flight, and nothing for any other host. One daemon
operation serves both helpers.

| Helper | Template adapter | Child setup |
|--------|------------------|-------------|
| `keylatch git-credential` | `git_credential` | `GIT_CONFIG_*` selects the helper for the adapter's hosts |
| `docker-credential-keylatch` | `docker_credential` | `DOCKER_CONFIG` points at a temporary config with `"credsStore": "keylatch"`, and a wrapper named `docker-credential-keylatch` is first on `PATH` |

`docker-credential-keylatch get` reads a server URL on standard input and prints
`{"ServerURL","Username","Secret"}` with the placeholder as the secret; `store` and `erase` do
nothing and `list` prints `{}`. A registry outside the adapter's hosts, a missing session or a
missing daemon answers `credentials not found in native keychain` and exits 1. The same program is
shipped as its own executable for use outside a Keylatch run. The temporary Docker config replaces
the user's `~/.docker/config.json` for the child, and the wrapper is Unix only.

## Cloud metadata

For Google Cloud and Azure connections, `keylatch run` starts a loopback endpoint for the length of
the run. The Google Cloud endpoint is reached through `GCE_METADATA_HOST` and `GCE_METADATA_IP`,
including a per-session path. It serves the configured account's email and scopes, and an access
token. The Azure endpoint is reached through `IDENTITY_ENDPOINT` and `IDENTITY_HEADER`; Azure SDK
managed-identity clients use the App Service request format. The same session-bound token route
accepts the IMDS `Metadata: true` request format. Both endpoints restrict token requests to the
operator's configured scope or resource and stop when the command exits. The token they serve is
a placeholder: the daemon holds the real token and swaps it in toward the bound hosts.

Conformance uses Google's metadata and OAuth2 libraries and Azure's ManagedIdentityCredential.
Additional tests run an actual child process, check its environment, fetch the scoped token,
verify output redaction, and verify that exit closes the endpoint. Provider issuance is tested
separately; these local SDK checks do not replace real-cloud deployment proof, which is still
outstanding for Google Cloud and Azure. See
[runtime modes](runtime-modes.md) for policy configuration and credential-chain limitations.

## Package registries

The `npm`, `pypi`, and `cargo` connections declare host-bound registry slots. The child receives
only a session placeholder; the TLS proxy substitutes the stored token in the declared
Authorization position for the registry host. A placeholder in a query, body, another header,
or another host is refused. Cargo download and index hosts have no credential slot.

| Connection | Placeholder environment | Client setup |
|------------|-------------------------|--------------|
| `npm` | `NPM_TOKEN`, `NODE_AUTH_TOKEN` | A user npm config containing `//registry.npmjs.org/:_authToken=${NPM_TOKEN}` |
| `pypi` | `TWINE_PASSWORD` | `twine upload --username __token__ dist/*` |
| `cargo` | `CARGO_REGISTRY_TOKEN` | `cargo publish` with the `cargo:token` credential provider |

Use `keylatch run --runtime placeholder <connection> -- <command>` after connecting the registry token.
For npm or pnpm, point `NPM_CONFIG_USERCONFIG` at the config file so authentication does not
depend on an ambient home-directory configuration. The file contains the environment-variable
reference, never a token. PyPI and Cargo templates do not claim a non-mutating credential
validation endpoint. Publishing permissions and package scopes are determined by the token
configured at the registry.

## Testing

`internal/adapter/postgres` runs the adapter against an in-process fake server that speaks
cleartext and SCRAM-SHA-256 with and without TLS, an MD5 request (refused), and against `psql` when it is installed.
`tests/adapters` (build tag `adapters`) runs `psql`, the Node `pg` client and a generated Prisma
client against a real server. Each child receives only the session token, and its query must
return the stored upstream role. The CI job `adapters` provides the server and Node 26. Without
the server the tests skip and name what is missing; skipped tests provide no conformance evidence.

For a local run, start a disposable PostgreSQL service:

```sh
docker run -d --rm --name keylatch-test-postgres -p 127.0.0.1:55432:5432 \
  -e POSTGRES_USER=app_owner -e POSTGRES_PASSWORD=test -e POSTGRES_DB=appdb \
  --tmpfs /var/lib/postgresql docker.io/library/postgres:18-alpine
```

Install and generate the Prisma fixture with `npm ci --prefix tests/adapters/prisma` and
`npm run generate --prefix tests/adapters/prisma`. Set `KEYLATCH_TEST_PG_ADDR=127.0.0.1:55432`,
`KEYLATCH_TEST_PG_USER=app_owner`, `KEYLATCH_TEST_PG_PASSWORD=test`,
`KEYLATCH_TEST_PG_DATABASE=appdb` and `KEYLATCH_TEST_NODE_PG` to the absolute
`tests/adapters/prisma/node_modules` path. Run `go test -tags adapters -count=1 ./tests/adapters/...`.
Stop the PostgreSQL service with `docker stop keylatch-test-postgres`; its data is temporary.

Start Redis the same way (stop it with `docker stop keylatch-test-redis`):

```sh
docker run -d --rm --name keylatch-test-redis -p 127.0.0.1:56379:6379 \
  docker.io/library/redis:8-alpine redis-server --requirepass test --save "" --appendonly no
```

Set `KEYLATCH_TEST_REDIS_ADDR` to that address and `KEYLATCH_TEST_REDIS_PASSWORD=test` to run
the Redis CLI conformance test. It checks RESP2, RESP3, the upstream ACL identity, and refusal
of the stored password at the adapter. Unit tests additionally verify TLS, credential wiping,
bounded frame parsing, failure sanitization and cancellation.

MySQL conformance uses the managed service on `127.0.0.1:53306`, with
`KEYLATCH_TEST_MYSQL_ADDR` set to that address and `KEYLATCH_TEST_MYSQL_PASSWORD=test`.
The mysql2 fixture runs a prepared query with only the session token and verifies the upstream
role; the upstream authentication test also exercises the real server handshake. The disposable
server's self-signed certificate is accepted only in these tests. Unit tests verify TLS against
a trusted test certificate and refuse servers that do not offer TLS.

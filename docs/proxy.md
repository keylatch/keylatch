# Keylatch HTTPS proxies

Keylatch has two proxies a tool can reach through `HTTPS_PROXY`, both parts of the `placeholder` runtime. Neither hands the tool a real
credential.

| Proxy | Status | Use it for |
|---|---|---|
| Placeholder session proxy (the `placeholder` runtime) | Supported (Linux, macOS, Windows) | Any tool that honours `HTTPS_PROXY` and a custom CA bundle, for a connection whose template declares host bindings. `keylatch run <connection> -- <command>` picks it automatically. See [placeholder substitution](placeholder-substitution.md). |
| Placeholder listener for GitHub App connections (`keylatch gateway up --proxy-listen`) | Supported (Linux, macOS, Windows) | git and `gh` in a sandbox or VM that must not hold a GitHub token. Runs in the gateway process: `keylatch gateway up --proxy-listen`. |

## Placeholder listener for GitHub App connections

The listener is the network form of the `placeholder` runtime: a machine that reaches a remote
gateway uses it instead of a local daemon. It runs on the same code as the session proxy: the
CONNECT tunnel and the authority pinning, the resolved-address egress guard, the redirect handling
and the response masking are the `placeholder` package's (`internal/placeholder`), and the listener
adds caller authentication, installation selection and the GitHub route checks.

Configuration, installations, hosts and routes are described in
[the gateway service guide](gateway-service.md#github-through-the-proxy-the-sandbox-holds-no-github-token).
In short: the caller authenticates to the proxy with `Proxy-Authorization` (the proxy token, and
the account login as the Basic user name to pick an installation), the proxy terminates TLS with a
CA name-constrained to the configured GitHub hosts, removes the caller's `Authorization` and
injects an installation token that never leaves the host.

The client must trust the proxy CA. `keylatch gateway status --json` prints it (`proxy_ca_pem`); `keylatch run` hands it to the
child through the CA bundle variables, so trust it system-wide only for tools that ignore them.

## What the proxy guarantees

These hold for every request the proxy serves, and are tested in
`internal/proxy/github_security_test.go`, `internal/proxy/realclients_test.go` and, for the shared
tunnel, `internal/placeholder`:

- **Caller authentication first.** A request or CONNECT without valid proxy credentials gets
  407 before the proxy says anything about hosts or routes. `Proxy-Authorization` is never
  forwarded upstream, nor are `X-Keylatch-*` headers, hop-by-hop headers or headers a
  `Connection` header lists.
- **Destination pinned to host and port.** A tunnel or request must target a host the proxy
  serves; an entry without a port admits port 443 only.
- **Authority pinned to the tunnel.** Inside a tunnel, a request whose `Host` names another host
  or port is refused with 421, an absolute-form target with 400, and a TLS SNI that names another
  host closes the tunnel. Without a CA the proxy refuses the CONNECT with 503 rather than relay a
  tunnel it cannot inspect.
- **TLS only.** A credential is never sent upstream in cleartext; a plain `http://` request is
  refused with 403 `cleartext_refused`.
- **Resolved-address egress guard.** The proxy resolves every upstream name itself, refuses it
  when any answer is loopback, private, link-local (including cloud metadata), shared or
  multicast, and dials the address it checked, so a rebinding answer cannot move a connection.
  A GitHub Enterprise Server host on a private network is refused with 403 `destination_refused`
  unless the operator config names it with `allow_private_host`: that exact hostname may then
  resolve to a private (RFC 1918 or unique-local) address, and loopback, link-local, metadata,
  shared, multicast and unspecified addresses stay refused. No request can add a host. The DNS for
  that host must be trusted, because it decides which private address is reached; the token goes
  only to an endpoint whose certificate is valid for the host, checked against the system trust
  store, so an internal CA must be installed there.
- **No redirect replay.** A 3xx goes back to the caller. A client that follows it comes back
  through the proxy and is checked like any other request; the credential is never replayed to
  the redirect's target.
- **Echoes masked.** If the upstream reflects the injected credential, in any header (including
  `Location`) or anywhere in the body, raw or base64, URL, hex or JSON encoded, even split across
  writes, the caller sees `[REDACTED]` instead.
- **The repository list covers some routes only.** It restricts git paths, uploads and the
  `/repos/{owner}/{repo}` REST routes. GraphQL and other REST routes (`/repositories/{id}`,
  `/search/code`, `/orgs/...`) are limited by the installation's own grant. Scope the GitHub App
  installation to the repositories it may reach.
- **Clean paths.** A path with dot segments, doubled slashes or encoded separators is refused
  before anything is sent upstream.

## Audit events

Every refusal writes a `gateway_call` event with outcome `denied` and a `reason`
(`host_not_allowed_connect`, `authority_mismatch`, `misdirected`, `absolute_form`,
`cleartext_refused`, `destination_refused`, `tunnel_without_ca`, `leaf_unavailable`, `route_not_allowed`, …). Every token mint is audited as `mint` with
`via: proxy`. No event carries a credential.

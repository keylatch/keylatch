---
title: Placeholder mode
description: Host-bound placeholders for git, gh, npm, pip, cargo, docker and any tool that honours HTTPS_PROXY.
---

# Placeholder mode

`keylatch run <connection> -- <command>` gives the child a worthless placeholder in the variable its tool reads (for example `STRIPE_SECRET_KEY=sk_klph_...`) and points `HTTPS_PROXY` at a forwarder that reaches the daemon's session proxy. The proxy swaps in the real value only on requests to the hosts the provider template binds. The CA variables `SSL_CERT_FILE`, `NODE_EXTRA_CA_CERTS`, `REQUESTS_CA_BUNDLE`, `CURL_CA_BUNDLE`, `GIT_SSL_CAINFO`, `AWS_CA_BUNDLE` and `DENO_CERT` point at a temporary bundle holding the system roots and the session CA.

Use it for CLIs that have no base-URL setting: git over https, `gh`, npm, pip, cargo, docker. The mode is chosen automatically when the template declares host-bound slots and `keylatchd` or the system broker serves it.

```bash
keylatchd serve
keylatch run github-app -- gh pr create
```

## Guarantees

- The proxy replaces a placeholder only in a slot the template declares, toward a host the slot names. The real value is read from the vault at that moment and never cached.
- The session CA is generated per session, limited by Name Constraints to the session's hosts, and its key stays in daemon memory.
- A placeholder anywhere else (another header, the body, an undeclared query parameter, another host, a request whose authority differs from its tunnel, a request after a redirect to another authority) blocks the request, suspends the session and records a `placeholder.misuse` event.
- Responses have the real value replaced by the placeholder before the child sees them.
- Only bound hosts are reachable. IP literals, loopback, private, link-local and metadata ranges are refused, and the proxy resolves names itself.
- When the caller's environment names an upstream proxy (`HTTPS_PROXY`), the session sends its upstream connections through it.

## Routes a credential may use

A request that would carry the real credential must match the template's route lists: `allow_routes` (when set, the only routes allowed) and `deny_routes` (always refused). Entries are `METHOD /path`; `*` matches within one segment and a final `**` matches the rest. The path is matched after normalisation, ignoring the query, case and a trailing slash; a path with `.` or `..` segments, `//`, a backslash, `;`, or unusual percent-encoding is refused. A refusal is `403 route_not_allowed`, is audited as `egress.denied`, and never reaches the provider. Requests that carry no placeholder are not affected.

The Anthropic template allows only the inference routes:

```yaml
allow_routes:
  - POST /v1/messages
  - POST /v1/messages/count_tokens
  - GET /v1/models
  - GET /v1/models/*
```

## GitHub App tokens

`keylatch run github-app -- gh pr create ...` gives the child `GH_TOKEN` and `GITHUB_TOKEN` set to placeholders. The daemon mints an installation token for one repository the first time a request needs it, keeps it in memory only, mints a fresh one shortly before it expires and revokes it when the run ends. The proxy substitutes it for `api.github.com` and `uploads.github.com` (`Bearer` and `token` schemes) and for the Basic-auth password toward `github.com`, which covers git over HTTPS. See [Minted mode](minted.md) for the invocation and the lifetime.

The connection's `mint.github_app` policy in the operator's `config.json` decides who may do this. `placeholder_callers` lists the caller kinds (`agent`, `host`, `human`, `service`) allowed to run with a minted placeholder; empty means none. `allow_owners`, `allow_repos`, `deny_owners`, `permission_ceiling` and `max_ttl` apply as they do to `keylatch run`. The run uses the policy's only allowed repository and requests the policy's `permission_ceiling`; without a `permission_ceiling` it is refused until you name permissions. With `keylatchd` running, `keylatch run --repo owner/name --permission contents=read` asks for one repository and narrower permissions.

Git asks `keylatch git-credential` for a password. The helper answers with the session's placeholder for hosts the template's git adapter names and with nothing for any other host; it never holds a real token. The session sets the helper for those hosts, clears other configured helpers and disables terminal prompts.

## The placeholder listener

`keylatch gateway up --proxy-listen` is the network form of this mode, for a machine that reaches a remote gateway: git and `gh` in a sandbox or VM that must not hold a GitHub token. It runs in the gateway process on the same tunnel code as the session proxy, and adds caller authentication, installation selection and GitHub route checks. Configure it with `keylatch gateway apply`; see [Gateway apply](../gateway-apply.md), [Gateway service](../gateway-service.md) and [VM GitHub access](../guides/vm-github-access.md).

The caller authenticates to the listener with `Proxy-Authorization` (the proxy token, and the account login as the Basic user name to pick an installation). The listener terminates TLS with a CA name-constrained to the configured GitHub hosts, removes the caller's `Authorization` and injects an installation token that never leaves the host. The client must trust that CA: `keylatch gateway status --json` prints it as `proxy_ca_pem`, and `keylatch run` hands it to the child through the CA bundle variables.

These hold for every request the listener serves:

- **Caller authentication first.** A request without valid proxy credentials gets 407 before the listener says anything about hosts or routes. `Proxy-Authorization` and `X-Keylatch-*` headers are never forwarded upstream.
- **Destination pinned to host and port.** An entry without a port admits port 443 only.
- **Authority pinned to the tunnel.** A request inside a tunnel whose `Host` names another host or port is refused with 421, an absolute-form target with 400, and a TLS SNI that names another host closes the tunnel. Without a CA the listener refuses the CONNECT with 503 rather than relay a tunnel it cannot inspect.
- **TLS only.** A plain `http://` request is refused with 403 `cleartext_refused`.
- **Resolved-address egress guard.** The listener resolves every upstream name itself, refuses it when any answer is loopback, private, link-local (including cloud metadata), shared or multicast, and dials the address it checked. A GitHub Enterprise Server host on a private network is refused with 403 `destination_refused` unless the operator config names it with `allow_private_host`.
- **No redirect replay.** A 3xx goes back to the caller and is never replayed with the credential.
- **Echoes masked.** If the upstream reflects the injected credential in a header or the body, in raw, base64, URL, hex or JSON form, even split across writes, the caller sees `[REDACTED]`.
- **The repository list covers some routes only.** It restricts git paths, uploads and the `/repos/{owner}/{repo}` REST routes. GraphQL and other REST routes are limited by the installation's own grant, so scope the GitHub App installation to the repositories it may reach.

Every refusal writes a `gateway_call` event with outcome `denied` and a `reason` such as `host_not_allowed_connect`, `authority_mismatch`, `cleartext_refused`, `destination_refused`, `tunnel_without_ca` or `route_not_allowed`. Every token mint is audited as `mint`. No event carries a credential.

## Limits

- Tools must honour `HTTPS_PROXY` and a custom CA bundle; tools that pin certificates fail closed.
- WebSocket upgrades are refused with a clear error.
- Signed protocols (AWS SigV4) cannot be substituted by header rewrite.
- On macOS and Windows the child is not put in a sandbox: it can reach the network directly, but it holds only placeholders, and nothing it sends directly carries the credential. On Linux the child is also sandboxed.

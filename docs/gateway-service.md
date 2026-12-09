---
title: Gateway as a systemd user service
description: Run the keylatch gateway as a service, configured from the operator config, with the vault key and backend credentials sealed by the service manager.
---

# Running the gateway as a service

`keylatch gateway up --service` installs and starts a user unit, `keylatch-gateway.service`, that runs
`keylatch gateway up`. It is meant for a host that serves a VM or container network: the gateway
starts at boot, listens on the configured address, and opens the vault without a login session.

Settings (listen address, allowed sources, mint connection, proxy listeners) live in the operator
config, not in the unit: the unit only wires the sealed credentials. Changing a setting is a
config edit plus a service restart, never a reinstall. `gateway up` flags override the config for
ad-hoc runs.

## How the vault opens without a login

The `file` backend normally keeps its vault identity in the desktop keyring, which needs a
logged-in session. The unit instead loads the identity as an encrypted systemd credential
(`LoadCredentialEncrypted=`). systemd decrypts it for this service only, into a read-only
file on a ramfs, and the unit points `KEYLATCH_AGE_IDENTITY` at it. The plaintext key is
never written to the disk; `--insecure-file-kek` is not used.

Create the credential once, before setting up the vault:

```bash
umask 077
head -c 32 /dev/urandom > "$XDG_RUNTIME_DIR/kek"
systemd-creds encrypt --user --name=kek --with-key=tpm2 \
  "$XDG_RUNTIME_DIR/kek" ~/.config/keylatch/gateway/kek.cred
KEYLATCH_AGE_IDENTITY="$XDG_RUNTIME_DIR/kek" keylatch setup vault file
shred -u "$XDG_RUNTIME_DIR/kek"
```

- `--with-key=tpm2` binds the credential to the machine's TPM2. Use `--with-key=host` on
  hosts without one: the credential is then bound to `/var/lib/systemd/credential.secret`,
  readable by root. `--user` scopes it to your account and needs systemd 256 or newer.
- The runtime directory is a tmpfs, so the plaintext exists only until `shred`.
- `kek.cred` lives in the gateway directory
  (`~/.config/keylatch/gateway` unless `KEYLATCH_GATEWAY_DIR` is set).
- Keep a copy of the identity somewhere safe if you need to recover the vault on another
  machine: a TPM2-bound credential cannot be decrypted elsewhere.

## Run a command with the sealed key

The keyring of this setup records its key type as `age-env`: the identity exists only inside the
service, where systemd hands it over, and nowhere a terminal can reach it. A command you run in
your own shell that has to open the vault key or the audit log (`keylatch gateway apply`,
`keylatch gateway token create`, `keylatch audit tail`, `keylatch connection add`) therefore stops
with "the vault key is not available to this process" and does not ask for a passphrase: there is none.
A keyring that is wrapped with a passphrase still asks for it.

Run such a command inside a transient unit that is given the same credential as the service:

```bash
systemd-run --user --pipe --wait --collect --quiet --expand-environment=no \
  -p LoadCredentialEncrypted=kek:$HOME/.config/keylatch/gateway/kek.cred \
  sh -c 'export KEYLATCH_AGE_IDENTITY=$CREDENTIALS_DIRECTORY/kek; exec keylatch gateway token create NAME --ttl 1h --quiet' </dev/null
```

- Replace everything after `exec` with the command. Use single quotes around the whole `sh -c` script and
  write `$CREDENTIALS_DIRECTORY` literally: the transient unit sets it, and `--expand-environment=no`
  keeps systemd from expanding it first.
- The unit runs in `/`, not in your current directory: give `--out` and `-f` an absolute path
  (`--out "$HOME/..."` is expanded by your shell before systemd sees it), and use the full path of
  `keylatch` if the user manager's `PATH` does not contain it.
- A command that needs your approval (a token with a capability, `--allow ...`) asks on a terminal.
  Use `--pty` instead of `--pipe` and leave out `</dev/null`, so the prompt reaches you.
- `kek.cred` is in the gateway directory (`KEYLATCH_GATEWAY_DIR` moves it). systemd decrypts it for
  this one unit, as for the service; the plaintext is never written to disk.

## Configure

Settings are in `~/.config/keylatch/config.json` (the operator config; nothing else is read for
them). Describe them in one file and apply it; see [gateway desired state](gateway-apply.md) for
the schema:

```bash
cat > gateway.json <<'JSON'
{
  "schema_version": 1,
  "listen": "10.0.2.2:7878",
  "allow_source": ["10.0.2.0/24"],
  "github_mint": "github-app",
  "connections": { "github-app": { "mint_policy": { "allow_repos": ["octo/app"] } } }
}
JSON
keylatch gateway apply -f gateway.json   # prints the difference, restarts the unit if it runs
keylatch gateway status --json           # effective settings, nothing secret
```

On a host whose key is sealed as above, run `gateway apply` through the
[sealed-key wrapper](#run-a-command-with-the-sealed-key) with an absolute `-f` path.

The file becomes:

```json
{
  "gateway": { "service": {
    "listen": "10.0.2.2:7878",
    "allow_source": ["10.0.2.0/24"],
    "github_mint": "github-app"
  } }
}
```

- `listen` must be an IP literal and port; a wildcard, an empty host or a hostname is refused.
  Without it the gateway binds loopback only.
- A non-loopback `listen` needs `allow_source` (CIDRs, canonicalised, IPv4 or IPv6) unless
  `"allow_any_source": true` is set explicitly. The gateway compares the TCP peer address before
  authentication and never reads `X-Forwarded-For`. One exception: a `GET` or `HEAD` for `/health` whose
  peer address is the gateway's own address (a health check run inside the container) is let through
  and is not audited as a refusal. Every other request from that address is checked like any other.
  The proxy listeners have no health route and have no such exception.
- `github_mint` serves `POST /mint/github` for that `github-app` connection and its
  `mint.github_app` policy.
- `KEYLATCH_GATEWAY_LISTEN` and `KEYLATCH_GATEWAY_ALLOW_SOURCE` (comma-separated CIDRs) set the listen address and the allowed sources of a gateway whose config sets none, as the container recipes do; `gateway up --proxy-listen` overrides the proxy listeners for one run.
- `keylatch gateway apply -f gateway.json` writes these settings from one file.
  `keylatch gateway status --json` prints the current settings in the form that file takes.

## Host firewall

A gateway that listens on the VM bridge is reachable only if the host's firewall accepts the
VM subnet on the gateway port and on every proxy port. firewalld and ufw drop it by default:
`connection refused` or a timeout in the VM while `ss -ltn` on the host shows the port listening
means this. Allow the subnet, for example:

```bash
sudo firewall-cmd --permanent --zone=libvirt \
  --add-rich-rule='rule family="ipv4" source address="10.0.2.0/24" port port="7878-7879" protocol="tcp" accept'
sudo firewall-cmd --reload
# ufw: sudo ufw allow from 10.0.2.0/24 to any port 7878:7879 proto tcp
```

Use the zone that holds the bridge and the ports of your `listen` addresses. Keep `allow_source`
as tight as the firewall rule.

### NAT on the VM subnet

A masquerade rule for the VM subnet that also matches the loopback interface rewrites the
host's own connections to the gateway, so the gateway sees a source address that is not in
`allow_source` and refuses the host with `source_not_allowed` (the audit log and
`keylatch gateway logs` show it). Limit the rule to the outgoing interface, for example
`-s 10.0.2.0/24 ! -o lo -j MASQUERADE` or `oifname "eth0"` in nftables, not just `-s 10.0.2.0/24`.

## Install

```bash
loginctl enable-linger "$USER"        # start the user manager at boot
keylatch gateway up --service      # writes the unit; settings come from `gateway apply`
systemctl --user enable --now keylatch-gateway.service
keylatch gateway status --check-backend
```

`gateway up --service` needs only `--backend-credential` (below); everything else comes from
`gateway apply`. The unit's `ExecStart` is `keylatch gateway up` plus the
`--backend-credential` wiring below. `systemctl --user restart keylatch-gateway.service` applies
a config change. `keylatch gateway status` reports the unit, its state, the credentials and
whether lingering is on, and `keylatch gateway down --service` removes the unit but keeps the
config and the credentials.

### macOS

`keylatch gateway up --service` installs a
LaunchAgent, `io.keylatch.gateway`, that runs `keylatch gateway up`; it starts at login, not at
boot. When the operator config selects the `file` vault, the unit waits 300 seconds before it restarts a
gateway that exited, so a keychain prompt nobody answers does not come back every few seconds; a LaunchAgent
installed earlier changes only after `keylatch gateway up --service` is run again. A gateway on the `file` vault asks for the login keychain
password at each start, in your login session; a gateway nobody sits at should use
`KEYLATCH_AGE_IDENTITY` instead, as described in [Vault credentials](vaults/index.md#vault-credentials). A gateway on the
`keychain` vault never loads the vault identity. macOS has no `systemd-creds`: a
`--backend-credential <cred-name>=<ENV_VAR>` secret is read at start from the login Keychain, as described next.

### macOS backend credentials

Store the secret once, in Terminal. `security` prompts for the value, so it never appears in a command line:

```sh
security add-generic-password -s keylatch-backend -a <cred-name> -w
```

That item is an inbox. At the next start, `keylatch gateway up` moves it into an item that only Keylatch's own
service name (`dev.keylatch.gateway-credential`) holds, then deletes the inbox item. macOS asks once for
permission to read the inbox item and names Keylatch in the prompt; choose **Allow**. Under the LaunchAgent the
prompt appears in your login session at the first start after you store a new value. Storing a newer value in the
inbox replaces the kept one the same way. Over SSH the prompt cannot show, so the start fails with a message that
says so; run the gateway once from Terminal on the Mac, or run `keylatch doctor --fix` there.

### Windows

The gateway has no Windows service installer. Settings in the config apply to `keylatch gateway up`; run it from a
scheduled task or a service wrapper of your choice, passing `--backend-credential` only where a
credential directory is provided (otherwise set the backend variable in the task's environment).

## Unattended backend access

A backend that needs a secret from its environment cannot be unlocked by a person at 3 a.m.
Seal that secret as a second systemd credential and let `keylatch` export it at start:

```bash
# The secret is read from stdin, so it is not in argv or shell history (Ctrl-D twice to end).
systemd-creds encrypt --user --name=op-sa --with-key=tpm2 - ~/.config/keylatch/gateway/op-sa.cred

keylatch gateway up --service \
  --backend-credential op-sa=OP_SERVICE_ACCOUNT_TOKEN:$HOME/.config/keylatch/gateway/op-sa.cred
```

`--backend-credential <cred-name>=<ENV_VAR>:<file.cred>` is repeatable. The unit gets
`LoadCredentialEncrypted=<cred-name>:<file>`, and `ExecStart` carries only
`--backend-credential <cred-name>=<ENV_VAR>`. At start `gateway up` reads
`$CREDENTIALS_DIRECTORY/<cred-name>` and sets `ENV_VAR` in its own process; the value is never in
an env file, `ExecStart` or a log line. `--name` must match `<cred-name>`.

`ENV_VAR` must be a variable a backend reads a secret from: `OP_SERVICE_ACCOUNT_TOKEN`,
`BW_SESSION`, `VAULT_TOKEN`, `KEYLATCH_VAULT_TOKEN`, `KEYLATCH_VAULT_SECRET_ID`,
`AWS_SECRET_ACCESS_KEY`, `KEYLATCH_AWS_SECRET_ACCESS_KEY`. The list also names the variables of
backends that only an experimental build contains (`OP_CONNECT_TOKEN`, `KEYLATCH_OP_CONNECT_TOKEN`,
`AZURE_CLIENT_SECRET`, `KEYLATCH_AZURE_CLIENT_SECRET`, `KEYLATCH_GCP_CREDENTIALS_JSON`,
`DOPPLER_TOKEN`, `KEYLATCH_DOPPLER_TOKEN`, `INFISICAL_CLIENT_SECRET`,
`KEYLATCH_INFISICAL_CLIENT_SECRET`); they do nothing in a release build. Anything else is refused, so the
flag cannot set `PATH`, `LD_PRELOAD` and the like. Non-secret settings (vault address, project)
stay in the config file or `systemd.env`.

For 1Password, create a vault, a service account with read access to that vault only, and seal
its token as above. Verify without printing the secret:

```bash
keylatch gateway status --check-backend   # decrypts for this call only; `op whoami` for 1Password
journalctl --user -u keylatch-gateway -n 20       # "gateway: backend credential op-sa: service account authenticated"
keylatch doctor                                   # backend.op.auth points here when the shell has no token
```

Backends other than 1Password get a decrypt-only verdict. A failed check at start is logged but
does not stop the gateway, so a boot before the network is up recovers on its own. Boot start
stays the default with `loginctl enable-linger "$USER"`.

## GitHub through the placeholder listener: the sandbox holds no GitHub token

One or more placeholder listeners (`connections.<name>.proxy.github[]`) add an intercepting CONNECT
listener to the gateway process. The sandbox or VM sends git and `gh` traffic for the GitHub hosts
through it. The listener terminates TLS with its own CA, checks the route, owner and repository,
**removes the caller's `Authorization`** and injects a GitHub App installation token that never
leaves the host. It shares the gateway's vault key, backend credential and audit log, which is why
it runs in the same process and unit.

### How it behaves

- A listener serves one GitHub host (`github.com` by default, `SUBDOMAIN.ghe.com`, or a GitHub
  Enterprise Server hostname) and one or more installations (GitHub accounts) of the connection's
  App. The caller picks the installation with the **Proxy-Authorization user name**, the account
  login; the password is the guest's gateway session token (a token with the `github.proxy`
  capability) or, while it is enabled, the static proxy token. Bearer auth selects the listener's
  only installation;
  with several it is refused with 407 `installation_required`. An unknown user name is refused
  with 407 `unknown_installation` and audited.
- Each installation has its own repositories, permissions and in-memory token cache. The token is
  minted when first needed, again about 5 minutes before it expires, and once when GitHub answers
  401 (never within 30 seconds of the last mint).
- Hosts and routes:
  - github.com: git on `github.com`, REST and `/graphql` on `api.github.com`, uploads on
    `uploads.github.com`.
  - GHE.com data residency: `SUBDOMAIN.ghe.com`, `api.SUBDOMAIN.ghe.com`,
    `uploads.SUBDOMAIN.ghe.com` (the `api.` form is documented by GitHub; `uploads.` follows it).
  - GitHub Enterprise Server `HOST`: everything on `HOST`; REST under `/api/v3`, GraphQL at
    `/api/graphql`, uploads under `/api/uploads`. The App token is minted at `https://HOST/api/v3`.
    The listener resolves every upstream name itself and refuses one that resolves to a private,
    loopback, link-local or metadata address (403 `destination_refused`). A GitHub Enterprise
    Server on a private network is reachable only when its entry says so with
    `"allow_private_host": true`: that one hostname, exactly as written in `host`, may then
    resolve to a private (RFC 1918 or unique-local) address. Loopback, link-local, metadata,
    shared, multicast and unspecified addresses stay refused, every answer is checked and the
    connection goes to the address checked. The setting is read from the operator config only; no
    request, `Host` header or server name can add a host. It is refused for `github.com` and
    `SUBDOMAIN.ghe.com`.

    ```json
    { "listen": "10.0.2.2:7879", "host": "ghe.corp.example", "allow_private_host": true,
      "installations": [ { "owner": "octo", "repositories": ["octo/app"] } ] }
    ```
  - git paths (`/<owner>/<repo>[.git]/info/refs`, `/git-upload-pack`, `/git-receive-pack`) get
    `Authorization: Basic base64("x-access-token:<token>")`; API hosts get `Bearer <token>`.
- A path that names another owner than the selected installation answers 403
  `{"error":"owner_mismatch"}`; a repository outside its list answers 403
  `repository_not_allowed`; an unsupported route 403 `route_not_allowed`; all before anything is
  sent upstream. The repository list restricts the `/repos/{owner}/{repo}` REST routes, git paths
  and uploads only. GraphQL (which `gh` uses) and other REST routes such as `/repositories/{id}`,
  `/search/code` and `/orgs/...` are limited by what the installation itself may reach, not by the
  list: scope the GitHub App installation to the repositories it may reach. GraphQL and uploads use the selected installation's token. `/app`,
  `/installation` and `/applications` are refused, as are encoded or non-canonical paths.
- Redirects from GitHub go back to the caller; the proxy never replays the token elsewhere. A
  request inside a tunnel whose `Host` names another host is refused with 421, and a token that
  GitHub echoes in a header or body is masked. See [Placeholder mode](modes/placeholder.md).
- Callers must come from `allow_source` (checked before authentication) and present the proxy
  token. A non-loopback listener is refused without `allow_source`.
- Every mint is audited (`mint`, `via: proxy`, owner and host) and every denial too. The token is
  never logged.

### Config

```json
{
  "backend": "op",
  "connections": {
    "github-app": {
      "mint": { "github_app": { "max_ttl": 3600 } },
      "proxy": { "github": [
        { "listen": "10.0.2.2:7879", "host": "github.com", "installations": [
          { "owner": "octo", "repositories": ["octo/app", "octo/tools"] },
          { "owner": "otherorg", "repositories": ["otherorg/service"],
            "permissions": { "contents": "write", "pull_requests": "write", "metadata": "read", "actions": "read" } }
        ] }
      ] }
    }
  }
}
```

in an apply file under `connections.github-app.proxies` ([schema](gateway-apply.md)). An empty
`mint.github_app` policy is created when the connection has none. To add an installation or change its
repositories or permissions, edit the file and run `keylatch gateway apply -f gateway.json`; a listener
that the file no longer names is removed.

- `installations[].permissions` is any GitHub App permission name with `read`, `write` or `admin`;
  the App installation is the real ceiling. The default is `contents:write`, `pull_requests:write`,
  `metadata:read`. `administration`, organization-level administrative permissions and any
  `admin` level need `"allow_admin_permissions": true` on that installation.
- The installation's repositories are its allowlist (added to `allow_repos` for the proxy only,
  `POST /mint/github` is unchanged) and its permissions are its ceiling. The connection's
  `mint.github_app` policy must exist and still supplies `deny_owners`, `callers` and `max_ttl`.
- `host` defaults to `github.com`. Repositories are `owner/name` (a bare name is qualified with
  the installation's owner by the CLI). The App connection needs an `installation_<owner>` field
  per account.
- `allow_private_host` (default `false`) applies to a GitHub Enterprise Server `host` only; it is
  refused for `github.com` and `SUBDOMAIN.ghe.com`. When `true`, that exact hostname (no
  wildcards) may resolve to a private address: `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16` or
  the unique-local range `fc00::/7`. Loopback, link-local, cloud metadata (`169.254.169.254`,
  `fd00:ec2::254`), shared, multicast and unspecified addresses stay refused (403
  `destination_refused`), and so does every other host; so do IPv6 transition addresses (NAT64,
  6to4, Teredo) that carry a restricted IPv4 address. Only this config can set it; a request
  cannot. The DNS for the named host must be trusted: it decides which private address is
  reached. The token is sent only to an endpoint whose certificate is valid for that host, and the
  listener trusts the system roots only, so a Server with an internal CA needs that CA in the
  system trust store of the machine running the gateway (keylatch has no separate setting for it).
- Listeners must have distinct addresses, different from the gateway's. The default for a new
  listener is up to you; 7879 sits next to the gateway's 7878.
- The CA is name-constrained to the union of the configured hosts. Adding a new host later needs a
  new CA: delete `proxy-ca.pem` and `proxy-ca.key` in the gateway directory, restart the
  gateway and re-trust the new CA in the guests.

### Mint policy

`POST /mint/github` and `keylatch run` apply the connection's `mint.github_app` policy. Set it as
`connections.NAME.mint_policy` in an apply file (`allow_repos`, `allow_owners`, `deny_owners`,
`permission_ceiling`, `callers` and `max_ttl`), then run `keylatch gateway apply -f gateway.json`.
Values are validated, the config is written atomically with mode 0600, and the command restarts
the unit when it is active (the gateway reads the policy at start).

```bash
keylatch gateway status --json          # shows the policy in the form the file takes
```

A request for a permission that is not in the ceiling, or above its level, is refused with `403`
and `{"error":"mint_denied","message":"..."}`; so is a repository outside `allow_repos` and
`allow_owners`, or of a `deny_owners` account. When the policy sets no `permission_ceiling` the
default ceiling applies: `contents:write`, `pull_requests:write`, `metadata:read`. Anything else,
including `workflows`, `actions` and the organization-level permissions, needs an explicit
ceiling entry; `administration` is never minted by the gateway whatever the ceiling says.

### Introspection

`keylatch gateway status --json` and `GET /info` on the gateway return the effective settings, with
no tokens, keys, secret file paths or vault references:

```json
{
  "schema": 1,
  "version": "<release version>",
  "listen": "10.0.2.2:7878",
  "allow_source": ["10.0.2.0/24"],
  "allow_any_source": false,
  "github_mint": "github-app",
  "github_mint_policy": {
    "allow_repos": ["octo/app"], "allow_owners": [], "deny_owners": [],
    "permission_ceiling": {"contents": "write", "pull_requests": "write", "metadata": "read"},
    "callers": ["service", "host"], "max_ttl": 3600
  },
  "proxies": [
    { "listen": "10.0.2.2:7879", "host": "github.com", "connection": "github-app",
      "installations": [
        { "owner": "octo", "repositories": ["octo/app"], "permissions": {"contents": "write", "pull_requests": "write", "metadata": "read"}, "allow_admin_permissions": false }
      ] }
  ],
  "proxy_caller_auth": ["session"],
  "ca": { "sha256": "<hex>", "pem": "-----BEGIN CERTIFICATE-----\n..." }
}
```

`github_mint_policy` is the effective `mint.github_app` policy of the `github_mint` connection (`null`
when there is no such connection or policy): the lists are as configured, `permission_ceiling` and
`callers` show the defaults when the policy sets none, `max_ttl` is in seconds. It was added to
`schema: 1` as a new field; existing readers that ignore unknown fields are unaffected. `proxy_caller_auth` (also additive) lists
the proxy credentials accepted: `session` always when proxies are configured, plus `static` while
the static proxy token is enabled; `[]` without proxies.

`/info` sits behind the source allowlist like every route and also needs a valid gateway session
token (any capability): the reply names repositories and permissions, and every legitimate caller
already holds a token. `ca` is the public certificate only and is absent until the proxy has
created it.

### Owner setup

```bash
loginctl enable-linger "$USER"
# 1. Vault key and backend credential: see the sections above.
# 2. Settings: one file, see docs/gateway-apply.md. On a sealed-key host, run it
#    through the wrapper in "Run a command with the sealed key".
keylatch gateway apply -f gateway.json
# 3. Install and start; only the backend credential is a flag.
keylatch gateway up --service --backend-credential op-sa=OP_SERVICE_ACCOUNT_TOKEN:$HOME/.config/keylatch/gateway/op-sa.cred
systemctl --user enable --now keylatch-gateway.service
# 4. Verify.
keylatch gateway status --check-backend
keylatch gateway status --json | head
ss -ltn | grep -E '7878|7879'
keylatch gateway status --json | jq -r .proxy_ca_pem | openssl x509 -noout -subject -ext nameConstraints
```

A later repository or installation change is an edit of `gateway.json` and another
`keylatch gateway apply -f gateway.json`, which restarts the running unit.

### Tokens that renew themselves

A token created with `--renewable-for` lives on while it is used. A use after half of its
lifetime has passed moves its expiry out by a full lifetime, never past the `--renewable-for`
limit, so a host token file needs no timer and no renewal command:

```bash
keylatch gateway token create devbox-mint --allow github.mint --ttl 1h --renewable-for 720h \
  --out ~/.config/devbox/mint-token
```

(On a sealed-key host, run it through the [wrapper](#run-a-command-with-the-sealed-key) with `--pty`
and an absolute `--out`.)

A token that is not used for longer than its lifetime expires, and so does one that reaches
its limit: an idle guest has to be given a new token, so `--renewable-for` is not a way to park one
for a month. Create a new token then. Revoking a token ends it at once, however it was used.

### One credential per guest: the session token is the proxy credential

The proxy accepts a gateway session token as its credential: any token with the `github.proxy`
capability, presented as the Proxy-Authorization password (Basic, with the owner as the user
name) or as Bearer. It is checked like every gateway token (signature, expiry, revocation,
record integrity; a use-limited token spends one use per CONNECT), and the installation is
still picked by the owner in the user name. The guest then needs one credential for both the
gateway and the proxy, it expires, it renews itself (see [tokens that renew themselves](#tokens-that-renew-themselves)),
and revoking it cuts the guest off from both.

```bash
keylatch gateway token create devbox --allow github.proxy --allow github.mint \
  --ttl 1h --renewable-for 720h --out ~/.config/devbox/gateway-token
```

In the guest, use that token wherever the proxy token went: `http://octo:$TOKEN@10.0.2.2:7879`.

The static `proxy-token` file (a never-expiring 64-hex secret) is controlled by
`proxy_static_token` (in the [apply file](gateway-apply.md)):

| `proxy_static_token` | Static token accepted | Session token accepted |
|---|---|---|
| unset (`auto`) | only while `proxy-token` exists, that is on hosts set up before this release; `gateway up` logs a deprecation warning | yes |
| `true` | yes; the file is created when missing | yes |
| `false` | no, even if the file exists | yes |

A new host never creates the file. `GET /info` and `gateway status --json`
list what is accepted in `proxy_caller_auth` (`["session"]` or `["session", "static"]`).

Migrating a guest from the static token:

1. `keylatch gateway token create GUEST --allow github.proxy ...` (add the capabilities the guest
   already uses, for example `github.mint`), with `--out` and `--renewable-for` as above.
2. Put that token in the guest where the proxy token was (git `http.<url>.proxy`, `HTTPS_PROXY`).
   Both credentials work during the move.
3. When every guest uses a session token, set `"proxy_static_token": false` and apply, then
   delete `proxy-token` from the gateway directory.

State files in the gateway directory: `proxy-ca.pem` (public), `proxy-ca.key` (0600), and on
hosts that still use it `proxy-token` (0600). Delete them and restart
to rotate; guests must then trust the new CA. The CA key is a plain 0600 file because an unattended service has no
keyring; the name constraints limit what a stolen key could vouch for.

### Sandbox / VM guest contract

| Item | Value |
|---|---|
| Proxy | `http://<listen>` of the listener (for example `http://10.0.2.2:7879`): plain HTTP to the proxy, CONNECT for HTTPS. |
| Proxy auth | `Proxy-Authorization: Basic base64("<owner>:<token>")`, that is `http://<owner>:<token>@10.0.2.2:7879`: the user name is the GitHub account login, the password is the guest's gateway session token with `github.proxy` (kept in a 0600 file in the guest), or the deprecated static token from `keylatch gateway status`. Bearer `<token>` selects the only installation when there is exactly one. |
| CA | `keylatch gateway status --json` on the host (`proxy_ca_pem`, the PEM without a key, and `proxy_ca_sha256`), or the `ca.pem` of `GET /info` (check `ca.sha256`). Install it in the guest trust store (for example `/usr/local/share/ca-certificates/keylatch-proxy.crt`, then `update-ca-certificates`) or point git at it with `http.sslCAInfo`. |
| Through the proxy | Every host of the listener (`github.com`, `api.github.com`, `uploads.github.com`, or the Enterprise equivalents); everything else goes direct. |
| git | `https://<host>/<owner>/<repo>.git` with no credential helper. Per owner: `git config --global http.https://github.com/<owner>/.proxy http://<owner>:<token>@<proxy>`. Any placeholder credential is replaced. |
| gh | `GH_TOKEN=<any placeholder>`, `GH_HOST=<host>`, and `HTTPS_PROXY=http://<owner>:<token>@<proxy>` chosen by the repository's owner. |
| Placeholder | git needs no credential in the URL and no credential helper. If a tool insists on one (`https://x-access-token:<placeholder>@github.com/...`), any value works: the proxy strips it. |
| Refused | Another owner's paths (403 `owner_mismatch`), repositories outside the list, administrative permissions unless allowed, unknown users (407). |

The settings below are exactly what the proxy test suite (`internal/proxy/realclients_test.go`)
gives real `git` and `gh` binaries; it clones, commits, pushes a branch (including a push over
1 MiB, which git sends chunked), runs `gh api user`, `gh pr create --draft` and `gh pr view`
against a fake GitHub, and checks that upstream never sees the placeholder or the proxy token:

```bash
# one proxy user per owner; PROXY is the listener address, TOKEN is the guest's gateway token (github.proxy)
git config --global http.sslCAInfo /etc/keylatch/proxy-ca.pem
git config --global http.https://github.com/octo/.proxy "http://octo:$TOKEN@$PROXY"
git config --global http.https://github.com/otherorg/.proxy "http://otherorg:$TOKEN@$PROXY"
git config --global credential.helper ''          # no helper; nothing to store
git clone https://github.com/octo/app.git

# gh: the proxy picks the installation from the proxy user, gh needs any token
export GH_TOKEN=placeholder GH_HOST=github.com
export HTTPS_PROXY="http://octo:$TOKEN@$PROXY"
export SSL_CERT_FILE=/etc/keylatch/proxy-ca.pem   # gh is a Go program: SSL_CERT_FILE or the system store
gh pr create --draft --head feature --base main --title "..." --body "..."
```

How the clients behave: curl (so git and gh through `HTTPS_PROXY`) sends the proxy credentials
only after a `407 Proxy Authentication Required` with `Proxy-Authenticate: Basic`, which is what
the proxy answers to a caller with no, an unknown or a wrong credential. Inside the tunnel the
proxy speaks HTTP/1.1 only; clients fall back from HTTP/2 on their own, and the proxy talks
HTTP/2 to GitHub where offered. Refused paths answer `403` with a JSON body; git prints
`The requested URL returned error: 403`. An unknown proxy user fails the tunnel (`CONNECT tunnel
failed, response 407`). Git commands that reach an owner use that owner's `.proxy` entry; a
mismatch (one owner's proxy user asking for another owner's repository) is `owner_mismatch`.

### Troubleshooting the proxy

When a guest cannot get a token the guest sees only `503 credential_unavailable`; the cause is in the
host log (`journalctl --user -u keylatch-gateway`), one line per minute for each connection, host, owner, cause and HTTP status,
never with a key, token, reference or anything GitHub answered. The line says `cause`, the
`connection`, the `owner` and the `fix`:

| `cause` | Meaning and fix |
|---|---|
| `key_unreadable` | The App id, private key or installation id of the connection cannot be read from the backend, or an external reference (`op://...`) in them does not resolve. Run `keylatch connection test github-app` and `keylatch gateway status --check-backend`; re-add the connection if a field is missing. |
| `github_refused`, `http_status=401` | GitHub did not accept the App's credentials: check `app_id` and that the private key is a current key of the App. |
| `github_refused`, `http_status=403` | The App is suspended or may not create this token (permissions). |
| `github_refused`, `http_status=404` | GitHub does not know the installation id: check `installation_<owner>` and that the App is installed on that account. |
| `github_refused`, `http_status=422` | A repository listed for the installation does not exist or the App is not installed on it. Correct the list in the file you apply, or install the App on that repository. The listener never drops a repository from the token on its own. |
| `reply_mismatch` | GitHub issued a token for other repositories or permissions than requested; it was revoked. Check the installation's repositories and permissions against the App's settings. |
| `github_unreachable` | The request to GitHub failed: check the host's network and DNS. |

A guest that gets `407` and git shows only `CONNECT tunnel failed, response 407` has either no valid
token or a proxy user name that is not an owner of the listener. The host log then says
`unknown_installation` (or `installation_required` for a Bearer credential with several
installations) and lists `configured_owners`; the user name itself is not logged.

### Risks

- A mint reads three secrets (app id, installation id, key) per installation about once an hour,
  plus start-up reads and one extra set per 401 retry (at most one per 30 seconds). Backend rate
  limits are per account, so give the service account its own vault.
- One process serves the gateway and every proxy listener; if the backend is unreachable at a
  mint, git and API calls answer 503 `credential_unavailable` until it recovers (not retried for
  5 seconds). A bind failure on any address stops the process and the service manager restarts it.
- A token lives in memory for up to an hour and can do whatever its permissions allow on its
  repositories. Anyone who can reach a listener and holds a `github.proxy` session token (or, while
  enabled, the static proxy token) can use it: keep token files 0600 and `allow_source` tight.
  A session token expires and can be revoked; the static token does neither, which is why it is
  deprecated. A CONNECT tunnel authenticated just before revocation or expiry stays open until
  the client closes it (the proxy's idle timeout is 60 seconds). Branch protection stays the merge gate.
- The CA key is a 0600 file on the host, constrained to the configured hosts.
- Exercised with real `git` and `gh` against a local fake GitHub (HTTP/2 upstream, TLS signed by a test CA). Not exercised against real GitHub, GitHub Enterprise Server, GHE.com or TPM2. A GitHub Enterprise Server host that resolves to a private address is refused by the egress guard (403 `destination_refused`) unless its entry sets `allow_private_host`.

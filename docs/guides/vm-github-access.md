---
title: Give a VM agent GitHub access through the placeholder listener
description: Let an agent in a VM clone, push and open pull requests on GitHub while the VM holds no GitHub token, using the gateway's placeholder listener and a self-renewing session token.
---

# Give a VM agent GitHub access through the placeholder listener

This is an advanced setup: it runs the gateway as a service on the host, seals the vault key as a systemd credential, serves a network listener and puts a certificate authority in the VM. If you only need to keep a key out of an agent on one machine, start with [Onboarding](../get-started/onboarding.md).

An agent in a VM needs `git clone`, `git push` and `gh pr create`, but the VM should not hold a GitHub token. The gateway on the host runs a placeholder listener for a GitHub App: the VM sends its GitHub traffic through it, the listener removes whatever `Authorization` the client sent and adds a short-lived GitHub App installation token that never leaves the host. The VM holds only a gateway session token that names what it may do, expires, renews itself and can be revoked by name.

The placeholder listener is a listener of the gateway process: the network form of the `placeholder` mode for a machine that reaches a remote gateway. It is not a separate command and not the local placeholder session that `keylatchd` serves (see [Modes](../runtime-modes.md) and [Placeholder mode](../modes/placeholder.md#the-placeholder-listener)).

## The one command

On a Linux or macOS computer that runs Keylatch, with the VM reachable over SSH:

```bash
keylatch setup github          # once, connects your GitHub App
keylatch setup vm me@devbox
keylatch doctor vm devbox      # later: finds what stopped working
```

`setup vm` first only looks: it signs in with your own SSH setup (your agent is not forwarded), finds out what the VM has and checks that the host key the VM reports is the one your SSH accepted. Then it asks which repositories the VM may use and for your consent, which lists what will be added. Only after you agree does it add anything: a key of its own for this VM, the background connection and the settings on the VM. It ends only after `git ls-remote` worked on the VM for each repository. If a first run fails or you decline, it takes back what it added here and on the VM, and says what it could not reach. The VM needs `sh`, `git` and OpenSSH 8.0 or newer; nothing is installed as root and no firewall changes.

- The key may open one port on the VM's loopback and run one script that only reports. It cannot open a shell, and a forward from the VM into this computer's network is refused. The private key is a file with no passphrase in `~/.config/keylatch/vm/NAME/`, mode 0600. Whoever steals that file, and can reach the VM's SSH port, gets exactly that: the one forward, which carries only requests to this VM's listener, and the report script. It cannot read the token (the token is sent in a request, not stored with the key), but it can keep the connection open in place of the real one.
- A user service on this computer (a systemd user unit, or a LaunchAgent on macOS) keeps `ssh -N -R` running. The gateway stays on loopback. Each VM has a listener of its own, limited to its repositories, which takes only a token with the capability `github.proxy.repository` limited, in its signed claims, to repositories that include all of the listener's. That capability is for VMs alone: the token cannot mint raw GitHub tokens at `/mint/github`, and a Docker Sandbox's token (`github.mint.repository`) is not accepted here. The static proxy token and tokens without that limit are refused there, and a VM's token works on no other listener. A VM can use at most 16 repositories.
- Names are unique: the VM's name, key, service and token are named after the host you typed. Setting up another user, or another host, under a name that is already used is refused; give it another name with a `Host` entry in your SSH settings.
- The token lasts an hour unused and 30 days in all. If the VM is unused for more than an hour, run `keylatch setup vm me@devbox` again; it asks nothing and replaces the token.
- **What this does not protect against.** Any user of the VM can connect to the VM's side of the connection, and a user of the VM can listen on that loopback port before the connection starts. Then git on the VM talks to that user's program, which can answer the proxy login and read the VM's token from the request. That token is limited to the VM's repositories and expires after an hour unused, but until then it works for them through the real connection if it is up, or through any other connection that reaches the listener. TLS between git and the proxy would not help, since the proxy login comes first. Keep other people off the VM. Anyone who can read the token file on the VM has the same access. The same goes for the host: while the connection is down, another local user of this computer could take the listener's port and read what the VM sends, including the token. The listener is on loopback, so only users of this computer can; keep other people off it too.
- Keep this computer on while the VM works. To have the service start at boot on Linux, enable lingering for your user (`loginctl enable-linger "$USER"`).
- A destination that goes through a jump host or a proxy command is not supported; use the manual steps below.
- When Keylatch is locked on this computer (the vault key is sealed), `setup vm` stops with that sentence and does nothing.

To remove a VM by hand: `systemctl --user disable --now keylatch-vm-devbox.service` and delete the unit file (macOS: `launchctl unload` and delete `io.keylatch.vm.devbox.plist`); on the VM delete `~/.config/keylatch`, remove the line ending in `keylatch-vm-devbox` from `~/.ssh/authorized_keys`, the `include.path` entry for `~/.config/keylatch/git.conf` (`git config --global --unset include.path '/home/me/.config/keylatch/git.conf'`) and `~/.local/bin/gh` if it starts with "Managed by keylatch"; here run `keylatch gateway token revoke vm-devbox --all`, delete `~/.config/keylatch/vm/devbox`, and remove the VM from `guests.json` and its listener from the gateway settings (`keylatch gateway apply`).

The rest of this guide is the manual way, and still the way for other setups.

## What you need

- A Linux host that runs the VM, with `keylatch` installed by any path in [installation](../installation.md). The service steps use systemd user units; on another host run `keylatch gateway up` in a terminal instead.
- A GitHub App installed on the account that owns the repositories, with its App ID, a private key (PEM) and the installation ID for each account.
- A backend that holds the key, set up with `keylatch setup` (see [Onboarding](../get-started/onboarding.md)).
- A VM that reaches the host over a host-only bridge. The examples use `10.0.2.2` as the host's address on that bridge and `10.0.2.0/24` as the VM subnet.
- A host firewall (firewalld, ufw) that accepts the VM subnet on the gateway port (`7878`) and the proxy port (`7879`). Both drop it by default and the VM then sees "connection refused" while the gateway listens. See [host firewall](../gateway-service.md#host-firewall) for the rules and for the NAT rule that makes the gateway refuse the host.
- If the vault key is sealed as a service credential (`kek.cred`, as in [the gateway service](../gateway-service.md#how-the-vault-opens-without-a-login)), run the host commands that open the key or the audit log (`gateway apply`, `gateway token create`, `audit tail`, `connection add`) through the [sealed-key wrapper](../gateway-service.md#run-a-command-with-the-sealed-key); they otherwise stop with "the vault key is not available to this process".

Replace these placeholders everywhere they appear: `octo` (the GitHub account that owns the repositories), `octo/app` and `octo/tools` (repositories), `123456` (App ID), `7654321` (installation ID), `devbox` (the guest's name), `10.0.2.2` and `10.0.2.0/24` (addresses), and the `op-sa` credential name and path.

## On the host

### 1. Connect the GitHub App

```bash
keylatch setup --non-interactive --vault 1password   # or: bw
keylatch connection add github-app -f app_id=123456 -f installation_octo=7654321 -f private_key=@- < app.pem
```

The private key is read from stdin and stored in the backend. Add one `-f installation_<owner>=<id>` per account the App is installed on. Keep `app.pem` in a private directory (not a synced folder, not world-readable) and remove it afterwards with `shred -u app.pem`.

### 2. Describe what the gateway serves

One file holds the listen address, the sources allowed to call it, the mint policy and the proxy listener:

```bash
cat > gateway.json <<'JSON'
{
  "schema_version": 1,
  "listen": "10.0.2.2:7878",
  "allow_source": ["10.0.2.0/24"],
  "github_mint": "github-app",
  "proxy_static_token": false,
  "connections": {
    "github-app": {
      "mint_policy": {
        "allow_repos": ["octo/app", "octo/tools"],
        "permission_ceiling": { "contents": "write", "pull_requests": "write", "metadata": "read" },
        "callers": ["service", "host"],
        "max_ttl": "1h"
      },
      "proxies": [
        { "listen": "10.0.2.2:7879", "host": "github.com", "installations": [
          { "owner": "octo", "repositories": ["octo/app", "octo/tools"] }
        ] }
      ]
    }
  }
}
JSON
keylatch gateway apply -f gateway.json --dry-run
keylatch gateway apply -f gateway.json
```

- `listen` and the proxy `listen` are IP literals on the host-only bridge address, never a wildcard. A non-loopback listener is refused without `allow_source`; give it the VM subnet and nothing wider. The gateway compares the TCP peer address before authentication.
- The proxy is limited to `octo/app` and `octo/tools`, with the default permissions (`contents:write`, `pull_requests:write`, `metadata:read`). Add `permissions` to an installation only when the agent needs more.
- `"proxy_static_token": false` turns off the static `proxy-token` file, so the session token below is the only credential the proxy accepts.
- `apply` replaces the mint policy of every connection in the file. To change the policy alone, edit its `mint_policy` in the file and apply it again. Schema and ownership rules: [gateway desired state](../gateway-apply.md).

### 3. Start the gateway

For an unattended host, run it as a service so it starts at boot and opens the vault without a login session. The backend's secret is sealed as a systemd credential first (the vault key credential and the details are in [the gateway service](../gateway-service.md#unattended-backend-access)). For 1Password, the secret is read from stdin so it stays out of argv and history (Ctrl-D twice to end):

```bash
systemd-creds encrypt --user --name=op-sa --with-key=tpm2 - ~/.config/keylatch/gateway/op-sa.cred
loginctl enable-linger "$USER"
keylatch gateway up --service --backend-credential op-sa=OP_SERVICE_ACCOUNT_TOKEN:$HOME/.config/keylatch/gateway/op-sa.cred
systemctl --user enable --now keylatch-gateway.service
```

For Bitwarden, seal the session instead (`--name=bw-session`, file `bw-session.cred`) and pass `--backend-credential bw-session=BW_SESSION:$HOME/.config/keylatch/gateway/bw-session.cred`. Use `--with-key=host` on a host without a TPM2.

For a trial in a terminal, `keylatch gateway up` reads the same settings. `--proxy-listen 10.0.2.2:7879=github-app` starts that proxy listener for one run, if the config has a matching entry.

Check it:

```bash
keylatch gateway status --json
keylatch gateway status --check-backend
```

`proxies` in the status output lists the listener and its repositories, and `proxy_caller_auth` is `["session"]`.

### 4. Create the guest token

```bash
keylatch gateway token create devbox --allow github.proxy --allow github.mint \
  --ttl 1h --renewable-for 720h --out ./devbox-token
keylatch gateway status --json | jq -r .proxy_ca_pem > ./keylatch-proxy-ca.pem
```

Creating a token with capabilities needs your approval at the host terminal; an agent session on the host cannot do it. With a sealed vault key, run the first command through the [wrapper](../gateway-service.md#run-a-command-with-the-sealed-key) with `--pty` (so the approval prompt reaches you) and an absolute `--out`. `--out` writes only the token, atomically, mode 0600, and prints nothing secret. The token lives for an hour and renews itself while it is used, up to the `--renewable-for` limit (a token cannot be created for longer than an hour at a time, `--ttl 8h` is refused). Deliver it and start renewal in the VM (below) before it expires. `github.proxy` lets the token authenticate to the proxy; `github.mint` is only needed if the guest also calls `POST /mint/github`. Copy `devbox-token` and `keylatch-proxy-ca.pem` into the VM by the means you already provision it with, then delete the host copies. The CA is public; the token is not.

## In the VM

### 1. Trust the proxy CA

Debian and Ubuntu:

```bash
sudo install -m 0644 keylatch-proxy-ca.pem /usr/local/share/ca-certificates/keylatch-proxy.crt
sudo update-ca-certificates
```

Fedora and RHEL:

```bash
sudo install -m 0644 keylatch-proxy-ca.pem /etc/pki/ca-trust/source/anchors/keylatch-proxy.pem
sudo update-ca-trust
```

On another system, skip the system store. Keep the PEM somewhere permanent, for example `~/.config/keylatch/proxy-ca.pem`, run `git config --global http.sslCAInfo "$HOME/.config/keylatch/proxy-ca.pem"` for git, and add `export SSL_CERT_FILE="$HOME/.config/keylatch/proxy-ca.pem"` to the `gh` wrapper in step 3 for `gh`.

The CA is name-constrained to the configured GitHub hosts, so trusting it does not let the proxy vouch for any other site. Before relying on it, check that the SHA-256 of the certificate you installed is the one the host reports. In the VM:

```bash
openssl x509 -in keylatch-proxy-ca.pem -noout -fingerprint -sha256 | cut -d= -f2 | tr -d ':' | tr 'A-F' 'a-f'
```

On the host, `keylatch gateway status --json` prints the same digest as `proxy_ca_sha256` (lowercase hex, no colons). They must match.

### 2. Keep the token in a private file

```bash
install -d -m 0700 ~/.config/keylatch
install -m 0600 devbox-token ~/.config/keylatch/token
shred -u devbox-token
```

### 3. Point git and gh at the proxy

The proxy user name is the GitHub account that owns the repository; the password is the session token. The token changes when it renews, so `gh` reads it from the file each time it runs:

```bash
install -d ~/.local/bin
cat > ~/.local/bin/gh <<'SH'
#!/bin/sh
TOKEN=$(cat "$HOME/.config/keylatch/token")
export HTTPS_PROXY="http://${GH_PROXY_OWNER:-octo}:${TOKEN}@10.0.2.2:7879"
export GH_HOST=github.com GH_TOKEN=placeholder
exec "${GH_REAL:-/usr/bin/gh}" "$@"
SH
chmod +x ~/.local/bin/gh
```

`GH_TOKEN` is any placeholder; the proxy replaces it. Put `~/.local/bin` first in `PATH`. The wrapper runs the real `gh` at `/usr/bin/gh`; set `GH_REAL` in the environment if yours is elsewhere. Set `GH_PROXY_OWNER` for repositories of another owner.

For git, the proxy setting lives in a private include file that the renewal script below rewrites, so the credential is never in `~/.gitconfig` (mode 0644 by default) or on a command line:

```bash
git config --global credential.helper ''
git config --global include.path "$HOME/.config/keylatch/git-proxy.conf"
```

`git config -l` and `git config --show-origin -l` print included values, so do not paste their output anywhere.

### 4. Keep the token in the VM

The token lives for an hour and renews itself while the VM uses it: the gateway moves its expiry out whenever more than half the hour has passed, until the `--renewable-for` deadline. There is nothing to run on a timer, and the VM needs no `keylatch` binary or vault. The token string never changes, so the git include file is written once:

```bash
umask 077
DIR="$HOME/.config/keylatch"
printf '[http "https://github.com/octo/"]\n\tproxy = http://octo:%s@10.0.2.2:7879\n' "$(cat "$DIR/token")" > "$DIR/git-proxy.conf"
```

A token that the VM does not use for longer than its lifetime has expired, and so has one that reached the `--renewable-for` deadline. Create a new token on the host and deliver it again; the git include file is written from it the same way.

## Verify

In the VM, with no GitHub token anywhere (`env | grep -i -E 'gh_|github|proxy'` prints nothing):

```bash
git clone https://github.com/octo/app.git
cd app
git switch -c vm-check
git commit --allow-empty -m "check the proxy"
git push -u origin vm-check
gh pr create --draft --title "Check the proxy" --body "Opened from a VM with no GitHub token."
```

Then confirm a repository outside the list fails:

```bash
git clone https://github.com/octo/not-listed.git      # 403 repository_not_allowed
```

On the host, `keylatch audit tail` shows each mint (`via: proxy`) and each denial, never the token. The service log is `journalctl --user -u keylatch-gateway`.

## What the VM can and cannot do

- It can do what the installation's permissions allow on the listed repositories while it holds a valid session token: push branches, open and update pull requests, call the GitHub API for those repositories. A `pull_requests:write` token can merge a pull request, so branch protection on the repository stays the merge gate.
- It never sees the App private key or an installation token. The proxy strips the client's `Authorization` and adds the token on the host, and redirects from GitHub go back to the VM without it.
- It cannot reach another owner's repositories, repositories outside the list, `/app`, `/installation`, `/applications`, or administrative permissions unless you allowed them.
- It can use the proxy only from `allow_source`, and only with a valid, unrevoked session token.
- Anything that can read the token file in the VM can use the proxy until the token expires or is revoked. Keep the file 0600 and the subnet tight.
- A tunnel opened just before revocation or expiry stays open until the client closes it; the proxy's idle timeout is 60 seconds.
- The VM boundary is the hypervisor's, not keylatch's. See the [threat model](../security/threat-model.md) for what keylatch does and does not protect against, and the listener's [risks](../gateway-service.md#risks).

## Rotate and revoke

- **Tokens** renew themselves in the VM as above. Replace one by creating a new token with `--out`, copying it over and running `keylatch gateway token revoke devbox --keep-newest`; the older token and its renewal chain are revoked.
- **Cut a guest off by name.** `keylatch gateway token list` shows the active tokens; `keylatch gateway token revoke devbox --all` revokes every active token of that actor, and revoking a token also revokes what was renewed from it. Without `--all`, the command lists the matches and revokes nothing when the actor has more than one active token. The proxy and the gateway both refuse the token at once.
- **The GitHub App key.** Generate a new private key in the App's settings, store it, restart the gateway to drop the cached installation tokens, then delete the old key in GitHub:

  ```bash
  keylatch connection add github-app -f app_id=123456 -f installation_octo=7654321 -f private_key=@- < new-app.pem
  systemctl --user restart keylatch-gateway.service
  ```

  Guests keep working: they never held the key.
- **The proxy CA.** Delete `proxy-ca.pem` and `proxy-ca.key` in the gateway directory and restart the gateway; every guest must then trust the new CA. Adding a host to the placeholder listener needs the same.

## Troubleshooting

| Symptom | Cause and fix |
|---|---|
| `CONNECT tunnel failed, response 407` | The user name is not an installation owner, or the token is missing, expired or revoked. The host log says `unknown_installation` for the first and lists the configured owners. Check `keylatch gateway token list` on the host. |
| 407 `installation_required` | Bearer auth with several installations on the listener. Use `http://OWNER:TOKEN@...`. |
| `SSL certificate problem` | The proxy CA is not trusted in the VM, or the host's CA changed. Compare fingerprints and reinstall the CA from `keylatch gateway status --json`. `gh` needs the system store or `SSL_CERT_FILE`. |
| Connection refused or timeout | The host firewall does not accept the VM subnet on the port (firewalld, ufw: see [host firewall](../gateway-service.md#host-firewall)), the listener is not on the bridge address, or the gateway is not running. `keylatch gateway status --json` on the host. |
| 403 `source_not_allowed` from the host itself or from the VM | The VM's address is outside `allow_source`, or a NAT masquerade rule on the VM subnet also catches the loopback interface and changes the source the gateway sees. See [NAT on the VM subnet](../gateway-service.md#nat-on-the-vm-subnet). |
| 403 `owner_mismatch`, `repository_not_allowed`, `route_not_allowed` | The path names another owner, a repository outside the list, or an unsupported route. Edit `gateway.json` and apply it. |
| 403 `mint_denied` | The request exceeds the mint policy: a repository outside `allow_repos` or a permission above the ceiling. |
| 503 `credential_unavailable` | The host could not get a GitHub token. The guest is told nothing more; the host log (`journalctl --user -u keylatch-gateway`) names the cause, the connection and the owner, and what to do: the key or an `op://` reference cannot be read, GitHub refused the request (401, 403, 404, 422) or its reply did not match. HTTP 422 means a repository listed for the installation does not exist or the App is not installed on it. See [troubleshooting the proxy](../gateway-service.md#troubleshooting-the-proxy). |
| 401 `token_expired`, `token_revoked` or `token_invalid` | The token expired because the VM was off or did not use it for longer than its lifetime, it reached its `--renewable-for` limit, or it was revoked. An expired token cannot be renewed: create a new token on the host. |

## Related

- [Gateway desired state](../gateway-apply.md)
- [Running the gateway as a service](../gateway-service.md), including the proxy's route and error behaviour
- [CLI reference: gateway](../cli-reference.md#keylatch-gateway)
- [Threat model](../security/threat-model.md)

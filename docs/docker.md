---
title: Container + CLI
description: Run the keylatch gateway in Docker against the Bitwarden or 1Password vault you already use, and give agents in other containers short-lived session tokens.
---

# Container + CLI

Your secrets stay in the vault you already use, such as 1Password or Bitwarden, and keylatch routes your agents through its local gateway to vault references, so agents and the processes they run get short-lived session tokens, never your keys.

This page is the container way to run that gateway. The image runs the gateway and nothing
else; the keylatch CLI inside the container sets it up and issues tokens. What the gateway can
do is described once, in the [docs home](index.md).

- **No local secret store.** The container connects to your existing vault without a person at
  a prompt. Secret values stay in the vault and are read when a request needs one.
- **The state volume** holds keylatch's configuration and its own keys only (see
  [What the container keeps](#what-the-container-keeps)).
- **Setup and tokens** run through `docker compose exec` with the CLI in the container.
  Issuing a token needs a person at the terminal, so it uses `-it`.
- **Agents** in other containers or VMs call the gateway with a session token. They never see
  a provider key or a vault credential.

The recipes are in [`examples/docker`](https://github.com/keylatch/keylatch/tree/main/examples/docker):
`compose.yaml` for Bitwarden, `compose.1password.yaml` and `Dockerfile.op` for 1Password.

## Bitwarden

The image bundles the open-source Bitwarden CLI (`bw`). It logs in with a
[personal API key](https://bitwarden.com/help/personal-api-key/). The API key only logs the CLI
in: the vault stays locked until the master password unlocks it. The container therefore holds
both, as Docker secrets.

### 1. Get the recipe and pin a version

```bash
mkdir keylatch-gateway && cd keylatch-gateway
export KEYLATCH_VERSION="$(curl -fsSL https://api.github.com/repos/keylatch/keylatch/releases/latest | sed -n 's/.*"tag_name": *"v\{0,1\}\([^"]*\)".*/\1/p')"
echo "$KEYLATCH_VERSION"
curl -fsSLO "https://raw.githubusercontent.com/keylatch/keylatch/v${KEYLATCH_VERSION}/examples/docker/compose.yaml"
```

Keep `KEYLATCH_VERSION` set (or write it to a `.env` file next to `compose.yaml`) for every
`docker compose` command below. See [Tags and upgrades](#tags-and-upgrades).

### 2. Create the Docker secrets

Each secret is a file in `./secrets`. The values are typed at a hidden prompt, so they are not
in your shell history.

```bash
mkdir -p secrets && chmod 700 secrets
head -c 32 /dev/urandom > secrets/keylatch_age_identity
read -rs -p 'Bitwarden API key client_id: ' v && printf '%s' "$v" > secrets/bw_clientid; unset v; echo
read -rs -p 'Bitwarden API key client_secret: ' v && printf '%s' "$v" > secrets/bw_clientsecret; unset v; echo
read -rs -p 'Bitwarden master password: ' v && printf '%s' "$v" > secrets/bw_password; unset v; echo
sudo chown 65532:65532 secrets/* && sudo chmod 0400 secrets/*
```

- `keylatch_age_identity` is the key that wraps keylatch's own keys on the state volume. Keep a
  copy somewhere safe: without it the volume cannot be opened.
- The container runs as UID 65532. A secret file must be a regular file that no group or other
  user can write, owned by that user (or root). With rootless Podman use
  `podman unshare chown 65532:65532 secrets/*` instead of `sudo chown`.
- Self-hosted Vaultwarden or Bitwarden EU: set `KEYLATCH_BW_SERVER` in `compose.yaml`.

### 3. Set up keylatch in the container (once)

```bash
docker compose run --rm keylatch setup --non-interactive --vault bitwarden
docker compose run --rm keylatch gateway up
```

These write the configuration, the keyring and the gateway signing key to the state volume,
wrapped by the age identity. They run before the gateway starts, so they use one-off containers.

### 4. Start the gateway

```bash
docker compose up -d
docker compose logs keylatch
```

The log ends with `gateway: listening on 172.30.0.2:7878`. The gateway listens only on the
`agents` network and refuses callers outside `172.30.0.0/24` before authentication. A wildcard
listen address is refused, which is why the recipe uses a fixed address. The recipe sets both
in `compose.yaml`: `KEYLATCH_GATEWAY_LISTEN` is the address and `KEYLATCH_GATEWAY_ALLOW_SOURCE`
the allowed callers. No port is published to the host.

### 5. Add a connection

```bash
docker compose exec -it keylatch /keylatch connection add openrouter
docker compose restart keylatch
```

`connection add` asks for the key and stores it as an item in your Bitwarden vault, not in the
container. To use an item you already have, pass a reference instead:
`--provider-ref api_key=bw://personal/-/OpenRouter/api_key`. The gateway reads its connections
at start, so restart it after adding one.

### 6. Issue a session token

```bash
docker compose exec -it keylatch /keylatch gateway token create my-agent --allow openrouter.chat.completion --ttl 1h
```

keylatch asks you to type `yes` to approve the token. It prints the token once; give it to the
agent as `KEYLATCH_GATEWAY_TOKEN`. Tokens expire (at most 1 hour), can be limited with
`--max-uses` and revoked with `gateway token revoke`. See
[`gateway token create`](cli-reference.md#keylatch-gateway-token-create).

### 7. Point the agent at the gateway

Put the agent's container on the `agents` network (the recipe has a commented example) and give
it `http://172.30.0.2:7878` as the gateway URL and the token as a bearer token. The gateway checks
the token's capabilities, reads the provider key from your vault and sends the request upstream.
The agent never receives the key.

### Known limitation: the Host header

The gateway accepts a request only when its `Host` header is a loopback address or the
provider's own host. A caller on a container network reaches the gateway by its network
address, so it must set `Host` to the provider host, for example:

```bash
curl http://172.30.0.2:7878/sdk/openrouter/api/v1/models \
  -H "Authorization: Bearer $KEYLATCH_GATEWAY_TOKEN" -H "Host: openrouter.ai"
```

Without it the gateway answers `400 substitution_blocked`. The gateway does not accept its own listen
address as `Host`.

## 1Password

The container uses a
[1Password service account](https://developer.1password.com/docs/service-accounts/) with access
to one vault. The image does not bundle `op`. `Dockerfile.op` adds it from 1Password's own
image in two lines:

```dockerfile
ARG KEYLATCH_IMAGE=ghcr.io/keylatch/keylatch:latest
FROM ${KEYLATCH_IMAGE}
COPY --from=docker.io/1password/op:2 /usr/local/bin/op /usr/local/bin/op
```

`op` is a static binary, so nothing else is needed. `compose.1password.yaml` passes the pinned
keylatch release as `KEYLATCH_IMAGE`; in your copy, also pin an exact `op` version.

```bash
curl -fsSLO "https://raw.githubusercontent.com/keylatch/keylatch/v${KEYLATCH_VERSION}/examples/docker/compose.1password.yaml"
curl -fsSLO "https://raw.githubusercontent.com/keylatch/keylatch/v${KEYLATCH_VERSION}/examples/docker/Dockerfile.op"
mkdir -p secrets && chmod 700 secrets
head -c 32 /dev/urandom > secrets/keylatch_age_identity
read -rs -p '1Password service account token: ' v && printf '%s' "$v" > secrets/op_service_account_token; unset v; echo
sudo chown 65532:65532 secrets/* && sudo chmod 0400 secrets/*
docker compose -f compose.1password.yaml build
docker compose -f compose.1password.yaml run --rm keylatch setup --non-interactive --vault 1password
docker compose -f compose.1password.yaml run --rm keylatch gateway up
docker compose -f compose.1password.yaml up -d
```

Connections and tokens work as in steps 5 to 7, with `-f compose.1password.yaml`. Set
`KEYLATCH_OP_VAULT` in the compose file to the vault the service account can read. With a
read-only service account, connect items you created in 1Password by reference:
`--provider-ref api_key=op://Keylatch/OpenRouter/api_key`.

The token reaches the container as the file named by `KEYLATCH_OP_SERVICE_ACCOUNT_TOKEN_FILE`.
keylatch reads it for each `op` call and passes it to `op` in that process's environment only.

**1Password Connect** is not usable in the image: this build refuses the `op-connect` backend.
Teams on 1Password Connect cannot use the container.

## What the container keeps

| Where | What | Notes |
|-------|------|-------|
| State volume (`/home/nonroot/.keylatch`) | `config.json`, connections and vault references, policy, gateway settings | No secret values |
| State volume | keyring, gateway signing key, audit log and its key, session token records | Wrapped by the age identity; token records hold no token values |
| Docker secret | `keylatch_age_identity` | The key-encryption key for keylatch's own keys |
| Docker secret | Bitwarden API key (`bw_clientid`, `bw_clientsecret`) and master password (`bw_password`), or the 1Password service account token | Vault access credentials, listed openly; never on the state volume |
| `/tmp` (tmpfs) | `bw` login state, the gateway PID file | Gone on restart |
| Process memory | The unlocked Bitwarden session | Never written to disk; unlocked again when it expires |

Secret values themselves stay in your vault.

## Status and health

```bash
docker compose ps                                  # health from the image's HEALTHCHECK (keylatch health)
docker compose exec keylatch /keylatch gateway status
docker compose exec keylatch /keylatch gateway token list
curl -fsS http://172.30.0.2:7878/health            # from a Linux host; the host's bridge address is in 172.30.0.0/24
```

## Tags and upgrades

Images are published to `ghcr.io/keylatch/keylatch` for linux/amd64 and linux/arm64:

| Tag | Meaning |
|-----|---------|
| `X.Y.Z` (each release) | That release, multi-arch. Never moves. |
| `X.Y.Z-amd64`, `X.Y.Z-arm64` | One architecture of that release |
| `latest` | The newest stable release. Moves with every release; pre-releases do not move it |

Pin an exact release, or a digest (`ghcr.io/keylatch/keylatch@sha256:...`), and never run
`latest` in production. Release images are signed and carry an SBOM attestation; see
[Verifying releases](verifying-releases.md).

To upgrade, read the release notes, then change `KEYLATCH_VERSION` and restart:

```bash
docker compose pull && docker compose up -d
```

The state volume carries over. To roll back, set the previous version and run the same
command. With 1Password, rebuild the image instead: `docker compose -f compose.1password.yaml build --pull`.

## Rotate credentials

- **Bitwarden API key or master password:** replace the file in `./secrets` (same owner and mode),
  then `docker compose restart keylatch`. The restart clears `bw`'s login state, so it logs in
  again with the new key.
- **1Password service account token:** replace the file. It is read for each `op` call, so no
  restart is needed.
- **Age identity:** there is no in-place rotation. Stop the gateway, remove the state volume
  (`docker compose down -v`), create a new identity and repeat steps 3 to 5. Your secret values
  are in the vault and are not affected; session tokens issued before stop working.

## Bundled software

The image contains the Bitwarden CLI open-source build (GPL-3.0), pinned by version and
checksum. Its license and a pointer to its source are in `/licenses/bitwarden-cli`. `op` is not
bundled.

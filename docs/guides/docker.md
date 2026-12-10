---
title: Run the gateway in Docker
description: Start the keylatch gateway in a container against your Bitwarden or 1Password vault, connect a provider, give agents in other containers a token and check that it works.
---

# Run the gateway in Docker

Your secrets stay in the vault you already use, such as 1Password or Bitwarden. In Docker the gateway runs in a container, and agents in other containers call it with a short-lived session token instead of a provider key.

The system broker does not apply inside the container. The image runs the gateway and nothing else, the vault login comes from a secret file you mount, and the keylatch command line inside the container sets it up and issues tokens. What the gateway can do is described once, in the [docs home](../index.md).

## The short way

On a computer with Docker, run one command in a terminal:

```bash
keylatch setup docker
```

It asks where you keep your keys (1Password or Bitwarden), takes your vault login and your OpenRouter key at hidden prompts, starts the gateway and asks you to type `yes` to give agents a token. It prints `Finished` only after a real chat request, which needs your OpenRouter key, has gone through the gateway; if that request fails it says `Saved, not tested yet.` and what to do next. Run it again at any time: it skips what is done and asks nothing when everything works.

- Before it asks for anything secret it shows the image, the path of the `docker` program it found (it refuses a relative path or a folder anyone can write to) and, when Docker is not the default local one, the Docker it will use. It refuses a Docker on another computer (`tcp://` or `ssh://`), because the vault login would travel there, and it stops if it cannot tell which Docker it is talking to. A local socket in a standard place (the system Docker or Podman socket, or one in your own runtime directory) is used without a question; any other socket must belong to you or to root and you must type `yes` to use it. It also refuses to run when a compose override file sits in its folder, `~/.config/keylatch/docker`, which holds the recipe and no secret.
- The image is named by its release tag. A tag is not pinned and can change; the screen says so. A release built with its image digest pins the image by that digest instead.
- The vault login goes into a Docker volume that is mounted read-only in the gateway container and in no other container of the setup. It is never in a command line, an environment variable or a file on your computer. Anyone who can use the Docker socket can still read every Docker volume.
- It picks a free address range for the gateway's network, so it does not clash with your other Docker networks, and it runs only once at a time.
- The agent token lives in a separate volume, `keylatch-gateway-tokens`, as the file `t/agent`. It keeps working while it is used, for up to 30 days, and ends after an hour without use; run the command again to renew it. An agent container on the network `keylatch-gateway_agents` calls the gateway at the address the command prints, and the token must reach the agent as a file or on standard input, as in step 4.
- Run it yourself, in a terminal. It declines to start when it detects an AI agent session, from the environment and the process ancestry. That is a safeguard against a mistake, not a barrier: an agent that can run Docker commands can read every volume, start containers and type `yes` into the container's prompt itself, so it is as powerful as an administrator. The `yes` you type is your decision, not a lock an agent with Docker access cannot pick. Do not give an agent access to the Docker socket.
- With 1Password the service account must be able to read a vault named `Keylatch`. The `op` image that adds the 1Password command line is pulled by its tag, not pinned.

On Windows, if the `docker.exe` it finds is not in Program Files (or Program Files (x86)), it asks you to type `yes` before it runs anything; it remembers that path, and a different path asks again.

To remove it again, run the command it prints at the end: it takes down the container and removes the Docker volumes it made. Disconnect the containers you connected with `docker network disconnect` first, since a network with a container on it cannot be removed, and delete the marked block from their shell profiles.

### Connect a container that already runs

Start the container as usual, then run one command on your own computer:

```bash
keylatch setup docker --agent my-agent   # a container, by name
keylatch setup devcontainer              # the dev container of the folder you are in
```

`setup devcontainer` finds the running dev container by the `devcontainer.local_folder` label that dev container tools put on it, and asks which one only when several belong to the folder. It shows the container's name, image and short id, and asks you to type `yes` when the label names a folder above the one you are in. Both commands then:

- join the container to the Keylatch network;
- make a pass for this container alone, named `docker-<name>-<hash>` after the container (or, for a dev container, its folder), so that `keylatch gateway token revoke <that name>` stops this container and no other. The name stays the same after a rebuild;
- put the pass in `~/.config/keylatch/token` of the container's user, readable by that user alone, sent over standard input, never in a command line;
- add one block between `# >>> keylatch >>>` and `# <<< keylatch <<<` to that user's shell profile (`.bashrc`, `.zshrc` or `.profile`, by the user's login shell). It sets `OPENROUTER_BASE_URL` and `OPENROUTER_API_KEY` from the file. Delete those lines to remove it;
- send a test request from inside the container, which needs `curl` there, and then check from a container of Keylatch's own that the gateway accepts the pass. It prints `Finished` only if both worked. What the container prints is only what it says; the second check is what Keylatch sees for itself.

They change nothing in your project, so teammates without Keylatch are not affected. After you rebuild a dev container, run the command again: while its pass is still valid it asks nothing.

Every program in that container's shells can read the pass: it is in the environment variable `OPENROUTER_API_KEY` so that ordinary SDKs work without changes. Connect only containers whose programs you are willing to give OpenRouter access. Containers on the Keylatch network can also reach one another and each other's ports, and a program in one can interfere with the traffic of another; do not put containers you do not trust on the network together.

The pass keeps working while the container uses it, for up to 30 days, and ends after an hour unused. When it has ended, requests from the container are refused until you run the command again, which asks you to type `yes` for a new pass. Running the command again while the pass is still valid renews it. A new terminal in the container picks up a new pass.

A container is refused, with `This container controls Docker, so Keylatch cannot protect your keys from it.`, when it is privileged, shares the computer's process, network, IPC, user, UTS or cgroup space, or the space of another container, has the Docker or Podman socket or a folder that holds it, can reach a Docker host over the network, has a device or device rules, has a capability such as `SYS_ADMIN` or `NET_ADMIN`, mounts a folder of Keylatch's own state or a folder above or below one (your home folder, `/home`, `/etc`, `/proc` and the like), or mounts Keylatch's login volume. Where the pass would be written, it is also refused when a folder of your computer is mounted there, or when the file or its folder is a link that leads out of the user's home. If Docker's own safety checks (seccomp, AppArmor, system file hiding or SELinux labels) are turned off for the container, as some dev container templates do, it tells you in one sentence and asks for a `yes` before it gives the container a pass. Run these commands yourself in a terminal, not through an AI agent.

The steps below do the same by hand, and apply when you want a different layout.

The steps are the same on both paths:

1. Choose a vault and log in from a secret file.
2. Start the gateway and connect a provider.
3. Check that the gateway is healthy.
4. Give an agent in another container a token.
5. Try it with `curl`.

The recipes are in [`examples/docker`](https://github.com/keylatch/keylatch/tree/main/examples/docker): `compose.yaml` for Bitwarden, and `compose.1password.yaml` with `Dockerfile.op` for 1Password.

## Before you start

- Docker Engine 25 or later with Compose 2.20.2 or later (the health check uses `start_interval`), on Linux, or a current Docker Desktop on macOS and Windows. Rootless Podman works too.
- A Bitwarden or 1Password account that already exists. The OS keychain does not exist inside a container, so Docker offers these two vaults only.
- A release to pin. Images are published to `ghcr.io/keylatch/keylatch` for linux/amd64 and linux/arm64. Pin an exact release and never run `latest`:

```bash
export KEYLATCH_VERSION=0.1.0
```

Keep it set for every command below, or write `KEYLATCH_VERSION=0.1.0` to a `.env` file next to `compose.yaml`.

## 1. Choose a vault and log in from a secret file

Each secret is a file in `./secrets`, mounted into the container under `/run/secrets`. The values are typed at a hidden prompt, so they are not in your shell history, and they never go into an image layer or an environment variable.

### Bitwarden

The image bundles the open-source Bitwarden command line (`bw`). It logs in with a [personal API key](https://bitwarden.com/help/personal-api-key/), which only logs the command line in: the vault stays locked until the master password unlocks it. The container therefore needs all three values.

```bash
mkdir -p secrets && chmod 700 secrets
head -c 32 /dev/urandom > secrets/keylatch_age_identity
read -rs -p 'Bitwarden API key client_id: ' v && printf '%s' "$v" > secrets/bw_clientid; unset v; echo
read -rs -p 'Bitwarden API key client_secret: ' v && printf '%s' "$v" > secrets/bw_clientsecret; unset v; echo
read -rs -p 'Bitwarden master password: ' v && printf '%s' "$v" > secrets/bw_password; unset v; echo
sudo chown 65532:65532 secrets secrets/* && sudo chmod 0500 secrets && sudo chmod 0400 secrets/*
```

The container reads them through `KEYLATCH_BW_CLIENTID_FILE`, `KEYLATCH_BW_CLIENTSECRET_FILE` and `KEYLATCH_BW_PASSWORD_FILE`. For a self-hosted Vaultwarden or Bitwarden EU, also set `KEYLATCH_BW_SERVER`.

### 1Password

The container uses a [1Password service account](https://developer.1password.com/docs/service-accounts/) with access to one vault. The image does not bundle `op`; `Dockerfile.op` adds it from 1Password's own image in two lines, and the compose file builds that for you.

```bash
mkdir -p secrets && chmod 700 secrets
head -c 32 /dev/urandom > secrets/keylatch_age_identity
read -rs -p '1Password service account token: ' v && printf '%s' "$v" > secrets/op_service_account_token; unset v; echo
sudo chown 65532:65532 secrets secrets/* && sudo chmod 0500 secrets && sudo chmod 0400 secrets/*
```

The container reads the token through `KEYLATCH_OP_SERVICE_ACCOUNT_TOKEN_FILE`, and `KEYLATCH_OP_VAULT` names the vault the service account can read. Set it in `compose.1password.yaml`. 1Password Connect is not usable in the image.

### About these files

- `keylatch_age_identity` is the key that wraps keylatch's own keys on the state volume. Keep a copy somewhere safe: without it the volume cannot be opened.
- The container runs as user 65532, so the `secrets` directory must be traversable by it too: the `chown` and `chmod 0500` above give it to that user. To change a file later, use `sudo`. A secret file must be a regular file that no group or other user can write, owned by that user or by root. With rootless Podman use `podman unshare chown 65532:65532 secrets/*` instead of `sudo chown`. On a host with SELinux, use `:ro,z` on the secrets mount of a `docker run` command.

## 2. Start the gateway and connect a provider

Pick one path.

### Compose

Get the recipe for your release, set the vault up once, connect a provider, then start the gateway.

```bash
mkdir keylatch-gateway && cd keylatch-gateway
curl -fsSLO "https://raw.githubusercontent.com/keylatch/keylatch/v${KEYLATCH_VERSION}/examples/docker/compose.yaml"
# create ./secrets as in step 1, then:
docker compose run --rm keylatch setup --vault bitwarden --broker=no --yes
docker compose run --rm keylatch connection add openrouter
docker compose up -d --wait
```

For 1Password, download `compose.1password.yaml` and `Dockerfile.op` instead, build once, and add `-f compose.1password.yaml` to every `docker compose` command:

```bash
curl -fsSLO "https://raw.githubusercontent.com/keylatch/keylatch/v${KEYLATCH_VERSION}/examples/docker/compose.1password.yaml"
curl -fsSLO "https://raw.githubusercontent.com/keylatch/keylatch/v${KEYLATCH_VERSION}/examples/docker/Dockerfile.op"
docker compose -f compose.1password.yaml build
docker compose -f compose.1password.yaml run --rm keylatch setup --vault 1password --broker=no --yes
```

`setup` is the guided first run; with `--yes` it never prompts and takes the vault from the flag. Without a terminal it prints its machine-readable result as the last line of stderr. `connection add` asks for the provider key at a hidden prompt and stores it as an item in your vault, not in the container. To use an item you already have, pass a reference instead: `--provider-ref api_key=bw://personal/-/OpenRouter/api_key`, or `--provider-ref api_key=op://Keylatch/OpenRouter/api_key` for 1Password. `up -d --wait` returns when the health check reports healthy.

The gateway listens on `172.30.0.2:7878` inside the `agents` network and refuses callers outside `172.30.0.0/24`. Use the container's own address, not a wildcard: the health check reports a wildcard or a host name as unhealthy, which is why the recipe uses a fixed address. No port is published to the host.

### docker run

The same thing without Compose. Create the network and the state volume once. The network has a fixed address range so the gateway can name its listen address and its allowed callers.

```bash
docker network create --subnet 172.30.0.0/24 keylatch-agents
docker volume create keylatch-state
KL=(--network keylatch-agents --ip 172.30.0.2
    --read-only --cap-drop ALL --security-opt no-new-privileges:true
    --tmpfs /tmp:size=64m,mode=1777
    -v keylatch-state:/home/nonroot/.keylatch
    -v "$PWD/secrets:/run/secrets:ro"
    -e KEYLATCH_GATEWAY_LISTEN=172.30.0.2:7878
    -e KEYLATCH_GATEWAY_ALLOW_SOURCE=172.30.0.0/24
    -e KEYLATCH_AGE_IDENTITY=/run/secrets/keylatch_age_identity
    -e KEYLATCH_BW_CLIENTID_FILE=/run/secrets/bw_clientid
    -e KEYLATCH_BW_CLIENTSECRET_FILE=/run/secrets/bw_clientsecret
    -e KEYLATCH_BW_PASSWORD_FILE=/run/secrets/bw_password)
IMAGE="ghcr.io/keylatch/keylatch:${KEYLATCH_VERSION}"

docker run --rm "${KL[@]}" "$IMAGE" setup --vault bitwarden --broker=no --yes
docker run --rm -it "${KL[@]}" "$IMAGE" connection add openrouter
docker run -d --name keylatch --restart unless-stopped "${KL[@]}" "$IMAGE"
```

The image's default command is `gateway up`. The container is named `keylatch`, so every `docker compose exec keylatch` command below becomes `docker exec keylatch`. For 1Password, build the image from `Dockerfile.op` and replace the three Bitwarden variables with `-e KEYLATCH_OP_SERVICE_ACCOUNT_TOKEN_FILE=/run/secrets/op_service_account_token` and `-e KEYLATCH_OP_VAULT=Keylatch`.

### What the container keeps

| Where | What |
|-------|------|
| State volume (`/home/nonroot/.keylatch`) | Configuration, connections and vault references, policy, gateway settings. Also keylatch's own keys (the keyring, the gateway signing key, the audit log key), wrapped by the age identity. No secret values and no token values |
| Secret files | The age identity and the vault login. Never on the state volume |
| `/tmp` (tmpfs) | `bw` login state and the gateway PID file. Gone on restart |
| Process memory | The unlocked Bitwarden session. Never written to disk; unlocked again when it expires |

Secret values stay in your vault and are read when a request needs one.

## 3. Check that the gateway is healthy

```bash
docker inspect --format '{{.State.Health.Status}}' "$(docker compose ps -q keylatch)"
docker inspect --format '{{.State.Health.Status}}' keylatch   # docker run path
```

It prints `starting`, `healthy` or `unhealthy`. `docker compose ps` shows the same state in its status column.

The check is `keylatch health`, written in exec form (`["/keylatch", "health"]`) because the image is distroless and has no shell, so a shell one-liner such as `curl ... || exit 1` cannot run in it. It is a readiness probe only: it sends no token, reads no secret and prints no credential value. It exits 0 (healthy) when all of these hold, and 1 (unhealthy) otherwise:

- the config file and the keyring exist, are readable and the config loads, so a container that was not set up is unhealthy;
- the gateway answers `GET /health` with a 2xx status at its listen address, within 3 seconds. The address is the one in the operator config, else `KEYLATCH_GATEWAY_LISTEN` (as in the recipe), else `127.0.0.1:7878`. It must be an IP address and port. Flags passed to `gateway up` are not seen by the check.

The call comes from the container's own address. The gateway lets that exact request through even when `KEYLATCH_GATEWAY_ALLOW_SOURCE` leaves the address out, so a narrowed allowlist does not have to include it: only a `GET` or `HEAD` for `/health` whose caller address is the gateway's own address is let through. Every other request from that address is still checked against the allowlist and audited. The image sets the timings: a check every 2 seconds while the container starts, every 10 seconds after that, and unhealthy after three failures in a row. To see what the check prints and what the gateway is doing:

```bash
docker compose exec keylatch /keylatch health
docker compose exec keylatch /keylatch gateway status
docker compose logs keylatch
```

The log of a gateway that is ready ends with `gateway: listening on 172.30.0.2:7878`.

## 4. Give an agent a token

An agent in another container never receives a provider key or a vault login. It calls the gateway with a session token. The token names the agent (its actor) and the capabilities it may use.

```bash
docker compose exec -it keylatch /keylatch gateway token create my-agent \
  --allow openrouter.models.list --allow openrouter.chat.completion --ttl 1h
```

`my-agent` is the actor name. keylatch shows what the token allows and asks you to type `yes`, then prints it once:

```text
token: <the token>
id: <token id>
accessor: <accessor>
expires: <expiry time>
```

The agent needs `KEYLATCH_GATEWAY_URL=http://172.30.0.2:7878` and the token as `KEYLATCH_GATEWAY_TOKEN`. Do not put the token on a command line or in a compose file. Save it in a file that only you and the container can read, typing it at a hidden prompt:

```bash
read -rs -p 'Gateway token: ' v && printf '%s' "$v" > secrets/agent_token; unset v; echo
sudo chown 65532:65532 secrets/agent_token && sudo chmod 0400 secrets/agent_token
```

In Compose, uncomment the `agent` service and the `agent_token` secret in `compose.yaml`. The token then reaches the agent as the file `/run/secrets/agent_token`, and the `agent` service starts with `docker compose up -d agent`. If your agent can only read an environment variable, put `KEYLATCH_GATEWAY_TOKEN=<the token>` in a file `agent.env` with mode 0600 and name it in the service's `env_file:` instead. An environment variable is visible to anyone who can run `docker inspect` on the agent container, which a file secret is not. With `docker run`, mount the file the same way: `-v "$PWD/secrets/agent_token:/run/secrets/agent_token:ro" --network keylatch-agents`.

A token lives at most one hour (`--ttl` is 1s to 1h), and an agent that is not used for that long loses it: an idle token expires and cannot be renewed, so you create a new one. To keep a token that the agent uses regularly, add `--renewable-for 720h`: each use after half of its lifetime moves its expiry out by a full lifetime, never past that limit, so a file secret needs no timer. A token that reaches the limit, or that sat unused for longer than its lifetime, still expires. `--renewable-for` cannot be combined with `--max-uses`. Limit a token with `--max-uses`, list the active ones with `gateway token list`, and end one with `gateway token revoke`. See [`gateway token create`](../cli-reference.md#keylatch-gateway-token-create). The agent's container must be on the `agents` network, with an address inside `172.30.0.0/24`.

## 5. Try it

From a container on the same network, call the gateway with the token. The gateway accepts the `Host` header of its own address and port, which is what an SDK sends when its base URL is that address:

```bash
read -rs -p 'Gateway token: ' t && printf 'header = "Authorization: Bearer %s"\n' "$t" |
  docker run --rm -i --network keylatch-agents curlimages/curl:8.11.1 -sS --config - \
    http://172.30.0.2:7878/sdk/openrouter/api/v1/models; unset t
```

The header goes to `curl` on its standard input, so the token never appears in a process list. With Compose the network is named `keylatch_agents`. The gateway checks the token's capabilities, reads the provider key from your vault and sends the request upstream. A list of models means it worked, and the key was never in the response. The route is the one an SDK reaches when its base URL is `http://172.30.0.2:7878/sdk/openrouter/api/v1`.

## Tags and upgrades

| Tag | Meaning |
|-----|---------|
| `X.Y.Z` (each release) | That release, multi-arch. Never moves |
| `X.Y.Z-amd64`, `X.Y.Z-arm64` | One architecture of that release |
| `latest` | The newest stable release. Moves with every release; pre-releases do not move it |

You can also pin a digest (`ghcr.io/keylatch/keylatch@sha256:...`). Release images are signed and carry an SBOM attestation; see [Verifying releases](../verifying-releases.md).

To upgrade, read the release notes, change `KEYLATCH_VERSION`, then:

```bash
docker compose pull && docker compose up -d --wait
```

The state volume carries over. To roll back, set the previous version and run the same command. With 1Password, rebuild instead: `docker compose -f compose.1password.yaml build --pull`.

## Rotate credentials

- **Bitwarden API key or master password:** replace the file in `./secrets` (same owner and mode), then `docker compose restart keylatch`. The restart clears `bw`'s login state, so it logs in again with the new key.
- **1Password service account token:** replace the file. It is read for each `op` call, so no restart is needed.
- **Age identity:** there is no in-place rotation. Run `docker compose down -v` to remove the state volume, create a new identity and repeat steps 1 and 2. Your secret values are in the vault and are not affected; tokens issued before stop working.

## Troubleshooting

Every problem below names the next command to run.

| What you see | Cause | Next command |
|--------------|-------|--------------|
| `set KEYLATCH_VERSION to a release tag` | The version is not set in this shell | `export KEYLATCH_VERSION=0.1.0` |
| Status stays `starting`, or the container restarts | The vault login failed or a secret file is wrong | `docker compose logs keylatch` |
| The log says `the file does not exist`, `not a regular file`, `lets a group or other user write it` or `owned by uid` | A secret file has the wrong owner or mode | `sudo chown 65532:65532 secrets secrets/* && sudo chmod 0500 secrets && sudo chmod 0400 secrets/*` |
| The log says `headless login needs all three secret files` | One of the three Bitwarden files is not mounted | `docker compose config` (check the `KEYLATCH_BW_*_FILE` lines and the `secrets` list) |
| The log says `bw unlock refused the master password` | The master password file holds the wrong value | Rewrite `secrets/bw_password` as in step 1, then `docker compose restart keylatch` |
| Status is `unhealthy` | The state is missing or unreadable, or the gateway does not answer `/health` | `docker compose exec keylatch /keylatch health` prints which one |
| `health` prints `config: unreadable or invalid` | The config file exists but does not load | `docker compose logs keylatch`, then restore the state volume or run the setup command again |
| `health` prints `the listen address is not valid` | `KEYLATCH_GATEWAY_LISTEN` is a wildcard, a host name or has no port | Set it to the container's own `ip:port`, then `docker compose up -d --wait` |
| `health` prints `config: not present (not set up)` | The one-off setup did not run against this state volume | `docker compose run --rm keylatch setup --vault bitwarden --broker=no --yes` |
| `health` prints `gateway: answered 403` (or another status) | Something other than the gateway answers at the listen address, or the gateway refuses the request | `docker compose logs keylatch` |
| `docker inspect` prints an error about `Health` | The image has no health check (a locally built image) | `docker image inspect --format '{{json .Config.Healthcheck}}' ghcr.io/keylatch/keylatch:$KEYLATCH_VERSION` |
| `Address already in use` from `docker compose run` | The gateway already holds the fixed address | `docker compose exec -it keylatch /keylatch connection add openrouter`, then `docker compose restart keylatch` |
| A connection you added is not served | The gateway reads its connections at start | `docker compose restart keylatch` |
| `401` from the gateway | No token, or it expired or was revoked | `docker compose exec keylatch /keylatch gateway token list`, then issue a new one (step 4) |
| `403` from the gateway | The caller is outside `172.30.0.0/24` | `docker network inspect keylatch_agents`, and attach the caller to that network |
| `400 substitution_blocked` | The `Host` header is not the gateway's own `ip:port` (a name, another address or another port) | Call the gateway by `http://172.30.0.2:7878` |
| A call is refused for a missing capability | The token was not issued for that call | `docker compose exec -it keylatch /keylatch gateway token create my-agent --allow <capability>` |
| The log refuses the listen address | It is a wildcard or a host name | Set `KEYLATCH_GATEWAY_LISTEN` to the container's own `ip:port`, then `docker compose up -d --wait` |
| The state volume cannot be opened | The age identity changed | Restore the original `secrets/keylatch_age_identity`, then `docker compose up -d --wait` |

To start over, `docker compose down -v` removes the containers and the state volume. Your vault is not touched.

## Bundled software

The image contains the Bitwarden command line, open-source build (GPL-3.0), pinned by version and checksum. Its license and a pointer to its source are in `/licenses/bitwarden-cli`. `op` is not bundled.

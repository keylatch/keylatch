---
title: Quickstart
description: Install keylatch as a container with the CLI, as the CLI alone, or as the browser UI, and give an agent a session token.
---

# Quickstart

Your secrets stay in the vault you already use, such as 1Password or Bitwarden, and keylatch routes your agents through its local gateway to vault references, so agents and the processes they run get short-lived session tokens, never your keys. [What keylatch keeps](what-keylatch-keeps.md) lists what keylatch itself stores.

Pick one install path; each ends with an agent holding a session token. [Which setup do I need?](which-setup.md) helps you choose. What the gateway, policy and audit do is described in [What keylatch does](index.md#what-keylatch-does).

| Path | Pick it for |
|------|-------------|
| Container + CLI (below) | Servers, VMs and many agents |
| [CLI only](#cli-only) | One machine and a terminal |
| [App](#app) | A UI |

## Container + CLI

The gateway runs in a container; the CLI inside it sets it up and issues tokens. This section is the short form of [Container + CLI](docker.md), which has the 1Password recipe, tags and upgrades.

1. **Install.** Get the compose recipe for a pinned release.

   ```bash
   KEYLATCH_VERSION=0.1.0
   mkdir keylatch-gateway && cd keylatch-gateway
   curl -fsSLO "https://raw.githubusercontent.com/keylatch/keylatch/v${KEYLATCH_VERSION}/examples/docker/compose.yaml"
   export KEYLATCH_VERSION
   ```

2. **Choose the vault.** Create the Docker secrets for your Bitwarden API key and master password as described in [Container + CLI](docker.md#2-create-the-docker-secrets), then set keylatch up against that vault.

   ```bash
   docker compose run --rm keylatch setup --non-interactive --vault bitwarden
   ```

3. **Start the container and connect a provider.** Create the gateway key, start the container, then store the provider key as an item in your vault, not in the container.

   ```bash
   docker compose run --rm keylatch gateway up
   docker compose up -d
   docker compose exec -it keylatch /keylatch connection add openrouter
   ```

4. **Restart the gateway and give the agent a session token.** The gateway reads its connections at start.

   ```bash
   docker compose restart keylatch
   docker compose exec -it keylatch /keylatch gateway token create my-agent --allow openrouter.chat.completion --ttl 1h
   ```

   keylatch asks you to type `yes`, then prints the token once. Give it to the agent as `KEYLATCH_GATEWAY_TOKEN`, with the gateway URL as `KEYLATCH_GATEWAY_URL`.

## CLI only

1. **Install.**

   ```bash
   brew install keylatch/tap/keylatch
   keylatch --version
   ```

   Scoop, release downloads and `go install` are in [Installation](installation.md#cli-only).

2. **Choose the vault.** There is no default vault: pick a supported one, `op` for 1Password or `bw` for Bitwarden. `keylatch setup vault` lists every vault with its support tier.

   ```bash
   keylatch setup --non-interactive --vault 1password
   ```

   `keylatch setup` without flags is the guided version: it detects your platform, confirms the backend, starts the gateway, connects a first provider and offers to open the UI. Running `keylatch run` before setup exits with code 7 and the message `"keylatch not bootstrapped — run: keylatch setup"`.

3. **Connect a provider.**

   ```bash
   keylatch connection add openrouter
   keylatch connection test openrouter
   ```

   Without a provider name, `keylatch connection add` searches the catalog. To resolve a key from your vault instead of typing it, pass a reference, for example `--provider-ref api_key=op://Private/openrouter/api_key`; to read it from standard input, use `printf '%s' "$OPENROUTER_API_KEY" | keylatch connection add openrouter -f api_key=@-`. `keylatch policy explain openrouter` shows which run modes the connection supports.

4. **Start the gateway and give the agent a session token.**

   ```bash
   keylatch gateway up --detach
   keylatch run openrouter --clean-env -- my-agent
   ```

   The agent process gets a short-lived session token and the gateway URL, not the provider key. To hand a token to an agent you start yourself, run `keylatch gateway token create my-agent --allow openrouter.chat.completion --ttl 1h`. The default run mode is `gateway`; [Runtime modes](runtime-modes.md) describes the others. `keylatch gateway status` shows the gateway and `keylatch gateway down` stops it.

Check the setup with `keylatch doctor`; it exits 0 when all checks pass, 1 on warnings and 2 on blocking failures, and `--json` prints machine-readable output. To wire an agent harness (guard hook, MCP server and rules), run `keylatch setup agent claude-code --dry-run` to preview and `keylatch setup agent claude-code` to write. The guided `keylatch setup` also writes the shell completion script and prints the line to add to your shell profile.

## App

The App path is the browser UI, `keylatch ui`, against the same gateway as the CLI. [Desktop app](desktop-app.md) describes the desktop shell around the same UI.

1. **Install.** Install the CLI as in [Installation](installation.md#cli-only), then open the UI. Anything above the default read scope needs a human at a terminal.

   ```bash
   keylatch ui --scope token-minting
   ```

2. **Choose the vault.** The first-run wizard lists the vaults this build enables. Choosing one prepares it, saves it as the configured vault and checks it by reading from it.

3. **Connect a provider.** Add a provider on the **Connections** page, or in the wizard. Store the key directly or pick it from your vault with a reference.

4. **Start the gateway and give the agent a session token.** Use **Start gateway** on the **Gateway** page, then issue a token on the **Tokens** page and approve it on the system prompt. The token is shown once as agent settings you can copy: `KEYLATCH_GATEWAY_URL` and `KEYLATCH_GATEWAY_TOKEN`. Details are in [Desktop app](desktop-app.md#gateway-and-session-tokens).

## What's next

- [What keylatch does](index.md#what-keylatch-does) and [Advanced](advanced.md)
- [Runtime modes](runtime-modes.md) for the five ways credentials reach a process
- [Provider catalog](providers/index.md) for the supported providers and connect examples
- [CLI reference](cli-reference.md)

---
title: Onboarding
description: The six steps of keylatch setup, on the CLI, in Docker and in the desktop app, and the flag for each step so it runs without a terminal.
---

# Onboarding

Install Keylatch ([Installation](../installation.md)), then run:

```bash
keylatch setup
```

`setup` walks you through six steps and can be run again: a step that is already done shows as done and is not asked again. The CLI, the [Docker guide](../guides/docker.md) and the desktop app take their text from the same source, and [the onboarding spec](../onboarding-spec.md) lists it word for word. Every error names the next command to run.

| Step | What it does | Run it alone | Flag |
|---|---|---|---|
| 1. Vault | Choose where your keys are kept: the OS keychain, 1Password or Bitwarden | `keylatch setup vault` | `--vault keychain\|1password\|bitwarden` |
| 2. Connect | Search the catalog, pick a provider, point to an item in your vault or paste the key; one test call checks it | `keylatch connection add` | `--connect <provider>` |
| 3. Broker | Install the system broker, which moves keys out of your account | `keylatch setup broker` | `--broker=auto\|yes\|no` |
| 4. Agents | Install the guard and the state read denies into each agent found, with the diff shown, and offer to start it through `run --agent` | `keylatch setup agent <name>` | `--agents <name,...>` |
| 5. Check | Run `doctor` and show only what failed, with the command that fixes it | `keylatch doctor` | |
| 6. Try it | Print one `keylatch run` command that makes a request, and run it on request | `keylatch run <connection> -- <command>` | |

## 1. Vault

The vault step offers three vaults, always in this order.

1. **The OS keychain** (`keychain`): macOS Keychain, Windows Credential Manager or Linux Secret Service. Nothing to install; it is the default if you do not choose. On Linux it needs a running keyring, such as GNOME Keyring or KWallet.
2. **1Password** (`1password`): uses the `op` command. Keylatch offers to sign in when you are not signed in.
3. **Bitwarden** (`bitwarden`): uses the `bw` command. Keylatch offers to log in when you are not logged in.

Pick the OS keychain unless you already use 1Password or Bitwarden. [Choosing a vault](../vaults/index.md) compares them. An unattended run with `--yes` and no `--vault` uses the OS keychain, and never changes a vault that is already set up unless you pass `--force`.

## 2. Connect a provider

Search the catalog and pick a provider. Then point to an item that is already in your vault, or paste the key; nothing is shown as you type. Keylatch checks it with one test call. [Connections](connections.md) covers the options, including custom services.

A secret for `--connect` comes from `--from-env` (the provider's own environment variable, such as `OPENAI_API_KEY`) or from `--stdin-field <name>=@-` with the key piped in on standard input.

## 3. Broker

The broker runs as a separate operating system account and holds your keys there, so a process running as you cannot read them. Keys already in your vault stay where they are; `keylatch broker adopt` moves them into the broker's store. The step offers to install it, with Yes as the default.

- On Linux and macOS the install runs through `sudo`. On Windows it asks for administrator rights through a UAC prompt. Where that is not possible, setup prints the command and continues.
- `--broker=yes` installs without asking, and needs a terminal; it is refused in an agent session. `--broker=no` skips the step. `--broker=auto`, the default, asks a person and otherwise prints the command to run later.
- Linux without systemd, and WSL2 without systemd, cannot run the broker. The step says so and Keylatch runs in in-user mode.
- In Docker the step does not apply: the system broker does not apply inside the container.

See [the system broker](../guides/broker.md).

## 4. Agents

Keylatch looks for agents on this machine. For each one you choose it installs the guard hook, the MCP entry and the rules that stop the agent reading Keylatch's state, and shows you the change before it writes it. It then offers an alias or a wrapper, so typing the harness name starts it through `keylatch run --agent`. [Agents](../harnesses/index.md) has the support level of each harness. An unattended run installs each agent's guard and read denies but does not write the shell alias or the wrapper: run `keylatch setup agent <name>` for that.

## 5. Check

Keylatch runs `doctor` and shows only what failed, with the command that fixes each problem. `keylatch doctor --fix` applies the repairs that are safe.

## 6. Try it

Setup prints one command that makes a request through Keylatch, for example `keylatch run <connection> -- <provider command>`, and can run it for you. With `--yes` it prints the command and does not run it, because it makes a network request to the provider. If the default policy would refuse that command, setup also prints the `keylatch policy allow <connection> --as host --runtime <mode>` command that permits it; it asks for your presence, so run it in a terminal.

## Without a terminal

Every question has a flag. `--yes` accepts the default for every question and never asks. Without `--yes`, `--non-interactive` runs only the steps whose flags are given. The vault is always needed: pass `--vault`, or have one set up already.

```bash
keylatch setup --vault keychain --connect openrouter --from-env --agents claude-code --broker=no --yes
```

A run that never prompts writes one JSON object as the last line of standard error and nothing to standard output. It names the vault, the result of each step, the doctor summary and, when there is one, the `try` command and the `allow` command. On a failure the object holds the error code, a message and the next command to run. Setup exits 0 on success, 1 for a user error, 2 for a security block (an agent session, or a vault change from one) and 5 when an operation failed.

## In Docker

There is no OS keychain in a container, so the vault step offers 1Password and Bitwarden, and logs in from a secret file you mount. There is no broker step. The agents step issues each agent in another container a token. The check is the container health check, and the try step prints a `curl` command that sends one request to the gateway with your token. The commands run as `docker compose run --rm keylatch setup ...` and `docker compose exec -it keylatch /keylatch ...`; see [Run the gateway in Docker](../guides/docker.md).

## In the desktop app

A fresh install opens the same six steps as a guide, and the broker step asks your operating system for permission to install it. The finish page installs the `keylatch` command. See [Desktop app](../desktop-app.md).

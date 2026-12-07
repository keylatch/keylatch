---
title: FAQ
description: Short answers to the questions that come up in the first hour of using Keylatch.
---

# FAQ

Short answers to the questions that come up in the first hour of using Keylatch.

---

**1. How is this different from just using a `.env` file?**

A `.env` file stores credentials in plaintext on disk, and any process, including an LLM agent, can read them. Keylatch keeps the secret in your vault, gives the process you run a short-lived token or a placeholder instead, enforces a default-deny policy, detects agent sessions and refuses value-bearing commands for them, and records every use in a hash-chained audit log without the value.

---

**2. Does Keylatch send my credentials anywhere?**

No. Keylatch is a local process and sends no telemetry ([Privacy](privacy.md)). In gateway mode the gateway runs on `127.0.0.1:7878` and forwards requests to the provider you called, with the credential put in place on the way. The agent holds only a short-lived session token. See [Security](security.md) for the full model.

---

**3. What is the difference between the modes?**

`gateway` (the default for API-key HTTP services) gives the process a gateway URL and a short-lived token. `placeholder` serves tools that only honour `HTTPS_PROXY` (git, `gh`, npm, pip, cargo, docker): the process holds placeholders and `keylatchd` swaps in the real value toward the connection's own hosts. `adapter` serves databases and credential helpers. `minted` serves short-lived cloud and GitHub App credentials, delivered as placeholders; AWS and HashiCorp Vault are refused. `contained` runs the command in a sandbox that holds placeholders, and is used only when you ask for it. See [Modes](runtime-modes.md).

---

**4. I ran `keylatch run` and got "gateway is not running". What do I do?**

Start the gateway first:

```bash
keylatch gateway up --detach
```

Then retry. `keylatch gateway status` shows the current state. A GitHub App connection does not use the gateway: start the daemon with `keylatchd serve` and run it with `--repo`:

```bash
keylatch run --repo owner/name github-app -- gh api repos/owner/name
```

---

**5. How do I use Keylatch with Claude Code?**

Run `keylatch setup agent claude-code`. It installs the pre-tool guard hook, registers the Keylatch MCP server, adds the rules block that tells the agent to use `keylatch run`, and offers to start the harness through `keylatch run --agent`. See [Agents](harnesses/index.md) for the other harnesses.

---

**6. Does this work in CI and headless environments?**

Yes. Unattended `keylatch setup` takes its answers from flags ([Onboarding](get-started/onboarding.md#without-a-terminal)), and [CI](guides/ci.md) covers GitHub Actions and GitLab, including how a job reaches a 1Password service account or Bitwarden. In Docker, the vault login comes from a secret file ([Docker](guides/docker.md)).

---

**7. Can I use more than one provider at once?**

Yes. Each `keylatch connection add` stores a separate connection, and `keylatch run` takes the connection name as its first argument, so each run uses exactly the credential you name.

```bash
keylatch connection add openrouter
keylatch connection add anthropic
printf '%s' "$STRIPE_SECRET_KEY" | keylatch connection add stripe -f secret_key=@-
keylatch connection list
```

---

**8. What happens if the gateway stops while a command is running?**

The command keeps running, but its requests fail while the gateway is down, because in gateway mode every request goes through it. Start it again with `keylatch gateway up --detach`. The audit log keeps what was recorded before.

---

**9. Where are my credentials stored?**

In the vault you chose: the OS keychain, 1Password or Bitwarden, or one of the [secret managers](vaults/secret-managers.md). Keylatch stores references and its own keys, never a provider key of its own ([How Keylatch works](concepts/how-it-works.md#what-keylatch-stores-itself)). With the [system broker](guides/broker.md) adopted, the broker's own store holds the secrets. `keylatch doctor --json` shows the active vault, and `keylatch doctor --paths` shows the locations.

---

**10. How do I rotate a credential?**

Run `keylatch connection add` again with the new value, in a terminal; replacing a stored key needs you at one.

```bash
keylatch connection add openrouter
```

`keylatch connection rollback openrouter` restores the previous version. The audit log records writes without the values. Rotating a key here does not revoke the old one at its provider.

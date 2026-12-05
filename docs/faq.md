---
title: FAQ
---

# FAQ

Answers to common questions in the first hour of using Keylatch.

---

**1. How is this different from just using a `.env` file?**

A `.env` file stores credentials in plaintext on disk, and any process — including LLM agents — can read them directly. Keylatch encrypts credentials at rest, enforces per-operation access control, detects active LLM sessions and blocks direct value extraction, and maintains a tamper-evident audit log of every read and injection. You get a verifiable chain of custody without ever exposing a raw key to the session.

---

**2. Does Keylatch send my credentials anywhere?**

No. Keylatch is a local process. In gateway modes, the gateway runs on `127.0.0.1:7878` and forwards requests to the provider on your behalf — but your raw API key never leaves your machine through Keylatch itself. The gateway receives only a short-lived session token from the agent, not the credential. See [Security](security.md) for the full model.

---

**3. What's the difference between the runtime modes?**

`gateway` (default for API-key HTTP services) routes execution through the local Keylatch gateway. The agent process receives a short-lived token and a gateway URL — never the raw provider key — and, when the provider template declares SDK routes, the SDK base URL variable too, so an unmodified SDK works. `placeholder` serves tools that only honour `HTTPS_PROXY` (git, `gh`, npm, pip, cargo, docker): the child holds placeholders and keylatchd swaps in the real value toward the connection's own hosts. `adapter` serves databases and credential helpers. `minted` mints a scoped credential for the command and revokes it when the command exits, without requiring the gateway; a connection's mint policy refuses agent sessions. `contained` runs the command in a sandbox that holds placeholders, with the real value substituted on the wire toward the connection's own hosts, and is only used when you ask for it. The `gateway`, `placeholder` and `adapter` modes are permitted in LLM sessions. See [Runtime Modes](architecture/modes.md) for the full comparison.

---

**4. I ran `keylatch run` and got "gateway is not running" — what do I do?**

Start the gateway first:

```bash
keylatch gateway up --detach
```

Then retry your `keylatch run` command. If you do not want to run the gateway, start the daemon with `keylatchd serve` and use a connection that the daemon can serve through placeholders, for example a GitHub App connection:

```bash
keylatch run --repo owner/name github-app -- gh api repos/owner/name
```

Check the current gateway state with `keylatch gateway status`.

---

**5. How do I use Keylatch with Claude Code?**

Run `keylatch setup agent claude-code` to install the pre-tool guard hook, register the Keylatch MCP server and add the rules block that tells the agent to use `keylatch run`. After setup, Claude Code passes requests through Keylatch's gateway rather than reading credentials from the environment directly. The `contrib/agent-guards/claude-code/` directory also contains a hook script that blocks direct vault access attempts.

---

**6. Does this work in CI / headless environments?**

Yes, with the right backend. For 1Password in CI, set `OP_SERVICE_ACCOUNT_TOKEN` and `KEYLATCH_BACKEND=op` — no interactive unlock required. For Bitwarden, set `BW_SESSION` from `bw unlock --raw`. See [Backends](backends/index.md) for CI-specific notes per backend.

---

**7. Can I use Keylatch with multiple provider keys at once?**

Yes. Each `keylatch connection add` call stores a separate credential under a unique path. You can have multiple providers connected simultaneously:

```bash
# Interactive (recommended):
keylatch connection add openrouter
keylatch connection add anthropic
keylatch connection add stripe

# Or via stdin (CI-safe):
printf '%s' "$OPENROUTER_API_KEY" | keylatch connection add openrouter -f api_key=@-
printf '%s' "$ANTHROPIC_API_KEY"  | keylatch connection add anthropic -f api_key=@-
printf '%s' "$STRIPE_SECRET_KEY"  | keylatch connection add stripe -f secret_key=@-
```

`keylatch run` takes the connection name as its first argument, so each invocation uses exactly the credential you specify. Use `keylatch connection list` to see all stored connections.

---

**8. What happens if the gateway crashes mid-run?**

The subprocess that `keylatch run` already started continues to run — it received its environment variables at launch and does not hold a live connection to the gateway. The gateway is only needed at the moment `keylatch run` starts, to mint the session token and inject credentials. A crash after launch does not affect the running subprocess. The audit log records the injection event regardless of gateway liveness after the fact.

---

**9. Where are my credentials actually stored?**

That depends on your configured backend:

- **op** — your 1Password vault (Keylatch writes items tagged `Keylatch`)
- **bw** — your Bitwarden / Vaultwarden vault

Installs that still use a backend that is no longer supported are covered in [moving off the file backend](backends/moving-off-file.md). Run `keylatch doctor --json` to see the active backend and vault path. See [Backends](backends/index.md) for full detail.

---

**10. How do I rotate a credential?**

Run `keylatch connection add` again with the new value — it overwrites the existing entry and increments the version counter:

```bash
# Interactive (recommended):
keylatch connection add openrouter

# Or via stdin:
printf '%s' "$NEW_OPENROUTER_KEY" | keylatch connection add openrouter -f api_key=@-
```

To inspect version history: `keylatch connection rollback openrouter api_key`. To roll back: `keylatch connection rollback openrouter api_key <version>`. The audit log records all write and rotation events without storing the credential values.

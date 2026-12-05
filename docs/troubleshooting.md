---
title: Troubleshooting
description: Solutions to the top user issues and a KL-error-code index.
---

# Troubleshooting

Run `keylatch doctor` first — it checks backend availability, daemon health, and
common configuration problems in one command.

```bash
keylatch doctor
keylatch doctor --json   # machine-readable output
```

---

## Top 10 issues

### 1. Daemon not running

**Symptom:** `connection refused` when using the browser UI, or `keylatch run`
hangs without output.

**Fix:**
```bash
keylatch gateway up
```

By default, `keylatch run` starts the daemon automatically. Start it manually if needed.

---

### 2. Backend unavailable (KL-0100–0199)

**Symptom:** Exit code 4 (`BackendUnavailable`). Error message like
`backend: op unavailable`.

**Fix:**
```bash
keylatch doctor  # check which backend row fails
```

- **macOS Keychain:** unlock your Mac (Touch ID or password) and retry.
- **1Password:** run `op signin` in the same terminal session.
- **Bitwarden:** run `bw unlock` and export `BW_SESSION`.
- **File backend:** check that `~/.keylatch/` exists and is writable.

---

### 3. LLM session block (KL-0500–0599)

**Symptom:** Exit code 2 (`SecurityBlock`). Error message:
`Blocked in LLM session`.

**Fix:** Use `keylatch run <connection> -- <command>` for commands that would
expose a raw credential value. The `run` command never exposes raw credential
values to the calling process.

If you need to debug, run the command yourself from a terminal that is not
inside an agent session. `keylatch doctor --category environment` lists the
signals that fired; `keylatch doctor --env` lists every recognized signal.

---

### 4. Gateway port conflict

**Symptom:** `bind: address already in use` on port 7890 or 7878.

**Fix:**
```bash
# Find what is using the port
lsof -i :7890

# Override the port
export KEYLATCH_GATEWAY_ADDR=127.0.0.1:7891
keylatch gateway up
```

Or set `gateway.endpoint` in `~/.keylatch/config.json`:

```json
{
  "gateway": { "endpoint": "http://127.0.0.1:7891" }
}
```

---

### 6. Setup fails (KL-0001–0099)

**Symptom:** a `setup` error on first run.

**Fix:**
```bash
keylatch doctor                                # diagnose without making changes
keylatch setup --non-interactive --vault 1password         # repair (or --vault bitwarden)
```

If the issue persists, check that `~/.keylatch/` is writable and that you have
network access for provider template download.

---

### 7. No providers registered (KL-0200–0299)

**Symptom:** `no providers registered` error or empty `keylatch connection list` output.

**Fix:**
```bash
keylatch setup --non-interactive --vault 1password  # loads embedded provider templates
# templates are read when a command starts; restart keylatchd to pick up a change
```

---

### 8. Audit log missing or unwritable (KL-0600–0699)

**Symptom:** `audit: write failure` error. No file at `~/.keylatch/audit.log`.

**Fix:**
```bash
# Check permissions
ls -la ~/.keylatch/audit.log

# Fix permissions
chmod 0600 ~/.keylatch/audit.log

# Or override the path
export KEYLATCH_AUDIT_PATH=/tmp/keylatch-audit.log
```

---

### 9. Wizard not completing

**Symptom:** `keylatch ui` shows the wizard loop on every open. Readiness check
reports `wizard: not completed`.

**Fix:**
Open `http://127.0.0.1:7890` in a browser and complete each wizard step:
1. Backend selection
2. Connect at least one provider
3. Agent profile setup

The wizard must be completed through the browser UI — there is no config flag to skip it.

---

### 10. Spectral lint failure (OpenAPI spec)

**Symptom:** CI `openapi-lint` job fails.

**Fix:**
```bash
npx --yes @stoplight/spectral-cli lint docs/api/openapi.yaml
```

Read the reported rule violations and fix them in `docs/api/openapi.yaml`. See
`docs/api/README.md` for the full list of rules applied.

---

### 11. UI answers 421 or 403 behind a proxy, port-forward or Docker

**Symptom:** the UI returns `421 misdirected request`, or a write returns `403 forbidden: cross-origin request`.

**Cause:** the UI only accepts a `Host` that names its listen address (`127.0.0.1`, `localhost`, `[::1]`, the `--listen` host) and only accepts a write whose `Origin` matches that `Host`. A reverse proxy or port-forward that rewrites `Host`, or a hostname that is not the listen host, is refused.

**Fix:** reach the UI by the address it listens on. For Docker, publish the port on loopback and open `http://127.0.0.1:7890`. To bind a non-loopback address, set `--listen` (or `KEYLATCH_UI_LISTEN`) and pass `--insecure-listen`; the UI serves plain HTTP, so the session cookie is sent in cleartext on that network. A wildcard bind accepts IP-literal hosts only.

---

## KL-error-code index

| Range | Area | Examples |
|-------|------|---------|
| KL-0001–0099 | Core / config | Bootstrap failures, config parse errors |
| KL-0100–0199 | Backend | Backend unavailable, encrypt/decrypt errors |
| KL-0200–0299 | Registry | Provider not found, schema validation failures |
| KL-0300–0399 | Runtime / runner | Mode unavailable, command not in allowlist |
| KL-0400–0499 | Gateway | Gateway not running, token expired, SSRF blocked |
| KL-0500–0599 | Security | LLM session block, access denied |
| KL-0600–0699 | Audit | Audit log write failure, chain verification error |
| KL-4100–4199 | Approvals and approver passphrase | `policy approvals`, `policy allow`, `policy deny`, `run --agent`, `connection add --custom`: no terminal (4105, 4123), agent session (4101, 4122), no approver passphrase set (4106, 4124), wrong passphrase (4107, 4125) |

Error codes are stamped on structured errors returned by internal packages. Use
`--json` to see the `code` field in machine-readable output.

---

## Getting more help

```bash
keylatch help troubleshooting  # inline CLI reference
keylatch doctor --json               # full diagnostic JSON
```

For bugs or feature requests: [github.com/keylatch/keylatch/issues](https://github.com/keylatch/keylatch/issues)

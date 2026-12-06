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
- **Bitwarden:** run `keylatch setup vault bitwarden` to unlock it again.
- **Linux keychain:** start a keyring such as GNOME Keyring or KWallet.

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

If the issue persists, check that the configuration directory is writable
(`keylatch doctor --paths` prints it).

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

**Symptom:** `audit: write failure` or `audit: log unavailable`, or the gateway answers `503 audit_unavailable`. Audit is required: while the log cannot record, credential requests are refused ([Audit log](reference/audit-log.md)).

**Fix:**
```bash
keylatch doctor --paths          # where the audit log is
keylatch doctor --category environment # includes the audit.writable check
```

Make the log's file and directory writable by your account (the file mode is `0600`, the directory `0700`), or point `KEYLATCH_AUDIT_PATH` at a path you can write.

---

### 9. Wizard not completing

**Symptom:** `keylatch ui` shows the wizard loop on every open. Readiness check
reports `wizard: not completed`.

**Fix:**
Open `http://127.0.0.1:7890` in a browser and complete each wizard step: choose a vault, connect at least one provider, set up an agent.
---

### 10. UI answers 421 or 403 behind a proxy, port-forward or Docker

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

For bugs, questions and feature requests, open an issue on [GitHub Issues](https://github.com/keylatch/keylatch/issues) and say which mode you ran and whether the system broker is installed. Report a vulnerability privately; see [SECURITY.md](https://github.com/keylatch/keylatch/blob/main/SECURITY.md).

---
title: Moving off the file backend
---

# Moving off the file backend

Keylatch sits between a password manager and an agent. It is not a password manager, so its own encrypted `file` store is not recommended: Keylatch itself holds the secrets, in its own files. The supported backends are `op` (1Password CLI), `bw` (Bitwarden CLI, including Vaultwarden), `vault` (HashiCorp Vault), `aws-sm` (AWS Secrets Manager) and `sops`. The [OS keychain](keychain.md) is a preview backend for a single computer.

`file` opens without an opt-in, and `KEYLATCH_ALLOW_UNSUPPORTED_BACKEND=file` is accepted and does nothing. Nothing is deleted when you move: your vault stays where it is.

A backend that is not enabled stops with a message such as:

```
backend "doppler" is not supported (community). Supported managers: bw, op, vault, aws-sm, sops. To keep using it for now, set KEYLATCH_ALLOW_UNSUPPORTED_BACKEND=doppler; to move off it, see docs/backends/moving-off-file.md#other-opt-in-backends
```

The message names the backend and says whether the opt-in applies to it. `keeper`, `lastpass` and `proton-pass` say they were removed, and link to [backends that cannot be enabled](#backends-that-cannot-be-enabled).

## Move to `op` or `bw`

No command copies values out of the file vault, by design. Move connections by connecting them again against the manager.

1. With `file` still the backend, list what you have:

   ```bash
   keylatch connection list
   ```

2. Sign in to the manager (`op signin`, or `bw login` then `keylatch setup vault bitwarden`).

3. Pick the manager. Nothing migrates when the backend changes: connections stored in `file` stop being visible until you switch back.

   ```bash
   keylatch setup --non-interactive --vault 1password      # or: --vault bitwarden
   ```

4. Connect each provider again. Either keep the secret in the manager and let Keylatch resolve it, or supply the value from the provider's own console:

   ```bash
   keylatch connection add github --provider-ref token=op://Keylatch/github/token
   printf '%s' "$KEY" | keylatch connection add openrouter -f api_key=@-
   ```

   `keylatch setup vault --to bw|op|broker --map map.yaml` moves secrets that still sit in `.env` files, the Secret Service, the macOS keychain, `gh` or another password manager.

5. Check the result, then run `keylatch doctor`:

   ```bash
   keylatch connection list
   keylatch connection test   # every connection against its provider
   ```

6. Once every connection works on the new backend, the old vault under `~/.keylatch/vault/` is left untouched; remove it yourself when you no longer need it.

`keylatch config keys rotate` works on an existing file vault.

## Other opt-in backends

`gcp-sm`, `azure-kv`, `doppler`, `infisical`, `op-connect` and `bws` are not certified; [backends.md](../backends.md#support-status) gives the reason for each. They keep working as a configured backend while `KEYLATCH_ALLOW_UNSUPPORTED_BACKEND` names them. Name them in the environment of every Keylatch process, including the gateway service; the value is a comma-separated list of backend names. `keylatch gateway up --service|print` and `keylatch gateway up --service` copy the opt-in from the environment they run in into the unit (`Environment=`) or the LaunchAgent (`EnvironmentVariables`), so the gateway service keeps opening the backend after an upgrade. Set the variable when you run them, and reinstall the service on an existing install. Each process prints one notice to stderr saying what is unproven, and `keylatch doctor` reports the backend as a warning while the opt-in is on and as a failure without it. Agent sessions never inherit the variable (`KEYLATCH_*` variables are stripped from child environments). To move off one, connect the provider again against a supported backend (steps above). To keep the secret where it is, store only a reference: `keylatch connection add <provider> --provider-ref <field>=aws-sm://...` or `hashivault://...` resolves it at use time without making that store the backend; see [external references](external-references.md).

## Backends that cannot be enabled

`keeper`, `lastpass` and `proton-pass` were removed: no environment variable or config value turns them on, and a service that still names one stops at start with the message above. Nothing in your old store is deleted.

1. Switch the backend: `keylatch setup --non-interactive --vault 1password` (or `--vault bitwarden`), after `op signin` or `bw login` and `keylatch setup vault bitwarden`.
2. Connect each provider again from the provider's console or from a manager reference:

   ```bash
   printf '%s' "$KEY" | keylatch connection add openrouter -f api_key=@-
   keylatch connection add github --provider-ref token=op://Keylatch/github/token
   ```

   `keylatch setup vault --to bw|op|broker --map map.yaml` moves secrets that still sit in `.env` files, the Secret Service, the macOS keychain, `gh` or another password manager.
3. Reinstall the gateway service so its unit no longer refers to the old backend, then run `keylatch doctor`.

## Legacy macOS keychain database

Older releases could keep secrets in a dedicated keychain database, `~/.keylatch/keylatch.keychain-db`, behind a `keychain` backend that ran the `security` tool. The `keychain` backend now keeps each secret as its own item in the OS keychain and does not read that file. While the file exists, `keylatch setup vault keychain` and any command that opens the backend stop with a message that names it, and `keylatch doctor` warns under `keychain.legacy_db`.

Nothing is deleted. To move off it:

1. With the release that created the database, read each secret and store it again with the current release (`keylatch connection add ...`), or connect it again from the provider's console.
2. Check with `keylatch connection list` and `keylatch connection test`.
3. Delete `~/.keylatch/keylatch.keychain-db` (and the `keylatch.keychain.lock` file next to it).

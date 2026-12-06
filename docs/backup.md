---
title: Back up and restore keylatch's configuration
description: What a keylatch config backup holds, what it never holds, and how to put it back on the same or a new machine.
---

# Back up and restore keylatch's configuration

`keylatch config backup` saves keylatch's own configuration: what is proxied and
routed, and the rules around it. `keylatch config restore` puts it back. Neither
touches a secret value. Your secrets stay in your vault (1Password, Bitwarden,
a secret manager or the OS keychain), and you recover them from the vault
itself.

```bash
keylatch config backup --output keylatch-config.tar
keylatch config restore --dry-run keylatch-config.tar
keylatch config restore keylatch-config.tar
```

## What a backup holds

Only the files on this list are read. Anything else in the configuration
directory stays out.

| Entry | What it is |
|---|---|
| `config.json` | Settings: the backend and its non-secret options, connection proxy and mint policies, gateway, audit, UI and CI trust settings. Credential references are removed (see below). |
| `policy.json` | Policy rules written by `keylatch policy allow` and `keylatch policy deny`. |
| `policy.d/*.json` | Connection policy documents: what each caller may do with each connection. |
| `grants.json` | Capability grants issued to callers. |
| `custom-secrets.json` | Custom secret registrations: name, hosts, paths, methods, injection and the reference scheme. Never the value. Agent proposals the owner has not approved are removed. |
| `actors.json` | Named actors that policy and grants refer to. |
| `templates/providers/*` | Provider templates you added. |
| `gateway/config.json` | Gateway service settings (bind address and mode). |

`keylatch config backup --json` prints the file list and counts.

## What a backup never holds

Each of these has a test that proves it stays out:

- **keylatch's own key material:** the keyring and vault identity, the launch
  ticket key, the gateway signing key, the audit key and salt, the grant
  accessor key, the approver key file and the proxy CA key.
- **Credentials that open your vault:** what `keylatch setup vault` stores
  in `backend-credentials/`, sealed Bitwarden sessions from `keylatch setup vault bitwarden`,
  the proxy caller token and gateway token records.
- **The audit log.**
- **Anything the vault returns as a value,** including the `file` backend's own
  store.
- **Runtime state:** pending approvals, grant use counters, PID and log files,
  the key-operation allowlist (it is sealed with this machine's audit salt and
  would not verify elsewhere; re-add entries with `keylatch policy allow`).

In `config.json`, `backends.<id>.credential_ref`, the `op` and `bw`
`service_account_token_ref` settings and `allow_insecure_file_kek` are removed.
They describe this machine's own credentials and key storage. A restore keeps
the values the target machine already has.

## The archive

The archive is a plain tar file:

- `manifest.json` first: the format version, the keylatch --version that wrote
  it, the time, and the size and SHA-256 of every file.
- The allowlisted files, under the entry names above.

It is written with mode 0600 and never replaces an existing file. It has no
passphrase. It holds no secret value, but it does map your setup: vault
references, hostnames, policy and allowlists. Keep it private, or encrypt it
with your own tools (for example `age` or `gpg`) before you store it elsewhere.

Before writing anything, `backup` scans the content for credentials in known
formats and for keylatch canaries. If it finds one, it writes no archive and
names the file and line (never the value). Move that value into your vault
and keep only its reference in keylatch.

`backup` is refused in agent sessions, because the archive maps references and
allowlists. It needs no presence prompt and no passphrase.

## Restoring

`restore` replaces policy, grants and gateway settings, so a human approves it
at an interactive terminal, and it is refused in agent sessions (exit 2).

1. Every file is checked before anything is written: the format version, the
   allowlist, path traversal, the SHA-256 manifest, and the content of each
   file (policy documents are parsed by the policy engine, and the secret scan
   runs again). On any error nothing is written.
2. `--dry-run` shows the changes against the current configuration, file by
   file, and writes nothing.
3. Without `--dry-run`, the presence prompt shows the same list. After
   approval each file is staged beside its target and then moved into place.

Policy documents are replaced as a set, the same way `keylatch config restore`
replaces them, so a document that is not in the backup is removed. Provider
templates are replaced as a set too. A single file the backup does not hold
(for example `grants.json` on a machine that had none) is left as it is.

With the system broker installed, the policy lives in the broker. `restore`
sends the rules and documents of the backup to the broker, which signs them
after you approve with your system password or Touch ID on macOS, or the
presence check of your OS. The rest is restored as usual. `config backup` reads
the broker's signed policy.

### On a new machine

A backup carries no credentials, so after `keylatch config restore`:

1. Run `keylatch setup vault` again for each backend that needs a credential.
2. Run `keylatch gateway up` again: the gateway signing key is not in the
   backup, and tokens signed by the old key do not verify.
3. Check the result with `keylatch doctor`.

## Secret values

A backup never holds a secret value, and `restore` refuses an archive that
does. Recover secret values from your vault: its own export, item history or
recovery kit.

## Restoring the vault identity

On macOS, `keylatch doctor --fix` deletes a vault identity item in the keychain
whose value definitively does not open the vault keyring, and prints
`removed vault identity item <account>: <reason>`. The vault then reports the
identity as missing until it is restored. Keylatch cannot recreate it: the
identity is the key that opens the vault keyring. An item doctor could not check
is kept and reported as `kept vault identity item <account>` with the next step.

- If you kept a copy of the identity, put it back in the item for that account,
  then run `keylatch doctor`.
- Over SSH the keychain prompts cannot appear and reading the identity fails at
  once: run this at the Mac, or there switch the vault to a passphrase with `keylatch config keys rotate --to passphrase`.
- If the vault keyring is also wrapped under a passphrase,
  `keylatch config keys rotate` needs a working key to start from and cannot
  help without one.
- Without a copy, the secrets in the old `file` vault cannot be read. Run
  `keylatch setup vault` to choose a vault again, and re-add the secrets from
  their source.

When setup creates the identity item, it reads it back at once, which shows the
keychain password dialog. A dialog left unanswered for 60 seconds counts as
failed. While it stays open, macOS holds the keychain for it, so every further
keychain request of that command fails at once rather than waiting. Setup then
cannot remove the item it just wrote: it names the item and prints the
`security delete-generic-password` command that removes it once the dialog is
closed.

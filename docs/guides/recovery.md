---
title: Recover the system broker
description: What to do when the broker's device root is lost or you move to a new machine, how to re-enroll presence, how to re-adopt secrets, and what cannot be recovered.
---

# Recover the system broker

The system broker wraps every key under a **device root**: a sealed credential that only the broker can open (`/etc/keylatch/root.cred` on Linux, a file in `/var/db/keylatch` on macOS, a file sealed by a CNG key on Windows). Without the device root the broker's keys, and every secret stored under them, cannot be opened. This guide covers what to do when the root is gone, and what is lost with it. For the install itself see [the Linux broker](broker-linux.md) and [the macOS and Windows broker](broker-macos-windows.md).

## Which case you are in

| Situation | Go to |
|---|---|
| The device root was deleted, or the broker refuses to start because it cannot open its keys | [Start the broker again on a new root](#start-the-broker-again-on-a-new-root) |
| You moved to a new machine | [Start the broker again on a new root](#start-the-broker-again-on-a-new-root), from step 3 |
| The broker works but a presence prompt no longer appears or is refused | [Re-enroll presence](#re-enroll-presence) |
| You still have an in-user install, or a copy of one | [Bring the secrets back](#bring-the-secrets-back) |

## What is lost

A new device root cannot open anything the old one wrapped, and nothing derives the old one again.

- **Secrets held only by the broker are gone.** The broker never returns a stored value to the CLI, so there is no export to fall back on. A secret survives only if it exists somewhere else: in your vault (1Password, Bitwarden, HashiCorp Vault, a cloud secret manager, the OS keychain), in an in-user install, or at the provider that issued it, where you can issue a new one. `keylatch config backup` holds no secret values; see [Back up and restore](../backup.md).
- **The audit chain does not continue.** The audit log is chained and signed with keys the old root wrapped. A new broker starts a new chain. The adoption of secrets into it records the last hash of the chain it follows (`old_audit_head`), so the two chains are linked by a recorded value; they are not one chain, and `keylatch audit verify` checks the new one only. Export the old log first if you can still read it.
- **Gateway tokens and service enrolments are void.** Tokens signed by the old keys do not verify, and services enrolled with `keylatch broker service` are enrolled again.

Policy, grants and the other settings a backup holds are recoverable, because `keylatch config backup` saves them without the root.

## Before anything is removed

1. If the old broker still answers, copy out what you can: `keylatch audit export --output old-audit.jsonl`.
2. Copy the old state somewhere else first, because the purge below deletes it: `/var/lib/keylatch` and `/etc/keylatch` on Linux, `/var/db/keylatch` on macOS, the state directory and the `keylatch-admin` directory under `%ProgramData%` on Windows. Without the old root it cannot be opened, so the copy is only evidence.
3. If any secret exists only in the broker and the root is still intact, run `keylatch broker uninstall --export` first. It copies every secret the broker holds for you into an in-user install and needs your presence.

## Start the broker again on a new root

1. **Remove what is left of the old broker.** `keylatch broker uninstall --purge` removes the service, the sandbox helper, the broker's account, its state and the socket directories, and ends with a scan that fails if anything is left. Run it as root (an administrator on Windows). It asks for confirmation on a terminal and refuses without one. Run it again after a failure: it finishes the job and reports each item it removed or found already gone.

   ```bash
   sudo keylatch broker uninstall --purge
   ```

   For a script, add `--yes`; it is refused in an AI session. On Windows the purge also deletes the CNG key `KeylatchDeviceRoot` that sealed the old root (a key from an install older than this version is reported as kept, with the manual step to delete it from a SYSTEM shell; the new install then reuses the name, so delete it before installing), and it names any account whose AppContainer profiles it could not reach because that account is not signed in.

   On a new machine there is nothing to remove: skip this step.

2. **Check that nothing is left.** The purge already scans; a second run reports every item as missing.

3. **Install the broker.** This seals a new device root.

   ```bash
   sudo keylatch setup broker
   ```

   On Windows run it from an elevated prompt. It never replaces a device root that exists, which is why the old broker is removed first.

4. **Re-enroll presence** where the platform needs it, as below.

5. **Bring the secrets back**, as below, and restore your policy:

   ```bash
   keylatch config restore keylatch-config.tar
   ```

   With the broker installed, the restore sends the policy to the broker and asks for your presence. Run `keylatch setup vault` and `keylatch gateway up` again where the backup guide says so.

6. **Check the result.**

   ```bash
   keylatch broker status
   keylatch doctor
   keylatch audit verify
   ```

   `broker status` shows the mode `broker`, the new master key and the number of secrets.

## Re-enroll presence

Presence is what the broker asks of you before a privileged change.

- **Linux** uses polkit and your own password; there is nothing to enroll. The polkit policy comes back with `sudo keylatch setup broker`.
- **macOS** asks for your account password or Touch ID each time; there is nothing to enroll. The `dev.keylatch.presence` right and its helper come back with `sudo keylatch setup broker`.
- **Windows** accepts your account password on the secure desktop without enrolling. To use Windows Hello again, an administrator registers the public key of your Hello key from an elevated prompt:

  ```powershell
  keylatch setup broker --user DOMAIN\name --key-file key.pem
  ```

  Enrolments live beside the sealed device root and are removed with it, so every account that used Hello is enrolled again after a purge.

## Bring the secrets back

There are three sources, and they restore different things.

| Source | Command | What comes back |
|---|---|---|
| An in-user install, or one made by `keylatch broker uninstall --export` | `keylatch broker adopt` | Every secret, the policy and the audit position of that install. Each secret is checked with a keyed hash after the move; the in-user key material is shredded only after that. |
| A configuration backup | `keylatch config restore <archive>` | Settings, policy, grants and registrations. No secret values. |
| Your vault, or the provider | `keylatch setup vault`, then `keylatch setup <provider>` | New connections to the secrets that live in the vault, or newly issued keys. |

`broker adopt` lists every upstream key that sat in your account as `rotate recommended`: a process of your account could have read it, so rotate those at the provider.

If you restored an in-user install from your own copy, restore it first (the vault identity, keyring and audit salt are what `adopt` reads), then run `keylatch broker adopt`. The adoption records the last hash of that install's audit log in the new broker's audit log, which is the link between the two chains.

## Upgrade does not need any of this

An upgrade keeps the device root and the state: `sudo keylatch broker upgrade` rewrites the service files, restarts the broker and the sandbox helper and checks the version. See [the Linux broker](broker-linux.md#upgrade-and-remove). Recovery is only for a lost root.

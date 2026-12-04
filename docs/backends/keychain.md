---
title: OS Keychain Backend
---

# OS keychain backend (`keychain`)

The `keychain` backend keeps each secret as one item in this computer's own credential store. It is a **preview** backend: it opens without any opt-in, and it is the recommended choice in `keylatch setup` when neither `op` nor `bw` is installed. It is one vault among the others, not a password manager: it has no sync, no sharing and no recovery.

```bash
keylatch setup vault keychain
keylatch connection add openrouter
```

## What it uses on each system

| System | Store | Notes |
|--------|-------|-------|
| macOS | The login keychain, through Security.framework | Needs a release build or a build with cgo (`CGO_ENABLED=1`). A build without cgo reports the backend as unavailable. The keychain vault, the vault identity, the file key and gateway credentials never go through the `security` tool, so their values never appear in an argument list. The broker's System-keychain root on macOS still uses it. |
| Linux and BSD | The Secret Service (GNOME Keyring, KWallet) over an encrypted D-Bus session | Needs a desktop login session with a Secret Service. |
| Windows | Credential Manager, as generic credentials kept on this machine only | A value can be at most 2560 bytes. A larger value is refused with an error, never split. |

Each secret path is one item under the service name `dev.keylatch.secret`, with the path as the account. Listing reads item names only, never a value. These secrets have no per-read prompt; only the vault identity of the [`file`](file.md) backend asks for the keychain password on every read on macOS.

Keylatch never falls back to a file. When no store is reachable, the backend is unavailable and the message says why:

- a headless Linux login, an SSH session without a desktop, or a container has no D-Bus session bus, so there is no Secret Service;
- a macOS binary built with `CGO_ENABLED=0` has no keychain provider;
- a Windows service account has no user logon session.

`keylatch doctor` shows the same reason under `backend.keychain`, as a warning when `keychain` is the selected backend and as information otherwise.

## What it protects

It protects values at rest from other operating-system users, from disk and backup theft, and from stray `.env` files.

It does not protect against a process running as you:

- On Linux, any process of your user can read an unlocked Secret Service.
- On Windows, any process of your user can read Credential Manager.
- On macOS, another program that reads an item triggers a prompt that names that program. Choosing **Always Allow** removes the protection for that program.

There is no per-read presence prompt. See the [threat model](../security/threat-model.md) for what this means next to the other backends.

## No sync, sharing or recovery

The items exist only in this computer's keychain. A config backup does not contain their values, so losing the machine or the keychain loses them. Keep the original of each credential in the provider's console, or use `op` or `bw` when you need sharing or recovery.

## macOS prompts

The access list of an item is tied to the code signature of the program that created it. Release builds are not signed with a Developer ID, so macOS treats each new build as a different program: after every upgrade it asks once per item whether Keylatch may read it. Choose **Allow**.

`keylatch doctor` reports the signing state of the running binary (`signing=unsigned`, `ad-hoc` or `developer-id`) and, when it is not Developer ID, says that each upgrade of this build asks once per item.

To answer all the prompts in one go, run `keylatch doctor --fix` from Terminal on the Mac. It moves what older releases left under other names, then re-creates every item this binary cannot read without a prompt, so the access list trusts the running binary. Each item can still show one prompt while it is being moved.

The prompts need the macOS login session. Over SSH they cannot appear, so opening the vault fails at once with a message that says what to do instead of waiting: run this at the Mac, or there switch the vault to a passphrase with `keylatch config keys rotate --to passphrase`. The rotate needs the current key, so it is run at the Mac too. Other keychain items only say to approve the prompt in the macOS login session.

### Background reads after an upgrade

After an upgrade changes keylatch's code signature, a background (non-interactive) keychain read, such as the gateway opening the vault, may show one macOS "allow access" dialog. If nobody answers, the call gives up when its time limit is reached: each keychain step gives up after 60 seconds (`identityStoreTimeout`), and each `keylatch doctor` keychain check after 5 seconds (`keychainBound`), which is then reported as skipped. The move of an old identity into the protected item has its own 60 seconds, separate from the read, and runs inside the first successful unwrap of the vault key. The keychain call itself cannot be cancelled: it keeps running in the background and its result is discarded, so answering the dialog later changes nothing for the command that gave up.

Keylatch's checks never show a dialog: whether an item can be read without a prompt, how an item's access list protects it, and which items exist. They run with keychain dialogs switched off, so in the background or over SSH they fail at once instead of waiting, and the read that needs the dialog reports what to do. macOS switches dialogs on and off for the whole process, so while a dialog keylatch asked for is open, a check waits for it, and keychain calls that start after the check wait behind it; each gives up at its time limit.

## Items from older releases

Older releases kept some items in the keychain through the `security` tool, under the service names `keylatch-vault-kek` (the vault key) and `keylatch-backend` (gateway credentials). Keylatch moves them to its own names on first use, and `keylatch doctor --fix` moves any that are left. A moved item is read back and compared before the old one is deleted.

### Legacy keychain database

Older releases could also keep secrets in a separate keychain database file, `~/.keylatch/keylatch.keychain-db`. The keychain backend no longer reads that file. While it exists, opening the backend stops with a message that names it, and `keylatch doctor` shows `keychain.legacy_db`. To move off it, see [the legacy macOS keychain database](moving-off-file.md#legacy-macos-keychain-database).

## Agents cannot read the store

The exfiltration guard denies an agent's direct reads of the store: `security find-generic-password`, `secret-tool lookup` and the PowerShell credential commands. Agents get secrets only through `keylatch run` and the gateway.

## Related

- [Backends overview](index.md)
- [File backend](file.md)
- [Security model](../security.md)

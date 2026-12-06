---
title: OS keychain
description: Keep your keys in this computer's own credential store. Supported on macOS, Linux and Windows.
---

# OS keychain

The `keychain` vault keeps each secret as one item in this computer's own credential store. It is Supported, it opens without any opt-in, and it is the default of an unattended `keylatch setup --yes`. It is one vault among the others, not a password manager: it has no sync, no sharing and no recovery.

```bash
keylatch setup vault keychain
keylatch connection add openrouter
```

## What it uses on each system

| System | Store | Notes |
|--------|-------|-------|
| macOS | The login keychain, through Security.framework | Needs a release build or a build with cgo. A build without cgo reports the vault as unavailable. Values never go through the `security` tool, so they never appear in an argument list. |
| Linux and BSD | The Secret Service (GNOME Keyring, KWallet) over an encrypted D-Bus session | Needs a desktop login session with a Secret Service. |
| Windows | Credential Manager, as generic credentials kept on this machine only | A value can be at most 2560 bytes. A larger value is refused with an error, never split. |

Each secret path is one item under the service name `dev.keylatch.secret`, with the path as the account. Listing reads item names only, never a value. Keylatch never falls back to a file. When no store is reachable the vault is unavailable and the message says why:

- a headless Linux login, an SSH session without a desktop, or a container has no D-Bus session bus, so there is no Secret Service;
- a macOS binary built without cgo has no keychain provider;
- a Windows service account has no user logon session.

`keylatch doctor` shows the same reason under `backend.keychain`, as a warning when the keychain is the selected vault and as information otherwise.

## What it protects

It protects values at rest from other operating-system users, from disk and backup theft, and from stray `.env` files. It does not protect against a process running as you:

- On Linux, any process of your user can read an unlocked Secret Service.
- On Windows, any process of your user can read Credential Manager.
- On macOS, another program that reads an item triggers a prompt that names that program. Choosing **Always Allow** removes the protection for that program.

There is no per-read presence prompt. The [system broker](../guides/broker.md) closes this gap: `keylatch broker adopt` moves your secrets out of the keychain and into the broker's account, out of reach of your own processes. See [residual risk](../security/residual-risk.md).

## No sync, sharing or recovery

The items exist only in this computer's keychain. A config backup does not contain their values, so losing the machine or the keychain loses them. Keep the original of each credential in the provider's console, or use [1Password](1password.md) or [Bitwarden](bitwarden.md) when you need sharing or recovery. See also [Recovery](../guides/recovery.md).

## macOS prompts

The access list of an item is tied to the code signature of the program that created it. Release builds are not signed with a Developer ID, so macOS treats each new build as a different program: after every upgrade it asks once per item whether Keylatch may read it. Choose **Allow**. `keylatch doctor` reports the signing state of the running binary (`signing=unsigned`, `ad-hoc` or `developer-id`).

To answer all the prompts in one go, run `keylatch doctor --fix` from Terminal on the Mac. It re-creates every item this binary cannot read without a prompt, so the access list trusts the running binary. Each item can still show one prompt while it is being moved.

The prompts need the macOS login session. Over SSH they cannot appear, so opening the vault fails at once with a message that says what to do: run this at the Mac, or there switch the vault to a passphrase with `keylatch config keys rotate --to passphrase`.

With the `file` vault whose identity is in the macOS keychain, each process that opens the vault shows the keychain password dialog once. Run from Terminal, `keylatch run` starts `keylatchd serve` for you when none is running, so the dialog appears once for as long as keylatchd runs, and it names keylatchd. The first time keylatchd reads the identity, macOS also asks whether to allow keylatchd to use the keychain item, because an item trusts only the program that created it: choose **Always Allow** once. `keylatch run`, `run --action`, `connection list` and `connection show` then read through it, for you; an agent's commands still open the vault in their own process. A script with no terminal does not start keylatchd: start it yourself with `keylatchd serve`, or the script's commands each show the dialog. `keylatch ui` and `keylatch gateway up` open the vault in their own processes and ask once each. Commands that write, such as `connection add`, also ask in their own process.

A background read after an upgrade, such as the gateway opening the vault, may show one macOS "allow access" dialog. If nobody answers, each keychain step gives up after 60 seconds, and each `keylatch doctor` keychain check after 5 seconds, which is then reported as skipped. Keylatch's own checks never show a dialog.

## Agents cannot read the store

The exfiltration guard denies an agent's direct reads of the store: `security find-generic-password`, `secret-tool lookup` and the PowerShell credential commands. Agents get secrets only through `keylatch run` and the gateway.

## Legacy macOS keychain database

The OS keychain vault keeps each secret as its own OS keychain item and does not read a dedicated keychain database. If the file `~/.keylatch/keylatch.keychain-db` exists, `keylatch setup vault keychain` and any command that opens the vault stop with a message that names it, and `keylatch doctor` warns under `keychain.legacy_db`.

Nothing is deleted for you. To move off it:

1. With the release that created the database, read each secret and store it again (`keylatch connection add ...`), or connect it again from the provider's console.
2. Check with `keylatch connection list` and `keylatch connection test`.
3. Delete `~/.keylatch/keylatch.keychain-db`.

## Testing coverage

The vault's live suite runs in CI on Linux (Secret Service) and Windows. On macOS it is covered by throwaway-keychain store tests and the setup end-to-end check, not by the live compliance suite. See [Known limitations](../known-limitations.md).

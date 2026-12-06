---
title: File Backend
---

# File Backend (`file`)

The `file` backend is Keylatch's own encrypted store. It keeps credentials in `~/.keylatch/vault/` as AEAD-encrypted blobs on the local filesystem. No external services or binaries are required.

**Not recommended: keylatch holds the secrets.** Keylatch is the layer between a password manager and an agent, not a password manager. With `file`, Keylatch itself keeps the secrets, in its own files. They are encrypted under a key whose identity sits in the same OS keyring (or behind a passphrase on a headless terminal), so any process running as you that can read that keyring and the vault files can decrypt every secret. A plaintext identity, which only the operator's config can enable, leaves them readable by anything that reads the files. There is no sync, sharing or recovery, and a config backup does not contain the values.

For that reason setup never recommends `file` and lists it last in the advanced menu with the reason. Prefer a password manager (`op`, `bw`) or, on this computer only, the [OS keychain](keychain.md); to leave `file`, see [moving off the file backend](moving-off-file.md).

## Support status

`keylatch setup vault` lists `file` as **preview**. It is selectable without an opt-in, `keylatch doctor` warns while it is selected, and the listing from `keylatch setup vault` and doctor show "not recommended: keylatch holds the secrets". Recovery, integrity and migration checks are pending, and only the entries marked `supported` (`op`, `bw`, `vault`, `aws-sm`, `sops`) are certified.

`KEYLATCH_ALLOW_UNSUPPORTED_BACKEND=file` is still accepted and does nothing, so existing installs, CI and scripts that set it keep working unchanged.

## Security properties

| Property | Detail |
|----------|--------|
| Encryption algorithm | XChaCha20-Poly1305 (default); AES-256-GCM in FIPS builds (`-tags=fips`, not an env var — see [Security: cipher suite](../security.md#cipher-suite)) |
| Key derivation | KEK derived from a vault identity held in the OS keyring (macOS Keychain or Secret Service); a plaintext identity file only when `allow_insecure_file_kek` is set in the operator's config, and `keylatch doctor` fails while one is in use |
| On-disk format | `value.enc` (ciphertext) + `value.enc.nonce` + `value.enc.aad` per secret |
| Directory mode | 0o700 |
| File mode | 0o600 |
| Plaintext in storage | Never |

**S-INV-1 invariant**: no credential value is ever written to disk in plaintext or
base64 form. Every write goes through XChaCha20-Poly1305 AEAD (or AES-256-GCM
under a FIPS build). The on-disk `value.enc` contains only ciphertext.

## Setup

```bash
keylatch setup vault file   # creates ~/.keylatch/ with 0700, keyring with 0600
keylatch connection add openrouter
```

`keylatch setup vault file` initializes:
- `~/.keylatch/` (mode 0700)
- `~/.keylatch/vault/` (mode 0700)
- `~/.keylatch/audit.log` (mode 0600)
- `~/.keylatch/config.json` (mode 0600)
- `~/.keylatch/keyring/keyring.json` (mode 0600) — wraps the DEK with the KEK
- the vault identity the KEK is derived from, in the OS keyring, plus
  `~/.keylatch/keyring/identity.keyring` (mode 0600), a non-secret reference
  naming the keyring item

### Where the vault identity lives

| Platform | Store |
|----------|-------|
| macOS | login keychain, generic password with service `dev.keylatch.protected-vault-identity`; macOS asks for the login keychain password on every read, enforced by the OS (no Touch ID) |
| Linux / BSD | Secret Service (GNOME Keyring, KWallet) over an encrypted D-Bus session, attributes `application=keylatch`, `purpose=kek` |
| Windows | DPAPI (current user) with a random entropy blob, stored under `%LOCALAPPDATA%\keylatch\kek` |
| Containers, headless hosts, Linux without a Secret Service session | a passphrase, when setup runs in a terminal; otherwise none: setup fails closed |

On Linux and BSD, Keylatch talks directly to Secret Service over D-Bus using
its encrypted session protocol; no helper process receives the identity.
On macOS, release builds use Security.framework directly. A non-cgo build has no
macOS keystore provider and requires a passphrase. The identity item carries an access
list that makes macOS ask for the login keychain password before any process, Keylatch
included, reads it. The OS enforces this, not Keylatch, and the dialog takes the password only,
not Touch ID. Each keylatch process that opens the vault asks once and keeps the identity in
memory for its lifetime; the gateway holds it for as long as it runs. A command that moves an
older identity asks once more, for the read-back. The prompt appears in the macOS login session
only: over SSH the vault cannot be opened and the command fails at once, saying: run this at the Mac, or
there switch the vault to a passphrase with `keylatch config keys rotate --to passphrase` (the
rotate needs the current key, so it is run at the Mac too). A failed or cancelled prompt at setup, or no login session, means the new item cannot be read back; setup removes the item
and, from a terminal, asks for a passphrase instead.
A dialog left unanswered for 60 seconds counts as failed. While it stays open, macOS holds the keychain for
it, so every further keychain request of that command fails at once rather than waiting; setup then cannot
remove the item and names it (for example `"Keylatch: vault identity vault-…"`), for you to delete in Keychain Access.
Keylatch reads the identity only from an item that still asks for the password. If the item was
created by something else, or its requirement was removed (for example in Keychain Access), Keylatch
refuses to read it and `keylatch doctor` reports it. `keylatch doctor --fix` writes a vault identity into
the protected item only after the value, as it is about to be written, opens the vault keyring that the
`.keyring` reference names for that account. This holds for re-protecting an item, finishing an interrupted
re-own, and moving an older copy. A value that is malformed or does not decrypt that keyring is deleted
(only if it still holds the same value), and doctor prints the account and the reason, never the value; see
[Restoring the vault identity](#restoring-the-vault-identity). The check proves the item matches the keyring
on disk, not that it is authentic: a process of your user that can rewrite the keyring, its reference and the
item together is outside what this repair can detect. `doctor --fix` keeps an item as it is, and says so,
when it cannot tell: the keychain needs the password to read it (approve the prompt from the macOS login
session), it belongs to another vault or profile (run it with that vault's configuration), the keyring
or its reference cannot be read or opened for a reason other than a wrong key (fix what `keylatch doctor`
reports about the keyring), or reading failed. Identities that older releases kept under other names, or in an item without the
requirement, are read where they are and used to open the vault. Only after the vault opened
with exactly those bytes are they moved into the protected item (created only if absent, read
back and compared before the old item is removed), on first use or with `keylatch doctor --fix`.
A value that does not open the vault is never written into the protected item, and its old
copy stays where it is. A failed or interrupted move keeps the old copy and prints a one-line
warning; it does not stop the vault from opening. If the old copy cannot be removed afterwards, Keylatch warns once and
`keylatch doctor` reports it: delete the old item in Keychain Access. Keylatch uses the login
(default) keychain only, never another keychain on the search list.
The password prompt does not stop a process that starts keylatch itself or runs code inside it:
the dialog names keylatch, not whoever started it, and the 0.1.0 release builds are neither signed
nor hardened. A process of your user may also delete the item, in which case the vault reports the
identity as missing until it is restored; macOS does not ask before a delete (unverified).
The old vault key of keyrings that record the key type `keychain` is a different item
(`dev.keylatch.file-kek`) with the default access list, and the password prompt does not cover it.
Keylatch never falls back to a plaintext file on its own: without a
reachable store, setup run from a terminal asks for a passphrase and wraps
the key under it (Argon2id; asked on the terminal on every use, never read from
a file, a pipe or the environment), and with no terminal setup and
`keylatch setup vault file` stop with an error that says so. A keyring item
in Secret Service is readable by other processes running as your user while the
keyring is unlocked. On macOS, any program that reads the
identity item triggers the keychain password prompt, but a process that can start or inject into
keylatch still gets the identity once you type the password. Neither store turns an in-user agent
process into a separate security principal.

`keylatch setup vault file --kek passphrase` asks for a passphrase even where a keyring
exists, and `--kek keystore` never falls back to one. Neither a flag nor an
environment variable can make keylatch keep the identity in a plaintext file.
Only the operator's own config file can: with `"allow_insecure_file_kek": true`
in the default config file (`~/.config/keylatch/config.json` on Linux,
`~/.keylatch/config.json` elsewhere; it must belong to you and not be writable
by anyone else), setup writes the identity to
`~/.keylatch/keyring/identity` when there is neither a keyring nor a terminal.
Anything running as your user can copy that file together with the vault and
decrypt every secret offline. `keylatch doctor` reports it as "plaintext KEK on
disk". CI runners use `scripts/ci-operator-config.sh` for this.

### Changing where the key lives

`keylatch doctor [--json]` shows how the key is held and reports
`plaintext_kek`. `keylatch config keys rotate --to keystore|passphrase` moves it: it
re-wraps the vault key under the new key-encryption key, proves that the new key
alone opens the keyring and reads every secret, and only then overwrites and
deletes the plaintext identity. It needs a human at a terminal.

### Unattended hosts: operator-supplied identity

When `KEYLATCH_AGE_IDENTITY` points at a file, `keylatch setup` derives the KEK from
it and stores the identity nowhere else (no keyring item, no `identity` file). The file
must be owner-only (mode 0600 or 0400). Every later command needs the same variable. This
is how the [gateway service](../gateway-service.md) opens the vault with no login session:
systemd decrypts a TPM2- or host-key-bound credential into a read-only file for the
service only.

### Upgrading an existing install

Installs created before the keyring change have a plaintext
`~/.keylatch/keyring/identity`. The next time the vault is opened (or when you
re-run `keylatch setup`) keylatch copies the identity into the OS keyring,
reads it back to verify it, writes `identity.keyring`, overwrites the file
with random bytes and deletes it.
Secrets do not need to be re-encrypted. If no keyring is reachable the file
keeps working, a warning is printed once per command, and `keylatch doctor`
fails until you move the key with `keylatch config keys rotate --to keystore` or
`--to passphrase`.

Older keylatch binaries cannot read the keyring item, so after the move they
can no longer open the vault.

## Configuration

```bash
keylatch config set backend file

# Override the vault directory
export KEYLATCH_VAULT_PATH=/custom/path/vault

# Override the config directory
export KEYLATCH_CONFIG_DIR=/custom/path/.keylatch
```

## Re-initialization (`--force`)

To destroy and recreate the cryptographic keyring (e.g. after a KEK rotation):

```bash
keylatch setup vault file --force
```

This prompts for confirmation before removing the existing keyring. All
credentials encrypted under the previous DEK will be inaccessible afterward.

**Warning**: `--force` permanently destroys the keyring. Export any credentials
you need before proceeding.

## CI / headless use

The `file` backend works in headless CI environments:

```bash
# GitHub Actions example
- name: set up keylatch
  run: |
    # A CI runner has no keyring and no terminal; the operator's config allows a plaintext key.
    bash scripts/ci-operator-config.sh
    keylatch setup vault file
  env:
    KEYLATCH_CONFIG_DIR: /tmp/.keylatch

- name: store secret
  run: printf '%s' "$API_KEY" | keylatch connection add openrouter -f api_key=@-
  env:
    KEYLATCH_CONFIG_DIR: /tmp/.keylatch
```

CI runners usually have no OS keyring, so the plaintext identity file is the
KEK source there and must be opted into. The identity file must persist between the setup step and any subsequent
`connection add` and `run` steps (use a shared volume or artifact cache if needed).

`KEYLATCH_PASSPHRASE` has **no effect** on the `file` backend. The passphrase
env var is not read during setup or credential access.

## On-disk layout

```
~/.keylatch/
├── vault/                        # credential store root (0700)
│   └── default/                  # namespace
│       └── ai/openrouter/api_key/
│           ├── value.enc          # AEAD ciphertext (0600)
│           ├── value.enc.nonce    # random nonce (0600)
│           └── value.enc.aad      # AAD binding JSON (0600)
├── keyring/
│   ├── keyring.json              # DEK wrapped with the KEK (0600)
│   └── identity.keyring          # reference to the OS keyring item (0600)
│                                 # (identity + identity.insecure instead when the operator's config allows a plaintext key)
├── config.json                   # backend config (0600)
└── audit.log                     # HMAC-chained audit log (0600)
```

## Diagnostics

```bash
keylatch doctor           # check file backend availability
keylatch doctor --json    # machine-readable output
```

## Security invariants

- Plaintext and base64 write paths do not exist.
- Path-traversal inputs that escape the vault root are rejected.
- **T-02-01**: `OpenWithKeyring` is the only production path; absent keyring returns exit 8.
- **T-02-02**: `Set` uses AEAD exclusively; the base64 branch is removed.
- **T-02-03**: `SetVersioned`/`GetVersioned` fail closed without a keyring.

## Related

- [Backends overview](index.md)
- [OS keychain backend](keychain.md)
- [Security model](../security.md)
- [Bootstrap reference](../cli-reference.md)

## Restoring the vault identity

`keylatch doctor --fix` deletes a vault identity item in the macOS keychain whose value definitively does not
open the vault keyring, and prints `removed vault identity item <account>: <reason>`. The vault then reports
the identity as missing until it is restored. Keylatch cannot recreate it: the identity is the key that opens
the vault keyring. An item doctor could not check is kept and reported as `kept vault identity item <account>`
with the next step.

- If you kept a copy of the identity, put it back in the item for that account, then run `keylatch doctor`.
- If the vault keyring is also wrapped under a passphrase, `keylatch config keys rotate` needs a working
  key to start from and cannot help without one.
- Without a copy, secrets in the old `file` vault cannot be read. Run `keylatch setup vault file` to start
  a new one, and re-add the secrets from their source.

---
title: Privacy
description: What Keylatch stores, where, and what it sends over the network.
---

# Privacy

Keylatch runs on your machines. It has no account, no hosted service and no
analytics. This page lists everything it stores and every network connection it
makes.

## What Keylatch sends

Keylatch sends no telemetry: no command, daemon, desktop app or gateway reports
usage, errors, install identifiers or any other data, and no setting turns that
on.

Keylatch connects to the network only for what you configure or ask for:

- **The providers you call.** The gateway and the placeholder proxy forward your
  program's requests to the provider host it named (for example
  `api.openai.com`), with the credential put in place on the way.
- **Your secret store.** The backend you chose talks to its own service: `bw`
  and `op` to Bitwarden and 1Password, `vault`, `aws-sm` and `sops` to the
  servers or key services you configured. The `keychain` and `file` backends
  stay on the machine.
- **Minted credentials.** A minting connection asks the provider for a
  short-lived credential (for example a GitHub App installation token from
  `api.github.com`) and revokes it when the run ends where the provider allows. The command holds a placeholder, not the token.

The desktop app's updater is turned off in this release, so the app does not
contact any update server.

## What Keylatch stores

Everything stays on the machine, in the configuration directory
(`~/.config/keylatch` on Linux, `~/.keylatch` on macOS and Windows; see
[Configuration](configuration.md), and `keylatch doctor --paths` prints the
resolved locations):

- **Configuration** (`config.json`) and policy documents.
- **Its own keys:** the keyring that wraps the vault keys, with the key that
  unlocks it in the OS keystore (or under a passphrase when none is available),
  and the gateway signing key that signs session tokens. None of them is a
  provider key.
- **Vault access credentials.** To open your vault Keylatch may need a
  credential of its own, such as a Bitwarden API key, a 1Password
  service-account token or a Vault token. `keylatch setup vault` stores it
  wrapped by the key that unlocks the keyring. A credential exported in the
  environment is refused unless the backend's `allow_env_credentials` setting
  is on, and Keylatch removes backend credentials from the environment of every
  command it runs.
- **The audit log**, which records each use of a credential (who, which
  connection, which mode, the outcome) and never a secret value. See
  [Audit log](reference/audit-log.md).
- **Approval records** for requests that wait for a person.
- **The vault**, only with the `file` backend, which is not recommended:
  secrets encrypted at rest. With the other backends the secrets stay in your
  secret store, and Keylatch reads one when a request needs it and does not
  copy it to disk.

`keylatch config backup` saves the configuration without a secret value
([Backup](backup.md)).

With the system broker installed and your secrets adopted, the broker's own
store, policy and audit log belong to the broker's OS user, and a process
running as you cannot read them. See [the system broker](guides/broker.md).

Nothing is uploaded. Removing the configuration directory (and, with the
broker, uninstalling it) removes what Keylatch stored.

## Third-party software

The licences of the third-party software in Keylatch are in
`THIRD_PARTY_NOTICES.md`, shipped in every release archive, in the container
image under `/licenses/keylatch/` and in the desktop app's resources.

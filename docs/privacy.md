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
on (see [Telemetry](telemetry.md)).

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
- **The audit log**, which records each use of a credential (who, which
  connection, which mode, the outcome) and never a secret value. See
  [Audit log](architecture/audit-log.md).
- **The vault**, only with the `file` backend: secrets encrypted at rest. With
  the other backends the secrets stay in your secret store.

With the system broker installed, the broker keeps its own state and audit log
in a system directory it owns.

Nothing is uploaded. Removing the configuration directory (and, with the
broker, uninstalling it) removes what Keylatch stored.

## Third-party software

The licences of the third-party software in Keylatch are in
`THIRD_PARTY_NOTICES.md`, shipped in every release archive, in the container
image under `/licenses/keylatch/` and in the desktop app's resources.

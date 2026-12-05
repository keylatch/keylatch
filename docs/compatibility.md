---
title: Compatibility
description: Which releases of keylatch work together in 0.x, and what to do when the CLI, keylatchd and the broker do not match.
---

# Compatibility

Keylatch is a CLI, a per-user daemon (`keylatchd`) and an optional system broker. They talk over a local socket, and they keep files on disk. This page says which versions work together.

## The 0.x rules

- **Within a minor version, everything is compatible.** For 0.x the minor version is the second number: 0.1.2 and 0.1.9 are the same minor. Their config files, policy files and wire formats work with each other.
- **A new minor version may change them.** When it does, keylatch migrates the file in the binary, and the [CHANGELOG](../CHANGELOG.md) has an entry that says what changed.
- **The broker accepts clients of the same minor.** A 0.1.y broker serves a 0.1.x CLI. It refuses a 0.2 CLI, and a 0.2 broker refuses a 0.1 CLI.
- **Audit logs stay readable forever.** A new version reads every audit log an older version wrote, and `keylatch audit verify` still checks it.

Local and development builds have no release number, so they match any version and are never locked out. That covers a build that reports `dev` or `0.0.0-devbuild`, and a plain `go build` of a checkout with no release tag behind it, which reports a Go pseudo-version such as `0.0.0-20261205122218-bfd4560ef34d`.

## Files from a newer keylatch

`config.json` carries a `version`, and policy files carry a `schema_version`. A file without a version reads as the current one, so existing files keep loading.

If a file has a higher version than your keylatch reads, keylatch stops and names both versions. It reads the version before anything else, so a file from a newer keylatch is reported as newer even when it has fields your version does not know:

```text
config version 2 was written by a newer keylatch than this one (it reads version 1): upgrade keylatch to read this config
```

Keylatch does not reset, back up over or overwrite that file. Upgrade keylatch, or restore the file from a backup made by this version.

## When the versions do not match

Every request carries the CLI's protocol and product version, and every reply from `keylatchd` names the server's. A server that does not accept a request answers with the versions on both sides, and the CLI turns that into one sentence.

The broker is older than the CLI:

```text
the system broker is 0.1.2 and this CLI is 0.2.0: upgrade the broker with `sudo keylatch broker upgrade`
```

On Windows there is no `sudo`: run `keylatch broker upgrade` from an elevated (administrator) terminal.

The broker is newer than the CLI:

```text
the system broker is 0.3.0 and this CLI is 0.2.0: upgrade the CLI to match it
```

The per-user daemon does not match the CLI:

```text
keylatchd is 0.1.2 and this CLI is 0.2.0: restart keylatchd so it runs the same version as the CLI (stop it and start it again), or upgrade keylatchd
```

When keylatchd runs as a service, restart the service instead. If keylatchd is newer than the CLI, upgrade the CLI.

A CLI from before versions were sent, such as 0.9.x, sends no version at all. A released broker or keylatchd refuses it and says to upgrade keylatch:

```text
the system broker is 0.1.2 and this CLI is older and does not report its version: upgrade keylatch so the CLI matches it
```

The other way round, a released CLI that gets a reply from keylatchd with no version in it knows keylatchd is older and says to restart or upgrade it.

Local and development builds are exempt: they accept requests with no version and match any version. A version that is neither a release number nor a development marker counts as a mismatch.

The version a client sends is what the client says about itself. It tells a server which protocol to expect. It is a compatibility signal, not a security control: who may do what is decided by the server's own checks, never by the version.

## Upgrading

Upgrade the CLI and the broker together: install the new CLI, then run `sudo keylatch broker upgrade`. The command keeps the broker's keys and state and restarts it on the new version.

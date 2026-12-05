---
title: Release bar
---

# Release bar

A release carries only what has passed the bar below. Anything that has not passed is left out of the release build, not shipped with a warning. `release-checks/surface.json` lists every command, flag, supported manifest row, web page and installer of the release build, and each entry names the test that proves it.

## Commands and flags

- Every visible command and flag has a test that runs it and checks what it does.
- Every command is in the generated [CLI reference](cli-reference.md), and its help text matches what it does.
- The only hidden commands are the helpers other programs call: `git-credential`, `docker-credential`, `health`, `guard` and `mcp`.
- A command that is not finished is compiled only into a build made with the `experimental` tag ([experimental features](experimental.md)).

## Runtime modes

A mode that is listed as supported in the support manifest has an escape suite that proves, on every platform it is supported on, that the child process holds only a placeholder or a scoped session token and that nothing it sends directly carries the credential. A mode with no such suite is not served.

## Backends

A backend is supported only when it meets every requirement in [backends](backends.md): hermetic compliance suites in `go test ./...`, a live suite against the real tool or a disposable copy of the service, credentials that never come from a vendor SDK on its own, `https` transport, errors that carry no value, and a setup section in [the backend guide](backends/index.md). A backend that has not met them is compiled only into an experimental build, and a release build that is asked for it stops with a message that names it and says it is not in this release.

## Installers

Every install method in [installers](https://github.com/keylatch/keylatch/blob/main/installers/README.md) has a script or workflow that exercises it. Release archives, packages and images are signed, carry provenance, and are checked by `release-checks/verify-release-assets.sh` before they are published.

## Web pages

Every page the web app serves has a test that renders it, and the accessibility suite renders it and reports no violations.

## Checks

| Check | What it fails on |
|---|---|
| `go test ./internal/cli -run TestReleaseSurface` | `release-checks/surface.json` no longer matches the build. Regenerate it with `KEYLATCH_UPDATE_SURFACE=1`. |
| `release-checks/check-surface.sh` | A visible command, flag, supported row, page or installer with no proving test; a hidden command that is not allowed plumbing; a document that names something removed from the release. |
| `go test ./internal/release -run TestReleaseBinaryHasNoExperimentalSymbols` | An experimental package in the release binary. |
| `release-checks/release-checks.test.sh` | A change to any release check that makes it pass what it should fail. |

Adding a command, flag, page or installer means adding the test that proves it and naming it in `release-checks/surface-proofs.json`.

---
title: Support
description: What Keylatch supports, how a feature gets that label, and where the list for your build is printed.
---

# Support

Every mode, vault, platform and feature that Keylatch ships has a row in the support manifest, which is compiled into the binary, with one of three statuses:

| Status | Meaning |
|---|---|
| Supported | Enabled, fully wired and enforced, and covered by a live compliance suite. |
| Preview | Enabled, but not certified on this platform or path, or not recommended. The row says why. |
| Unavailable | Not part of this build. It cannot be reached from the CLI, the API or the UI. |

`keylatch setup vault` lists the vaults with their status, and `keylatch policy explain <connection>` says, for each mode, whether this build serves it. The pages below say what the rows mean in practice:

- [Modes](../runtime-modes.md): which of `gateway`, `placeholder`, `adapter`, `minted` and `contained` each platform serves.
- [Vaults](../vaults/index.md) and [secret managers](../vaults/secret-managers.md): the OS keychain, 1Password, Bitwarden, and HashiCorp Vault, AWS Secrets Manager and SOPS.
- [Agents](../harnesses/index.md): the support level of each harness.
- [Installation](../installation.md) and [Desktop app](../desktop-app.md): which installers are published.
- [Known limitations](../known-limitations.md): every row of the manifest that is not Supported, with its note, and the risks that remain. It is generated from the manifest, so it matches the build.
- [Residual risk](../security/residual-risk.md): what the security properties do not cover, per platform.

Provider templates have their own label. A template outside the live-proven set is `community`: it passes the schema and its own tests, and no real call backs it. `keylatch help providers` and the [provider catalog](../providers/index.md) show which is which.

---
title: 1Password
description: Use 1Password as the vault. Sign in with op, use service accounts in CI, and reference items with op:// URIs.
---

# 1Password

Keylatch delegates all storage to 1Password through the `op` CLI (version 2 or later). It writes items tagged `Keylatch` in the configured 1Password vault, and a connection can point at an item you already have.

```bash
op signin
keylatch setup vault 1password
keylatch connection add openrouter
```

`keylatch setup vault 1password` checks your 1Password sign-in. The vault name is `Keylatch` unless `KEYLATCH_OP_VAULT` names another, and `KEYLATCH_OP_BIN` points at the `op` binary when it is not on `PATH`.

## References

Instead of storing a copy, point a connection at an item that already lives in 1Password. Keylatch stores only the reference and reads the value when it is needed:

```bash
keylatch connection add openrouter --provider-ref api_key=op://CI-Vault/OpenRouter/api_key
keylatch connection add acme --custom --ref op://Private/acme/key --host api.acme.example --header "Authorization: Bearer {value}"
```

## Service accounts for CI and servers

For CI, store the service account token with `keylatch setup vault op`, which keeps it wrapped by the vault key. An exported `OP_SERVICE_ACCOUNT_TOKEN` is refused unless `backends.op.allow_env_credentials` is `true`, and `keylatch doctor` warns while it is on.

For a headless container, `KEYLATCH_OP_SERVICE_ACCOUNT_TOKEN_FILE` names a file that holds the service account token, such as a Docker secret. It must be a regular file that no group or other user can write, owned by the user Keylatch runs as or by root. It is checked when the vault opens and read again for each `op` call, so a replaced file is picked up without a restart, and the token reaches `op` only in that process's environment. Setting it together with `OP_SERVICE_ACCOUNT_TOKEN` is refused. See [Docker](../guides/docker.md) and [CI](../guides/ci.md).

## Limits

1Password needs the network for each read, so there is no offline use. Scope a service account to the one 1Password vault the job needs.

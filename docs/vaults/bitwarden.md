---
title: Bitwarden
description: Use Bitwarden or Vaultwarden as the vault. Sealed sessions, bw:// references and headless login from secret files.
---

# Bitwarden

Keylatch delegates storage to the Bitwarden CLI (`bw`). It works with hosted Bitwarden and self-hosted Vaultwarden servers.

```bash
keylatch setup vault bitwarden
keylatch connection add openrouter
```

| Variable | Purpose |
|----------|---------|
| `KEYLATCH_BW_SERVER` | Vaultwarden server URL (`https://` required) |
| `KEYLATCH_BW_BIN` | Path to the `bw` binary (default: `PATH`) |
| `KEYLATCH_BW_FOLDER` | Filter items by folder name |
| `KEYLATCH_BW_COLLECTION` | Filter items by collection ID |

With a folder configured, only items in that folder are listed or read, and a new item is created in it. When a server is configured, `bw config server` must name the same server or the vault refuses before it sends anything; run `bw config server <url>` to fix it.

## Session

`keylatch setup vault bitwarden` unlocks Bitwarden and seals the session token under the vault key in `sessions/bw.session.enc`, keeps only its expiry beside it, and never writes it in plaintext. The session lasts 1 hour by default; `--ttl` or `bw.session_ttl` (a duration such as `30m`) sets it, up to 8 hours. The gateway holds the token in memory while it runs. `bw lock` deletes the sealed session. `keylatch doctor` fails (`backend.bw_session_file`) while a plaintext session file is present.

## Organization collections

To keep items in an organization's shared collections, give each namespace a collection:

```bash
keylatch setup --non-interactive --vault bitwarden --organization-id 00000000-0000-0000-0000-000000000000 --server https://vault.example.com --namespace work=Work/infra --namespace ops=Ops
```

This stores `{ "bw": { "organization_id": "<org-id>", "namespaces": { "work": "Work/infra", "ops": "Ops" } } }` in `config.json`. A path `work/deploy/api_key` is then created in the collection named `Work/infra` and looked up only there. A namespace with no entry, including `default`, is refused before any `bw` call. `bw.namespaces` needs `bw.organization_id` and replaces `bw.folder` and `bw.collection`.

## References

```bash
keylatch connection add openrouter --provider-ref api_key=bw://<org-or-personal>/<collection>/<item>/<field>
```

Keylatch stores only the reference.

## Headless login

For a gateway with nobody at a prompt, such as the container image, three files replace `keylatch setup vault bitwarden`:

| Variable | File content |
|----------|--------------|
| `KEYLATCH_BW_CLIENTID_FILE` | API key `client_id` |
| `KEYLATCH_BW_CLIENTSECRET_FILE` | API key `client_secret` |
| `KEYLATCH_BW_PASSWORD_FILE` | Master password |

The [personal API key](https://bitwarden.com/help/personal-api-key/) logs the CLI in, but the vault stays locked until the master password unlocks it, so all three are needed. When the CLI is not logged in, Keylatch runs `bw login --apikey` with the client id and secret in that process's environment only, then `bw unlock --raw --passwordfile <file>`, so `bw` reads the password itself. The session is kept in memory, never sealed to disk. When `bw` reports the vault locked, Keylatch unlocks once more and retries. Each file must be a regular file that no group or other user can write, owned by the user Keylatch runs as or by root; it is checked before every read. See [Docker](../guides/docker.md).

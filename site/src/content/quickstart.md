## Quickstart

Pick one path. Each ends the same way: the gateway holds the vault connection, your agent gets a session token.

### Container + CLI

```bash
docker pull ghcr.io/keylatch/keylatch:latest
```

Start the gateway with your vault access credential as a Docker secret, then point the CLI at it. The [container guide](https://github.com/keylatch/keylatch/blob/main/docs/docker.md) has the full recipe.

### CLI only

```bash
brew install keylatch/tap/keylatch
keylatch setup
keylatch run <provider> -- <agent>
```

Windows: `scoop bucket add keylatch https://github.com/keylatch/scoop`, then `scoop install keylatch`. More in the [CLI quickstart](https://github.com/keylatch/keylatch/blob/main/docs/quickstart.md).

### App

```bash
keylatch ui
```

This opens the same UI the desktop app uses. Connect your vault and add a provider from the Connections page. See the [App guide](https://github.com/keylatch/keylatch/blob/main/docs/desktop-app.md).

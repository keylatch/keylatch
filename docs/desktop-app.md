---
title: Desktop app
description: Install the Keylatch desktop app, install the bundled CLI from its finish page, and see what the app does compared with the CLI.
---

# Desktop app

The Keylatch desktop app is a native window around the same local server the CLI runs. It bundles the `keylatch` and `keylatchd` programs, walks you through the six setup steps, and installs the `keylatch` command on your `PATH` from its finish page. The app and the CLI share one configuration and one vault.

The app starts its server as a sidecar on `127.0.0.1` and an ephemeral port. The server answers `421` to a request whose `Host` is not `127.0.0.1`, `localhost` or `[::1]` on that port, and `403` to a write from another origin. `keylatch ui` is a different command: it serves the same pages in your browser, on port 7890 by default.

## Install

| Platform | Published | Package |
|----------|-----------|---------|
| Linux x64 | Every release | `Keylatch_<version>_amd64.AppImage`, `Keylatch_<version>_amd64.deb`, `Keylatch-<version>-1.x86_64.rpm` |
| macOS 13.0 or later | Only when the build is code-signed | `Keylatch_<version>_universal.dmg` |
| Windows | Only when the build is code-signed | `Keylatch_<version>_x64-setup.exe`, a per-user install |

`published-assets.json` on the release lists what was published. This release publishes the Linux packages; where a macOS or Windows installer is not listed, install the CLI instead ([Installation](installation.md)). Download an installer from the [releases page](https://github.com/keylatch/keylatch/releases) and verify it first, as described in [Verifying releases](verifying-releases.md#step-5-verify-a-desktop-installer). The app does not update itself: install a new release by downloading its installer.

- **Debian, Ubuntu:** `sudo apt install ./Keylatch_<version>_amd64.deb`. **Fedora, RHEL:** `sudo dnf install ./Keylatch-<version>-1.x86_64.rpm`.
- **AppImage:** `chmod +x Keylatch_<version>_amd64.AppImage` and run it. It needs WebKitGTK 4.1 on the host.
- **macOS:** open the `.dmg` and drag Keylatch to Applications.
- **Windows:** run the setup program.

The `.deb` and `.rpm` provide, conflict with and replace the `keylatch` command line package, so installing one removes the other. They carry the system broker's units, sysusers entry and polkit policy at the same paths, so `sudo keylatch setup broker` works from a desktop-only install. An AppImage installs no system files and cannot set up the broker; use the `.deb` or `.rpm` for that.

An installer you build yourself is unsigned. After you have verified a download with cosign, `xattr -dr com.apple.quarantine /Applications/Keylatch.app` clears the Gatekeeper flag on macOS; on Windows, SmartScreen shows no publisher, so choose **More info**, then **Run anyway**.

## Install the CLI from the app

The first-run guide's finish page has an **Install command line tool** button. It installs the `keylatch` command the app carries, at the app's own version. It never copies the app's executable and never edits a shell startup file.

| System | What the button does |
|--------|----------------------|
| macOS | Links `~/.local/bin/keylatch` to the `keylatch` inside `Keylatch.app`, with no password. A link in `/usr/local/bin` is made only when every folder from `/` to the app is owned by root and writable by no one else, which the real `/Applications` is not, so in practice the link goes to `~/.local/bin`. The app must be in Applications; from a disk image or a quarantined download the link would break, and the button asks you to move the app first. |
| Windows | Adds the folder that holds `keylatch.exe` to your user `PATH` in `HKCU\Environment`, keeping every other entry. A terminal opened afterwards finds `keylatch`. No administrator rights. Uninstalling the app takes the entry out again. |
| Linux `.deb`, `.rpm` | Nothing to do: the package installs `/usr/bin/keylatch`. |
| Linux AppImage | Copies the bundled `keylatch` to `$XDG_DATA_HOME/keylatch/bin/keylatch` (`~/.local/share/keylatch/bin/keylatch` by default) and links `~/.local/bin/keylatch` to the copy. Run it again after you update the app. |

Before it changes anything, the button runs `keylatch --version` on a `keylatch` already on your `PATH`. A newer version is left alone, and so is an older version that you installed another way (Homebrew, Scoop, a download): update that one with its own tool. An older version that an earlier run of the button installed is replaced. A file at the target that the app did not make is never replaced. If `~/.local/bin` is not on your `PATH`, the answer says to add it in your own startup file.

## First-run guide

A fresh install opens the same six steps as `keylatch setup`: choose a vault, connect a provider, install the system broker, set up your agents, check the setup and send a test request. The text of each step is in the [onboarding guide](get-started/onboarding.md). Steps that are done show as done when you open the guide again.

What the guide does not do, and what to run instead:

- **Existing vault items.** The guide asks you to paste a key. To point a connection at an item in 1Password or Bitwarden, run `keylatch connection add <provider> --provider-ref <field>=<reference>`.
- **Changing the vault.** When a different vault is already set up, the guide leaves it alone, because switching would leave your connections behind. Run `keylatch setup vault`.
- **The test request.** If the connection's policy does not allow it yet, the guide names the `keylatch policy allow` command and never grants it for you.
- **Installing the broker and the agent guards** opens an administrator prompt. Only one broker install waits for your permission at a time, and a declined install pauses for a minute. The broker program must be one only an administrator can change. On macOS, a `.dmg` you dragged into Applications belongs to your account, so the app refuses to run it with administrator rights and shows the command instead: run `sudo keylatch setup broker` in a terminal.

The tray menu shows the broker, the gateway and the last error.

## What the app does

| Task | In the app | CLI |
|---|---|---|
| Vault, provider and gateway setup | First-run guide, Settings | `keylatch setup` |
| Connections | Connections page, with a reference browser for 1Password, AWS Secrets Manager and HashiCorp Vault items | `keylatch connection` |
| Gateway | Gateway page: start, stop, status, check the vault | `keylatch gateway up`, `down`, `status` |
| Session tokens | Tokens page: issue, list, revoke, copy the agent settings (shown once) | `keylatch gateway token` |
| Approvals | Approvals page and a notification for each pending request | `keylatch policy approvals` |
| Diagnostics | Diagnostics page, a health dot on each connection | `keylatch doctor` |
| Policy, `run`, audit, backup, key rotation, `gateway apply`, the gateway as a service | Not in the app | `keylatch policy`, `run`, `audit`, `config`, `gateway` |

Issuing a token needs an approval on a system prompt that shows what it approves (Touch ID or your password on macOS, Windows Hello or your password on Windows). Linux has no such prompt for an ordinary user's program: where that is so, or the app was started from an agent's session, the app refuses; use `keylatch gateway token create` in a terminal. The gateway runs in its own session and keeps running when the app closes. It listens on `127.0.0.1:7878` unless `KEYLATCH_GATEWAY_LISTEN` or the operator configuration says otherwise.

Deciding an approval needs an admin session. With the system broker, confirm with your operating system's prompt first, then decide in the app. If the broker is unavailable the page says so.

## How the window signs in

The shell loads a credential-free `/__bootstrap` page from the sidecar's loopback origin, asks for a single-use token over authenticated local IPC and posts it in a JSON body. The server sets an HttpOnly session cookie and answers with a session proof, which the page keeps in `sessionStorage`, where only that origin can read it. The web client sends the proof in the `X-Keylatch-Proof` header with every request, and the native approval poller sends the proof from its own exchange; a request with the cookie but without the proof is refused. The token never appears in a URL. The shell checks the bootstrap response's Content-Security-Policy and stops the sidecar if it is missing or unsafe. The UI session lasts eight hours; after it expires the shell opens a new one through the same exchange, and unsaved form edits can be lost. No approval or other change is replayed.

The shell checks its sidecar every five seconds. After three failed checks it shows a start page while it restarts the sidecar, up to five attempts with growing delays, then shows the reason and a **Try again** button.

## Build from source

```bash
bash scripts/sync-embedded-ui.sh
bash scripts/build-desktop-sidecar.sh x86_64-unknown-linux-gnu
cd src-tauri && cargo tauri build
```

Use the Rust target triple of your machine. The sidecar must be built with the embedded UI, as the script does, or the window shows the "UI unavailable" page. Local builds are unsigned.

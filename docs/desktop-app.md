# Desktop App

The Keylatch desktop app (Tauri) bundles the Go backend and a React SPA into a single native window. All API routes are served locally on `127.0.0.1`; the app starts its sidecar on an ephemeral port. The server answers `421` to any request whose `Host` is not `127.0.0.1`, `localhost` or `[::1]` on that port, and `403` to a write from another origin.

> **Availability:** Release installers are attached to a final release once the release pipeline publishes them. The Linux installers ship with every final release; the macOS and Windows installers ship only once they are code-signed, and `published-assets.json` on the release says which are. Until a release lists them, build the shell from `src-tauri` or use the CLI; `keylatch ui` serves the same UI in your browser. Auto-update is off: install a new version by downloading its installer.

## Install

Download the installer for your platform from the [releases page](https://github.com/keylatch/keylatch/releases), then verify it against the signed `keylatch-desktop-<version>_checksums.txt` as described in [Verifying releases](verifying-releases.md#step-5-verify-a-desktop-installer).

| Platform | Installer | Signature |
|----------|-----------|-----------|
| macOS 13 or later (Apple silicon and Intel) | `Keylatch_<version>_universal.dmg` | Developer ID signed, notarized and stapled; the app and the bundled `keylatchd` and `keylatch` use the Hardened Runtime |
| Windows 10 or later (x64) | `Keylatch_<version>_x64-setup.exe` (per-user install, no administrator rights) | Authenticode signed and timestamped |
| Linux x64 | `Keylatch_<version>_amd64.AppImage`, `Keylatch_<version>_amd64.deb`, `Keylatch-<version>-1.x86_64.rpm` | cosign signature and SLSA provenance (no OS signature) |

Every installer also has a keyless cosign signature (`.sig`, `.pem`) and is covered by the release's SLSA provenance and SBOM, like the CLI archives.

- **macOS:** open the `.dmg` and drag Keylatch to Applications. A published `.dmg` is signed and notarized, so Gatekeeper accepts it without `xattr` workarounds.
- **Windows:** run the setup program. SmartScreen can still warn about a newly signed publisher until it builds reputation; check that the publisher shown is the Keylatch signer before you continue.
- **Debian, Ubuntu:** `sudo apt install ./Keylatch_<version>_amd64.deb`. **Fedora, RHEL:** `sudo dnf install ./Keylatch-<version>-1.x86_64.rpm`. **AppImage:** `chmod +x Keylatch_<version>_amd64.AppImage` and run it; it needs WebKitGTK 4.1 on the host.

The desktop app and the CLI share the same configuration and vault. The app bundles the `keylatch` command line tool beside its own executable, built from the same source and version as the app (it prints that version with `keylatch --version`), and installs it for you; see [Command line tool](#command-line-tool). You can also install the CLI separately (see [Installation](installation.md#cli-only)).

### Command line tool

The first-run wizard's finish page has an **Install command line tool** button. It installs the `keylatch` command that the app carries, with the same version as the app. It never copies the app's own executable and never edits a shell startup file (`.zshrc`, `.bashrc`, a PowerShell profile). The button shows what happened and, when one more step is yours, what it is.

| System | What the button does |
|--------|----------------------|
| macOS | Links `~/.local/bin/keylatch` to the `keylatch` inside `Keylatch.app`, with no password. If `~/.local/bin` is not on your `PATH`, the answer says to add it. This is the normal case. The link in `/usr/local/bin` is made only when every folder from `/` to the app, `/Applications` and the app included, is owned by root and cannot be written by its group or by anyone else, and (on macOS) carries no access-list entry that allows writing. The real `/Applications` is `root:admin` with mode 775, so an app in it never qualifies, whether you dragged it there or not: a program running as an administrator could swap the app without a password, and a root-owned link would then run its code as root. In practice the system link is used only on unusual layouts where root has locked the whole path. Then the system asks for an administrator password; the dialog is shown by `osascript`, so that is the name it carries. The command it runs is fixed, takes the link name and the target as arguments, and refuses to run unless the target is exactly `/Applications/Keylatch.app/Contents/MacOS/keylatch`, every folder of that path is a real folder owned by root and not group- or world-writable (checked again just before the link is made), `/usr/local/bin` is a real folder owned by root and not group- or world-writable, and the link is missing or already points at that target. If you cancel or any check fails, the link goes to `~/.local/bin`. The app must be in Applications: from a disk image or a quarantined download, a link would break, so the button asks you to move the app first. |
| Windows | Adds the app's install folder, the one that holds `keylatch.exe`, to your user `PATH` in `HKCU\Environment`. The value keeps its type (`REG_EXPAND_SZ` stays so) and every other entry; the folder is added once. Windows is told about the change, so a terminal opened afterwards finds `keylatch`; a terminal that was already open keeps the old `PATH`. No administrator rights are needed. Uninstalling the app takes the entry out again (an update keeps it): the uninstaller runs the app once with `--remove-cli-path`. |
| Linux, `.deb` and `.rpm` | Nothing to do: the package installs `/usr/bin/keylatch` with the app, and the button says so. The packages are named `keylatch-desktop` and declare that they provide, conflict with and replace (`.rpm`: obsolete) the `keylatch` command line package, so installing one removes the other. They also carry everything that package carries for the system broker, at the same paths and modes: the `keylatchd` and sandbox systemd units, the sysusers entry, the polkit policy, and the install script that creates the `keylatch` system user and lets systemd see the units. `sudo keylatch setup broker` therefore works from a desktop-only install: the units start `/usr/bin/keylatchd`, which the desktop package installs next to `/usr/bin/keylatch`. |
| Linux, AppImage | An AppImage mounts at a different path on every launch, so a link into the mount would break at once. The button copies the bundled `keylatch` to `$XDG_DATA_HOME/keylatch/bin/keylatch` (`~/.local/share/keylatch/bin/keylatch` by default) and links `~/.local/bin/keylatch` to that copy. Run it again after updating the app to refresh the copy. An AppImage installs no system files, so it cannot set up the system broker; use the `.deb` or `.rpm` for that. |

Before it changes anything, the button looks for a `keylatch` already on your `PATH` and runs `keylatch --version` on it:

- A newer version is left alone (the install never downgrades), and the answer names it.
- The same version is reported as already installed.
- An older version that an earlier run of this button installed is replaced. An older version installed another way (Homebrew, Scoop, a download) is left alone, and the answer tells you to update it with that tool, so two installers never fight over one file.
- A `keylatch` it cannot read a version from is left alone.
- A file or link at the target that this app did not make is never replaced.

On macOS and Linux, if `~/.local/bin` is not on your `PATH`, the answer says to add it; add it in your own startup file.

The window shows the UI that the local daemon serves, which the shell does not trust with its other commands. The `cli_install` command is the one exception, and it is narrow. When the daemon connects, the shell adds a capability for that exact origin (`http://127.0.0.1:<port>`) and the main window, with only the `allow-cli-install` permission; a capability cannot be taken back, so the command also checks, on every call, that it comes from the main window, from a page at `http://127.0.0.1:<the port of the live connection>` with no user name, and that the connection exists. It takes no arguments, so a page cannot choose what is installed or where, and a second call while one runs is answered with "busy". The check is a shared helper (`require_sidecar_origin`) for any later command with the same trust.

### Unsigned builds

macOS and Windows builds are signed only when the release's `published-assets.json` says so; until then those installers are built and tested but not published, and a build you make yourself is unsigned. In an unsigned build the bundled `keylatch` is unsigned too:

- **macOS:** Gatekeeper can block the app and the command it links. After you have verified the download with cosign, `xattr -dr com.apple.quarantine /Applications/Keylatch.app` clears the flag for the app and for the `keylatch` inside it.
- **Windows:** SmartScreen shows no publisher; choose **More info**, then **Run anyway**, after you have verified the installer. The `keylatch.exe` that the button puts on your `PATH` is unsigned and may be scanned on first use.

[Verifying releases](verifying-releases.md) covers the cosign check. Signed builds carry the Developer ID or Authenticode signature on `keylatch` and `keylatchd` alike, and the release job verifies both.

### Build from source

```bash
bash scripts/sync-embedded-ui.sh
bash scripts/build-desktop-sidecar.sh x86_64-unknown-linux-gnu   # the Rust target triple of this machine; builds keylatchd and keylatch
cd src-tauri && cargo tauri build
```

The sidecar must be built with the embedded UI, as the script does, or the window shows the "UI unavailable" page. The script builds `keylatchd` and `keylatch` with the flags, tags and linker settings of `.goreleaser.yml`, so both binaries are reproducible from the tag. Local builds are unsigned.

## First-run setup

A fresh install opens a six-step guide: choose a vault, connect a provider, install the system broker, set up your agents, check the setup and send a test request. The text of every step is the same as in `keylatch setup`; see the [onboarding spec](onboarding-spec.md). Steps that are already done show as done when you open the guide again.

What the guide does not do, and what to run instead:

- **Existing vault items.** The guide asks you to paste a key. To point a connection at an item that is already in 1Password or Bitwarden, run `keylatch connection add <provider> --provider-ref <field>=<reference>` in a terminal. A key you paste for a provider that is already connected is not written; the same command replaces it.
- **Changing the vault.** When a different vault is already set up, the guide does not switch it, because that would leave your connections behind. Run `keylatch setup vault` in a terminal.
- **The test request.** It runs the same request as `keylatch setup`, as a command you run yourself. If the connection's policy does not allow that yet, the guide names `keylatch policy allow <connection> --as host --runtime <mode>`, which asks for you at a terminal; the guide never grants it.
- **Installing the broker and the agent guards** needs an admin session, which the desktop app opens. Only one broker install waits for your permission at a time, and a declined install pauses for a minute before it can be asked again. The broker program must be one only the administrator can change; the install is refused otherwise.
- **macOS installs.** The broker install runs only a keylatch program that belongs to root and that other accounts cannot change. A `.dmg` you dragged into Applications belongs to your own account, so the app refuses to run it with administrator rights and the step shows the command to run instead: open a terminal and run `sudo keylatch setup broker`, because the terminal command refuses a program your own account can change when it is asked to raise its own rights. For a program that does pass, the permission prompt runs a copy that was checked against the digest of the file that passed, and, in a signed release, against Keylatch's signing team. Builds that are not signed by the release pipeline carry no signature check, only the digest.

The tray menu shows the broker, the gateway and the last error. The error clears when a later step works and is dropped after a few minutes.

## Desktop sign-in

The shell first loads a credential-free `/__bootstrap` page from the sidecar's exact HTTP loopback origin. After that page finishes loading, it requests a single-use token over authenticated local IPC and posts the token in a JSON body. The server sets the HttpOnly session cookie and answers with the session proof; the page keeps the proof in `sessionStorage`, where only that origin can read it, and then opens `/`. The web client sends the proof in the `X-Keylatch-Proof` header with every request, and the native approval poller sends the proof from its own exchange. Tokens are absent from the navigation URL and sidecar ready message.

Both platforms use an AF_UNIX socket for IPC. The shell sends the IPC authentication key through an inherited pipe: a dedicated file descriptor on Unix and child stdin on Windows. The Windows key is never passed through an environment variable.

The sidecar announces readiness after both IPC and HTTP listeners bind. Native approval notifications use a separate IPC-issued bootstrap token and an in-memory session cookie. Polling follows no redirects, bypasses environment proxies, and limits response size and request duration. Only pending, unexpired requests produce notifications; polling errors set the tray error state. Shutdown stops polling and joins its worker before stopping the sidecar.

Before opening the WebView, the shell checks the bootstrap response's enforced Content-Security-Policy and stops the sidecar if the policy is missing or unsafe. After the eight-hour UI session expires, authenticated native IPC can create a replacement session. Old cookies and pending bootstrap tokens stay invalid. Native polling reconnects and the WebView reloads through the one-time bootstrap flow; unsaved form edits can be lost. No approval decision or other mutation is replayed. Ordinary HTTP requests cannot renew an expired session.

The shell launches the bundled `keylatchd` executable beside the application (`keylatchd.exe` on Windows), without searching the working directory or PATH. A missing, linked, or non-executable sidecar is an error. The sidecar binds an available loopback port and reports it after both listeners are ready. Native CI exercises the actual Go/Rust bootstrap exchange, one-use token rejection, IPC key rotation on restart, and shutdown.

The window opens at once on the app's own start page and the sidecar starts behind it, so a slow start shows a loading state and never a blank window. That page reads the sidecar's status from the shell: the `sidecar_status` command returns the latest status and the `sidecar-status` event announces each change. The status is one of `starting`, `running`, `restarting` (with the attempt number), `failed` and `stopped`. A failure carries a fixed sentence that says what went wrong, for example that the daemon did not report ready within 15 seconds or that the bundled daemon is missing. It never repeats the raw error, so no path, address or key material reaches the window. A final failure also shows a **Try again** button. It calls the `sidecar_retry` command, which starts the daemon again in place with a fresh recovery budget; it does nothing unless the status is `failed`. Quitting the app cancels a start in progress and cuts short a wait for a daemon that ignores the shutdown request. Both commands are listed in the app manifest in `build.rs` and granted to the local window only, in the `allow-sidecar-status` and `allow-sidecar-retry` permissions, so the UI the sidecar serves cannot call them.

The desktop checks its owned sidecar every five seconds. After three failed checks, it stops approval polling, blocks the previous origin and shows the start page, with its restarting state, while recovering. The window shows `running` only after the new origin has passed the security-policy check and the native connection check. The first start follows the same path without a delay and does not use up the recovery budget. Recovery permits five attempts with increasing delays; sixty seconds of healthy operation resets that budget. When the attempts run out the page shows the failure and the reason, and the supervisor waits for a retry or for the app to quit. Each replacement gets fresh IPC keys, a newly validated CSP and a new bootstrap exchange before the WebView reconnects. Requests and unsaved edits are not replayed. Quitting interrupts retry delays, joins the workers and stops the owned process.

Each sidecar startup attempt allows 15 seconds and at most 64 KiB of output before a valid ready message. Silence and incomplete lines cannot extend that deadline. Failed startup kills and reaps the child. Shutdown requests the authenticated IPC shutdown method, waits for exit, and escalates only while the child remains unobserved as exited.

## Connections page

The **Connections** page (`/connections`) replaces the old single-provider `<select>` with a multi-provider card grid.

### ProviderList

`ProviderList` renders all wired provider connections simultaneously — there is no "active" provider. Multiple providers can be connected at once (matching `keylatch help modes`).

- Cards are ordered by last-modified descending (server-controlled).
- Clicking **+ Add Provider** opens the `ProviderWizard` sheet.
- Each card shows per-field storage mode badges: `direct` (encrypted in vault) or `ref:<scheme>` (resolved from a password manager at runtime).

### ProviderWizard

A two-step slide-in wizard (Sheet) for adding a new connection:

1. **Choose provider** — select from the provider template catalogue (`GET /v1/providers`).
2. **Configure fields** — set each field to `Store directly` (password input) or `From password manager` (reference URI + Browse button).

### PMBrowseModal

Clicking **Browse** on a reference field opens `PMBrowseModal`. The modal calls `GET /api/pm-browse?pm=op|aws_sm|hashivault` and shows one of three states:

| State | What is shown |
|-------|--------------|
| Loading | Spinner with `aria-busy` |
| Authenticated | Scrollable item list. Clicking an item builds the reference URI and places it in the manual input. |
| Unauthenticated | Sign-in hint (`op signin`, `aws configure`, `vault login`) with a Copy button. |

A manual URI input is always available as a fallback regardless of auth state. Entering a URI directly and clicking **Use this URI** validates the format client-side before passing it upstream.

### Reference URI format

Valid reference URIs must match the pattern `^(op|aws-sm|hashivault)://[^/][^/]*/[^/].*`:

| Scheme | Example |
|--------|---------|
| 1Password | `op://Personal/MyItem/api_key` |
| AWS Secrets Manager | `aws-sm://us-east-1/my-secret-id` |
| HashiCorp Vault | `hashivault://secret/myapp/config#api_key` |

Malformed URIs are rejected client-side with an inline error. The server also validates and returns HTTP 422 with a field-level error object on invalid submissions.

### Doctor health indicator

Each `ProviderCard` shows a coloured status dot in the top-right corner:

| Colour | Meaning |
|--------|---------|
| Grey | Health check pending |
| Green | All checks passed (exit 0) |
| Yellow | Warnings detected (exit 1) |
| Red | Errors detected (exit 2) |

The dot polls `GET /api/doctor?connection=<provider>&json=true` on mount and every 60 seconds. Polls are debounced: a new request is never started while one is in flight. Clicking the dot expands an inline table of check results with fix hints.

## Gateway and session tokens

The **Gateway** page (`/gateway`) and the **Tokens** page (`/tokens`) run the default gateway story without a terminal. The first-run wizard walks the same steps: choose a vault backend, connect a provider, start the gateway.

### Vault backend

The wizard and **Settings** list the backends this build enables, read from the server. Choosing one prepares it, saves it as the configured backend and checks it by opening it and reading from it. **Gateway > Check backend** repeats the check later. A backend that needs a terminal to set up (the local file backend on a machine with no OS keyring and no plaintext-identity opt-in asks for a passphrase) reports that and leaves the CLI as the way.

### Gateway

**Start gateway** runs `gateway up` from the sidecar's own executable, so no `keylatch` command has to be installed. It creates the default-deny policy when none exists and the gateway signing key when none exists, then waits for the gateway to answer. A start that fails shows the last lines the gateway logged. The gateway runs in its own session and keeps running when the app closes; **Stop gateway** ends it only after confirming that the process in the PID file is a Keylatch `gateway` command; otherwise it leaves the process and the PID file alone and says so. (On Windows the check covers the executable only.) The page shows the listen address from `KEYLATCH_GATEWAY_LISTEN` or the operator config, `127.0.0.1:7878` by default.

### Session tokens

**Issue token** takes an agent name, the actions to allow, a lifetime of 10, 30 or 60 minutes and a use limit. The allowed actions are the gateway actions of the providers you have connected. Issuing needs approval on the system prompt (polkit on Linux, Touch ID on macOS, Windows Hello on Windows), shown with the agent, actions, lifetime and use limit, as the CLI shows them. Where a system has no such prompt, or the app was started from an agent's session, the app refuses; use `keylatch gateway token create` in a terminal there. The desktop app's session has token-minting scope. In the browser, issuing needs a session opened with `keylatch ui --scope token-minting`; at admin scope the Tokens page lists and revokes tokens but reports that it cannot issue. Each approval, refusal, issue and revoke is written to the audit log.

The token is shown once, as agent settings you can copy for a shell or PowerShell: `KEYLATCH_GATEWAY_URL` and `KEYLATCH_GATEWAY_TOKEN`. The list of active tokens never contains the secret, and the provider key is never sent to the page. **Revoke** ends a token at once.

## Approval inbox

The **Approval Inbox** page (`/approvals`) lists pending agent approval requests. Each request shows:

- The agent name and requested action
- A risk label and readiness pill
- Approve / Deny buttons

Approved requests are recorded in the audit log.

## Settings

### Approval TTL

Controls how long a pending request waits before being auto-denied (server-enforced upper bound: 3 600 s). Navigate to **Settings > Approval TTL**.

### Advanced mode

The **Advanced mode** toggle (`Settings > Advanced mode`) enables additional settings and diagnostic panels across the SPA. The state is persisted server-side and round-trips across sessions (`PUT /api/settings` with `{"advanced_mode": true|false}`).

When `advanced_mode` is off (default), power-user and developer settings are hidden to reduce visual noise for standard users.

Settings gated behind Advanced mode:

| Setting | When hidden | CLI equivalent |
|---------|-------------|----------------|
| Canary operating mode | Advanced off | `keylatch help modes` |
| Custom operating mode | Advanced off | `keylatch help modes` |
| Experimental opt-in | Advanced off | `KEYLATCH_EXPERIMENTAL=1` |

Settings always visible:

| Setting | Section | CLI equivalent |
|---------|---------|----------------|
| Operating mode (standard) | Settings | `keylatch help modes` |
| Approval policy default | Settings | `keylatch policy` |
| Approval TTL | Settings | `keylatch config set approval_ttl` |

### Operating mode

Three operating modes are available:

| Mode | Advanced only | Description |
|------|:---:|-------------|
| `standard` | | Stable production mode |
| `canary` | yes | Pre-release features; may be unstable |
| `custom` | yes | Fully custom configuration |

Mode changes are persisted via `PUT /api/settings` with `{"operating_mode": "<mode>"}`.

### Experimental features

The **Experimental features** toggle enables gated pre-release functionality. Equivalent to exporting `KEYLATCH_EXPERIMENTAL=1`. Only visible when Advanced mode is on.

Changes take effect immediately for the current process. Set `KEYLATCH_EXPERIMENTAL=1` in your shell environment for persistence across restarts.

### Approval policy

The **Approval policy** radio sets the default action when an agent requests credential access:

| Policy | Description |
|--------|-------------|
| `prompt` | Always ask before approving (default) |
| `first-run` | Auto-approve once per session; deny subsequent requests |
| `trust` | Auto-approve all requests from this connection |

## API surface

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/connections` | List all wired connections (value-free) |
| `POST` | `/api/connections` | Create a new connection |
| `POST` | `/api/connections/clear` | Delete all connections (requires `"delete all"` confirmation) |
| `PUT` | `/api/connections/:name` | Update field modes / values |
| `DELETE` | `/api/connections/:name` | Remove a connection |
| `GET` | `/api/password-managers` | Detect available PM CLIs (cached per session) |
| `GET` | `/api/pm-browse?pm=op\|aws_sm\|hashivault` | List items from a PM CLI |
| `GET` | `/api/settings` | Load current settings |
| `PUT` | `/api/settings` | Update settings (`approval_ttl_seconds`, `advanced_mode`, `operating_mode`, `experimental`, `approval_policy`) |
| `GET` | `/v1/backends` | List the vault backends this build enables |
| `GET` | `/api/backend` | The configured backend |
| `PUT` | `/api/backend` | Prepare, choose and save a backend (`{"backend": "<name>"}`) |
| `POST` | `/api/backend/check` | Open the configured backend and read from it |
| `GET` | `/api/gateway` | Gateway state: running, address, URL, active token count (admin scope) |
| `POST` | `/api/gateway/start` | Start the gateway (admin scope) |
| `POST` | `/api/gateway/stop` | Stop the gateway (admin scope) |
| `GET` | `/api/gateway/capabilities` | Actions a token may allow, from connected providers (admin scope) |
| `GET` | `/api/gateway/tokens` | List active tokens without secrets (admin scope) |
| `POST` | `/api/gateway/tokens` | Issue a token after system approval; the secret is in this response only (token-minting scope; 404 below it) |
| `DELETE` | `/api/gateway/tokens/:id` | Revoke a token (admin scope) |
| `GET` | `/api/doctor` | Run health checks (optionally filtered by `connection=` and `verbose=true`) |
| `GET` | `/diagnostics` | Diagnostics page — full doctor report with section grouping and quiet-mode toggle |

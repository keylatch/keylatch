# Desktop and CLI parity

Signed desktop installers for macOS, Windows and Linux are attached to final releases once the
release pipeline publishes them; see [Desktop app](desktop-app.md#install). This page lists each CLI command and each desktop page and says whether a feature exists on both
surfaces (`parity`), on the CLI only (`cli-only`) or on the desktop only (`desktop-only`). The
browser UI that `keylatch ui` opens serves the same pages. The Gateway and Tokens pages need a session
that may administer: open the browser UI with `keylatch ui --scope admin`, or with
`keylatch ui --scope token-minting` to issue tokens as well. The default read scope serves status
only. The desktop app has token-minting scope.

Every step of the default path (choose and check a vault backend, connect a provider, start and
stop the gateway, issue and revoke a session token, copy the agent settings) is `parity`. What
remains `cli-only` is labelled Advanced in its rationale or is a developer or scripting tool.

## Feature matrix

| Feature | CLI command | Desktop page or panel | Status | Rationale |
|---------|------------|-----------------------|--------|-----------|
| Doctor and diagnostics | `keylatch doctor` | Diagnostics (`/diagnostics`) | parity | |
| Setup wizard | `keylatch setup` | First-run wizard (`/first-run`) | parity | Backend choice and check, provider connect and gateway start in one flow; the backend list comes from the server, so a backend appears when this build enables it |
| Choose a vault backend | `keylatch setup --backend <name>` | Wizard step 2, Settings, Credential backend | parity | The app sets the backend up, saves it and then checks it. The local `file` backend still needs a terminal when this machine has no OS keyring and no plaintext-identity opt-in, because a passphrase is typed at a prompt |
| Check the vault backend | `keylatch doctor` | Gateway (`/gateway`), Check backend | parity | The app opens the backend and reads from it; the full doctor report stays on Diagnostics |
| Connect a provider | `keylatch connection add` | Connections, Add Provider; wizard step 3 | parity | |
| List connections | `keylatch connection list` | Connections (`/connections`) | parity | |
| Approval inbox | `keylatch policy approvals` | Approval Inbox (`/approvals`) | parity | The visual inbox is preferred on the desktop |
| Approve a request | `keylatch policy approvals --approve <id>` | Approval Inbox, Approve | parity | |
| Deny a request | `keylatch policy approvals --deny <id>` | Approval Inbox, Deny | parity | |
| Settings and config | `keylatch config` | Settings (`/settings`) | parity | The desktop exposes operating mode, experimental opt-in and approval policy |
| Operating mode | `keylatch help modes` | Settings, Operating mode | parity | |
| Approval TTL | `keylatch config set approval_ttl` | Settings, Approval TTL | parity | |
| Advanced mode toggle | none | Settings, Advanced mode | desktop-only | A visual affordance; power settings are individually addressable by flag and variable on the CLI |
| Experimental opt-in | `KEYLATCH_EXPERIMENTAL=1` | Settings, Experimental | parity | |
| Approval policy default | `keylatch policy` | Settings, Approval policy | parity | |
| Gateway up and down | `keylatch gateway up`, `keylatch gateway down` | Gateway (`/gateway`), Start and Stop; wizard step 4 | parity | Starting writes the default-deny policy when none exists. The gateway runs in its own session and keeps running when the app closes |
| Gateway status | `keylatch gateway status` | Gateway (`/gateway`) | parity | Running state, listen address and active token count |
| Issue a session token | `keylatch gateway token create` | Tokens (`/tokens`), Issue token | parity | A system approval prompt (polkit, Touch ID or Windows Hello) replaces the terminal prompt; without one the app refuses and the CLI is the way. The browser UI needs token-minting scope |
| List session tokens | `keylatch gateway token list` | Tokens (`/tokens`), Active tokens | parity | Never shows a token's secret |
| Revoke a session token | `keylatch gateway token revoke` | Tokens (`/tokens`), Revoke | parity | |
| Copy the agent settings | `keylatch gateway token create` | Tokens (`/tokens`), Copy settings | parity | The gateway URL and token as shell or PowerShell variables, shown once |
| Gateway logs | `keylatch gateway logs` | none | cli-only | Advanced: log inspection; a start that fails shows the gateway's last lines in the app |
| Gateway as a service | `keylatch gateway up --service`, `keylatch gateway up --service` | none | cli-only | Advanced: unattended and boot-time operation is a host administration task |
| Gateway listen and source settings | `keylatch gateway apply -f` | none | cli-only | Advanced: the app uses the configured address and shows it; changing it can widen exposure and needs a terminal |
| Policy | `keylatch setup` | none | cli-only | Advanced: the app creates the default-deny policy when none exists; editing or replacing a policy needs presence in a terminal |
| Proxy | `keylatch proxy` | none | cli-only | Low-level plumbing |
| Call | `keylatch run --action` | none | cli-only | A scripting primitive |
| Broker | `keylatch broker` | none | cli-only | A background service operation |
| Run | `keylatch run` | none | cli-only | Shell command wrapping |
| Allow | `keylatch policy allow` | none | cli-only | Policy allowlist management |
| Status | `keylatch doctor` | Dashboard (`/`) | parity | |
| Agent setup | `keylatch agent` | Agent Setup (`/agent`) | parity | |
| Registry | `keylatch registry` | none | cli-only | A developer workflow |
| Runtime doctor | `keylatch doctor` | Diagnostics, section filter | parity | |
| Audit | `keylatch audit` | none | cli-only | Log inspection and verification |
| Security | `keylatch help security` | none | cli-only | A sysadmin and CI workflow |
| Verify | `cosign verify-blob` | none | cli-only | Release verification with cosign |
| Keyring | `keylatch doctor` | none | cli-only | Low-level debugging |
| Grant | `keylatch policy allow` | none | cli-only | Capability grant management |
| Actors | `keylatch policy allow` | none | cli-only | An administrative view |
| Migrate | `keylatch setup vault --to` | none | cli-only | A one-time operation |
| Rollback | `keylatch connection rollback` | none | cli-only | A CLI and CI operation |
| Backup | `keylatch config backup` | none | cli-only | A CLI or scheduled operation |
| Token broker | `keylatch gateway token` | none | cli-only | Advanced: broker token lifecycle for scripts |
| MCP | `keylatch mcp` | none | cli-only | A developer feature |
| Paths | `keylatch doctor --paths` | none | cli-only | Terminal-native |
| Env | `keylatch doctor --env` | none | cli-only | Terminal-native |
| Completion | `keylatch setup` | none | cli-only | Terminal-native |
| Install guard | `keylatch setup agent` | none | cli-only | One-time guard installation |
| Bootstrap | `keylatch setup` | Wizard step 2 | parity | |
| UI | `keylatch ui` | launches the browser UI | cli-only | The CLI entry point |
| Init | `keylatch setup` | none | cli-only | One-time project initialization |
| Versions | `keylatch connection rollback` | none | cli-only | Version management for pinned credentials |
| Destroy version | `keylatch connection remove` | none | cli-only | Destructive; CLI only for safety |
| Check expiry | `keylatch connection list` | none | cli-only | An automation use case |
| Backend | `keylatch setup vault` | Wizard step 2, Settings | parity | |
| Set | `keylatch connection add` | Settings | parity | |
| Validate | `keylatch connection test` | none | cli-only | Template validation |
| 1Password commands | `keylatch connection list` | Connections, reference browser | parity | The reference browser gives the same discovery |
| Bitwarden commands | `keylatch connection list` | Connections, reference browser | parity | The reference browser gives the same discovery |

## Desktop-only feature

The **Advanced mode** toggle in Settings has no CLI equivalent. It hides power-user options by
default to reduce noise. On the CLI those options are individual flags, variables and
`keylatch config` keys, so a global switch has no purpose.

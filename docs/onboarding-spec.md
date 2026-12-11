---
title: Onboarding
description: The six steps of first-run setup on the CLI, in Docker and in the desktop app, with the exact words each one uses.
---

# Onboarding

Every install path walks the same six steps, in the same order and with the same words: vault, connect a provider, broker, agents, check, try it. The CLI (keylatch setup), the Docker guide and the desktop app wizard all take their text from one place, `internal/onboarding/copy.go`. This page is generated from it, so the page and the product cannot differ.

## Rules

- Every error names the next command to run. An error that does not is a bug.
- Setup can be run again. Steps that are already done show as done and are not repeated.
- Every question has a flag, so setup can run with no terminal: --vault, --connect, --broker, --agents and --yes. --broker takes auto, yes or no. --vault takes keychain, 1password or bitwarden. --yes accepts the default for every question.
- Setup only suggests commands that exist: setup, setup vault, setup agent, setup broker, connection add, doctor, doctor --fix, run, gateway up, gateway token create, broker adopt and health.

## Vault order

The vault step offers three vaults, always in this order:

1. The OS keychain (macOS Keychain, Windows Credential Manager or Linux Secret Service). It needs nothing installed and is the default when no other vault is found. Its value for --vault is keychain.
2. 1Password (1password). Keylatch finds the op command and offers to sign in when you are not signed in.
3. Bitwarden (bitwarden). Keylatch finds the bw command and offers to log in when you are not logged in.

The desktop app shows the same three choices. In Docker there is no OS keychain, so the step offers 1Password and Bitwarden, and logs in from a secret file.

## The broker step

The broker step offers to install the system broker, with Yes as the default, on every operating system.

- Linux without systemd, and WSL, cannot run the broker. The step is skipped, keylatch runs in in-user mode, and the explanation printed is the one from the broker platform check, so the setup text and the command that refuses agree.
- In Docker the step does not apply: the container is the boundary.
- In the desktop app the operating system asks for permission to install the broker. A macOS step for the Endpoint Security extension exists in the copy and is hidden until a release includes the extension.

## What the release publishes

At build time the release gives setup the list of what it publishes (the JSON printed by scripts/release/published-assets.sh) through the `PublishedAssetsJSON` variable of the onboarding package. From it:

- setup suggests the desktop app only for a system where the release publishes it;
- the macOS quarantine command and the Windows SmartScreen hint appear only where the CLI is not signed.

A build without the list, such as a development build, does not suggest the desktop app and shows the unsigned hints. A list that cannot be read is treated as no list.

## Copy

{/* onboarding-copy:begin */}

### 1. Vault

| | CLI | Docker | Desktop app |
|---|---|---|---|
| Title | Choose a vault | Choose a vault | Choose a vault |
| Prompt | Where do you want your keys kept? | Which vault does the container use? | Where do you want your keys kept? |
| Choices | 1. OS keychain (keychain, default): macOS Keychain, Windows Credential Manager or Linux Secret Service. Nothing to install, and the default if you don't choose. On Linux it needs a running keyring, such as GNOME Keyring or KWallet.<br />2. 1Password (1password): Uses the op command. Keylatch offers to sign in when you are not signed in.<br />3. Bitwarden (bitwarden): Uses the bw command. Keylatch offers to log in when you are not logged in. | 1. 1Password (1password): Uses the op command with a service account token from a secret file.<br />2. Bitwarden (bitwarden): Uses the bw command with an API key from a secret file. | 1. OS keychain (keychain, default): macOS Keychain, Windows Credential Manager or Linux Secret Service. Nothing to install, and the default if you don't choose. On Linux it needs a running keyring, such as GNOME Keyring or KWallet.<br />2. 1Password (1password): Uses the op command. Keylatch offers to sign in when you are not signed in.<br />3. Bitwarden (bitwarden): Uses the bw command. Keylatch offers to log in when you are not logged in. |
| Hint | Pick the OS keychain unless you already use 1Password or Bitwarden. | The container logs in to the vault from a secret file you mount into it, so nothing is asked. The OS keychain does not exist inside a container. | Pick the OS keychain unless you already use 1Password or Bitwarden. |
| Command | keylatch setup vault | docker compose run --rm keylatch setup vault | keylatch setup vault |
| Flag | --vault | --vault | --vault |
| When done | Vault ready. | Vault ready. | Vault ready. |
| When skipped | Vault skipped. Run keylatch setup vault to choose one. | Vault skipped. Run keylatch setup vault in the container to choose one. | Vault skipped. Come back to this step to choose one. |

### 2. Connect a provider

| | CLI | Docker | Desktop app |
|---|---|---|---|
| Title | Connect a provider | Connect a provider | Connect a provider |
| Prompt | Which provider do you want to connect? | Which provider do you want to connect? | Which provider do you want to connect? |
| Hint | Search the catalog and pick a provider. Then point to an item that is already in your vault, or paste the key (nothing is shown as you type). Keylatch checks it with one test call. | Run the connect command in the container. Keylatch checks the key with one test call. | Search the catalog and pick a provider. Then point to an item that is already in your vault, or paste the key (it is hidden). Keylatch checks it with one test call. |
| Command | keylatch connection add | docker compose run --rm keylatch connection add | keylatch connection add |
| Flag | --connect | --connect | --connect |
| When done | Provider connected. | Provider connected. | Provider connected. |
| When skipped | Provider skipped. Run keylatch connection add &lt;provider&gt; to connect one. | Provider skipped. Run keylatch connection add &lt;provider&gt; in the container to connect one. | Provider skipped. Come back to this step to connect one. |

### 3. Broker

| | CLI | Docker | Desktop app |
|---|---|---|---|
| Title | Install the system broker | System broker | Install the system broker |
| Prompt | Install the system broker? |  | Install the system broker? |
| Choices | 1. Yes (yes, default)<br />2. No (no) |  | 1. Yes (yes, default)<br />2. No (no) |
| Hint | The broker runs as a separate operating system account and holds your keys there, so a process running as you cannot read them. Keys already in your vault stay where they are; keylatch broker adopt moves them into the broker's store. |  | The broker runs as a separate operating system account and holds your keys there, so a process running as you cannot read them. Your operating system asks for permission to install it. Keys already in your vault stay where they are; keylatch broker adopt moves them into the broker's store. |
| Command | keylatch setup broker |  | keylatch setup broker |
| Flag | --broker |  | --broker |
| When done | System broker installed. |  | System broker installed. |
| When skipped | System broker skipped. Run keylatch setup broker to install it. |  | System broker skipped. Come back to this step to install it. |
| Not applicable |  | Not needed in Docker: the container is the boundary. |  |

### 4. Agents

| | CLI | Docker | Desktop app |
|---|---|---|---|
| Title | Set up your agents | Give agents a token | Set up your agents |
| Prompt | Which agents do you want protected? | Which agents run in other containers? | Which agents do you want protected? |
| Hint | Keylatch looks for agents on this machine. For each one it installs the guard and the rules that stop it reading keylatch's state, and shows you the change before it writes it. | Issue each one a token with docker compose exec -it keylatch /keylatch gateway token create &lt;actor&gt; --allow &lt;capability&gt;, then set the token it prints as KEYLATCH_GATEWAY_TOKEN in that container. | Keylatch looks for agents on this machine and lists them. For each one you choose, it installs the guard and the rules that stop it reading keylatch's state, and shows you the change first. |
| Command | keylatch setup agent &lt;name&gt; | docker compose exec -it keylatch /keylatch gateway token create &lt;actor&gt; --allow &lt;capability&gt; | keylatch setup agent &lt;name&gt; |
| Flag | --agents | --agents | --agents |
| When done | Agents set up. | Tokens issued. | Agents set up. |
| When skipped | Agents skipped. Run keylatch setup agent &lt;name&gt; to set one up. | Tokens skipped. Run docker compose exec -it keylatch /keylatch gateway token create &lt;actor&gt; --allow &lt;capability&gt; to issue one. | Agents skipped. Come back to this step to set one up. |

### 5. Check

| | CLI | Docker | Desktop app |
|---|---|---|---|
| Title | Check your setup | Check the container | Check your setup |
| Prompt | Check that everything works? | Check that the gateway is healthy? | Check that everything works? |
| Hint | Keylatch runs doctor and shows only what failed, with the command that fixes each problem. | The container health check runs keylatch health. docker inspect shows healthy when the gateway is up. | Keylatch runs doctor and shows a summary, with the command that fixes each problem. |
| Command | keylatch doctor | docker compose ps keylatch | keylatch doctor |
| When done | Everything checks out. | The container is healthy. | Everything checks out. |
| When skipped | Check skipped. Run keylatch doctor to check later. | Check skipped. Run docker inspect to see the container health. | Check skipped. Come back to this step to check later. |

### 6. Try it

| | CLI | Docker | Desktop app |
|---|---|---|---|
| Title | Try it | Try it | Try it |
| Prompt | Send a test request now? | Send a test request now? | Send a test request? |
| Choices | 1. Yes (yes, default)<br />2. No (no) | 1. Yes (yes, default)<br />2. No (no) |  |
| Hint | This command makes one request through keylatch: keylatch run &lt;conn&gt; -- &lt;provider command or curl&gt;. Keylatch can run it for you. | Keylatch prints a curl command that sends one request to the gateway with your token. | The Send test request button sends one request through the gateway and shows the response with secrets hidden. |
| Command | keylatch run &lt;conn&gt; -- &lt;command&gt; | curl | Send test request |
| When done | Test request succeeded. | Test request succeeded. | Test request succeeded. |
| When skipped | Test request skipped. | Test request skipped. | Test request skipped. |

### Errors

| Code | Message | Next command |
|---|---|---|
| admin_required | This change needs an admin session. Run setup yourself in a terminal instead. | keylatch setup |
| agent_session | Setup must be run by you in a terminal, not inside an AI session. | keylatch setup |
| agent_setup_failed | The agent's settings could not be changed. | keylatch setup agent &lt;name&gt; |
| attach_gateway | Keylatch is not running in Docker yet. Set it up first. | keylatch setup docker |
| broker_adopt_failed | Your secrets could not be moved into the broker store. | keylatch broker adopt |
| broker_busy | The broker install is already waiting for your answer. | keylatch doctor |
| broker_cooldown | The broker install was declined a moment ago. Wait a minute before asking again. | keylatch setup broker |
| broker_install_failed | The system broker could not be installed. | keylatch setup broker |
| broker_unavailable | The system broker is not available on this machine. Keylatch runs in in-user mode instead. | keylatch doctor |
| cancelled | Setup was stopped before it finished. | keylatch setup |
| cannot_check | Keylatch could not check what is already set up, so it changed nothing. Run docker info: if it shows an error, fix that first. Then run keylatch setup docker again. | keylatch setup docker |
| check_failed | The check found problems. | keylatch doctor --fix |
| config_unreadable | Keylatch could not read its configuration file. | keylatch doctor --fix |
| connect_key_missing | The key for this provider was not found where you said it is. | keylatch connection add |
| connect_replace | This provider is already connected. Replacing its key needs you in a terminal. | keylatch connection add &lt;provider&gt; |
| connect_retry | The key was saved, but the provider could not be reached to check it. Check it again in a moment. | keylatch doctor |
| connect_verify_failed | Keylatch could not add this connection or could not verify it with the provider, so nothing was saved. | keylatch connection add |
| container_connect | Keylatch could not connect the container to its network. | keylatch setup docker --agent &lt;container&gt; |
| container_controls_docker | This container controls Docker, so Keylatch cannot protect your keys from it. | keylatch setup docker --agent &lt;container&gt; |
| container_declined | You chose not to connect this container. Run this again and type yes to connect it. | keylatch setup docker --agent &lt;container&gt; |
| container_deliver | Keylatch could not put the pass in the container. Its user needs a home folder it can write to. | keylatch setup docker --agent &lt;container&gt; |
| container_folder | This dev container belongs to another folder than this one. | keylatch setup devcontainer |
| container_host_folder | A folder of your computer is mounted where Keylatch would put the pass. Use a Docker volume there, or stop mounting that folder, then run this again. | keylatch setup docker --agent &lt;container&gt; |
| container_link | A file Keylatch must write in the container is a link that leads elsewhere. Replace the link with a plain file or folder inside the user's home (the shell profile, or ~/.config/keylatch), then run this again. | keylatch setup docker --agent &lt;container&gt; |
| container_no_curl | The container has no curl, so Keylatch could not send the test request from inside. Install curl in it, then run this again. | keylatch setup docker --agent &lt;container&gt; |
| container_none | That container is not running. Start it, then run this again. | keylatch setup docker --agent &lt;container&gt; |
| container_user | Keylatch could not tell which user works in the container. | keylatch setup docker --agent &lt;container&gt; |
| container_weak | Docker's safety checks are turned off for this container. Run this again and type yes, or start the container without the option that turns them off. | keylatch setup docker --agent &lt;container&gt; |
| devcontainer_none | No running dev container was found for this folder. Start it from your editor, then run this in the project folder. | keylatch setup devcontainer |
| devcontainer_several | More than one dev container is running for this folder. Choose one. | keylatch setup devcontainer |
| docker_binary | Keylatch will not run the docker program it found, because it is a relative path or sits in a folder anyone can write to. | keylatch setup docker |
| docker_busy | Another Docker setup is already running. Wait for it to end. | keylatch setup docker |
| docker_folder | Keylatch's Docker folder is not a plain folder. Remove it, then run this again. | keylatch setup docker |
| docker_image | Keylatch could not be downloaded. Check your internet connection. | keylatch setup docker |
| docker_key_rejected | The service did not accept the key, or could not be reached. Run this again and check the key. | keylatch setup docker |
| docker_missing | Docker is not installed. Install Docker, then run this again. | keylatch setup docker |
| docker_network | Docker has no free address range left for Keylatch. Remove a Docker network you no longer use. | keylatch setup docker |
| docker_no_token | No pass for your agents was created. It is made only when you type yes. | keylatch setup docker |
| docker_old | Docker is too old. Update to Docker Engine 25 and Compose 2.20.2 or newer, then run this again. | keylatch setup docker |
| docker_override | A compose override file is in Keylatch's Docker folder, and Keylatch does not run with one. Remove it, then run this again. | keylatch setup docker |
| docker_program | Keylatch found docker.exe outside Program Files. Confirm that it is yours, then run this again. | keylatch setup docker |
| docker_remote | Docker here is on another computer. Keylatch only sets up Docker on this computer. | keylatch setup docker |
| docker_socket | Docker is reached through a socket Keylatch does not know. Check that it is yours and confirm it, or run this again. | keylatch setup docker |
| docker_socket_owner | The Docker socket belongs to another user, so Keylatch will not use it. | keylatch setup docker |
| docker_start | Keylatch did not start in Docker. Run this again; if it keeps failing, read the log of its container in Docker. | keylatch setup docker |
| docker_stopped | Docker is not running, or you may not use it. Start Docker, then run this again. | keylatch setup docker |
| docker_token_missing | No gateway token was issued for the agents in other containers. | docker compose exec -it keylatch /keylatch gateway token create &lt;actor&gt; --allow &lt;capability&gt; |
| docker_try_failed | The test request did not work. | keylatch setup docker |
| docker_unhealthy | The gateway in the container is not healthy. | docker compose logs keylatch |
| docker_vault_login | Your vault did not accept the login. Run this again and check what you paste. | keylatch setup docker |
| gateway_not_running | The gateway is not running. | keylatch gateway up |
| github_cannot_check | The connection was saved, but GitHub could not be asked to check it. | keylatch doctor |
| github_exists | A GitHub connection already exists, so it was left as it is. | keylatch setup github --replace |
| github_failed | GitHub did not complete the connection, so nothing was saved. | keylatch setup github |
| github_no_access | GitHub gave access to no repository. Install the App on the repositories you need at github.com/settings/installations, or connect again. | keylatch setup github --replace |
| github_no_repos | The GitHub App has no repository to use. Choose at least one when you install it. | keylatch setup github |
| github_not_approved | The new GitHub App was not saved because it was not approved. | keylatch setup github |
| github_not_connected | GitHub is not connected. | keylatch setup github |
| github_not_installed | The GitHub App was created but not installed on a repository in time, so nothing was saved. | keylatch setup github |
| github_partial | Some repositories do not work. | keylatch setup github |
| github_timeout | GitHub did not answer within ten minutes, so nothing was saved. | keylatch setup github |
| input_required | Setup needs an answer and there is no terminal to ask. Pass the choice as a flag. | keylatch setup --vault keychain --yes |
| key_required | Paste the provider's key to connect it. | keylatch connection add &lt;provider&gt; |
| keychain_unavailable | The OS keychain is locked or not available. On macOS, unlock the login keychain in Keychain Access; on Linux, start a keyring such as GNOME Keyring or KWallet. Otherwise choose 1Password or Bitwarden. | keylatch setup vault |
| no_agents | No agent was found on this machine. | keylatch setup agent &lt;name&gt; |
| provider_unknown | That provider is not in the catalog. | keylatch connection add |
| request_invalid | The app sent a request that could not be read. Restart the app and try again. | keylatch doctor |
| sbx_callers | The gateway's mint_policy does not accept a pass approved at a terminal alone: add "human" to its callers, then run this again. | keylatch gateway status |
| sbx_choice_invalid | No repository was chosen. | keylatch setup sbx &lt;sandbox&gt; |
| sbx_missing | Docker Sandboxes (the sbx command) was not found on this computer. Install it, then run this again. | keylatch setup sbx &lt;sandbox&gt; |
| sbx_no_curl | The sandbox has no curl command, so the pass could not be tested. Install curl in the sandbox, then run this again. | keylatch setup sbx &lt;sandbox&gt; |
| sbx_not_approved | The GitHub pass was not given because it was not approved. | keylatch setup sbx &lt;sandbox&gt; |
| sbx_not_reached | The sandbox could not reach the repository with the pass. | keylatch setup sbx &lt;sandbox&gt; |
| sbx_pass_missing | The sandbox has no working GitHub pass. | keylatch setup sbx &lt;sandbox&gt; |
| sbx_policy | The gateway's GitHub policy does not let this repository get a pass. | keylatch gateway status |
| sbx_register_failed | The GitHub pass could not be put in place, so it was removed. | keylatch setup sbx &lt;sandbox&gt; |
| sbx_sandbox_not_found | There is no sandbox with that name. | keylatch setup sbx &lt;sandbox&gt; |
| sbx_unsupported | Connecting a sandbox works on Linux and macOS; this computer is not supported yet. | keylatch setup |
| setup_flag | A setup option is not valid here. | keylatch setup |
| terminal_required | This command asks you questions, so run it yourself in a terminal. | keylatch setup docker |
| try_busy | A test request is already running. Wait for it to finish. | keylatch doctor |
| try_failed | The test request failed. | keylatch doctor |
| try_not_runnable | This provider has no generic test request. Run the provider's own tool with the run command instead. | keylatch run &lt;connection&gt; -- &lt;provider command&gt; |
| try_policy | The default policy refuses commands you run yourself, so the test request would be turned away until you allow it. Allowing it needs you in a terminal. | keylatch policy allow &lt;connection&gt; --as host --runtime &lt;mode&gt; |
| vault_already_set | A different vault is already set up. Changing it needs you in a terminal, so your connections are not left behind. | keylatch setup vault |
| vault_change_blocked | An AI session cannot change the vault that is already set up. Run setup yourself in a terminal. | keylatch setup |
| vault_change_needs_force | Another vault is already set up. Change it with setup vault, or pass --force to setup to change it without a prompt. | keylatch setup vault |
| vault_locked | The vault is locked or you are not signed in. | keylatch setup vault |
| vault_not_found | Keylatch could not find the vault you chose. Install its command line tool, or pick another vault. | keylatch setup vault |
| vault_setup_failed | The vault could not be set up. | keylatch setup vault |
| vault_unknown | That vault is not one of keychain, 1password or bitwarden. | keylatch setup vault |
| vm_certificate | &#123;name&#125; does not trust the Keylatch certificate. | keylatch setup vm &lt;destination&gt; |
| vm_choice | That is not one of the numbers shown. | keylatch setup vm &lt;destination&gt; |
| vm_destination | The destination must look like user@host, for example me@devbox. | keylatch setup vm &lt;destination&gt; |
| vm_host_checks | Your SSH settings for &#123;name&#125; turn host key checking off. Turn it on to continue. | keylatch setup vm &lt;destination&gt; |
| vm_host_key | The host keys &#123;name&#125; reports are not the key your SSH accepted, so nothing was set up. | keylatch setup vm &lt;destination&gt; |
| vm_install_failed | The settings could not be put on &#123;name&#125;. | keylatch setup vm &lt;destination&gt; |
| vm_jump_host | &#123;name&#125; is reached through a jump host or a proxy command, which this command does not support. | keylatch setup vm &lt;destination&gt; |
| vm_key_refused | &#123;name&#125; did not accept the Keylatch key, or its host key could not be read. | keylatch setup vm &lt;destination&gt; |
| vm_listener_down | Keylatch is not serving &#123;name&#125; yet. Restart the gateway so it picks up the change. | keylatch gateway up |
| vm_locked | Keylatch is locked on this computer. | keylatch doctor |
| vm_name_taken | A VM called &#123;name&#125; is already set up for a different user or address. Give this one another name, for example with a Host entry in your SSH settings. | keylatch setup vm &lt;destination&gt; |
| vm_no_git | Git is not installed on &#123;name&#125;. Install it there, then run this again. | keylatch setup vm &lt;destination&gt; |
| vm_no_port | &#123;name&#125; has no free port for the connection. | keylatch setup vm &lt;destination&gt; |
| vm_no_reach | &#123;name&#125; cannot reach Keylatch on this computer. | keylatch setup vm &lt;destination&gt; |
| vm_not_approved | &#123;name&#125; was not given access, so nothing was changed. | keylatch setup vm &lt;destination&gt; |
| vm_not_set_up | &#123;name&#125; is not set up. | keylatch setup vm &lt;destination&gt; |
| vm_repository | &#123;name&#125; cannot use &#123;repository&#125;. | keylatch setup vm &lt;destination&gt; |
| vm_service_failed | The background connection to &#123;name&#125; could not be started. | keylatch setup vm &lt;destination&gt; |
| vm_token_rejected | &#123;name&#125; was turned away: its token has expired or was revoked. | keylatch setup vm &lt;destination&gt; |
| vm_too_many | One VM can use at most 16 repositories. Choose fewer. | keylatch setup vm &lt;destination&gt; |
| vm_tunnel_down | The connection to &#123;name&#125; is down. | keylatch setup vm &lt;destination&gt; |
| vm_unreachable | &#123;name&#125; could not be reached over SSH. Check that it is on and that you can sign in to it. | keylatch setup vm &lt;destination&gt; |

### Text that depends on the release

| Where | Text |
|---|---|
| Desktop app is published for this system | The desktop app is also available for this system: https://github.com/keylatch/keylatch/releases |
| macOS CLI is not signed | If macOS says it cannot verify keylatch, run: xattr -dr com.apple.quarantine &lt;path to keylatch&gt; |
| Windows CLI is not signed | If Windows SmartScreen stops keylatch, choose More info → Run anyway. |
| Linux without systemd, or WSL | The system broker is not available on this machine. Keylatch runs in in-user mode instead. The full explanation is printed by the broker platform check. |

### Items some machines show

| Item | Path | System | Shown by default | Text |
|---|---|---|---|---|
| Approve the Endpoint Security extension | Desktop app | darwin | false | Install the extension, approve it in System Settings and give it Full Disk Access. The extension lets the broker tell which processes an agent started. This step shows live status until the extension is active. |

### Flags of setup

| Flag | Values |
|---|---|
| --vault | keychain, 1password, bitwarden |
| --connect | a name |
| --broker | auto, yes, no |
| --agents | a name |
| --yes | no value |

{/* onboarding-copy:end */}

## Changing the copy

Edit `internal/onboarding/copy.go` or `internal/onboarding/errors.go`, then run the command below. It rewrites the generated part of this page and `web/src/lib/onboardingCopy.json`. A test fails when either file is out of date.

```bash
go generate ./internal/onboarding
```

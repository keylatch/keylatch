package onboarding

import (
	"encoding/json"
	"errors"
	"sort"
)

// NextStepError is an onboarding failure that tells the person what to run
// next. Every error the flow reports is one of the catalogue values below,
// optionally given a cause with With.
type NextStepError struct {
	// Code is the stable name of the failure.
	Code string
	// Message says what went wrong in one sentence.
	Message string
	// Next is the command to run next, starting with "keylatch".
	Next string
	// Cause is the underlying error, if any.
	Cause error
}

// Error returns the message, the cause and the next command, so the next
// command is shown wherever the error is printed.
func (e *NextStepError) Error() string {
	msg := e.Message
	if e.Cause != nil {
		msg += " (" + e.Cause.Error() + ")"
	}
	return msg + "\nNext: " + e.Next
}

// Public returns the error without its cause: the text that is safe to send
// to the app or to write in a JSON result.
func (e *NextStepError) Public() ErrorCopy {
	return ErrorCopy{Code: e.Code, Message: e.Message, Next: e.Next}
}

// MarshalJSON encodes the public form, never the cause.
func (e *NextStepError) MarshalJSON() ([]byte, error) { return json.Marshal(e.Public()) }

// Unwrap returns the cause, so errors.Is and errors.As see through it.
func (e *NextStepError) Unwrap() error { return e.Cause }

// Is reports whether target is a NextStepError with the same Code, so a
// catalogue value matches every error built from it.
func (e *NextStepError) Is(target error) bool {
	t, ok := target.(*NextStepError)
	return ok && t.Code == e.Code
}

// With returns a copy of the error that wraps cause.
func (e *NextStepError) With(cause error) *NextStepError {
	c := *e
	c.Cause = cause
	return &c
}

// NextOf returns the next command of the first NextStepError in err's chain.
func NextOf(err error) (string, bool) {
	var n *NextStepError
	if errors.As(err, &n) {
		return n.Next, true
	}
	return "", false
}

func newError(code, message, next string) *NextStepError {
	return &NextStepError{Code: code, Message: message, Next: next}
}

// The onboarding errors. Treat them as constants: match them with errors.Is
// and add a cause with With. Catalogue returns copies.
var (
	ErrVaultNotFound           = newError("vault_not_found", "Keylatch could not find the vault you chose. Install its command line tool, or pick another vault.", "keylatch setup vault")
	ErrVaultLocked             = newError("vault_locked", "The vault is locked or you are not signed in.", "keylatch setup vault")
	ErrVaultUnknown            = newError("vault_unknown", "That vault is not one of keychain, 1password or bitwarden.", "keylatch setup vault")
	ErrKeychainUnavailable     = newError("keychain_unavailable", "The OS keychain is locked or not available. On macOS, unlock the login keychain in Keychain Access; on Linux, start a keyring such as GNOME Keyring or KWallet. Otherwise choose 1Password or Bitwarden.", "keylatch setup vault")
	ErrProviderUnknown         = newError("provider_unknown", "That provider is not in the catalog.", "keylatch connection add")
	ErrConnectVerifyFailed     = newError("connect_verify_failed", "Keylatch could not add this connection or could not verify it with the provider, so nothing was saved.", "keylatch connection add")
	ErrBrokerUnavailable       = newError("broker_unavailable", BrokerUnavailable, "keylatch doctor")
	ErrBrokerInstallFailed     = newError("broker_install_failed", "The system broker could not be installed.", "keylatch setup broker")
	ErrBrokerAdoptFailed       = newError("broker_adopt_failed", "Your secrets could not be moved into the broker store.", "keylatch broker adopt")
	ErrNoAgents                = newError("no_agents", "No agent was found on this machine.", "keylatch setup agent <name>")
	ErrAgentSetupFailed        = newError("agent_setup_failed", "The agent's settings could not be changed.", "keylatch setup agent <name>")
	ErrGatewayNotRunning       = newError("gateway_not_running", "The gateway is not running.", "keylatch gateway up")
	ErrCheckFailed             = newError("check_failed", "The check found problems.", "keylatch doctor --fix")
	ErrTryFailed               = newError("try_failed", "The test request failed.", "keylatch doctor")
	ErrDockerTokenMissing      = newError("docker_token_missing", "No gateway token was issued for the agents in other containers.", "docker compose exec -it keylatch /keylatch gateway token create <actor> --allow <capability>")
	ErrDockerUnhealthy         = newError("docker_unhealthy", "The gateway in the container is not healthy.", "docker compose logs keylatch")
	ErrKeyRequired             = newError("key_required", "Paste the provider's key to connect it.", "keylatch connection add <provider>")
	ErrRequestInvalid          = newError("request_invalid", "The app sent a request that could not be read. Restart the app and try again.", "keylatch doctor")
	ErrAgentSession            = newError("agent_session", "Setup must be run by you in a terminal, not inside an AI session.", "keylatch setup")
	ErrSetupFlag               = newError("setup_flag", "A setup option is not valid here.", "keylatch setup")
	ErrConfigUnreadable        = newError("config_unreadable", "Keylatch could not read its configuration file.", "keylatch doctor --fix")
	ErrVaultSetupFailed        = newError("vault_setup_failed", "The vault could not be set up.", "keylatch setup vault")
	ErrConnectKeyMissing       = newError("connect_key_missing", "The key for this provider was not found where you said it is.", "keylatch connection add")
	ErrVaultChangeBlocked      = newError("vault_change_blocked", "An AI session cannot change the vault that is already set up. Run setup yourself in a terminal.", "keylatch setup")
	ErrVaultChangeForce        = newError("vault_change_needs_force", "Another vault is already set up. Change it with setup vault, or pass --force to setup to change it without a prompt.", "keylatch setup vault")
	ErrTryPolicy               = newError("try_policy", "The default policy refuses commands you run yourself, so the test request would be turned away until you allow it. Allowing it needs you in a terminal.", "keylatch policy allow <connection> --as host --runtime <mode>")
	ErrTryNotRunnable          = newError("try_not_runnable", "This provider has no generic test request. Run the provider's own tool with the run command instead.", "keylatch run <connection> -- <provider command>")
	ErrBrokerBusy              = newError("broker_busy", "The broker install is already waiting for your answer.", "keylatch doctor")
	ErrTryBusy                 = newError("try_busy", "A test request is already running. Wait for it to finish.", "keylatch doctor")
	ErrBrokerCooldown          = newError("broker_cooldown", "The broker install was declined a moment ago. Wait a minute before asking again.", "keylatch setup broker")
	ErrVaultAlreadySet         = newError("vault_already_set", "A different vault is already set up. Changing it needs you in a terminal, so your connections are not left behind.", "keylatch setup vault")
	ErrConnectReplace          = newError("connect_replace", "This provider is already connected. Replacing its key needs you in a terminal.", "keylatch connection add <provider>")
	ErrConnectRetry            = newError("connect_retry", "The key was saved, but the provider could not be reached to check it. Check it again in a moment.", "keylatch doctor")
	ErrAdminRequired           = newError("admin_required", "This change needs an admin session. Run setup yourself in a terminal instead.", "keylatch setup")
	ErrCancelled               = newError("cancelled", "Setup was stopped before it finished.", "keylatch setup")
	ErrGitHubNotConnected      = newError("github_not_connected", "GitHub is not connected.", "keylatch setup github")
	ErrGitHubTimeout           = newError("github_timeout", "GitHub did not answer within ten minutes, so nothing was saved.", "keylatch setup github")
	ErrGitHubNotInstalled      = newError("github_not_installed", "The GitHub App was created but not installed on a repository in time, so nothing was saved.", "keylatch setup github")
	ErrGitHubNoRepos           = newError("github_no_repos", "The GitHub App has no repository to use. Choose at least one when you install it.", "keylatch setup github")
	ErrGitHubFailed            = newError("github_failed", "GitHub did not complete the connection, so nothing was saved.", "keylatch setup github")
	ErrGitHubNotApproved       = newError("github_not_approved", "The new GitHub App was not saved because it was not approved.", "keylatch setup github")
	ErrGitHubNoAccess          = newError("github_no_access", "GitHub gave access to no repository. Install the App on the repositories you need at github.com/settings/installations, or connect again.", "keylatch setup github --replace")
	ErrGitHubPartial           = newError("github_partial", "Some repositories do not work.", "keylatch setup github")
	ErrGitHubCannotCheck       = newError("github_cannot_check", "The connection was saved, but GitHub could not be asked to check it.", "keylatch doctor")
	ErrGitHubExists            = newError("github_exists", "A GitHub connection already exists, so it was left as it is.", "keylatch setup github --replace")
	ErrVMDestination           = newError("vm_destination", "The destination must look like user@host, for example me@devbox.", "keylatch setup vm <destination>")
	ErrVMLocked                = newError("vm_locked", "Keylatch is locked on this computer.", "keylatch doctor")
	ErrVMUnreachable           = newError("vm_unreachable", "{name} could not be reached over SSH. Check that it is on and that you can sign in to it.", "keylatch setup vm <destination>")
	ErrVMJumpHost              = newError("vm_jump_host", "{name} is reached through a jump host or a proxy command, which this command does not support.", "keylatch setup vm <destination>")
	ErrVMHostChecks            = newError("vm_host_checks", "Your SSH settings for {name} turn host key checking off. Turn it on to continue.", "keylatch setup vm <destination>")
	ErrVMNoGit                 = newError("vm_no_git", "Git is not installed on {name}. Install it there, then run this again.", "keylatch setup vm <destination>")
	ErrVMKeyRefused            = newError("vm_key_refused", "{name} did not accept the Keylatch key, or its host key could not be read.", "keylatch setup vm <destination>")
	ErrVMInstallFailed         = newError("vm_install_failed", "The settings could not be put on {name}.", "keylatch setup vm <destination>")
	ErrVMNoPort                = newError("vm_no_port", "{name} has no free port for the connection.", "keylatch setup vm <destination>")
	ErrVMChoice                = newError("vm_choice", "That is not one of the numbers shown.", "keylatch setup vm <destination>")
	ErrVMNotApproved           = newError("vm_not_approved", "{name} was not given access, so nothing was changed.", "keylatch setup vm <destination>")
	ErrVMNotSetUp              = newError("vm_not_set_up", "{name} is not set up.", "keylatch setup vm <destination>")
	ErrVMListenerDown          = newError("vm_listener_down", "Keylatch is not serving {name} yet. Restart the gateway so it picks up the change.", "keylatch gateway up")
	ErrVMTunnelDown            = newError("vm_tunnel_down", "The connection to {name} is down.", "keylatch setup vm <destination>")
	ErrVMNoReach               = newError("vm_no_reach", "{name} cannot reach Keylatch on this computer.", "keylatch setup vm <destination>")
	ErrVMTokenRejected         = newError("vm_token_rejected", "{name} was turned away: its token has expired or was revoked.", "keylatch setup vm <destination>")
	ErrVMCertificate           = newError("vm_certificate", "{name} does not trust the Keylatch certificate.", "keylatch setup vm <destination>")
	ErrVMRepository            = newError("vm_repository", "{name} cannot use {repository}.", "keylatch setup vm <destination>")
	ErrVMHostKey               = newError("vm_host_key", "The host keys {name} reports are not the key your SSH accepted, so nothing was set up.", "keylatch setup vm <destination>")
	ErrVMTooMany               = newError("vm_too_many", "One VM can use at most 16 repositories. Choose fewer.", "keylatch setup vm <destination>")
	ErrVMNameTaken             = newError("vm_name_taken", "A VM called {name} is already set up for a different user or address. Give this one another name, for example with a Host entry in your SSH settings.", "keylatch setup vm <destination>")
	ErrVMServiceFailed         = newError("vm_service_failed", "The background connection to {name} could not be started.", "keylatch setup vm <destination>")
	ErrSbxMissing              = newError("sbx_missing", "Docker Sandboxes (the sbx command) was not found on this computer. Install it, then run this again.", "keylatch setup sbx <sandbox>")
	ErrSbxNotFound             = newError("sbx_sandbox_not_found", "There is no sandbox with that name.", "keylatch setup sbx <sandbox>")
	ErrSbxUnsupported          = newError("sbx_unsupported", "Connecting a sandbox works on Linux and macOS; this computer is not supported yet.", "keylatch setup")
	ErrSbxChoiceInvalid        = newError("sbx_choice_invalid", "No repository was chosen.", "keylatch setup sbx <sandbox>")
	ErrSbxNoCurl               = newError("sbx_no_curl", "The sandbox has no curl command, so the pass could not be tested. Install curl in the sandbox, then run this again.", "keylatch setup sbx <sandbox>")
	ErrSbxNotApproved          = newError("sbx_not_approved", "The GitHub pass was not given because it was not approved.", "keylatch setup sbx <sandbox>")
	ErrSbxCallers              = newError("sbx_callers", "The gateway's mint_policy does not accept a pass approved at a terminal alone: add \"human\" to its callers, then run this again.", "keylatch gateway status")
	ErrSbxPassMissing          = newError("sbx_pass_missing", "The sandbox has no working GitHub pass.", "keylatch setup sbx <sandbox>")
	ErrSbxPolicy               = newError("sbx_policy", "The gateway's GitHub policy does not let this repository get a pass.", "keylatch gateway status")
	ErrSbxRegisterFailed       = newError("sbx_register_failed", "The GitHub pass could not be put in place, so it was removed.", "keylatch setup sbx <sandbox>")
	ErrSbxNotReached           = newError("sbx_not_reached", "The sandbox could not reach the repository with the pass.", "keylatch setup sbx <sandbox>")
	ErrInputRequired           = newError("input_required", "Setup needs an answer and there is no terminal to ask. Pass the choice as a flag.", "keylatch setup --vault keychain --yes")
	ErrDockerMissing           = newError("docker_missing", "Docker is not installed. Install Docker, then run this again.", "keylatch setup docker")
	ErrDockerStopped           = newError("docker_stopped", "Docker is not running, or you may not use it. Start Docker, then run this again.", "keylatch setup docker")
	ErrDockerOld               = newError("docker_old", "Docker is too old. Update to Docker Engine 25 and Compose 2.20.2 or newer, then run this again.", "keylatch setup docker")
	ErrDockerImage             = newError("docker_image", "Keylatch could not be downloaded. Check your internet connection.", "keylatch setup docker")
	ErrDockerNetwork           = newError("docker_network", "Docker has no free address range left for Keylatch. Remove a Docker network you no longer use.", "keylatch setup docker")
	ErrDockerVaultLogin        = newError("docker_vault_login", "Your vault did not accept the login. Run this again and check what you paste.", "keylatch setup docker")
	ErrDockerKeyRejected       = newError("docker_key_rejected", "The service did not accept the key, or could not be reached. Run this again and check the key.", "keylatch setup docker")
	ErrDockerStart             = newError("docker_start", "Keylatch did not start in Docker. Run this again; if it keeps failing, read the log of its container in Docker.", "keylatch setup docker")
	ErrDockerNoToken           = newError("docker_no_token", "No pass for your agents was created. It is made only when you type yes.", "keylatch setup docker")
	ErrDockerTryFailed         = newError("docker_try_failed", "The test request did not work.", "keylatch setup docker")
	ErrDockerOverride          = newError("docker_override", "A compose override file is in Keylatch's Docker folder, and Keylatch does not run with one. Remove it, then run this again.", "keylatch setup docker")
	ErrDockerFolder            = newError("docker_folder", "Keylatch's Docker folder is not a plain folder. Remove it, then run this again.", "keylatch setup docker")
	ErrDockerRemote            = newError("docker_remote", "Docker here is on another computer. Keylatch only sets up Docker on this computer.", "keylatch setup docker")
	ErrDockerBinary            = newError("docker_binary", "Keylatch will not run the docker program it found, because it is a relative path or sits in a folder anyone can write to.", "keylatch setup docker")
	ErrDockerSocket            = newError("docker_socket", "Docker is reached through a socket Keylatch does not know. Check that it is yours and confirm it, or run this again.", "keylatch setup docker")
	ErrDockerSocketOwner       = newError("docker_socket_owner", "The Docker socket belongs to another user, so Keylatch will not use it.", "keylatch setup docker")
	ErrAttachGateway           = newError("attach_gateway", "Keylatch is not running in Docker yet. Set it up first.", "keylatch setup docker")
	ErrContainerNone           = newError("container_none", "That container is not running. Start it, then run this again.", "keylatch setup docker --agent <container>")
	ErrDevContainerNone        = newError("devcontainer_none", "No running dev container was found for this folder. Start it from your editor, then run this in the project folder.", "keylatch setup devcontainer")
	ErrDevContainerSeveral     = newError("devcontainer_several", "More than one dev container is running for this folder. Choose one.", "keylatch setup devcontainer")
	ErrContainerControlsDocker = newError("container_controls_docker", "This container controls Docker, so Keylatch cannot protect your keys from it.", "keylatch setup docker --agent <container>")
	ErrContainerUser           = newError("container_user", "Keylatch could not tell which user works in the container.", "keylatch setup docker --agent <container>")
	ErrContainerConnect        = newError("container_connect", "Keylatch could not connect the container to its network.", "keylatch setup docker --agent <container>")
	ErrContainerDeliver        = newError("container_deliver", "Keylatch could not put the pass in the container. Its user needs a home folder it can write to.", "keylatch setup docker --agent <container>")
	ErrContainerNoCurl         = newError("container_no_curl", "The container has no curl, so Keylatch could not send the test request from inside. Install curl in it, then run this again.", "keylatch setup docker --agent <container>")
	ErrContainerLink           = newError("container_link", "A file Keylatch must write in the container is a link that leads elsewhere. Replace the link with a plain file or folder inside the user's home (the shell profile, or ~/.config/keylatch), then run this again.", "keylatch setup docker --agent <container>")
	ErrContainerHostFolder     = newError("container_host_folder", "A folder of your computer is mounted where Keylatch would put the pass. Use a Docker volume there, or stop mounting that folder, then run this again.", "keylatch setup docker --agent <container>")
	ErrContainerFolder         = newError("container_folder", "This dev container belongs to another folder than this one.", "keylatch setup devcontainer")
	ErrContainerWeak           = newError("container_weak", "Docker's safety checks are turned off for this container. Run this again and type yes, or start the container without the option that turns them off.", "keylatch setup docker --agent <container>")
	ErrContainerDeclined       = newError("container_declined", "You chose not to connect this container. Run this again and type yes to connect it.", "keylatch setup docker --agent <container>")
	ErrCannotCheck             = newError("cannot_check", "Keylatch could not check what is already set up, so it changed nothing. Run docker info: if it shows an error, fix that first. Then run keylatch setup docker again.", "keylatch setup docker")
	ErrDockerProgram           = newError("docker_program", "Keylatch found docker.exe outside Program Files. Confirm that it is yours, then run this again.", "keylatch setup docker")
	ErrDockerBusy              = newError("docker_busy", "Another Docker setup is already running. Wait for it to end.", "keylatch setup docker")
	ErrTerminalRequired        = newError("terminal_required", "This command asks you questions, so run it yourself in a terminal.", "keylatch setup docker")
)

// Catalogue returns every onboarding error, sorted by Code.
func Catalogue() []*NextStepError {
	all := []*NextStepError{
		ErrVaultNotFound, ErrVaultLocked, ErrVaultUnknown, ErrKeychainUnavailable,
		ErrProviderUnknown, ErrConnectVerifyFailed,
		ErrBrokerUnavailable, ErrBrokerInstallFailed, ErrBrokerAdoptFailed,
		ErrNoAgents, ErrAgentSetupFailed,
		ErrGatewayNotRunning, ErrCheckFailed, ErrTryFailed,
		ErrDockerTokenMissing, ErrDockerUnhealthy, ErrInputRequired,
		ErrDockerMissing, ErrDockerStopped, ErrDockerOld, ErrDockerImage, ErrDockerNetwork, ErrDockerVaultLogin,
		ErrDockerOverride, ErrDockerFolder, ErrDockerRemote, ErrDockerBusy, ErrDockerProgram,
		ErrCannotCheck, ErrAttachGateway, ErrContainerNone, ErrDevContainerNone, ErrDevContainerSeveral, ErrContainerControlsDocker, ErrContainerUser, ErrContainerConnect, ErrContainerDeliver, ErrContainerNoCurl, ErrContainerLink, ErrContainerHostFolder, ErrContainerFolder, ErrContainerWeak, ErrContainerDeclined,
		ErrDockerBinary, ErrDockerSocket, ErrDockerSocketOwner,
		ErrDockerKeyRejected, ErrDockerStart, ErrDockerNoToken, ErrDockerTryFailed, ErrTerminalRequired, ErrCancelled,
		ErrKeyRequired, ErrRequestInvalid,
		ErrAdminRequired, ErrTryPolicy, ErrTryNotRunnable, ErrBrokerBusy, ErrBrokerCooldown, ErrTryBusy,
		ErrVaultAlreadySet, ErrConnectReplace, ErrConnectRetry,
		ErrAgentSession, ErrSetupFlag, ErrConfigUnreadable, ErrVaultSetupFailed,
		ErrConnectKeyMissing, ErrVaultChangeBlocked, ErrVaultChangeForce,
		ErrGitHubNotConnected, ErrGitHubTimeout, ErrGitHubNotInstalled, ErrGitHubNoRepos,
		ErrGitHubFailed, ErrGitHubNotApproved, ErrGitHubNoAccess, ErrGitHubPartial, ErrGitHubCannotCheck, ErrGitHubExists,
		ErrVMDestination, ErrVMLocked, ErrVMUnreachable, ErrVMJumpHost, ErrVMHostChecks, ErrVMNoGit,
		ErrVMKeyRefused, ErrVMInstallFailed, ErrVMNoPort, ErrVMChoice, ErrVMNotApproved, ErrVMNotSetUp,
		ErrVMListenerDown, ErrVMTunnelDown, ErrVMNoReach, ErrVMTokenRejected, ErrVMCertificate,
		ErrVMRepository, ErrVMServiceFailed, ErrVMHostKey, ErrVMTooMany, ErrVMNameTaken,
		ErrSbxMissing, ErrSbxNotFound, ErrSbxUnsupported, ErrSbxChoiceInvalid, ErrSbxNotApproved,
		ErrSbxPassMissing, ErrSbxCallers, ErrSbxPolicy, ErrSbxRegisterFailed, ErrSbxNotReached, ErrSbxNoCurl,
	}
	out := make([]*NextStepError, len(all))
	for i, e := range all {
		c := *e
		out[i] = &c
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Code < out[j].Code })
	return out
}

// stepFailure is the catalogue error for a step that failed with an error
// from outside the catalogue.
func stepFailure(id StepID) *NextStepError {
	switch id {
	case StepVault:
		return ErrVaultLocked
	case StepConnect:
		return ErrConnectVerifyFailed
	case StepBroker:
		return ErrBrokerInstallFailed
	case StepAgents:
		return ErrAgentSetupFailed
	case StepCheck:
		return ErrCheckFailed
	}
	return ErrTryFailed
}

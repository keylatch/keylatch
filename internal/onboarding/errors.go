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
	ErrVaultNotFound       = newError("vault_not_found", "Keylatch could not find the vault you chose. Install its command line tool, or pick another vault.", "keylatch setup vault")
	ErrVaultLocked         = newError("vault_locked", "The vault is locked or you are not signed in.", "keylatch setup vault")
	ErrVaultUnknown        = newError("vault_unknown", "That vault is not one of keychain, 1password or bitwarden.", "keylatch setup vault")
	ErrKeychainUnavailable = newError("keychain_unavailable", "The OS keychain is locked or not available. On macOS, unlock the login keychain in Keychain Access; on Linux, start a keyring such as GNOME Keyring or KWallet. Otherwise choose 1Password or Bitwarden.", "keylatch setup vault")
	ErrProviderUnknown     = newError("provider_unknown", "That provider is not in the catalog.", "keylatch connection add")
	ErrConnectVerifyFailed = newError("connect_verify_failed", "Keylatch could not add this connection or could not verify it with the provider, so nothing was saved.", "keylatch connection add")
	ErrBrokerUnavailable   = newError("broker_unavailable", BrokerUnavailable, "keylatch doctor")
	ErrBrokerInstallFailed = newError("broker_install_failed", "The system broker could not be installed.", "keylatch setup broker")
	ErrBrokerAdoptFailed   = newError("broker_adopt_failed", "Your secrets could not be moved into the broker store.", "keylatch broker adopt")
	ErrNoAgents            = newError("no_agents", "No agent was found on this machine.", "keylatch setup agent <name>")
	ErrAgentSetupFailed    = newError("agent_setup_failed", "The agent's settings could not be changed.", "keylatch setup agent <name>")
	ErrGatewayNotRunning   = newError("gateway_not_running", "The gateway is not running.", "keylatch gateway up")
	ErrCheckFailed         = newError("check_failed", "The check found problems.", "keylatch doctor --fix")
	ErrTryFailed           = newError("try_failed", "The test request failed.", "keylatch doctor")
	ErrDockerTokenMissing  = newError("docker_token_missing", "No gateway token was issued for the agents in other containers.", "docker compose exec -it keylatch /keylatch gateway token create <actor> --allow <capability>")
	ErrDockerUnhealthy     = newError("docker_unhealthy", "The gateway in the container is not healthy.", "docker compose logs keylatch")
	ErrKeyRequired         = newError("key_required", "Paste the provider's key to connect it.", "keylatch connection add <provider>")
	ErrRequestInvalid      = newError("request_invalid", "The app sent a request that could not be read. Restart the app and try again.", "keylatch doctor")
	ErrAgentSession        = newError("agent_session", "Setup must be run by you in a terminal, not inside an AI session.", "keylatch setup")
	ErrSetupFlag           = newError("setup_flag", "A setup option is not valid here.", "keylatch setup")
	ErrConfigUnreadable    = newError("config_unreadable", "Keylatch could not read its configuration file.", "keylatch doctor --fix")
	ErrVaultSetupFailed    = newError("vault_setup_failed", "The vault could not be set up.", "keylatch setup vault")
	ErrConnectKeyMissing   = newError("connect_key_missing", "The key for this provider was not found where you said it is.", "keylatch connection add")
	ErrVaultChangeBlocked  = newError("vault_change_blocked", "An AI session cannot change the vault that is already set up. Run setup yourself in a terminal.", "keylatch setup")
	ErrVaultChangeForce    = newError("vault_change_needs_force", "Another vault is already set up. Change it with setup vault, or pass --force to setup to change it without a prompt.", "keylatch setup vault")
	ErrTryPolicy           = newError("try_policy", "The default policy refuses commands you run yourself, so the test request would be turned away until you allow it. Allowing it needs you in a terminal.", "keylatch policy allow <connection> --as host --runtime <mode>")
	ErrTryNotRunnable      = newError("try_not_runnable", "This provider has no generic test request. Run the provider's own tool with the run command instead.", "keylatch run <connection> -- <provider command>")
	ErrBrokerBusy          = newError("broker_busy", "The broker install is already waiting for your answer.", "keylatch doctor")
	ErrTryBusy             = newError("try_busy", "A test request is already running. Wait for it to finish.", "keylatch doctor")
	ErrBrokerCooldown      = newError("broker_cooldown", "The broker install was declined a moment ago. Wait a minute before asking again.", "keylatch setup broker")
	ErrVaultAlreadySet     = newError("vault_already_set", "A different vault is already set up. Changing it needs you in a terminal, so your connections are not left behind.", "keylatch setup vault")
	ErrConnectReplace      = newError("connect_replace", "This provider is already connected. Replacing its key needs you in a terminal.", "keylatch connection add <provider>")
	ErrConnectRetry        = newError("connect_retry", "The key was saved, but the provider could not be reached to check it. Check it again in a moment.", "keylatch doctor")
	ErrAdminRequired       = newError("admin_required", "This change needs an admin session. Run setup yourself in a terminal instead.", "keylatch setup")
	ErrCancelled           = newError("cancelled", "Setup was stopped before it finished.", "keylatch setup")
	ErrGitHubNotConnected  = newError("github_not_connected", "GitHub is not connected.", "keylatch setup github")
	ErrGitHubTimeout       = newError("github_timeout", "GitHub did not answer within ten minutes, so nothing was saved.", "keylatch setup github")
	ErrGitHubNotInstalled  = newError("github_not_installed", "The GitHub App was created but not installed on a repository in time, so nothing was saved.", "keylatch setup github")
	ErrGitHubNoRepos       = newError("github_no_repos", "The GitHub App has no repository to use. Choose at least one when you install it.", "keylatch setup github")
	ErrGitHubFailed        = newError("github_failed", "GitHub did not complete the connection, so nothing was saved.", "keylatch setup github")
	ErrGitHubNotApproved   = newError("github_not_approved", "The new GitHub App was not saved because it was not approved.", "keylatch setup github")
	ErrGitHubNoAccess      = newError("github_no_access", "GitHub gave access to no repository. Install the App on the repositories you need at github.com/settings/installations, or connect again.", "keylatch setup github --replace")
	ErrGitHubPartial       = newError("github_partial", "Some repositories do not work.", "keylatch setup github --replace")
	ErrGitHubCannotCheck   = newError("github_cannot_check", "The connection was saved, but GitHub could not be asked to check it.", "keylatch doctor")
	ErrGitHubExists        = newError("github_exists", "A GitHub connection already exists, so it was left as it is.", "keylatch setup github --replace")
	ErrSbxMissing          = newError("sbx_missing", "Docker Sandboxes (the sbx command) was not found on this computer. Install it, then run this again.", "keylatch setup sbx <sandbox>")
	ErrSbxNotFound         = newError("sbx_sandbox_not_found", "There is no sandbox with that name.", "keylatch setup sbx <sandbox>")
	ErrSbxUnsupported      = newError("sbx_unsupported", "Connecting a sandbox works on Linux and macOS; this computer is not supported yet.", "keylatch setup")
	ErrSbxChoiceInvalid    = newError("sbx_choice_invalid", "No repository was chosen.", "keylatch setup sbx <sandbox>")
	ErrSbxNoCurl           = newError("sbx_no_curl", "The sandbox has no curl command, so the pass could not be tested. Install curl in the sandbox, then run this again.", "keylatch setup sbx <sandbox>")
	ErrSbxNotApproved      = newError("sbx_not_approved", "The GitHub pass was not given because it was not approved.", "keylatch setup sbx <sandbox>")
	ErrSbxCallers          = newError("sbx_callers", "The gateway's mint_policy does not accept a pass approved at a terminal alone: add \"human\" to its callers, then run this again.", "keylatch gateway status")
	ErrSbxPassMissing      = newError("sbx_pass_missing", "The sandbox has no working GitHub pass.", "keylatch setup sbx <sandbox>")
	ErrSbxPolicy           = newError("sbx_policy", "The gateway's GitHub policy does not let this repository get a pass.", "keylatch gateway status")
	ErrSbxRegisterFailed   = newError("sbx_register_failed", "The GitHub pass could not be put in place, so it was removed.", "keylatch setup sbx <sandbox>")
	ErrSbxNotReached       = newError("sbx_not_reached", "The sandbox could not reach the repository with the pass.", "keylatch setup sbx <sandbox>")
	ErrInputRequired       = newError("input_required", "Setup needs an answer and there is no terminal to ask. Pass the choice as a flag.", "keylatch setup --vault keychain --yes")
)

// Catalogue returns every onboarding error, sorted by Code.
func Catalogue() []*NextStepError {
	all := []*NextStepError{
		ErrVaultNotFound, ErrVaultLocked, ErrVaultUnknown, ErrKeychainUnavailable,
		ErrProviderUnknown, ErrConnectVerifyFailed,
		ErrBrokerUnavailable, ErrBrokerInstallFailed, ErrBrokerAdoptFailed,
		ErrNoAgents, ErrAgentSetupFailed,
		ErrGatewayNotRunning, ErrCheckFailed, ErrTryFailed,
		ErrDockerTokenMissing, ErrDockerUnhealthy, ErrInputRequired, ErrCancelled,
		ErrKeyRequired, ErrRequestInvalid,
		ErrAdminRequired, ErrTryPolicy, ErrTryNotRunnable, ErrBrokerBusy, ErrBrokerCooldown, ErrTryBusy,
		ErrVaultAlreadySet, ErrConnectReplace, ErrConnectRetry,
		ErrAgentSession, ErrSetupFlag, ErrConfigUnreadable, ErrVaultSetupFailed,
		ErrConnectKeyMissing, ErrVaultChangeBlocked, ErrVaultChangeForce,
		ErrGitHubNotConnected, ErrGitHubTimeout, ErrGitHubNotInstalled, ErrGitHubNoRepos,
		ErrGitHubFailed, ErrGitHubNotApproved, ErrGitHubNoAccess, ErrGitHubPartial, ErrGitHubCannotCheck, ErrGitHubExists,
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

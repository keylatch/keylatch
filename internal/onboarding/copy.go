package onboarding

import (
	"bytes"
	"encoding/json"
	"fmt"
	"sort"
)

// Choice is one option of a prompt. ID is the value of the matching setup flag.
type Choice struct {
	ID      string `json:"id"`
	Label   string `json:"label"`
	Hint    string `json:"hint"`
	Default bool   `json:"default,omitempty"`
}

// StepCopy is all the text of one step on one path.
type StepCopy struct {
	Title  string `json:"title"`
	Prompt string `json:"prompt"`
	Hint   string `json:"hint"`
	// Choices are the options of the prompt, in the order they are shown.
	Choices []Choice `json:"choices,omitempty"`
	// Command is what a person runs to do this step by hand.
	Command string `json:"command,omitempty"`
	// Flag is the non-interactive way to answer the prompt.
	Flag          string `json:"flag,omitempty"`
	Done          string `json:"done"`
	Skipped       string `json:"skipped,omitempty"`
	NotApplicable string `json:"not_applicable,omitempty"`
}

// Extra is a step item that only some machines show.
type Extra struct {
	ID     string `json:"id"`
	Path   Path   `json:"path"`
	GOOS   string `json:"goos"`
	Title  string `json:"title"`
	Prompt string `json:"prompt"`
	Hint   string `json:"hint"`
	// VisibleByDefault is false while the item is not part of the release;
	// Env.EndpointSecurity turns it on.
	VisibleByDefault bool `json:"visible_by_default"`
}

// Hints are the texts that depend on what the release publishes.
type Hints struct {
	// DesktopApp suggests the desktop app where it is published.
	DesktopApp string `json:"desktop_app"`
	// Quarantine is shown on macOS when the CLI is not signed.
	Quarantine string `json:"quarantine"`
	// SmartScreen is shown on Windows when the CLI is not signed.
	SmartScreen string `json:"smartscreen"`
}

// BrokerUnavailable is the step note for a machine that cannot run the system
// broker when the platform check gives no detail. When it does (Linux without
// systemd, WSL), its own text is the note; see BrokerUnavailableDetail.
const BrokerUnavailable = "The system broker is not available on this machine. Keylatch runs in in-user mode instead."

// BrokerAdoptHint explains what adopt does once the broker is installed.
const BrokerAdoptHint = "Keys already in your vault stay where they are; keylatch broker adopt moves them into the broker's store."

// ExtraEndpointSecurity is the ID of the macOS Endpoint Security item.
const ExtraEndpointSecurity = "endpoint-security"

// BrokerUnavailableDetail returns the note for a machine that cannot run the
// broker. err is the result of the broker's platform check, whose text already
// explains in-user mode; with no error the generic note is returned.
func BrokerUnavailableDetail(err error) string {
	if err == nil {
		return BrokerUnavailable
	}
	return sentence(err.Error())
}

// SetupFlags returns the non-interactive flags of keylatch setup, with the
// values each accepts (none for a free value or a switch).
func SetupFlags() []SetupFlag {
	return []SetupFlag{
		{Flag: "--vault", Values: []string{"keychain", "1password", "bitwarden"}},
		{Flag: "--connect"},
		{Flag: "--broker", Values: []string{"auto", "yes", "no"}},
		{Flag: "--agents"},
		{Flag: "--yes"},
	}
}

// SetupFlag describes one flag of keylatch setup.
type SetupFlag struct {
	Flag   string   `json:"flag"`
	Values []string `json:"values,omitempty"`
}

// VaultChoices are the vaults in the order they are offered. Their IDs are the
// values of --vault.
func VaultChoices() []Choice {
	return []Choice{
		{ID: "keychain", Label: "OS keychain", Default: true,
			Hint: "macOS Keychain, Windows Credential Manager or Linux Secret Service. Nothing to install, and the default if you don't choose. On Linux it needs a running keyring, such as GNOME Keyring or KWallet."},
		{ID: "1password", Label: "1Password",
			Hint: "Uses the op command. Keylatch offers to sign in when you are not signed in."},
		{ID: "bitwarden", Label: "Bitwarden",
			Hint: "Uses the bw command. Keylatch offers to log in when you are not logged in."},
	}
}

func yesNo() []Choice {
	return []Choice{{ID: "yes", Label: "Yes", Default: true}, {ID: "no", Label: "No"}}
}

// Text returns the text of one step on one path. It returns the zero value for
// an unknown path or step.
func Text(p Path, id StepID) StepCopy {
	switch p {
	case PathCLI:
		return cliText(id)
	case PathDocker:
		return dockerText(id)
	case PathDesktop:
		return desktopText(id)
	}
	return StepCopy{}
}

func cliText(id StepID) StepCopy {
	switch id {
	case StepVault:
		return StepCopy{
			Title:   "Choose a vault",
			Prompt:  "Where do you want your keys kept?",
			Hint:    "Pick the OS keychain unless you already use 1Password or Bitwarden.",
			Choices: VaultChoices(),
			Command: "keylatch setup vault",
			Flag:    "--vault",
			Done:    "Vault ready.",
			Skipped: "Vault skipped. Run keylatch setup vault to choose one.",
		}
	case StepConnect:
		return StepCopy{
			Title:   "Connect a provider",
			Prompt:  "Which provider do you want to connect?",
			Hint:    "Search the catalog and pick a provider. Then point to an item that is already in your vault, or paste the key (nothing is shown as you type). Keylatch checks it with one test call.",
			Command: "keylatch connection add",
			Flag:    "--connect",
			Done:    "Provider connected.",
			Skipped: "Provider skipped. Run keylatch connection add <provider> to connect one.",
		}
	case StepBroker:
		return StepCopy{
			Title:   "Install the system broker",
			Prompt:  "Install the system broker?",
			Hint:    "The broker runs as a separate operating system account and holds your keys there, so a process running as you cannot read them. " + BrokerAdoptHint,
			Choices: yesNo(),
			Command: "keylatch setup broker",
			Flag:    "--broker",
			Done:    "System broker installed.",
			Skipped: "System broker skipped. Run keylatch setup broker to install it.",
		}
	case StepAgents:
		return StepCopy{
			Title:   "Set up your agents",
			Prompt:  "Which agents do you want protected?",
			Hint:    "Keylatch looks for agents on this machine. For each one it installs the guard and the rules that stop it reading keylatch's state, and shows you the change before it writes it.",
			Command: "keylatch setup agent <name>",
			Flag:    "--agents",
			Done:    "Agents set up.",
			Skipped: "Agents skipped. Run keylatch setup agent <name> to set one up.",
		}
	case StepCheck:
		return StepCopy{
			Title:   "Check your setup",
			Prompt:  "Check that everything works?",
			Hint:    "Keylatch runs doctor and shows only what failed, with the command that fixes each problem.",
			Command: "keylatch doctor",
			Done:    "Everything checks out.",
			Skipped: "Check skipped. Run keylatch doctor to check later.",
		}
	case StepTry:
		return StepCopy{
			Title:   "Try it",
			Prompt:  "Send a test request now?",
			Hint:    "This command makes one request through keylatch: keylatch run <conn> -- <provider command or curl>. Keylatch can run it for you.",
			Choices: yesNo(),
			Command: "keylatch run <conn> -- <command>",
			Done:    "Test request succeeded.",
			Skipped: "Test request skipped.",
		}
	}
	return StepCopy{}
}

func dockerText(id StepID) StepCopy {
	switch id {
	case StepVault:
		return StepCopy{
			Title:  "Choose a vault",
			Prompt: "Which vault does the container use?",
			Hint:   "The container logs in to the vault from a secret file you mount into it, so nothing is asked. The OS keychain does not exist inside a container.",
			Choices: []Choice{
				{ID: "1password", Label: "1Password", Hint: "Uses the op command with a service account token from a secret file."},
				{ID: "bitwarden", Label: "Bitwarden", Hint: "Uses the bw command with an API key from a secret file."},
			},
			Command: "docker compose run --rm keylatch setup vault",
			Flag:    "--vault",
			Done:    "Vault ready.",
			Skipped: "Vault skipped. Run keylatch setup vault in the container to choose one.",
		}
	case StepConnect:
		return StepCopy{
			Title:   "Connect a provider",
			Prompt:  "Which provider do you want to connect?",
			Hint:    "Run the connect command in the container. Keylatch checks the key with one test call.",
			Command: "docker compose run --rm keylatch connection add",
			Flag:    "--connect",
			Done:    "Provider connected.",
			Skipped: "Provider skipped. Run keylatch connection add <provider> in the container to connect one.",
		}
	case StepBroker:
		return StepCopy{
			Title:         "System broker",
			Prompt:        "",
			Hint:          "",
			NotApplicable: "Not needed in Docker: the container is the boundary.",
		}
	case StepAgents:
		return StepCopy{
			Title:   "Give agents a token",
			Prompt:  "Which agents run in other containers?",
			Hint:    "Issue each one a token with docker compose exec -it keylatch /keylatch gateway token create <actor> --allow <capability>, then set the token it prints as KEYLATCH_GATEWAY_TOKEN in that container.",
			Command: "docker compose exec -it keylatch /keylatch gateway token create <actor> --allow <capability>",
			Flag:    "--agents",
			Done:    "Tokens issued.",
			Skipped: "Tokens skipped. Run docker compose exec -it keylatch /keylatch gateway token create <actor> --allow <capability> to issue one.",
		}
	case StepCheck:
		return StepCopy{
			Title:   "Check the container",
			Prompt:  "Check that the gateway is healthy?",
			Hint:    "The container health check runs keylatch health. docker inspect shows healthy when the gateway is up.",
			Command: "docker compose ps keylatch",
			Done:    "The container is healthy.",
			Skipped: "Check skipped. Run docker inspect to see the container health.",
		}
	case StepTry:
		return StepCopy{
			Title:   "Try it",
			Prompt:  "Send a test request now?",
			Hint:    "Keylatch prints a curl command that sends one request to the gateway with your token.",
			Choices: yesNo(),
			Command: "curl",
			Done:    "Test request succeeded.",
			Skipped: "Test request skipped.",
		}
	}
	return StepCopy{}
}

func desktopText(id StepID) StepCopy {
	t := cliText(id)
	switch id {
	case StepVault:
		t.Hint = "Pick the OS keychain unless you already use 1Password or Bitwarden."
		t.Skipped = "Vault skipped. Come back to this step to choose one."
	case StepConnect:
		t.Hint = "Search the catalog and pick a provider. Then point to an item that is already in your vault, or paste the key (it is hidden). Keylatch checks it with one test call."
		t.Skipped = "Provider skipped. Come back to this step to connect one."
	case StepBroker:
		t.Hint = "The broker runs as a separate operating system account and holds your keys there, so a process running as you cannot read them. Your operating system asks for permission to install it. " + BrokerAdoptHint
		t.Skipped = "System broker skipped. Come back to this step to install it."
	case StepAgents:
		t.Hint = "Keylatch looks for agents on this machine and lists them. For each one you choose, it installs the guard and the rules that stop it reading keylatch's state, and shows you the change first."
		t.Skipped = "Agents skipped. Come back to this step to set one up."
	case StepCheck:
		t.Hint = "Keylatch runs doctor and shows a summary, with the command that fixes each problem."
		t.Skipped = "Check skipped. Come back to this step to check later."
	case StepTry:
		t.Prompt = "Send a test request?"
		t.Hint = "The Send test request button sends one request through the gateway and shows the response with secrets hidden."
		t.Choices = nil
		t.Command = "Send test request"
	}
	return t
}

// Extras are the step items that only some machines show.
func Extras() []Extra {
	return []Extra{{
		ID:     ExtraEndpointSecurity,
		Path:   PathDesktop,
		GOOS:   "darwin",
		Title:  "Approve the Endpoint Security extension",
		Prompt: "Install the extension, approve it in System Settings and give it Full Disk Access.",
		Hint:   "The extension lets the broker tell which processes an agent started. This step shows live status until the extension is active.",
	}}
}

// DockerCommandPrefixes are the ways a command on the Docker path may start.
// The host has no keylatch command on that path, so each one runs keylatch in
// the container, or reads its state. Copy and errors name commands that start
// with one of these, and the web app checks against the same list.
var DockerCommandPrefixes = []string{
	"docker compose run --rm keylatch ",
	"docker compose exec -it keylatch /keylatch ",
	"docker compose logs keylatch",
	"docker compose ps keylatch",
}

// Document is everything onboarding says, in the shape the web app reads.
type Document struct {
	Steps    []StepID                     `json:"steps"`
	Statuses []Status                     `json:"statuses"`
	Paths    map[Path]map[StepID]StepCopy `json:"paths"`
	Errors   []ErrorCopy                  `json:"errors"`
	Extras   []Extra                      `json:"extras"`
	Hints    Hints                        `json:"hints"`
	Flags    []SetupFlag                  `json:"setup_flags"`
	// DockerCommandPrefixes is DockerCommandPrefixes.
	DockerCommandPrefixes []string `json:"docker_command_prefixes"`
	// InUserMode is the text of the broker-unavailable explanation that does not
	// depend on the machine.
	BrokerUnavailable string `json:"broker_unavailable"`
	// UI holds the labels around the step text in the desktop app.
	UI map[string]string `json:"ui"`
}

// ErrorCopy is one catalogue error as the web app reads it.
type ErrorCopy struct {
	Code    string `json:"code"`
	Message string `json:"message"`
	Next    string `json:"next"`
}

// Doc returns the whole copy. The result is deterministic.
func Doc() Document {
	d := Document{
		Steps:                 Steps(),
		Statuses:              Statuses(),
		Paths:                 map[Path]map[StepID]StepCopy{},
		Extras:                Extras(),
		Hints:                 hintTexts,
		Flags:                 SetupFlags(),
		DockerCommandPrefixes: DockerCommandPrefixes,
		BrokerUnavailable:     BrokerUnavailable,
		UI:                    UI(),
	}
	for _, p := range Paths() {
		d.Paths[p] = map[StepID]StepCopy{}
		for _, s := range Steps() {
			d.Paths[p][s] = Text(p, s)
		}
	}
	for _, e := range Catalogue() {
		d.Errors = append(d.Errors, e.Public())
	}
	sort.Slice(d.Errors, func(i, j int) bool { return d.Errors[i].Code < d.Errors[j].Code })
	return d
}

// JSON returns the file web/src/lib/onboardingCopy.json: the whole copy as
// indented JSON with sorted keys and a final newline.
func JSON() ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(Doc()); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// PublishedAssetsJSON is the list of what the release publishes, in the format
// printed by scripts/release/published-assets.sh. The release build sets it:
//
//	-ldflags "-X github.com/keylatch/keylatch/internal/onboarding.PublishedAssetsJSON=$(scripts/release/published-assets.sh ...)"
//
// A build without it knows nothing about the release and stays cautious.
var PublishedAssetsJSON string

// Asset is one entry of the published-assets list.
type Asset struct {
	Platform  string `json:"platform"`
	Artefact  string `json:"artefact"`
	Published bool   `json:"published"`
	Signed    bool   `json:"signed"`
}

// Assets is what the release publishes. The zero value knows nothing.
type Assets struct{ list []Asset }

// ParseAssets reads the JSON printed by scripts/release/published-assets.sh.
// An empty string gives Assets that know nothing, with no error.
func ParseAssets(s string) (Assets, error) {
	if s == "" {
		return Assets{}, nil
	}
	var list []Asset
	if err := json.Unmarshal([]byte(s), &list); err != nil {
		return Assets{}, err
	}
	return Assets{list: list}, nil
}

// BuildAssets returns the assets this build was given. A value that does not
// parse counts as none.
func BuildAssets() Assets {
	a, err := ParseAssets(PublishedAssetsJSON)
	if err != nil {
		return Assets{}
	}
	return a
}

func (a Assets) find(goos, artefact string) (Asset, bool) {
	for _, x := range a.list {
		if x.Platform == goos && x.Artefact == artefact {
			return x, true
		}
	}
	return Asset{}, false
}

// DesktopPublished reports whether the release publishes the desktop app for
// goos. It is false when the list does not say.
func (a Assets) DesktopPublished(goos string) bool {
	x, ok := a.find(goos, "desktop")
	return ok && x.Published
}

// CLISigned reports whether the CLI for goos carries the system's code
// signature. It is false when the list does not say.
func (a Assets) CLISigned(goos string) bool {
	x, ok := a.find(goos, "cli")
	return ok && x.Signed
}

var hintTexts = Hints{
	DesktopApp:  "The desktop app is also available for this system: https://github.com/keylatch/keylatch/releases",
	Quarantine:  "If macOS says it cannot verify keylatch, run: xattr -dr com.apple.quarantine <path to keylatch>",
	SmartScreen: "If Windows SmartScreen stops keylatch, choose More info → Run anyway.",
}

// DesktopSuggestion returns the line that suggests the desktop app, or "" where
// the release does not publish it for goos.
func (a Assets) DesktopSuggestion(goos string) string {
	if a.DesktopPublished(goos) {
		return hintTexts.DesktopApp
	}
	return ""
}

// UnsignedHint returns the line that helps past the system's warning about an
// unsigned program, or "" on Linux and where the CLI is signed.
func (a Assets) UnsignedHint(goos string) string {
	if a.CLISigned(goos) {
		return ""
	}
	switch goos {
	case "darwin":
		return hintTexts.Quarantine
	case "windows":
		return hintTexts.SmartScreen
	}
	return ""
}

// MintedHint explains a provider whose runs hold only placeholders. Keylatch
// mints the short-lived token and swaps it in on the way out, so the token
// never reaches the command.
const MintedHint = "This provider runs on placeholders: the command you run holds a placeholder, and Keylatch mints the short-lived token and swaps it in on requests to the provider's hosts, so the token never reaches the command. The mint policy of this connection decides what may be minted."

// Lines setup prints around the connect, agents and try steps and the broker.
const (
	// StdinFieldWarning follows a --stdin-field given with a literal value.
	StdinFieldWarning = "Warning: a key given on the command line is visible to other processes on this machine. Pipe it in with --stdin-field <name>=@- or read it from the environment with --from-env."
	// ReferenceFormat answers a reference that no vault reads.
	ReferenceFormat = "That is not a reference Keylatch can read. It must start with op://, aws-sm://, hashivault:// or bw://."
	// TryHostDenied explains the default policy before the try request.
	TryHostDenied = "The default policy refuses commands you run yourself, so this request would be turned away until you allow it. The command that allows it:"
	// TryServiceDenied explains the policy for a request that runs inside a
	// service, as an unattended runner's does.
	TryServiceDenied = "The default policy refuses commands run from a service, so this request would be turned away until you allow it. The command that allows it:"
	// TryAllowNeedsTerminal says an unattended run cannot grant the access.
	TryAllowNeedsTerminal = "That command asks for your presence in a terminal, so an unattended setup does not run it."
	// TryAllowPrompt asks whether to allow host callers; %s is the connection.
	TryAllowPrompt = "Allow commands you run yourself to use %s?"
	// TryAllowServicePrompt asks whether to allow service callers; %s is the connection.
	TryAllowServicePrompt = "Allow commands run from a service to use %s?"
	// TryAllowDeclined follows a refusal of the allow command.
	TryAllowDeclined = "Not allowed, so the test request was skipped. Run the command above when you are ready."
	// TryApprovalWaits names the step a request to the connection also waits on.
	TryApprovalWaits = "Requests to this connection also wait for your approval: after you send one, list it with keylatch policy approvals and approve it there."
	// TryWhich asks which of several connections to test.
	TryWhich = "Which connection should the test request use?"
	// TryWhichUnattended says an unattended run with several connections tests none.
	TryWhichUnattended = "Several connections exist, so no test command is chosen. Pass --connect <provider> to name the one to try."
	// LauncherLater names the command that starts a harness through Keylatch;
	// the first %s is the harness name.
	LauncherLater = "To start %s through Keylatch, run: keylatch setup agent %s"
	// BrokerSudoNote belongs with the broker step: what sudo protects.
	BrokerSudoNote = "sudo asks for your password, unless this account has passwordless sudo. Then anything running as you can install or remove the broker without one."
)

// TryDenied is the text before the command that allows the test request: what
// the policy refuses depends on the kind of caller the request runs as.
func TryDenied(kind string) string {
	if kind == "service" {
		return TryServiceDenied
	}
	return TryHostDenied
}

// TryAllowQuestion is the question before running that command for a kind.
func TryAllowQuestion(kind, conn string) string {
	if kind == "service" {
		return fmt.Sprintf(TryAllowServicePrompt, conn)
	}
	return fmt.Sprintf(TryAllowPrompt, conn)
}

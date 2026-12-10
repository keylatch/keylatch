package cli

import "github.com/spf13/cobra"

// helpText is the help a command shows when its constructor does not carry
// its own: a command that was moved into the tree keeps its handler and gets
// its description here. An entry fills only what is empty.
type helpText struct{ long, example string }

var helpTexts = map[string]helpText{
	"audit verify": {
		long: `Check the hash chain of the audit log: every entry binds the one before it, so an
edit, a deletion or a reordering shows. With --anchor, compare the chain head to
an anchor file written earlier.`,
		example: `  keylatch audit verify
  keylatch audit verify --json`,
	},
	"broker adopt": {
		long: `Move the secrets of your in-user install into the system broker. The broker then
holds the keys, so a process running as you can no longer read them. Needs your
presence.`,
		example: `  keylatch broker adopt`,
	},
	"broker status": {
		long: `Show which mode is active (in-user or system broker), the broker's key id and
version, and whether its keys are locked.`,
		example: `  keylatch broker status
  keylatch broker status --json`,
	},
	"broker machine add": {
		long: `Issue a credential that lets one remote machine call the connections of a
domain (namespace) with the capabilities you name, until it expires. The private
key is made on this host and never sent to the broker. Needs your presence.`,
	},
	"broker machine list": {
		long: `List the machine credentials the broker has issued: name, domain, capabilities,
serial, expiry and whether each was revoked.`,
	},
	"broker machine remove": {
		long: `Revoke a machine credential. The broker checks revocation on every request, so
the machine loses access at once. Needs your presence.`,
	},
	"broker service list": {
		long: `List the service units enrolled for a connection and whether each still matches
what was enrolled.`,
	},
	"broker service remove": {
		long: `Stop the units of a connection receiving its credential. With --unit, remove one
unit; without, every unit of the connection. Needs your presence.`,
	},
	"config backup": {
		long: `Write Keylatch's own configuration to a tar archive: settings, policy and grants,
custom secret registrations, provider templates and gateway settings. It holds no
secret value and none of Keylatch's key material.`,
		example: `  keylatch config backup --output keylatch-backup.tar
  keylatch config backup --json`,
	},
	"config restore": {
		long: `Put a configuration archive made by 'keylatch config backup' back. The archive's
checksums are verified first; --dry-run shows what would change and writes nothing.
Needs your presence.`,
		example: `  keylatch config restore keylatch-backup.tar --dry-run
  keylatch config restore keylatch-backup.tar`,
	},
	"config set": {
		long: `Set one configuration key. Only non-secret keys exist; a key that would hold a
credential is refused. Wildcard values need --allow-wildcard.`,
		example: `  keylatch config set backend keychain
  keylatch config set gateway.machine_listen 127.0.0.1:7443`,
	},
	"doctor": {
		example: `  keylatch doctor
  keylatch doctor --json
  keylatch doctor --fix
  keylatch doctor --paths`,
	},
	"gateway logs": {
		long: `Print the gateway's log; with --follow, keep printing new lines.`,
		example: `  keylatch gateway logs
  keylatch gateway logs --follow`,
	},
	"gateway token": {
		long: `Create, list and revoke gateway tokens: the credentials a caller presents to the
gateway instead of a provider key. A token created with --renewable-for lives on
while it is used, up to that limit; there is nothing to renew by hand.`,
		example: `  keylatch gateway token create ci-bot --ttl 1h --renewable-for 720h --out token
  keylatch gateway token list
  keylatch gateway token revoke ci-bot --all`,
	},
	"gateway token list": {
		long: `List the gateway tokens with their actor, capabilities, expiry and, for a
renewable token, the limit it can live to. Never a token value.`,
		example: `  keylatch gateway token list
  keylatch gateway token list --json`,
	},
	"policy check": {
		long: `Ask what policy would decide for a caller and a connection, and why, without
doing anything. Exit 0 when allowed.`,
		example: `  keylatch policy check agent openai
  keylatch policy check --as host --runtime gateway npm`,
	},
	"ui": {
		long: `Start the local browser UI. It listens on loopback only unless you say
otherwise, and shows metadata, never a value.`,
		example: `  keylatch ui
  keylatch ui --listen 127.0.0.1:7890 --no-open`,
	},
}

// applyHelpText fills the empty Long and Example of the commands the table names.
func applyHelpText(root *cobra.Command) {
	var walk func(c *cobra.Command)
	walk = func(c *cobra.Command) {
		for _, sub := range c.Commands() {
			if h, ok := helpTexts[trimRoot(sub.CommandPath())]; ok {
				if sub.Long == "" {
					sub.Long = h.long
				}
				if sub.Example == "" {
					sub.Example = h.example
				}
			}
			walk(sub)
		}
	}
	walk(root)
}

func trimRoot(path string) string {
	for i := 0; i < len(path); i++ {
		if path[i] == ' ' {
			return path[i+1:]
		}
	}
	return path
}

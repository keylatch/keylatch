package paths

import (
	"path/filepath"
	"runtime"
	"slices"
)

// SandboxReadDenies hides Keylatch state, OS keyrings and the session bus from
// agent shells. It lists every state file and directory the functions in this
// package return, so a per-file override that moves one out of ConfigDir is
// still denied, plus the system broker's state directories.
//
// Sockets (ControlSocket, BrokerSocket, SSHAgentSocket) are deliberately not
// denied: the agent reaches the daemons through them and they hold no state.
func SandboxReadDenies(lookup Lookup) []string {
	out := []string{
		"~/.keylatch", "~/.config/keylatch", "~/.local/share/keyrings", "~/.local/share/kwalletd", "~/Library/Keychains",
		ConfigDir(lookup), Config(lookup), Vault(lookup),
		Audit(lookup), AuditSalt(lookup), AuditKeyWrapped(lookup),
		Policy(lookup), PolicyDir(lookup),
		Grants(lookup), GrantsDir(lookup), GrantAccessorKey(lookup),
		Actors(lookup), Projects(lookup), CustomSecrets(lookup),
		KeyringDir(lookup), KeyringPath(lookup), LegacyKeyringPath(lookup), ResolveKeyringPath(lookup), KeyringIdentityPath(lookup), SessionTicketKey(lookup),
		GatewayDir(lookup), GatewayConfig(lookup), GatewaySigningKey(lookup), GatewaySigningKeyWrapped(lookup),
		GatewayPID(lookup), GatewayLog(lookup), GatewayTokens(lookup), GatewayRules(lookup),
		ApprovalsDir(lookup), Sessions(lookup), Receipts(lookup), DaemonState(lookup),
		BrokerAdopted(lookup), KeyOperations(lookup),
	}
	out = append(out, brokerStateDirs(lookup)...)
	if runtimeDir := lookup("XDG_RUNTIME_DIR"); runtimeDir != "" {
		out = append(out, filepath.Join(runtimeDir, "bus"))
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// brokerStateDirs are where the system broker keeps its state and sealed
// credential, as internal/brokerd lays them out (paths cannot import it).
// Only state is listed, never the socket's directory: on macOS the socket lives
// in /var/db/keylatch/run, so the root is not denied, only what is inside it.
// /etc/keylatch/proxy-ca.pem stays readable (it is the CA clients trust), so
// only the sealed credential there is denied.
func brokerStateDirs(lookup Lookup) []string {
	cred := "/etc/keylatch/root.cred" //nolint:gosec // G101: a file path, not a credential value
	switch runtime.GOOS {
	case "windows":
		root := lookup("ProgramData")
		if root == "" {
			root = `C:\ProgramData`
		}
		return []string{filepath.Join(root, "keylatch")}
	case "darwin":
		var out []string
		for _, root := range []string{"/var/db/keylatch", "/private/var/db/keylatch"} {
			for _, name := range []string{"users", "audit", "keys", "presence", "accounts.json", "services.json", "machines.json", "machine-listen"} {
				out = append(out, root+"/"+name)
			}
		}
		return append(out, cred)
	default:
		return []string{"/var/lib/keylatch", cred}
	}
}

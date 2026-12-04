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
// Sockets (ControlSocket, BrokerSocket) are deliberately not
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
		GatewayPID(lookup), GatewayLog(lookup), GatewayTokens(lookup), GatewayRules(lookup), GatewayBudgets(lookup),
		ApprovalsDir(lookup), Sessions(lookup), Receipts(lookup), DaemonState(lookup),
		BrokerAdopted(lookup), KeyOperations(lookup),
	}
	out = append(out, BrokerStateDirs()...)
	if runtimeDir := lookup("XDG_RUNTIME_DIR"); runtimeDir != "" {
		out = append(out, filepath.Join(runtimeDir, "bus"))
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// BrokerStateDirs are where the system broker keeps its state and sealed
// credential, as internal/brokerd lays them out (paths cannot import it).
// Only state is listed: the sockets live elsewhere (/run/keylatch, /var/run),
// and on macOS the state root itself is not denied, only what is inside it.
// /etc/keylatch/proxy-ca.pem stays readable (it is the CA clients trust), so
// only the sealed credential there is denied.
func BrokerStateDirs() []string {
	cred := "/etc/keylatch/root.cred" //nolint:gosec // G101: a file path, not a credential value
	switch runtime.GOOS {
	case "windows":
		return []string{filepath.Join(ProgramData(), "keylatch")}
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

// BrokerStateRoots are the directories the system broker's accounts own as a
// whole: its state, its sealed credential and, on Windows, its administrative
// data. A contained run served by the broker is refused any path that is one of
// them, below one or above one, whatever the caller asked for, because the
// sandbox runs as an account that can open them.
func BrokerStateRoots() []string {
	switch runtime.GOOS {
	case "windows":
		pd := ProgramData()
		return []string{filepath.Join(pd, "keylatch"), filepath.Join(pd, "keylatch-admin")}
	case "darwin":
		return []string{"/var/db/keylatch", "/private/var/db/keylatch", "/etc/keylatch", "/usr/local/libexec/keylatch"}
	default:
		return []string{"/var/lib/keylatch", "/etc/keylatch", "/run/keylatch", "/run/keylatch-sandbox"}
	}
}

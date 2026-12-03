package contained

import (
	"path/filepath"

	"github.com/keylatch/keylatch/internal/harness"
)

// CredentialDirs are the directories under a home that hold credentials, which
// no contained run mounts: SSH keys, cloud and container credentials, browser
// profiles, Keylatch's own state and the agents' configuration. The daemon that
// plans a run and a launcher that starts it as the user both derive them from the
// user's home, so neither takes them from the other.
func CredentialDirs(home string) []string {
	rel := append([]string{".ssh", ".aws", ".config/gcloud", ".kube", ".gnupg", ".config/keylatch", ".keylatch",
		".mozilla", ".config/google-chrome", ".config/chromium", ".config/BraveSoftware", ".docker",
		".azure", ".config/gh", ".config/doctl", ".config/op",
		// Where a Windows profile keeps its tools' secrets and the system's own
		// stores for the account's credentials, keys and vault.
		"AppData/Roaming/gcloud", "AppData/Roaming/gnupg", "AppData/Roaming/GitHub CLI", "AppData/Roaming/Mozilla",
		"AppData/Local/Google/Chrome", "AppData/Local/Microsoft/Edge",
		"AppData/Roaming/Microsoft/Credentials", "AppData/Local/Microsoft/Credentials",
		"AppData/Roaming/Microsoft/Protect", "AppData/Roaming/Microsoft/Vault", "AppData/Local/Microsoft/Vault",
		"AppData/Roaming/Microsoft/SystemCertificates"}, harness.ConfigDirNames()...)
	out := make([]string, len(rel))
	for i, p := range rel {
		out[i] = filepath.Join(home, p)
	}
	return out
}

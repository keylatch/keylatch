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
		".mozilla", ".config/google-chrome", ".config/chromium", ".config/BraveSoftware", ".docker"}, harness.ConfigDirNames()...)
	out := make([]string, len(rel))
	for i, p := range rel {
		out[i] = filepath.Join(home, p)
	}
	return out
}

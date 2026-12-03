package contained

import (
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestCredentialDirsNameTheSecretStoresOfEveryPlatform(t *testing.T) {
	home := filepath.Join(t.TempDir(), "u")
	got := CredentialDirs(home)
	for _, rel := range []string{".ssh", ".azure", "AppData/Roaming/gcloud", "AppData/Roaming/Microsoft/Credentials",
		"AppData/Local/Microsoft/Credentials", "AppData/Roaming/Microsoft/Protect"} {
		assert.Contains(t, got, filepath.Join(home, rel))
	}
}

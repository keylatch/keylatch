package contained

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A directory the run may not reach is refused by what it is on the disk, so
// another case of its name on a volume that ignores case, and the firmlink that
// shows the data volume under /System/Volumes/Data, reach the same answer.
func TestSpellingsOfADeniedDirectoryAreRefused(t *testing.T) {
	home := realTempDir(t)
	ssh := filepath.Join(home, ".ssh")
	require.NoError(t, os.Mkdir(ssh, 0o700))
	forbidden := CredentialDirs(home)

	t.Run("another case", func(t *testing.T) {
		variant := filepath.Join(home, ".SSH")
		if _, err := os.Stat(variant); err != nil {
			t.Skip("the volume tells names apart by case")
		}
		assert.NotEmpty(t, refuseReaching(variant, forbidden))
		assert.NotEmpty(t, refuseReaching(filepath.Join(variant, "id_ed25519"), forbidden))
	})
	t.Run("the data volume's firmlink prefix", func(t *testing.T) {
		via := filepath.Join("/System/Volumes/Data", ssh)
		if _, err := os.Stat(via); err != nil {
			t.Skip("this volume is not shown under /System/Volumes/Data")
		}
		assert.NotEmpty(t, refuseReaching(via, forbidden))
		assert.NotEmpty(t, refuseReaching(filepath.Join("/System/Volumes/Data", home), forbidden), "the home that holds it")
	})
	t.Run("an unrelated directory", func(t *testing.T) {
		assert.Empty(t, refuseReaching(realTempDir(t), forbidden))
	})
}

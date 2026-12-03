package contained

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestWindowsWithinIgnoresCaseAndSeparators(t *testing.T) {
	assert.True(t, windowsWithin(`C:\Users\Al\.ssh\keys`, `c:\users\al\.SSH`))
	assert.True(t, windowsWithin(`C:\Users\Al`, `C:\Users\Al\`))
	assert.False(t, windowsWithin(`C:\Users\Alex`, `C:\Users\Al`))
}

// junction makes a directory junction at link to target: the kind of link that
// is no symbolic link to Go's path resolution.
func junction(t *testing.T, link, target string) {
	t.Helper()
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", link, target).CombinedOutput(); err != nil {
		t.Skipf("this host cannot make a junction: %v: %s", err, out)
	}
}

// What a run is granted is compared by what it is on the disk, not by its name:
// a junction as the last component, a junction to the home that holds the
// credentials, a substitute drive and a \\?\ spelling all reach the credentials
// and are refused, and an unrelated directory is not.
func TestHeldDirectoriesAreComparedByIdentity(t *testing.T) {
	home, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)
	ssh := filepath.Join(home, ".ssh")
	require.NoError(t, os.Mkdir(ssh, 0o700))
	forbidden := CredentialDirs(home)
	work := t.TempDir()

	refused := func(t *testing.T, path string) {
		t.Helper()
		d, err := holdDir(path)
		require.NoError(t, err)
		defer d.Close()
		assert.NotEmpty(t, refuseReachingHeld(d, forbidden), "%s is not available to a run", path)
	}

	t.Run("an unrelated directory", func(t *testing.T) {
		d, err := holdDir(work)
		require.NoError(t, err)
		defer d.Close()
		assert.Empty(t, refuseReachingHeld(d, forbidden))
	})
	t.Run("a junction to ~/.ssh as the last component", func(t *testing.T) {
		link := filepath.Join(work, "p")
		junction(t, link, ssh)
		refused(t, link)
	})
	t.Run("a junction to the home", func(t *testing.T) {
		link := filepath.Join(work, "h")
		junction(t, link, home)
		refused(t, link)
	})
	t.Run("a junction on the way", func(t *testing.T) {
		link := filepath.Join(work, "up")
		junction(t, link, home)
		refused(t, filepath.Join(link, ".ssh"))
	})
	t.Run("an extended-length path", func(t *testing.T) {
		refused(t, `\\?\`+ssh)
	})
	t.Run("a substitute drive", func(t *testing.T) {
		for _, letter := range []string{"Y:", "Z:"} {
			if err := exec.Command("subst", letter, ssh).Run(); err != nil {
				continue
			}
			defer func() { _ = exec.Command("subst", letter, "/d").Run() }()
			refused(t, letter+`\`)
			return
		}
		t.Skip("this host cannot substitute a drive")
	})
	t.Run("the case another spelling gives", func(t *testing.T) {
		refused(t, filepath.Join(home, ".SSH"))
	})
}

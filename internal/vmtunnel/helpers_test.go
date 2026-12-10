package vmtunnel

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os/exec"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/keylatch/keylatch/internal/vmguest"
)

func needUnix(t *testing.T) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("the guest scripts are for Linux and macOS")
	}
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git is not installed")
	}
}

func testCA(t *testing.T) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test ca"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func guestConfig(t *testing.T, home string) vmguest.Config {
	t.Helper()
	return vmguest.Config{
		Home: home, Owners: []string{"acme", "globex"},
		Repositories: []string{"acme/widgets", "globex/gadgets"},
		Listener:     "127.0.0.1:47123", CAPEM: testCA(t), GHPath: "/usr/bin/gh",
	}
}

// runSh runs a script the way ssh does: sh -s, the script on standard input,
// a home directory and a path. extraPath goes first on the path.
func runSh(t *testing.T, home, script, extraPath string) (string, int) {
	t.Helper()
	cmd := exec.Command("sh", "-s")
	path := "/usr/bin:/bin"
	if extraPath != "" {
		path = extraPath + ":" + path
	}
	cmd.Env = []string{"PATH=" + path, "HOME=" + home, "GIT_CONFIG_NOSYSTEM=1", "LC_ALL=C"}
	cmd.Stdin = strings.NewReader(script)
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	err := cmd.Run()
	code := 0
	if ee, ok := err.(*exec.ExitError); ok {
		code = ee.ExitCode()
	} else {
		require.NoError(t, err)
	}
	return out.String(), code
}

// needModes skips a test that checks Unix file modes or the Unix paths of the
// background service: the host of a VM is Linux or macOS.
func needModes(t *testing.T) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("file modes and service paths are for Linux and macOS hosts")
	}
}

package cli

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// keptTestVars are the switches that choose what a test run does; they lead to
// no configuration.
var keptTestVars = map[string]bool{
	"KEYLATCH_TEST_OS_KEYSTORE": true,
	"KEYLATCH_UPDATE_REFERENCE": true,
	"KEYLATCH_UPDATE_SURFACE":   true,
}

// Every test binary of this package starts with a throwaway home: the
// operator's home (which keylatch reads from the user database, not from
// $HOME), $HOME and the XDG config directory all point at a temporary
// directory, and the service managers answer with an error. A test that forgets
// to isolate itself therefore sees an empty configuration and fails; it can
// never read or write the real configuration or restart the real gateway.
// Every KEYLATCH_* variable of the developer's environment is dropped, and the
// XDG directories move too. This runs before TestMain, and in the helper
// processes tests start from the test binary.
func init() {
	tmp := filepath.Clean(os.TempDir()) // macOS ends it with a slash
	// A helper process a test starts inherits the directory of its parent's
	// TestMain, which is already under the temp directory and already clean.
	// The first process starts from the developer's own environment.
	helper := strings.HasPrefix(os.Getenv("KEYLATCH_CONFIG_DIR"), tmp+string(filepath.Separator))

	if !helper {
		// Tests that build or run Go programs keep the caches they would
		// have found through the real home.
		if os.Getenv("GOCACHE") == "" {
			if c, err := os.UserCacheDir(); err == nil {
				_ = os.Setenv("GOCACHE", filepath.Join(c, "go-build"))
			}
		}
		if os.Getenv("GOPATH") == "" {
			if h, err := os.UserHomeDir(); err == nil {
				_ = os.Setenv("GOPATH", filepath.Join(h, "go"))
			}
		}
		for _, kv := range os.Environ() {
			if k, _, _ := strings.Cut(kv, "="); strings.HasPrefix(k, "KEYLATCH_") && !keptTestVars[k] {
				_ = os.Unsetenv(k)
			}
		}
	}

	home, err := os.MkdirTemp("", "keylatch-cli-home-*")
	if err != nil {
		panic(err)
	}
	operatorHome = func() (string, error) { return home, nil }
	noService := func(...string) ([]byte, error) { return nil, errors.New("no service manager in tests") }
	systemctlRunFunc, loginctlRunFunc, launchctlRunFunc = noService, noService, noService
	// The OS keystore belongs to the real home: macOS finds the login keychain there.
	if os.Getenv("KEYLATCH_TEST_OS_KEYSTORE") != "" {
		return
	}
	for k, v := range map[string]string{
		"HOME":            home,
		"USERPROFILE":     home,
		"XDG_CONFIG_HOME": filepath.Join(home, ".config"),
		"XDG_STATE_HOME":  filepath.Join(home, ".local", "state"),
		"XDG_DATA_HOME":   filepath.Join(home, ".local", "share"),
		"XDG_CACHE_HOME":  filepath.Join(home, ".cache"),
	} {
		if err := os.Setenv(k, v); err != nil {
			panic(err)
		}
	}
}

func TestTestBinaryNeverSeesTheRealHome(t *testing.T) {
	if os.Getenv("KEYLATCH_TEST_OS_KEYSTORE") != "" {
		t.Skip("the OS keystore needs the real home")
	}
	tmp := filepath.Clean(os.TempDir()) // macOS ends it with a slash
	home, err := operatorHome()
	if err != nil || !strings.HasPrefix(home, tmp) {
		t.Fatalf("operator home %q (%v) is not under %s", home, err, tmp)
	}
	if h, err := os.UserHomeDir(); err != nil || !strings.HasPrefix(h, tmp) {
		t.Fatalf("$HOME %q (%v) is not under %s", h, err, tmp)
	}
	for _, run := range []func(...string) ([]byte, error){systemctlRunFunc, loginctlRunFunc, launchctlRunFunc} {
		if _, err := run("restart", systemdUnitName); err == nil {
			t.Fatal("a service manager answered")
		}
	}
	for _, k := range []string{"XDG_STATE_HOME", "XDG_DATA_HOME", "XDG_CACHE_HOME", "XDG_CONFIG_HOME"} {
		if v := os.Getenv(k); !strings.HasPrefix(v, tmp) {
			t.Fatalf("%s=%q is not under %s", k, v, tmp)
		}
	}
}

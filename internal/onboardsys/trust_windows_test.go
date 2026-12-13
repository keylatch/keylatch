package onboardsys

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/keylatch/keylatch/internal/winsec"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/windows"
)

func descriptor(t *testing.T, sddl string) *windows.SECURITY_DESCRIPTOR {
	t.Helper()
	sd, err := winsec.SecurityDescriptorFromString(sddl)
	require.NoError(t, err)
	return sd
}

func TestAdminOnlyDescriptor(t *testing.T) {
	cases := map[string]struct {
		sddl string
		// says is part of the reason a refused descriptor gives; empty when it passes.
		says string
	}{
		"administrators and system":      {"O:BAD:(A;;FA;;;SY)(A;;FA;;;BA)", ""},
		"users may read and run":         {"O:BAD:(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x1200a9;;;BU)", ""},
		"users may write":                {"O:BAD:(A;;FA;;;SY)(A;;FA;;;BA)(A;;FW;;;BU)", "entry 2 of its access list lets"},
		"users may append":               {"O:BAD:(A;;0x4;;;BU)", "S-1-5-32-545"},
		"users may delete":               {"O:BAD:(A;;SD;;;BU)", "rights 0x10000"},
		"users may change permissions":   {"O:BAD:(A;;WD;;;BU)", "rights 0x40000"},
		"authenticated users full":       {"O:BAD:(A;;FA;;;AU)", "S-1-5-11"},
		"everyone generic all":           {"O:BAD:(A;;GA;;;WD)", "S-1-1-0"},
		"a user owns it":                 {"O:BUD:(A;;FA;;;SY)(A;;FA;;;BA)", "its owner is"},
		"inherit only entry is not mine": {"O:BAD:(A;OICIIO;FA;;;BU)(A;;FA;;;SY)", ""},
		"a deny entry changes nothing":   {"O:BAD:(D;;FW;;;BU)(A;;FA;;;SY)", ""},
		"no DACL":                        {"O:BA", "no access list"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			err := adminOnlyDescriptor(descriptor(t, tc.sddl))
			if tc.says == "" {
				assert.NoError(t, err)
				return
			}
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.says)
		})
	}
}

func TestElevatedEnv_IsFixed(t *testing.T) {
	t.Setenv("SystemRoot", `C:\agent`)
	t.Setenv("ProgramData", `C:\agent\data`)
	t.Setenv("KEYLATCH_CONFIG_DIR", `C:\agent`)

	env := strings.Join(ElevatedEnv(`C:\Program Files\Keylatch\keylatch.exe`), "\n")

	assert.Contains(t, env, ElevateExeVar+`=C:\Program Files\Keylatch\keylatch.exe`)
	assert.NotContains(t, env, `C:\agent`)
	assert.NotContains(t, env, "KEYLATCH_CONFIG_DIR")
}

func TestTrustedExecutable_RefusesAProgramOutsideProgramFiles(t *testing.T) {
	_, ok := TrustedExecutable(`C:\Users\agent\keylatch.exe`)

	assert.False(t, ok)
}

func TestCheckTrustedExecutable_SaysWhyItRefuses(t *testing.T) {
	exe := filepath.Join(t.TempDir(), "keylatchd.exe")
	require.NoError(t, os.WriteFile(exe, []byte("x"), 0o600))

	_, err := CheckTrustedExecutable(exe)

	require.Error(t, err)
	assert.Contains(t, err.Error(), "is not under")
}

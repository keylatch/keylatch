package cli

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/windows"
)

func descriptor(t *testing.T, sddl string) *windows.SECURITY_DESCRIPTOR {
	t.Helper()
	sd, err := windows.SecurityDescriptorFromString(sddl)
	require.NoError(t, err)
	return sd
}

func TestSetupBroker_DescriptorOfTheAdministratorsOnly(t *testing.T) {
	cases := map[string]struct {
		sddl string
		want bool
	}{
		"administrators and system":      {"O:BAD:(A;;FA;;;SY)(A;;FA;;;BA)", true},
		"users may read and run":         {"O:BAD:(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x1200a9;;;BU)", true},
		"users may write":                {"O:BAD:(A;;FA;;;SY)(A;;FA;;;BA)(A;;FW;;;BU)", false},
		"users may append":               {"O:BAD:(A;;0x4;;;BU)", false},
		"users may delete":               {"O:BAD:(A;;SD;;;BU)", false},
		"users may change permissions":   {"O:BAD:(A;;WD;;;BU)", false},
		"authenticated users full":       {"O:BAD:(A;;FA;;;AU)", false},
		"everyone generic all":           {"O:BAD:(A;;GA;;;WD)", false},
		"a user owns it":                 {"O:BUD:(A;;FA;;;SY)(A;;FA;;;BA)", false},
		"inherit only entry is not mine": {"O:BAD:(A;OICIIO;FA;;;BU)(A;;FA;;;SY)", true},
		"a deny entry changes nothing":   {"O:BAD:(D;;FW;;;BU)(A;;FA;;;SY)", true},
		"no DACL":                        {"O:BA", false},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			assert.Equal(t, tc.want, adminOnlyDescriptor(descriptor(t, tc.sddl)))
		})
	}
}

func TestSetupBroker_WindowsChildEnvironmentIsFixed(t *testing.T) {
	t.Setenv("SystemRoot", `C:\agent`)
	t.Setenv("ProgramData", `C:\agent\data`)
	t.Setenv("KEYLATCH_CONFIG_DIR", `C:\agent`)

	env := strings.Join(elevatedEnv(`C:\Program Files\Keylatch\keylatch.exe`), "\n")

	assert.Contains(t, env, setupBrokerExeVar+`=C:\Program Files\Keylatch\keylatch.exe`)
	assert.NotContains(t, env, `C:\agent`)
	assert.NotContains(t, env, "KEYLATCH_CONFIG_DIR")
}

func TestSetupBroker_WindowsRefusesAnExecutableOutsideProgramFiles(t *testing.T) {
	_, ok := trustedExecutable(`C:\Users\agent\keylatch.exe`)

	assert.False(t, ok)
}

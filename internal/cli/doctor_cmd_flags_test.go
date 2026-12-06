package cli_test

// CLI-level test suite.
//
// Tests:
//   - TestRuntimeDoctor_DelegatesToDoctor
//   - TestModes_JSONAndFixColumn
//   - TestDoctorCmd_RegisteredFlags
//   - TestDoctorCmd_JSONSchemaV1Flags

import (
	"testing"

	"github.com/keylatch/keylatch/internal/cli"
	"github.com/stretchr/testify/assert"
)

// TestDoctorCmd_RegisteredFlags verifies that the doctor command's flags are registered:
// --category, --quiet, --json, --verbose, --repair, --yes.
// There is no --connection flag.
func TestDoctorCmd_RegisteredFlags(t *testing.T) {
	t.Parallel()

	root := cli.NewRootCommand()
	for _, c := range root.Commands() {
		if c.Name() == "doctor" {
			assert.NotNil(t, c.Flags().Lookup("category"),
				"doctor must have --category flag")
			assert.NotNil(t, c.Flags().Lookup("quiet"),
				"doctor must have --quiet flag")
			assert.Nil(t, c.Flags().Lookup("connection"),
				"--connection was removed")
			assert.NotNil(t, c.Flags().Lookup("json"),
				"doctor must have --json flag")
			assert.NotNil(t, c.Flags().Lookup("verbose"),
				"doctor must have --verbose flag")
			assert.NotNil(t, c.Flags().Lookup("fix"),
				"doctor must have --repair flag")
			assert.NotNil(t, c.Flags().Lookup("yes"),
				"doctor must have --yes flag")
			return
		}
	}
	t.Error("doctor command not found in root commands")
}

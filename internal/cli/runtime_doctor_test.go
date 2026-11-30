package cli_test

// runtime_doctor_test.go verifies the `runtime doctor` output.

import (
	"bytes"
	"testing"

	"github.com/keylatch/keylatch/internal/cli"
	"github.com/stretchr/testify/assert"
)

// TestRuntimeDoctor_RequiresProviderArg verifies that `runtime doctor` requires
// exactly one argument.
func TestRuntimeDoctor_RequiresProviderArg(t *testing.T) {
	t.Parallel()

	root := cli.NewRootCommand()
	var outBuf bytes.Buffer
	root.SetOut(&outBuf)
	root.SetErr(&outBuf)
	root.SetArgs([]string{"runtime", "doctor"})
	err := root.Execute()
	// Missing arg should produce an error.
	assert.Error(t, err, "runtime doctor without argument must return an error")
}

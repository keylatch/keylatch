//go:build !dockersmoke

package cli

import "github.com/keylatch/keylatch/internal/dockersetup"

// adjustDockerStack changes nothing: a release names its own image and project.
func adjustDockerStack(*dockersetup.Stack) error { return nil }

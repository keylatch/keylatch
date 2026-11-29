//go:build windows

package gatewayctl_test

import "os"

// runHelperGateway only idles on Windows: the process tests run on POSIX, and the end-to-end test needs an idle process.
func runHelperGateway() {
	if os.Getenv(helperEnv) == "sleep" {
		select {}
	}
}

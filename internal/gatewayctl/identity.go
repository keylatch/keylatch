package gatewayctl

import "strings"

// isKeylatchExe reports whether path, which may contain spaces, names a Keylatch executable.
func isKeylatchExe(path string) bool {
	base := path[strings.LastIndexAny(path, `/\`)+1:]
	switch strings.TrimSuffix(strings.ToLower(base), ".exe") {
	case "keylatch", "keylatchd":
		return true
	}
	return false
}

// runsGateway reports whether the arguments after the executable start with the gateway subcommand.
func runsGateway(args []string) bool {
	return len(args) > 0 && args[0] == "gateway"
}

// matchesGateway reports whether an executable path and its arguments after argv[0] are a Keylatch gateway command.
func matchesGateway(exe string, args []string) bool {
	return isKeylatchExe(exe) && runsGateway(args)
}

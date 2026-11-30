package runner_test

import "strings"

// mxEnvOf reads the NAME=value lines a child printed with printenv. It has no
// platform dependency, so every test file that inspects a child's environment
// can use it.
func mxEnvOf(out string) map[string]string {
	env := map[string]string{}
	for _, line := range strings.Split(out, "\n") {
		if i := strings.IndexByte(line, '='); i > 0 {
			env[line[:i]] = line[i+1:]
		}
	}
	return env
}

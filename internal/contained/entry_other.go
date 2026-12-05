//go:build !linux && !darwin

package contained

func runAsHelper() bool { return false }

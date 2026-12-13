package brokerd

// CheckPlatform reports whether this machine can run the system broker. On
// Linux the broker needs systemd; without it, the error explains the in-user
// fallback.
func CheckPlatform() error { return LinuxPlatform("/") }

// OnWSL reports whether this machine is WSL.
func OnWSL() bool { return IsWSL("/") }

package brokerd

// SandboxSocket is the socket of the sandbox helper, which starts each contained
// run as the user it is for: the broker's own account is not the user's. Only
// the broker's group can connect to it.
const SandboxSocket = macSandboxSocket

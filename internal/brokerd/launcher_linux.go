package brokerd

// SandboxSocket is the socket of the sandbox helper, which starts each contained
// run as the user it is for: the broker's own unit forbids namespaces and its
// account is not the user's.
const SandboxSocket = "/run/keylatch-sandbox/sandbox.sock"

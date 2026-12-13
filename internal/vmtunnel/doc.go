// Package vmtunnel connects this computer to a Linux VM so the VM's git and gh
// reach GitHub through a loopback listener of the local gateway.
//
// The VM needs only sh and git and no root. Everything that must reach it goes
// over the standard input of ssh: the files, the token, the authorized key.
// Nothing secret is ever part of an argument.
//
// Two kinds of ssh connection exist. The interactive one uses the person's own
// ssh configuration and agent, once, to install a dedicated key and the guest
// files; it never forwards the agent. The background one uses only the
// dedicated key, which the VM restricts to one remote port forward and one
// read-only check script, never a shell, and keeps ssh's host key checking on
// against a file of its own.
package vmtunnel

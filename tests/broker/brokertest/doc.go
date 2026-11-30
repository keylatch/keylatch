// Package brokertest drives a real system broker (install, status, adopt, run,
// escape probes, uninstall) for the broker-platforms suite in tests/broker.
//
// Everything except this file is behind the "broker" build tag, so make ci and
// go test ./... never see it. The helpers change the machine (system user,
// service, state directory, binaries in system paths): Setup skips unless
// KEYLATCH_BROKERTEST=1 is set, which only broker-platforms.yml does, and it
// refuses to run when a broker already answers on the host.
package brokertest

// Package macospkg carries the files `keylatch setup broker` places on a Mac:
// the LaunchDaemon of the broker, the LaunchDaemon of the root helper that
// evaluates the presence right and the LaunchDaemon of the root helper that
// starts contained runs as the user they are for. The same files go into the
// installer package.
package macospkg

import "embed"

// Files holds the launchd property lists by their path under packaging/macos.
//
//go:embed dev.keylatch.broker.plist dev.keylatch.authz.plist dev.keylatch.sandbox.plist
var Files embed.FS

// Package examples embeds the example files shipped under examples/.
package examples

import "embed"

// PolicyD holds the example connection policy documents, in policy.d/.
//
//go:embed policy.d/*.json
var PolicyD embed.FS

// Docker holds the recipes `keylatch setup docker` writes: one compose file
// per vault, and the Dockerfile that adds the 1Password command line.
//
//go:embed docker/setup/compose.bitwarden.yaml docker/setup/compose.1password.yaml docker/Dockerfile.op
var Docker embed.FS

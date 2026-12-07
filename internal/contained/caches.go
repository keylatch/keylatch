package contained

import "path/filepath"

// toolchainCaches are package-manager caches, relative to a user's home, that
// contained runs may read.
var toolchainCaches = []string{".cache/pnpm", ".npm", "go/pkg/mod", ".cargo/registry", ".cache/pip", ".gradle/caches"}

// ToolchainCaches returns the package-manager caches under home. The caller
// mounts only those that exist, and always read-only.
func ToolchainCaches(home string) []string {
	out := make([]string, len(toolchainCaches))
	for i, c := range toolchainCaches {
		out[i] = filepath.Join(home, c)
	}
	return out
}

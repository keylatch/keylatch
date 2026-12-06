//go:build !experimental

package manifest

// experimentalManagers is empty in a release build: the manager backends that
// only an experimental build contains are not part of this release.
func experimentalManagers() []Entry { return nil }

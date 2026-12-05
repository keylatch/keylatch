//go:build darwin && !cgo

package brokerd

// newLineageClient has no extension to ask: XPC needs cgo on macOS.
func newLineageClient() lineageClient { return nil }

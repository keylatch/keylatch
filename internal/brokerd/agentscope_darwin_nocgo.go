//go:build darwin && !cgo

package brokerd

// noProcTable is the process table of a build without cgo, which cannot call
// libproc. Nothing can be read, so no session can be registered: the launcher
// cannot be pinned, and `keylatch run --agent` ends with an error before it starts
// the harness. Release builds for macOS use cgo.
type noProcTable struct{}

func newProcTable() procTable { return noProcTable{} }

func (noProcTable) Info(int) (procInfo, error) { return procInfo{}, ErrNoProcessTable }

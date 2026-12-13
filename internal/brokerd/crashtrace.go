package brokerd

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime/debug"
)

// crashTraceName is the file a fatal error of the daemon is written to. The
// service manager keeps no stderr, so without it a panic or a fatal runtime
// error (concurrent map writes, a fault in native code that Go reports) leaves
// only "terminated unexpectedly".
const crashTraceName = "crash.log"

// TraceCrashes makes the Go runtime write the report of a panic or a fatal
// error that ends the process to crash.log in the state directory, readable
// only by the account that runs the service, and on Windows the system and the
// administrators. The report of the crash before the last one is kept as
// crash.log.old and nothing older, so the files stay small. The traceback
// stays at the runtime's default, the crashing goroutine only: function names,
// source lines and argument words. Its panic message can quote whatever the
// panicking code put in it, so code that handles values must not panic with
// one. The process takes no core dump. This does not catch the crash: the
// process still ends, and the service manager restarts it.
func TraceCrashes(stateRoot string) error {
	path := filepath.Join(stateRoot, crashTraceName)
	if info, err := os.Lstat(path); err == nil {
		if !info.Mode().IsRegular() {
			return fmt.Errorf("brokerd: %s is not a regular file", path)
		}
		// An empty file is a start that did not crash: reuse it, so the report of
		// the last crash is not pushed out by clean restarts.
		if info.Size() > 0 {
			if err := os.Rename(path, path+".old"); err != nil {
				return fmt.Errorf("brokerd: keep the last crash report: %w", err)
			}
		}
	}
	f, err := openCrashFile(path)
	if err != nil {
		return fmt.Errorf("brokerd: open the crash report file: %w", err)
	}
	// The runtime duplicates the handle, so this one can be closed.
	defer func() { _ = f.Close() }()
	return debug.SetCrashOutput(f, debug.CrashOptions{})
}

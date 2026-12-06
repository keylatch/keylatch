package redactor

import "os"

// openRegular opens path for reading and returns nil when it is a link or not a
// regular file, checked on the open handle.
func openRegular(_, path string) (*os.File, error) {
	if info, err := os.Lstat(path); err != nil || !info.Mode().IsRegular() {
		return nil, err
	}
	f, err := os.Open(path) //nolint:gosec // G304: a path under the project the run was given
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		_ = f.Close()
		return nil, err
	}
	return f, nil
}

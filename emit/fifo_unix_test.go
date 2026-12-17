//go:build unix

package emit

import "syscall"

// makeFifo creates a FIFO for TestNonRegularTargetsRefused. It lives in a
// Unix-tagged file because syscall.Mkfifo does not exist on Windows, and
// a runtime t.Skip cannot rescue a symbol that fails to compile.
func makeFifo(path string) error { return syscall.Mkfifo(path, 0o600) }

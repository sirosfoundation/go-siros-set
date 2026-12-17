//go:build unix

package emit

import (
	"errors"
	"fmt"
	"os"
	"syscall"
)

// lockExclusive takes a non-blocking exclusive advisory lock on f, so one
// audit file has one writer. The lock is released when the descriptor is
// closed, including when the process dies, which is what makes it safe
// after a crash.
func lockExclusive(f *os.File) error {
	err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
	if errors.Is(err, syscall.EWOULDBLOCK) {
		return errors.New("another process is already writing this audit destination")
	}
	if err != nil {
		return fmt.Errorf("flock: %w", err)
	}
	return nil
}

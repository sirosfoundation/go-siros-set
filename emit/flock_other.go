//go:build !unix

package emit

import "os"

// lockExclusive is a no-op where advisory locks are not available. A
// single-writer audit file is then the deployment's responsibility.
func lockExclusive(_ *os.File) error { return nil }

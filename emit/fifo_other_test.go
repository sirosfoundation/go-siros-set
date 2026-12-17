//go:build !unix

package emit

import "errors"

// makeFifo reports that this platform has no FIFOs; the caller skips.
func makeFifo(string) error { return errors.New("FIFOs are not available on this platform") }

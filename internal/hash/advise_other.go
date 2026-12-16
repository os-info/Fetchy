//go:build !linux

package hash

import "os"

// AdviseSequential is a no-op where posix_fadvise is not available (darwin
// and windows read ahead on sequential access by default).
func AdviseSequential(_ *os.File) {}

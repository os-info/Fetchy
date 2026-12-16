//go:build !linux

package state

import "os"

// datasync is fsync where fdatasync is not available. On macOS Go's Sync
// uses F_FULLFSYNC.
func datasync(f *os.File) error { return f.Sync() }

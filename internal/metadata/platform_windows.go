//go:build windows

package metadata

import "os"

// CaptureOwnership captures UID/GID on Windows (not supported)
func CaptureOwnership(info os.FileInfo) (uid, gid int) {
	return 0, 0 // Not supported on Windows
}

// ApplyOwnership sets UID/GID on Windows (no-op)
func ApplyOwnership(path string, uid, gid int) error {
	return nil // No-op on Windows
}

// GetUnixMode extracts Unix permissions from FileMode
func GetUnixMode(mode os.FileMode) uint32 {
	return uint32(mode.Perm())
}

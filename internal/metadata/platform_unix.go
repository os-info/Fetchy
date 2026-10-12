//go:build unix

package metadata

import (
	"os"
	"syscall"
)

// CaptureOwnership captures UID/GID on Unix systems
func CaptureOwnership(info os.FileInfo) (uid, gid int) {
	if stat, ok := info.Sys().(*syscall.Stat_t); ok {
		return int(stat.Uid), int(stat.Gid)
	}
	return 0, 0
}

// ApplyOwnership sets UID/GID on Unix (requires root)
func ApplyOwnership(path string, uid, gid int) error {
	// Only attempt if we have valid UID/GID and are running as root
	if uid == 0 && gid == 0 {
		return nil
	}

	// Lchown doesn't follow symlinks, which is safer
	err := os.Lchown(path, uid, gid)
	if err != nil {
		// Ignore permission errors - chown requires root
		if os.IsPermission(err) {
			return nil
		}
		return err
	}
	return nil
}

// GetUnixMode extracts Unix permissions from FileMode
func GetUnixMode(mode os.FileMode) uint32 {
	return uint32(mode.Perm()) | uint32(mode&os.ModeSetuid) | uint32(mode&os.ModeSetgid) | uint32(mode&os.ModeSticky)
}

// Package metadata provides types and functions for capturing and applying file metadata.
package metadata

import (
	"os"
	"time"
)

// FileMeta holds file metadata that can be preserved across transfers
type FileMeta struct {
	Mode    os.FileMode `json:"mode"`
	ModTime time.Time   `json:"mod_time"`
	// UID/GID only on Unix (will be 0 on Windows)
	UID int `json:"uid,omitempty"`
	GID int `json:"gid,omitempty"`
}

// Capture reads metadata from a file
func Capture(path string) (*FileMeta, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}

	uid, gid := CaptureOwnership(info)

	return &FileMeta{
		Mode:    info.Mode(),
		ModTime: info.ModTime(),
		UID:     uid,
		GID:     gid,
	}, nil
}

// Apply sets metadata on a file
// Applies in order: permissions, timestamps, ownership (if root on Unix)
func Apply(path string, meta *FileMeta) error {
	// Apply permissions first
	if err := ApplyPermissions(path, meta.Mode); err != nil {
		return err
	}

	// Apply timestamps
	if err := ApplyTimestamps(path, meta.ModTime); err != nil {
		return err
	}

	// Apply ownership (no-op on Windows, requires root on Unix)
	if err := ApplyOwnership(path, meta.UID, meta.GID); err != nil {
		return err
	}

	return nil
}

// ApplyPermissions applies only file permissions
func ApplyPermissions(path string, mode os.FileMode) error {
	return os.Chmod(path, mode.Perm())
}

// ApplyTimestamps applies modification time
func ApplyTimestamps(path string, modTime time.Time) error {
	// Use the same time for both access and modification time
	return os.Chtimes(path, modTime, modTime)
}

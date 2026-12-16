package state

import "os"

// Datasync makes f's written data durable (fdatasync on Linux, fsync
// elsewhere). Shared with the receiver's data files.
func Datasync(f *os.File) error { return datasync(f) }

// SyncDir makes creates and renames in dir durable. Filesystems that cannot
// sync a directory are ignored.
func SyncDir(dir string) error { return syncDir(dir) }

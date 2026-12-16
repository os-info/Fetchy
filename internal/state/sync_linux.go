//go:build linux

package state

import (
	"errors"
	"os"

	"golang.org/x/sys/unix"
)

// datasync flushes file data and the metadata needed to read it back
// (fdatasync: size and allocation, not timestamps).
func datasync(f *os.File) error {
	for {
		err := unix.Fdatasync(int(f.Fd()))
		if err == unix.EINTR {
			continue
		}
		if err != nil && (errors.Is(err, unix.ENOSYS) || errors.Is(err, unix.EOPNOTSUPP)) {
			return f.Sync()
		}
		return err
	}
}

//go:build linux

package receiver

import (
	"errors"
	"os"

	"golang.org/x/sys/unix"
)

// preallocate reserves [0,size) with fallocate (mode 0 keeps existing data
// and extends the size). Filesystems without it fall back to a sparse
// Truncate; ENOSPC and other errors are returned.
func preallocate(f *os.File, size int64) error {
	for {
		err := unix.Fallocate(int(f.Fd()), 0, 0, size)
		if err == nil {
			return nil
		}
		if err == unix.EINTR {
			continue
		}
		if errors.Is(err, unix.EOPNOTSUPP) || errors.Is(err, unix.ENOSYS) || errors.Is(err, unix.EINVAL) {
			return truncateUp(f, size)
		}
		return err
	}
}

func isNoSpace(err error) bool { return errors.Is(err, unix.ENOSPC) }

//go:build unix

package receiver

import (
	"errors"
	"fmt"
	"os"

	"golang.org/x/sys/unix"
)

func openDestFile(path string, mode os.FileMode) (*os.File, error) {
	fd, err := unix.Open(path, unix.O_RDWR|unix.O_CREAT|unix.O_NOFOLLOW, uint32(mode.Perm()))
	if err != nil {
		if errors.Is(err, unix.ELOOP) {
			return nil, fmt.Errorf("symlink detected at %s — refusing to write (potential attack)", path)
		}
		return nil, err
	}
	return os.NewFile(uintptr(fd), path), nil
}

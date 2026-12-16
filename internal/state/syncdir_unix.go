//go:build unix

package state

import (
	"errors"

	"golang.org/x/sys/unix"
)

func syncDirUnsupported(err error) bool {
	return errors.Is(err, unix.EINVAL) || errors.Is(err, unix.ENOTSUP)
}

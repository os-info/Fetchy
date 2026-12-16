//go:build !linux && !darwin && !windows

package receiver

import (
	"errors"
	"os"
	"syscall"
)

// preallocate is a sparse Truncate where no preallocation call is wired up.
func preallocate(f *os.File, size int64) error { return truncateUp(f, size) }

func isNoSpace(err error) bool { return errors.Is(err, syscall.ENOSPC) }

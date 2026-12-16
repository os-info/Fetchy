//go:build darwin

package receiver

import (
	"errors"
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

// preallocate reserves space for [0,size) with fcntl(F_PREALLOCATE), first
// asking for one contiguous extent and then for any extents, and then sets
// the size (F_PREALLOCATE allocates blocks but does not change the length).
// A full disk is returned as an error; a filesystem that cannot preallocate
// (some network and FAT volumes) falls back to a sparse Truncate.
func preallocate(f *os.File, size int64) error {
	info, err := f.Stat()
	if err != nil {
		return truncateUp(f, size)
	}
	if info.Size() >= size {
		return nil
	}
	want := size - info.Size()
	for _, flags := range []uint32{unix.F_ALLOCATECONTIG | unix.F_ALLOCATEALL, unix.F_ALLOCATEALL} {
		st := unix.Fstore_t{Flags: flags, Posmode: unix.F_PEOFPOSMODE, Offset: 0, Length: want}
		err = fstore(f, &st)
		if err == nil {
			return f.Truncate(size)
		}
		if isNoSpace(err) {
			return err
		}
	}
	return truncateUp(f, size)
}

func fstore(f *os.File, st *unix.Fstore_t) error {
	for {
		err := unix.FcntlFstore(f.Fd(), unix.F_PREALLOCATE, st)
		if err != unix.EINTR {
			return err
		}
	}
}

func isNoSpace(err error) bool { return errors.Is(err, syscall.ENOSPC) }

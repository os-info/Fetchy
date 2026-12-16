//go:build linux

package hash

import (
	"os"

	"golang.org/x/sys/unix"
)

// AdviseSequential tells the kernel f is about to be read start to end, so
// it reads ahead more aggressively. Best effort: errors are ignored.
func AdviseSequential(f *os.File) {
	rc, err := f.SyscallConn()
	if err != nil {
		return
	}
	_ = rc.Control(func(fd uintptr) {
		_ = unix.Fadvise(int(fd), 0, 0, unix.FADV_SEQUENTIAL)
	})
}

//go:build darwin

package agent

import "golang.org/x/sys/unix"

var (
	ioctlReadTermios  uint = unix.TIOCGETA
	ioctlWriteTermios uint = unix.TIOCSETA
)

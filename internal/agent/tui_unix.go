//go:build linux

package agent

import "golang.org/x/sys/unix"

var (
	ioctlReadTermios  uint = unix.TCGETS
	ioctlWriteTermios uint = unix.TCSETS
)

//go:build unix

package cli

import (
	"os"

	"golang.org/x/sys/unix"
)

func ioctlWidth() int {
	ws, err := unix.IoctlGetWinsize(int(os.Stdout.Fd()), unix.TIOCGWINSZ)
	if err != nil || ws.Col == 0 {
		return 0
	}
	return int(ws.Col)
}

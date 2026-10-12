//go:build linux || darwin

package agent

import "os"

func isPrivileged() bool {
	return os.Geteuid() == 0
}

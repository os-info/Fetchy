//go:build windows

// SECURITY: Windows-specific privilege check — os.Geteuid() returns -1 on Windows (H7 — HIGH).
package agent

import (
	"os/exec"
	"strings"
)

func isPrivileged() bool {
	out, err := exec.Command(`C:\Windows\System32\whoami.exe`, "/groups").CombinedOutput()
	if err != nil {
		return false
	}
	return strings.Contains(string(out), "S-1-5-32-544")
}

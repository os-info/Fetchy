//go:build windows

// SECURITY: Windows-specific privilege check — os.Geteuid() returns -1 on Windows (H7 — HIGH).
package diag

import (
	"os/exec"
	"strings"
)

func checkPrivilege() Check {
	// Use "net session" as a quick admin check — fails if not elevated
	_, err := exec.Command(`C:\Windows\System32\net.exe`, "session").CombinedOutput()
	if err != nil {
		// Also try whoami /groups for admin SID
		out, err2 := exec.Command(`C:\Windows\System32\whoami.exe`, "/groups").CombinedOutput()
		if err2 == nil && strings.Contains(string(out), "S-1-5-32-544") {
			return Check{Name: "privilege", Status: StatusPass, Message: "Running as Administrator"}
		}
		return Check{Name: "privilege", Status: StatusFail,
			Message: "Not running as Administrator — disk access requires elevation"}
	}
	return Check{Name: "privilege", Status: StatusPass, Message: "Running as Administrator"}
}

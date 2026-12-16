//go:build windows

// SECURITY: Windows-specific privilege check — os.Geteuid() returns -1 on Windows (H7 — HIGH).
package diag

import "golang.org/x/sys/windows"

func checkPrivilege() Check {
	// Ask the process token. Membership of Administrators (S-1-5-32-544)
	// is not enough: under UAC a non-elevated admin token lists that SID as
	// "deny only", and the old whoami /groups check passed it.
	if windows.GetCurrentProcessToken().IsElevated() {
		return Check{Name: "privilege", Status: StatusPass, Message: "Running as Administrator"}
	}
	return Check{Name: "privilege", Status: StatusFail,
		Message: "Not running as Administrator — disk access requires elevation"}
}

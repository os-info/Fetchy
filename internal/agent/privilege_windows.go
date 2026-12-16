//go:build windows

// SECURITY: Windows-specific privilege check — os.Geteuid() returns -1 on Windows (H7 — HIGH).
package agent

import "golang.org/x/sys/windows"

// isPrivileged reports an elevated token, not mere Administrators membership.
func isPrivileged() bool {
	return windows.GetCurrentProcessToken().IsElevated()
}

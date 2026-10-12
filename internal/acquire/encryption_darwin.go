//go:build darwin

package acquire

import (
	"os/exec"
	"strings"
)

// DetectEncryption checks for encryption on macOS.
// For the boot volume, checks FileVault via fdesetup.
// For APFS volumes, checks diskutil apfs list.
func DetectEncryption(diskPath string) string {
	// Check FileVault (applies to the boot volume)
	out, err := exec.Command("/usr/bin/fdesetup", "status").Output()
	if err == nil && strings.Contains(string(out), "FileVault is On") {
		return "FileVault enabled"
	}

	// Check if this specific disk/partition is APFS encrypted
	// diskutil info shows "Encrypted: Yes" for encrypted APFS volumes
	if strings.Contains(diskPath, "disk") {
		// Extract disk identifier (e.g. "disk0s1" from "/dev/disk0s1" or "/dev/rdisk0s1")
		id := diskPath
		id = strings.TrimPrefix(id, "/dev/r")
		id = strings.TrimPrefix(id, "/dev/")
		infoOut, err := exec.Command("/usr/sbin/diskutil", "info", id).Output()
		if err == nil {
			for _, line := range strings.Split(string(infoOut), "\n") {
				trimmed := strings.TrimSpace(line)
				if strings.HasPrefix(trimmed, "Encrypted:") && strings.Contains(trimmed, "Yes") {
					return "APFS encrypted"
				}
			}
		}
	}

	return "none detected"
}

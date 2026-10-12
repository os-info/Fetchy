//go:build windows

package acquire

import (
	"os/exec"
	"strings"
)

// DetectEncryption checks for BitLocker encryption on a Windows disk.
func DetectEncryption(diskPath string) string {
	// Use manage-bde to check BitLocker status
	out, err := exec.Command(`C:\Windows\System32\manage-bde.exe`, "-status").Output()
	if err != nil {
		return "unknown (manage-bde unavailable)"
	}
	if strings.Contains(string(out), "Protection On") {
		return "BitLocker (Protection On)"
	}
	if strings.Contains(string(out), "Protection Off") {
		return "BitLocker (Protection Off)"
	}
	return "none detected"
}

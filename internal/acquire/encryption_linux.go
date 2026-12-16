//go:build linux

package acquire

import "os"

// DetectEncryption checks for LUKS encryption on a Linux disk.
func DetectEncryption(diskPath string) string {
	// Check for LUKS header magic: "LUKS\xba\xbe"
	f, err := os.Open(diskPath)
	if err != nil {
		return "unknown (cannot open)"
	}
	defer f.Close()

	header := make([]byte, 6)
	if _, err := f.Read(header); err != nil {
		return "unknown (cannot read)"
	}

	if string(header[:4]) == "LUKS" {
		return "LUKS encrypted"
	}
	return "none detected"
}

// luksDetected reports whether a DetectEncryption result is a positive LUKS
// match. "unknown (cannot open)" (no root) or "unknown (cannot read)" must not
// mark a partition [encrypted]; before 1.4.6 an unprivileged --list-disks
// flagged every partition, including the vfat EFI system partition.
func luksDetected(status string) bool {
	return status == "LUKS encrypted"
}

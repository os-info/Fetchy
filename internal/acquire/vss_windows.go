//go:build windows

package acquire

import (
	"fmt"
	"os/exec"
	"regexp"
	"strings"
)

// SECURITY: Validate inputs passed to vssadmin to prevent argument injection (H8 — HIGH).
var (
	validVolumeLetter = regexp.MustCompile(`^[A-Za-z]:$`)
	validShadowID     = regexp.MustCompile(`^\{[0-9a-fA-F-]+\}$`)
)

// CreateVSSSnapshot creates a Volume Shadow Copy and returns the shadow path.
// volumeLetter should be like "C:" or "D:"
func CreateVSSSnapshot(volumeLetter string) (shadowPath string, cleanup func(), err error) {
	if !validVolumeLetter.MatchString(volumeLetter) {
		return "", nil, fmt.Errorf("invalid volume letter: %q (expected format: C:)", volumeLetter)
	}

	out, err := exec.Command(`C:\Windows\System32\vssadmin.exe`, "create", "shadow", "/for="+volumeLetter).Output()
	if err != nil {
		return "", nil, fmt.Errorf("vssadmin create shadow failed: %w", err)
	}

	// Parse output for shadow copy device name
	for _, line := range strings.Split(string(out), "\n") {
		if strings.Contains(line, "Shadow Copy Volume Name") {
			parts := strings.SplitN(line, ":", 2)
			if len(parts) == 2 {
				shadowPath = strings.TrimSpace(parts[1])
				break
			}
		}
	}

	if shadowPath == "" {
		return "", nil, fmt.Errorf("failed to parse VSS shadow path from output")
	}
	if !validShadowDevice(shadowPath) {
		return "", nil, fmt.Errorf("unexpected VSS shadow path: %q", shadowPath)
	}

	// Parse shadow copy ID for cleanup
	var shadowID string
	for _, line := range strings.Split(string(out), "\n") {
		if strings.Contains(line, "Shadow Copy ID") {
			parts := strings.SplitN(line, ":", 2)
			if len(parts) == 2 {
				shadowID = strings.TrimSpace(parts[1])
				break
			}
		}
	}

	// SECURITY: Validate parsed shadow ID format before using in delete command
	if shadowID != "" && !validShadowID.MatchString(shadowID) {
		return "", nil, fmt.Errorf("unexpected shadow ID format: %q", shadowID)
	}

	cleanup = func() {
		if shadowID != "" {
			exec.Command(`C:\Windows\System32\vssadmin.exe`, "delete", "shadows", "/shadow="+shadowID, "/quiet").Run()
		}
	}

	return shadowPath, cleanup, nil
}

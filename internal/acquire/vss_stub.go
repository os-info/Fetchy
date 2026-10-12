//go:build !windows

package acquire

import "fmt"

// CreateVSSSnapshot is a stub for non-Windows platforms.
// VSS snapshots are only available on Windows.
func CreateVSSSnapshot(volumeLetter string) (string, func(), error) {
	return "", nil, fmt.Errorf("VSS snapshots are only available on Windows")
}
